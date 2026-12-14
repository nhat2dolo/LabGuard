#!/usr/bin/env python3
"""
LabGuardian Endpoint Agent Core (Python 3.12+ / 3.14 Zero-Dependency Standard Library)
Implements:
1. 5-Byte Binary Wire Framing over TCP ([4B Length Big-Endian][1B PacketType][N-Byte Payload])
2. UDP Telemetry Sender with Sequence Numbers (Topic 05 & 10)
3. HMAC-SHA256 Zero-Trust Handshake (Topic 01)
4. File Integrity Monitoring (FIM) with SHA-256 Baseline & Chunked File Receiver (Topic 11)
5. Live Screen Frame Generator / Streamer (Topic 12)
"""

from __future__ import annotations
import base64
import hashlib
import hmac
import json
import os
import platform
import socket
import struct
import time
import zlib
from enum import IntEnum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple


class PacketType(IntEnum):
    HELLO_AUTH = 0x01
    AUTH_ACK = 0x02
    HEARTBEAT = 0x03
    SECURITY_ALERT = 0x04
    COMMAND_REQUEST = 0x05
    COMMAND_RESPONSE = 0x06
    FILE_TRANSFER_START = 0x07
    FILE_TRANSFER_CHUNK = 0x08
    FILE_TRANSFER_END = 0x09
    SCREEN_FRAME = 0x0A
    POLICY_UPDATE = 0x0B


HEADER_SIZE = 5
MAX_PAYLOAD_BYTES = 4 * 1024 * 1024  # 4 MB guard


class WireFrameCodec:
    """Encodes and decodes 5-byte length-prefixed binary frames matching C# WireFrameCodec."""

    @staticmethod
    def encode_frame(packet_type: PacketType, payload: bytes) -> bytes:
        if len(payload) > MAX_PAYLOAD_BYTES:
            raise ValueError(f"Payload size {len(payload)} exceeds max {MAX_PAYLOAD_BYTES}")
        header = struct.pack(">IB", len(payload), int(packet_type))
        return header + payload

    @staticmethod
    def encode_json_frame(packet_type: PacketType, data: Dict[str, Any]) -> bytes:
        raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
        return WireFrameCodec.encode_frame(packet_type, raw)

    @staticmethod
    def decode_header(header_bytes: bytes) -> Tuple[int, PacketType]:
        if len(header_bytes) != HEADER_SIZE:
            raise ValueError("Header must be exactly 5 bytes")
        length, raw_type = struct.unpack(">IB", header_bytes)
        if length > MAX_PAYLOAD_BYTES:
            raise ValueError(f"Frame length {length} exceeds max {MAX_PAYLOAD_BYTES}")
        return length, PacketType(raw_type)

    @staticmethod
    def recv_exact(sock: socket.socket, num_bytes: int) -> Optional[bytes]:
        buf = bytearray()
        while len(buf) < num_bytes:
            chunk = sock.recv(num_bytes - len(buf))
            if not chunk:
                if len(buf) == 0:
                    return None
                raise ConnectionError("Socket closed mid-frame")
            buf.extend(chunk)
        return bytes(buf)

    @staticmethod
    def read_frame(sock: socket.socket) -> Optional[Tuple[PacketType, bytes]]:
        header = WireFrameCodec.recv_exact(sock, HEADER_SIZE)
        if header is None:
            return None
        length, pkt_type = WireFrameCodec.decode_header(header)
        payload = WireFrameCodec.recv_exact(sock, length) if length > 0 else b""
        if payload is None:
            raise ConnectionError("Socket closed while reading frame payload")
        return pkt_type, payload


class HmacSecurity:
    """Computes HMAC-SHA256 authentication tokens and SHA-256 file digests."""

    @staticmethod
    def compute_hmac_hex(agent_id: str, timestamp_unix: int, shared_secret: str) -> str:
        msg = f"{agent_id}|{timestamp_unix}".encode("utf-8")
        key = shared_secret.encode("utf-8")
        return hmac.new(key, msg, hashlib.sha256).hexdigest().lower()

    @staticmethod
    def compute_sha256_hex(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest().lower()


class FimDirectoryWatcher:
    """Monitors a target directory for unauthorized file creation, modification, or deletion using SHA-256."""

    def __init__(self, watch_dir: Path) -> None:
        self.watch_dir = watch_dir
        self.watch_dir.mkdir(parents=True, exist_ok=True)
        self.baseline: Dict[str, str] = {}
        self.refresh_baseline()

    def _scan_hashes(self) -> Dict[str, str]:
        snapshot: Dict[str, str] = {}
        for p in sorted(self.watch_dir.rglob("*")):
            if p.is_file():
                rel = str(p.relative_to(self.watch_dir))
                try:
                    snapshot[rel] = HmacSecurity.compute_sha256_hex(p.read_bytes())
                except OSError:
                    continue
        return snapshot

    def refresh_baseline(self) -> None:
        self.baseline = self._scan_hashes()

    def detect_changes(self) -> List[Tuple[str, str, str]]:
        """Returns list of (alert_type, relative_path, sha256_hex)."""
        current = self._scan_hashes()
        events: List[Tuple[str, str, str]] = []

        for rel, digest in current.items():
            if rel not in self.baseline:
                events.append(("FIM_CREATED", rel, digest))
            elif self.baseline[rel] != digest:
                events.append(("FIM_MODIFIED", rel, digest))

        for rel, old_digest in self.baseline.items():
            if rel not in current:
                events.append(("FIM_DELETED", rel, old_digest))

        self.baseline = current
        return events


class ChunkedFileReceiver:
    """Reassembles 64KB chunks sent from .NET 9 Server and verifies final SHA-256."""

    def __init__(self, output_dir: Path) -> None:
        self.output_dir = output_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self._active_manifests: Dict[str, Dict[str, Any]] = {}
        self._active_chunks: Dict[str, Dict[int, bytes]] = {}

    def start_transfer(self, manifest: Dict[str, Any]) -> None:
        tid = manifest["transferId"]
        self._active_manifests[tid] = manifest
        self._active_chunks[tid] = {}

    def add_chunk(self, chunk_msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        tid = chunk_msg["transferId"]
        idx = int(chunk_msg["chunkIndex"])
        raw_bytes = base64.b64decode(chunk_msg.get("dataBase64", ""))

        if tid not in self._active_manifests:
            return None

        self._active_chunks[tid][idx] = raw_bytes
        manifest = self._active_manifests[tid]
        total_chunks = int(manifest["totalChunks"])

        if len(self._active_chunks[tid]) >= total_chunks:
            return self._finalize_transfer(tid)
        return None

    def _finalize_transfer(self, tid: str) -> Dict[str, Any]:
        manifest = self._active_manifests.pop(tid)
        chunks = self._active_chunks.pop(tid)
        ordered = b"".join(chunks[i] for i in range(int(manifest["totalChunks"])))

        computed_sha = HmacSecurity.compute_sha256_hex(ordered)
        expected_sha = str(manifest["sha256Hex"]).lower()
        verified = computed_sha == expected_sha

        safe_name = os.path.basename(str(manifest["fileName"]))
        target_path = self.output_dir / safe_name
        if verified:
            target_path.write_bytes(ordered)

        return {
            "transferId": tid,
            "fileName": safe_name,
            "verified": verified,
            "computedSha256Hex": computed_sha,
            "expectedSha256Hex": expected_sha,
            "savedPath": str(target_path) if verified else ""
        }


def generate_valid_png_frame(width: int = 320, height: int = 180, alert_active: bool = False) -> bytes:
    """Generates a valid PNG image in memory using pure Python stdlib (zlib + struct) for PictureBox live view."""
    bg_rgb = (180, 35, 45) if alert_active else (24, 92, 168)
    border_rgb = (255, 215, 0) if alert_active else (88, 166, 255)

    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)  # Filter type 0 (None)
        for x in range(width):
            if x < 4 or x >= width - 4 or y < 4 or y >= height - 4 or (y == height // 2 and x % 8 < 4):
                raw_rows.extend(border_rgb)
            else:
                # Subtle gradient
                r = min(255, bg_rgb[0] + (y * 30 // height))
                g = min(255, bg_rgb[1] + (x * 25 // width))
                b = bg_rgb[2]
                raw_rows.extend((r, g, b))

    def make_chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), level=6)

    return (
        b"\x89PNG\r\n\x1a\n"
        + make_chunk(b"IHDR", ihdr)
        + make_chunk(b"IDAT", idat)
        + make_chunk(b"IEND", b"")
    )


def parse_discovery_response(raw: bytes) -> Optional[Tuple[int, int]]:
    """Parses server reply 'LABGUARDIAN_HERE|<tcp_port>|<udp_port>'."""
    try:
        text = raw.decode("utf-8", errors="strict").strip()
    except UnicodeDecodeError:
        return None
    parts = text.split("|")
    if len(parts) != 3 or parts[0] != "LABGUARDIAN_HERE":
        return None
    try:
        tcp_port = int(parts[1])
        udp_port = int(parts[2])
    except ValueError:
        return None
    if not (1 <= tcp_port <= 65535 and 1 <= udp_port <= 65535):
        return None
    return (tcp_port, udp_port)


def discover_server_lan(udp_port: int = 9001, timeout: float = 2.0) -> Optional[Tuple[str, int, int]]:
    """Broadcasts 'LABGUARDIAN_DISCOVER' over UDP to auto-locate the .NET 9 server on LAN/localhost."""
    probe = b"LABGUARDIAN_DISCOVER"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(timeout)
        sock.bind(("", 0))
        for target_ip in ("255.255.255.255", "127.0.0.1"):
            try:
                sock.sendto(probe, (target_ip, udp_port))
            except OSError:
                continue

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = max(0.05, deadline - time.monotonic())
            sock.settimeout(remaining)
            try:
                data, addr = sock.recvfrom(512)
            except socket.timeout:
                break
            parsed = parse_discovery_response(data)
            if parsed is not None:
                tcp_p, udp_p = parsed
                return (addr[0], tcp_p, udp_p)
        return None
    finally:
        sock.close()

