#!/usr/bin/env python3
"""
LabGuardian CLI Workstation Agent (Pure Python 3.14 Standard Library)
Connects to .NET 9 LabGuardian Server via:
- TCP Port 9000 (HMAC-SHA256 Auth, Heartbeat, FIM & Process Alerts, Remote Commands, Chunked File Transfer, Screen Capture)
- UDP Port 9001 (LAN Auto-Discovery Broadcast + 1s Real-time OS Telemetry Stream with Sequence Numbers)
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import threading
import time
from pathlib import Path
from typing import List

from agent_core import (
    ChunkedFileReceiver,
    FimDirectoryWatcher,
    HmacSecurity,
    PacketType,
    WireFrameCodec,
    discover_server_lan,
)
from os_monitor import (
    BlacklistProcessMonitor,
    SystemMetricsCollector,
    capture_screen_png,
    execute_kill_process,
    execute_lock_screen,
    execute_popup_message,
)

DEFAULT_SHARED_SECRET = "HUIT-LTM-2026-SECRET-KEY"


class LabGuardianAgent:
    def __init__(
        self,
        agent_id: str,
        hostname: str,
        server_host: str = "127.0.0.1",
        tcp_port: int = 9000,
        udp_port: int = 9001,
        shared_secret: str = DEFAULT_SHARED_SECRET,
        work_dir: Path = Path("./agent_workspace"),
        sandbox: bool = False,
        heartbeat_interval: float = 5.0,
    ) -> None:
        self.agent_id = agent_id
        self.hostname = hostname
        self.server_host = server_host
        self.tcp_port = tcp_port
        self.udp_port = udp_port
        self.shared_secret = shared_secret
        self.work_dir = work_dir
        self.sandbox = sandbox
        self.heartbeat_interval = max(0.5, heartbeat_interval)

        self.fim_watcher = FimDirectoryWatcher(work_dir / "exam_monitored")
        self.file_receiver = ChunkedFileReceiver(work_dir / "received_files")
        self.metrics_collector = SystemMetricsCollector()
        self.process_monitor = BlacklistProcessMonitor()

        self.blacklisted_processes: List[str] = ["wireshark", "ncat", "cheatengine", "mimikatz"]
        self.seq_num = 0
        self.heartbeat_pongs = 0
        self.running = False
        self._send_lock = threading.Lock()
        self._policy_lock = threading.Lock()

    def send_frame_safe(self, sock: socket.socket, frame: bytes) -> None:
        with self._send_lock:
            sock.sendall(frame)

    def send_security_alert(
        self,
        sock: socket.socket,
        alert_type: str,
        target_name: str,
        details: str,
        sha256_hex: str = "0" * 64,
    ) -> None:
        payload = {
            "agentId": self.agent_id,
            "hostname": self.hostname,
            "alertType": alert_type,
            "targetName": target_name,
            "details": details,
            "sha256Hex": sha256_hex,
            "timestampUnix": int(time.time()),
        }
        frame = WireFrameCodec.encode_json_frame(PacketType.SECURITY_ALERT, payload)
        self.send_frame_safe(sock, frame)
        print(f"[ALERT SENT] [{alert_type}] {target_name} -> {details}")

    def _resolve_server_endpoint(self) -> None:
        if self.server_host.strip().lower() != "auto":
            return
        print(f"[DISCOVER] Broadcasting LABGUARDIAN_DISCOVER on UDP:{self.udp_port}...")
        found = discover_server_lan(udp_port=self.udp_port, timeout=2.5)
        if found is None:
            raise RuntimeError(
                f"Could not auto-discover LabGuardian server on UDP port {self.udp_port}. "
                "Ensure the .NET 9 server is running or pass --server-ip <IP>."
            )
        self.server_host, self.tcp_port, self.udp_port = found
        print(f"[DISCOVER] Found server at {self.server_host} (TCP:{self.tcp_port}, UDP:{self.udp_port})")

    def _udp_telemetry_and_fim_loop(self, tcp_sock: socket.socket) -> None:
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        last_hb = time.monotonic()
        try:
            while self.running:
                self.seq_num += 1
                metrics, running_procs = self.metrics_collector.collect()
                datagram = {
                    "agentId": self.agent_id,
                    "hostname": self.hostname,
                    "seqNum": self.seq_num,
                    "cpuPercent": metrics["cpuPercent"],
                    "ramPercent": metrics["ramPercent"],
                    "diskPercent": metrics["diskPercent"],
                    "processCount": metrics["processCount"],
                    "timestampUnix": int(time.time()),
                }
                raw_udp = json.dumps(datagram, separators=(",", ":")).encode("utf-8")
                udp_sock.sendto(raw_udp, (self.server_host, self.udp_port))

                # Scan real running processes against active blacklist policy
                with self._policy_lock:
                    policy_snapshot = list(self.blacklisted_processes)
                for exe_name, pid in self.process_monitor.scan(running_procs, policy_snapshot):
                    self.send_security_alert(
                        tcp_sock,
                        "PROCESS_VIOLATION",
                        exe_name,
                        f"Detected forbidden process '{exe_name}' running (PID={pid})",
                    )

                # Check File Integrity Monitoring (FIM)
                for alert_type, rel_path, digest in self.fim_watcher.detect_changes():
                    self.send_security_alert(
                        tcp_sock,
                        alert_type,
                        rel_path,
                        f"Exam folder file changed (SHA256={digest[:12]}...)",
                        digest,
                    )

                # Periodic TCP Heartbeat (0x03)
                now_mono = time.monotonic()
                if (now_mono - last_hb) >= self.heartbeat_interval:
                    hb_frame = WireFrameCodec.encode_frame(PacketType.HEARTBEAT, b"PING")
                    self.send_frame_safe(tcp_sock, hb_frame)
                    last_hb = now_mono

                time.sleep(1.0)
        except OSError:
            pass
        finally:
            udp_sock.close()

    def run(self, simulate_violation: bool = False, duration_seconds: float = 0) -> None:
        self._resolve_server_endpoint()
        self.running = True
        with socket.create_connection((self.server_host, self.tcp_port), timeout=10.0) as tcp_sock:
            tcp_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            now_unix = int(time.time())
            hmac_hex = HmacSecurity.compute_hmac_hex(self.agent_id, now_unix, self.shared_secret)

            hello = {
                "agentId": self.agent_id,
                "hostname": self.hostname,
                "osPlatform": f"{platform.system()} {platform.release()}",
                "timestampUnix": now_unix,
                "hmacHex": hmac_hex,
            }
            self.send_frame_safe(tcp_sock, WireFrameCodec.encode_json_frame(PacketType.HELLO_AUTH, hello))

            ack_frame = WireFrameCodec.read_frame(tcp_sock)
            if ack_frame is None or ack_frame[0] != PacketType.AUTH_ACK:
                raise RuntimeError("Did not receive AUTH_ACK from server")

            ack = json.loads(ack_frame[1].decode("utf-8"))
            if not ack.get("accepted"):
                raise RuntimeError(f"Authentication rejected: {ack.get('message')}")

            with self._policy_lock:
                self.blacklisted_processes = ack.get("blacklistedProcesses", self.blacklisted_processes)
            mode_label = "SANDBOX" if self.sandbox else "LIVE-OS"
            print(
                f"[CONNECTED] Agent '{self.agent_id}' ({mode_label}) authenticated! "
                f"Active Blacklist: {self.blacklisted_processes}"
            )

            udp_thread = threading.Thread(target=self._udp_telemetry_and_fim_loop, args=(tcp_sock,), daemon=True)
            udp_thread.start()

            if simulate_violation:
                self.send_security_alert(
                    tcp_sock,
                    "PROCESS_VIOLATION",
                    "wireshark.exe",
                    "Simulated forbidden packet sniffer violation (--simulate-violation)",
                )

            tcp_sock.settimeout(1.0)
            start_time = time.time()

            while self.running:
                if duration_seconds > 0 and (time.time() - start_time) >= duration_seconds:
                    break

                try:
                    frame = WireFrameCodec.read_frame(tcp_sock)
                except socket.timeout:
                    continue

                if frame is None:
                    break

                pkt_type, payload = frame
                if pkt_type == PacketType.HEARTBEAT:
                    self.heartbeat_pongs += 1
                elif pkt_type == PacketType.COMMAND_REQUEST:
                    cmd = json.loads(payload.decode("utf-8"))
                    self._handle_command(tcp_sock, cmd)
                elif pkt_type == PacketType.FILE_TRANSFER_START:
                    manifest = json.loads(payload.decode("utf-8"))
                    self.file_receiver.start_transfer(manifest)
                elif pkt_type == PacketType.FILE_TRANSFER_CHUNK:
                    chunk_msg = json.loads(payload.decode("utf-8"))
                    res = self.file_receiver.add_chunk(chunk_msg)
                    if res is not None:
                        end_payload = {
                            "transferId": res["transferId"],
                            "agentId": self.agent_id,
                            "verified": res["verified"],
                            "computedSha256Hex": res["computedSha256Hex"],
                            "message": f"Saved to {res['savedPath']}" if res["verified"] else "SHA-256 MISMATCH",
                        }
                        self.send_frame_safe(
                            tcp_sock,
                            WireFrameCodec.encode_json_frame(PacketType.FILE_TRANSFER_END, end_payload),
                        )

            self.running = False

    def _handle_command(self, tcp_sock: socket.socket, cmd: dict) -> None:
        cmd_id = cmd.get("commandId", "")
        action = cmd.get("action", "")
        target = cmd.get("target", "")
        message = cmd.get("message", "")
        print(f"[CMD RECEIVED] {action} | target={target} | msg={message}")

        success = True
        if action == "CAPTURE_SCREEN":
            png_bytes = capture_screen_png(sandbox=self.sandbox, alert_active=False)
            self.send_frame_safe(tcp_sock, WireFrameCodec.encode_frame(PacketType.SCREEN_FRAME, png_bytes))
            output = f"Sent PNG screen frame ({len(png_bytes):,} bytes, mode={'sandbox' if self.sandbox else 'live'})"
        elif action == "UPDATE_POLICY":
            with self._policy_lock:
                self.blacklisted_processes = [x.strip() for x in target.split(",") if x.strip()]
                updated = list(self.blacklisted_processes)
            output = f"Updated blacklist to {updated}"
        elif action == "KILL_PROC":
            success, output = execute_kill_process(target, sandbox=self.sandbox)
        elif action == "LOCK_SCREEN":
            success, output = execute_lock_screen(sandbox=self.sandbox)
        elif action == "POPUP_MSG":
            success, output = execute_popup_message(target or "LabGuardian", message, sandbox=self.sandbox)
        else:
            success = False
            output = f"Unsupported command action: {action}"

        resp = {
            "commandId": cmd_id,
            "agentId": self.agent_id,
            "success": success,
            "output": output,
        }
        self.send_frame_safe(tcp_sock, WireFrameCodec.encode_json_frame(PacketType.COMMAND_RESPONSE, resp))


def main() -> None:
    parser = argparse.ArgumentParser(description="LabGuardian Endpoint Agent (Python 3.14 Stdlib)")
    parser.add_argument("--agent-id", default="PC-A104-01")
    parser.add_argument("--hostname", default=platform.node())
    parser.add_argument("--server-ip", default="127.0.0.1", help="Server IP or 'auto' for UDP LAN discovery")
    parser.add_argument("--tcp-port", type=int, default=9000)
    parser.add_argument("--udp-port", type=int, default=9001)
    parser.add_argument(
        "--shared-secret",
        default=os.environ.get("LABGUARDIAN_SECRET", DEFAULT_SHARED_SECRET),
        help="HMAC-SHA256 shared secret (or set LABGUARDIAN_SECRET env var)",
    )
    parser.add_argument("--heartbeat-interval", type=float, default=5.0)
    parser.add_argument("--simulate-violation", action="store_true")
    parser.add_argument("--sandbox", action="store_true", help="Safe non-destructive mode for automated tests")
    parser.add_argument("--duration", type=float, default=0.0, help="Run duration in seconds (0 = infinite)")
    args = parser.parse_args()

    agent = LabGuardianAgent(
        agent_id=args.agent_id,
        hostname=args.hostname,
        server_host=args.server_ip,
        tcp_port=args.tcp_port,
        udp_port=args.udp_port,
        shared_secret=args.shared_secret,
        work_dir=Path(f"./agent_runtime/{args.agent_id}"),
        sandbox=args.sandbox,
        heartbeat_interval=args.heartbeat_interval,
    )
    agent.run(simulate_violation=args.simulate_violation, duration_seconds=args.duration)


if __name__ == "__main__":
    main()
