import base64
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent_core import (
    ChunkedFileReceiver,
    FimDirectoryWatcher,
    HmacSecurity,
    PacketType,
    WireFrameCodec,
    generate_valid_png_frame,
)


class TestAgentCore(unittest.TestCase):
    def test_wire_frame_codec_roundtrip(self) -> None:
        payload = {"agentId": "PC-A104-01", "seqNum": 42}
        frame = WireFrameCodec.encode_json_frame(PacketType.HELLO_AUTH, payload)
        length, pkt_type = WireFrameCodec.decode_header(frame[:5])
        self.assertEqual(pkt_type, PacketType.HELLO_AUTH)
        self.assertEqual(length, len(frame) - 5)

    def test_hmac_sha256_deterministic_vector(self) -> None:
        token = HmacSecurity.compute_hmac_hex("PC-A104-01", 1700000000, "HUIT-LTM-2026-SECRET-KEY")
        self.assertEqual(len(token), 64)
        self.assertEqual(
            token,
            HmacSecurity.compute_hmac_hex("PC-A104-01", 1700000000, "HUIT-LTM-2026-SECRET-KEY"),
        )

    def test_fim_directory_watcher_detects_create_modify_delete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            watch_path = Path(tmp)
            (watch_path / "exam.txt").write_text("question 1", encoding="utf-8")
            watcher = FimDirectoryWatcher(watch_path)

            # Create + Modify
            (watch_path / "exam.txt").write_text("tampered answer", encoding="utf-8")
            (watch_path / "cheat.py").write_text("import socket", encoding="utf-8")
            changes = watcher.detect_changes()
            types = {c[0] for c in changes}
            self.assertIn("FIM_MODIFIED", types)
            self.assertIn("FIM_CREATED", types)

            # Delete
            (watch_path / "cheat.py").unlink()
            changes_del = watcher.detect_changes()
            self.assertEqual(changes_del[0][0], "FIM_DELETED")

    def test_chunked_file_receiver_sha256_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            receiver = ChunkedFileReceiver(Path(tmp))
            raw_data = b"De thi mon Lap Trinh Mang Socket .NET 9 & Python " * 3000
            sha_hex = HmacSecurity.compute_sha256_hex(raw_data)

            chunk1 = raw_data[:65536]
            chunk2 = raw_data[65536:]

            receiver.start_transfer(
                {
                    "transferId": "T001",
                    "fileName": "DeThi_LTM_2026.bin",
                    "fileSize": len(raw_data),
                    "totalChunks": 2,
                    "sha256Hex": sha_hex,
                }
            )
            self.assertIsNone(
                receiver.add_chunk(
                    {
                        "transferId": "T001",
                        "chunkIndex": 0,
                        "dataBase64": base64.b64encode(chunk1).decode("ascii"),
                    }
                )
            )
            result = receiver.add_chunk(
                {
                    "transferId": "T001",
                    "chunkIndex": 1,
                    "dataBase64": base64.b64encode(chunk2).decode("ascii"),
                }
            )
            self.assertIsNotNone(result)
            assert result is not None
            self.assertTrue(result["verified"])
            self.assertEqual(Path(result["savedPath"]).read_bytes(), raw_data)

    def test_valid_png_screen_frame_magic_header(self) -> None:
        png = generate_valid_png_frame(160, 90, alert_active=True)
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertGreater(len(png), 100)


if __name__ == "__main__":
    unittest.main()
