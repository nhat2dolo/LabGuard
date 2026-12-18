import base64
import os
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
    parse_discovery_response,
)
from os_monitor import (
    BlacklistProcessMonitor,
    SystemMetricsCollector,
    capture_screen_png,
    execute_kill_process,
    execute_lock_screen,
    execute_popup_message,
    is_protected_process,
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

            # Thu tao tep moi va sua noi dung tep cu
            (watch_path / "exam.txt").write_text("tampered answer", encoding="utf-8")
            (watch_path / "cheat.py").write_text("import socket", encoding="utf-8")
            changes = watcher.detect_changes()
            types = {c[0] for c in changes}
            self.assertIn("FIM_MODIFIED", types)
            self.assertIn("FIM_CREATED", types)

            # Thu xoa tep va kiem tra canh bao FIM_DELETED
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

    def test_real_system_metrics_collector_ranges(self) -> None:
        collector = SystemMetricsCollector()
        metrics, procs = collector.collect()
        self.assertGreaterEqual(float(metrics["cpuPercent"]), 0.0)
        self.assertLessEqual(float(metrics["cpuPercent"]), 100.0)
        self.assertGreater(float(metrics["ramPercent"]), 0.0)
        self.assertLessEqual(float(metrics["ramPercent"]), 100.0)
        self.assertGreater(float(metrics["diskPercent"]), 0.0)
        self.assertLessEqual(float(metrics["diskPercent"]), 100.0)
        self.assertGreater(int(metrics["processCount"]), 5)
        self.assertEqual(len(procs), int(metrics["processCount"]))

    def test_blacklist_process_monitor_dedup_and_retrigger(self) -> None:
        monitor = BlacklistProcessMonitor()
        blacklist = ["wireshark", "cheatengine.exe"]

        # Lan quet dau phai phat hien tien trinh wireshark
        alerts1 = monitor.scan([(101, "notepad.exe"), (202, "Wireshark.exe")], blacklist)
        self.assertEqual(alerts1, [("Wireshark.exe", 202)])

        # Lan quet hai khong duoc gui canh bao trung lap
        alerts2 = monitor.scan([(101, "notepad.exe"), (202, "Wireshark.exe")], blacklist)
        self.assertEqual(alerts2, [])

        # Khi tat roi mo lai phai bao canh bao moi
        self.assertEqual(monitor.scan([(101, "notepad.exe")], blacklist), [])
        alerts3 = monitor.scan([(101, "notepad.exe"), (303, "wireshark.exe")], blacklist)
        self.assertEqual(alerts3, [("wireshark.exe", 303)])

    def test_protected_process_guard_blocks_system_and_self(self) -> None:
        self.assertTrue(is_protected_process("explorer.exe", 9999))
        self.assertTrue(is_protected_process("csrss.exe", 500))
        self.assertTrue(is_protected_process("python.exe", os.getpid()))
        self.assertFalse(is_protected_process("notepad.exe", 99999))

        ok, msg = execute_kill_process("explorer.exe", sandbox=False)
        self.assertFalse(ok)
        self.assertIn("protected", msg.lower())

    def test_parse_discovery_response_valid_and_invalid(self) -> None:
        self.assertEqual(parse_discovery_response(b"LABGUARDIAN_HERE|9000|9001"), (9000, 9001))
        self.assertIsNone(parse_discovery_response(b"OTHER|9000|9001"))
        self.assertIsNone(parse_discovery_response(b"LABGUARDIAN_HERE|99999|9001"))
        self.assertIsNone(parse_discovery_response(b"corrupt"))

    def test_capture_screen_and_sandbox_commands(self) -> None:
        real_png = capture_screen_png(max_width=480, max_height=270, sandbox=False)
        self.assertTrue(real_png.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertLess(len(real_png), 4 * 1024 * 1024)

        ok_k, msg_k = execute_kill_process("wireshark.exe", sandbox=True)
        self.assertTrue(ok_k)
        self.assertIn("sandbox", msg_k.lower())

        ok_l, msg_l = execute_lock_screen(sandbox=True)
        self.assertTrue(ok_l)
        self.assertIn("sandbox", msg_l.lower())

        ok_p, msg_p = execute_popup_message("Test", "Xin chao", sandbox=True)
        self.assertTrue(ok_p)
        self.assertIn("sandbox", msg_p.lower())


if __name__ == "__main__":
    unittest.main()
