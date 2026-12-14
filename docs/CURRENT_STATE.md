# Reality Audit & Current State (`CURRENT_STATE.md`)

> **Last Verified:** 2026-12-14  
> **Repository:** `C:\Users\NC\Projects\LabGuardian`  
> **GitHub Remote:** `https://github.com/nhat2dolo/LabGuard.git`  
> **Active Report (Nhóm 7):** [Nhom7-BCCK.docx](file:///C:/Users/NC/Projects/LabGuardian/Nhom7-BCCK.docx) *(hoàn thiện trọn bộ Bìa, 3 TOC, Mở đầu, Chương 1–3, Kết luận & Tài liệu tham khảo — `56` trang PDF; giữ nguyên bản dự phòng [Nhom7-Chuong1+Chuong2.docx](file:///C:/Users/NC/Projects/LabGuardian/Nhom7-Chuong1+Chuong2.docx))*  
> **Verification Baseline:** `dotnet build LabGuardian.sln` (`0 Warning, 0 Error`) | Python `unittest`: **`10/10 PASS`** (`0.139s`) | `.NET 9` E2E: **`6/6 suites PASS`**.

---

## 1. Feature Reality Matrix (`sdlc-role-dispatcher` Audit — Sau Nâng Cấp Tuần 3–4)

| # | Thành phần / Tính năng | Trạng thái Thực tế | Đường dẫn Mã nguồn | Bằng chứng Kiểm thử |
| :-: | :--- | :---: | :--- | :--- |
| **1** | **Đóng gói khung TCP 5-Byte & chống dính gói / OOM `4 MB`** | `implemented` | [WireFrameCodec.cs](file:///C:/Users/NC/Projects/LabGuardian/src/LabGuardian.Core/Protocol/WireFrameCodec.cs), [agent_core.py](file:///C:/Users/NC/Projects/LabGuardian/agent-python/agent_core.py) | `Slice 1 PASS` + `test_wire_frame_codec_roundtrip` |
| **2** | **Xác thực kết nối `HMAC-SHA256` (`±300s`, `FixedTimeEquals`) + `LABGUARDIAN_SECRET`** | `implemented` | [HmacAuthenticator.cs](file:///C:/Users/NC/Projects/LabGuardian/src/LabGuardian.Core/Security/HmacAuthenticator.cs), [agent_core.py](file:///C:/Users/NC/Projects/LabGuardian/agent-python/agent_core.py) | `Slice 3 PASS` + `test_hmac_sha256_deterministic_vector` |
| **3** | **Luồng UDP Telemetry + `SequenceLossTracker` + vá `SIO_UDP_CONNRESET`** | `implemented` | [SequenceLossTracker.cs](file:///C:/Users/NC/Projects/LabGuardian/src/LabGuardian.Core/Protocol/SequenceLossTracker.cs), [LabGuardianServer.cs](file:///C:/Users/NC/Projects/LabGuardian/src/LabGuardian.Core/Engine/LabGuardianServer.cs) | `Slice 2 PASS` + `Slice 5 E2E PASS` |
| **4** | **Thu thập thông số tài nguyên OS thật (`CPU`, `RAM`, `Disk`, `ProcessCount`) — 0 gói ngoài** | `implemented` | [os_monitor.py](file:///C:/Users/NC/Projects/LabGuardian/agent-python/os_monitor.py), [lab_agent.py](file:///C:/Users/NC/Projects/LabGuardian/agent-python/lab_agent.py) | `test_real_system_metrics_collector_ranges` + `Slice 5 E2E PASS` (`ProcessCount > 5`) |
| **5** | **Giám sát thư mục thi (`FIM SHA-256`) & quét tiến trình cấm thực tế (khử trùng lặp)** | `implemented` | [os_monitor.py](file:///C:/Users/NC/Projects/LabGuardian/agent-python/os_monitor.py), [agent_core.py](file:///C:/Users/NC/Projects/LabGuardian/agent-python/agent_core.py), [lab_agent.py](file:///C:/Users/NC/Projects/LabGuardian/agent-python/lab_agent.py) | `test_fim_directory_watcher_detects_create_modify_delete` + `test_blacklist_process_monitor_dedup_and_retrigger` |
| **6** | **Chụp màn hình thật Win32 GDI (`StretchBlt` + `zlib` PNG) & lệnh OS an toàn (`KILL_PROC`, `LOCK_SCREEN`, `POPUP_MSG`)** | `implemented` | [os_monitor.py](file:///C:/Users/NC/Projects/LabGuardian/agent-python/os_monitor.py), [lab_agent.py](file:///C:/Users/NC/Projects/LabGuardian/agent-python/lab_agent.py) | `test_capture_screen_and_sandbox_commands` + `test_protected_process_guard_blocks_system_and_self` + `Slice 6 E2E PASS` |
| **7** | **Truyền tệp phân đoạn `64 KB` + xác minh `SHA-256` + `SafeShortHash`** | `implemented` | [LabGuardianServer.cs](file:///C:/Users/NC/Projects/LabGuardian/src/LabGuardian.Core/Engine/LabGuardianServer.cs), [agent_core.py](file:///C:/Users/NC/Projects/LabGuardian/agent-python/agent_core.py) | `test_chunked_file_receiver_sha256_verification` + `Slice 4 & 5 PASS` |
| **8** | **`Heartbeat (0x03)` hai chiều & tự tìm máy chủ LAN (`LABGUARDIAN_DISCOVER`)** | `implemented` | [LabGuardianServer.cs](file:///C:/Users/NC/Projects/LabGuardian/src/LabGuardian.Core/Engine/LabGuardianServer.cs), [agent_core.py](file:///C:/Users/NC/Projects/LabGuardian/agent-python/agent_core.py), [lab_agent.py](file:///C:/Users/NC/Projects/LabGuardian/agent-python/lab_agent.py) | `test_parse_discovery_response_valid_and_invalid` + `Slice 4 & 5 PASS` (`--server-ip auto`, `LastHeartbeatUtc`) |
| **9** | **Giao diện Quản lý WinForms (`MainForm.cs`) + vá rò rỉ GDI+ + cập nhật bảng không nhấp nháy** | `implemented` | [MainForm.cs](file:///C:/Users/NC/Projects/LabGuardian/src/LabGuardian.Dashboard/MainForm.cs) | `dotnet build` (`0 Warning, 0 Error`), có ô nhập tên tiến trình & nội dung thông báo |
| **10** | **Mã hóa đường truyền `TLS/SslStream` & Lưu trữ CSDL (`SQLite`)** | `missing` (Hướng phát triển) | [LabGuardianServer.cs](file:///C:/Users/NC/Projects/LabGuardian/src/LabGuardian.Core/Engine/LabGuardianServer.cs) | Giữ đúng phạm vi hướng phát triển đã thống nhất trong Chương 1 & Chương 2 |

---

## 2. Các Lỗi Đã Khắc Phục (`2026-12-14`)
1. Đã vá lỗi `ComputedSha256Hex[..12]` bằng `LabGuardianServer.SafeShortHash(...)` (có bài test hồi quy trong `Slice 4`).
2. Đã vá rò rỉ GDI+ trong `MainForm.UpdateScreenBox` bằng `using var img = Image.FromStream(ms)` và giải phóng `_screenBox.Image?.Dispose()` khi đóng cửa sổ; chuyển `RefreshDashboardGrid()` sang cập nhật dòng tại chỗ (`_rowIndexByAgent`) chống nhấp nháy bảng.
