# Reality Audit & Current State (`CURRENT_STATE.md`)

> **Last Verified:** 2026-11-09  
> **Repository:** `C:\Users\NC\Projects\LabGuardian`

## 1. Feature Reality Matrix (`sdlc-role-dispatcher` Audit)

| Thành phần / Tính năng | Trạng thái | Đường dẫn Code Thực tế | Bằng chứng Kiểm thử |
| :--- | :---: | :--- | :--- |
| **1. Giao thức đóng gói nhị phân 5-Byte (`WireFrameCodec`) & Chống dính gói TCP (`Sticky Packet`)** | `implemented` | [WireFrameCodec.cs](file:///C:/Users/NC/Projects/LabGuardian/src/LabGuardian.Core/Protocol/WireFrameCodec.cs), [agent_core.py](file:///C:/Users/NC/Projects/LabGuardian/agent-python/agent_core.py) | `Slice 1 PASS` + `test_wire_frame_codec_roundtrip` |
| **2. Luồng UDP Telemetry + Đo tỷ lệ mất gói (`SequenceLossTracker`) + Vá lỗi `SIO_UDP_CONNRESET`** | `implemented` | [SequenceLossTracker.cs](file:///C:/Users/NC/Projects/LabGuardian/src/LabGuardian.Core/Protocol/SequenceLossTracker.cs), [LabGuardianServer.cs](file:///C:/Users/NC/Projects/LabGuardian/src/LabGuardian.Core/Engine/LabGuardianServer.cs) | `Slice 2 PASS` + `Slice 4 & 5 E2E PASS` |
| **3. Xác thực phiên Zero-Trust `HMAC-SHA256` & Chống phát lại (`Replay Skew Guard`)** | `implemented` | [HmacAuthenticator.cs](file:///C:/Users/NC/Projects/LabGuardian/src/LabGuardian.Core/Security/HmacAuthenticator.cs), [agent_core.py](file:///C:/Users/NC/Projects/LabGuardian/agent-python/agent_core.py) | `Slice 3 PASS` + `test_hmac_sha256_deterministic_vector` |
| **4. Giám sát Toàn vẹn Thư mục Thi (`FIM SHA-256`) & Cảnh báo Tiến trình cấm (`Blacklist Guard`)** | `implemented` | [agent_core.py](file:///C:/Users/NC/Projects/LabGuardian/agent-python/agent_core.py), [lab_agent.py](file:///C:/Users/NC/Projects/LabGuardian/agent-python/lab_agent.py) | `test_fim_directory_watcher_detects_create_modify_delete` + `Slice 4 & 5 E2E PASS` |
| **5. Truyền File Đề thi Phân đoạn `64KB Chunks` qua TCP + Xác minh `SHA-256` tự động** | `implemented` | [LabGuardianServer.cs](file:///C:/Users/NC/Projects/LabGuardian/src/LabGuardian.Core/Engine/LabGuardianServer.cs), [agent_core.py](file:///C:/Users/NC/Projects/LabGuardian/agent-python/agent_core.py) | `test_chunked_file_receiver_sha256_verification` + `Slice 4 & 5 E2E PASS` |
| **6. Giao diện Quản trị SOC & Phòng máy (`Windows Forms .NET 9`) + Xem màn hình `PNG`** | `implemented` | [MainForm.cs](file:///C:/Users/NC/Projects/LabGuardian/src/LabGuardian.Dashboard/MainForm.cs) | `dotnet build` (`0 Warnings, 0 Errors`) + `Slice 4 & 5 E2E PASS` |
