# Architecture Decision Records (`DECISIONS.md`)

## ADR-001: Thiết kế Giao thức Socket Kép (Hybrid TCP Control + UDP Telemetry) và Tách Lõi `LabGuardian.Core`
- **Ngày:** 2026-11-09
- **Trạng thái:** Approved
- **Bối cảnh:** Đồ án môn Lập trình mạng yêu cầu chứng minh năng lực lập trình cả Socket hướng kết nối (TCP) lẫn phi kết nối (UDP) giữa `.NET 9` và `Python`, đồng thời cần giao diện `Windows Forms (.NET 9)` trực quan và có bộ kiểm thử tự động.
- **Quyết định:**
  1. **Tách kiến trúc `.NET 9` thành 3 project độc lập:**
     - `src/LabGuardian.Core` (`net9.0` Class Library): Chứa toàn bộ `WireFrameCodec`, `UdpTelemetryCodec`, `SequenceLossTracker`, `HmacAuthenticator`, và `LabGuardianServer`. Không phụ thuộc vào `System.Windows.Forms` để có thể chạy Unit Test & Integration Test đa nền tảng dưới dòng lệnh.
     - `src/LabGuardian.Dashboard` (`net9.0-windows` WinForms): Giao diện điều khiển SOC chỉ làm nhiệm vụ hiển thị dữ liệu từ `LabGuardianServer` và phát lệnh của người dùng.
     - `tests/LabGuardian.Tests` (`net9.0`): Bộ kiểm thử tự động kiểm tra toàn bộ logic giao thức, bảo mật và kết nối Socket thực tế.
  2. **Khắc phục lỗi `SIO_UDP_CONNRESET` (Winsock Error 10054) trên Windows:**
     - Mọi UDP Socket khởi tạo trong `.NET 9` trên hệ điều hành Windows bắt buộc gọi `IOControl((IOControlCode)(-1744830452), new byte[] { 0, 0, 0, 0 }, null)` để ngăn gói `ICMP Port Unreachable` làm sập vòng lặp nhận gói tin của Server.
  3. **Chống tràn bộ nhớ (`OOM Guard`) ở tầng đọc khung nhị phân (`WireFrameCodec`):**
     - Giới hạn kích thước `Payload Length` tối đa của 1 khung TCP là `4 MB` (`4,194,304 bytes`). Nếu nhận được header khai báo độ dài lớn hơn ngưỡng này (do gói tin rác hoặc tấn công DoS), Server lập tức ngắt kết nối mà không cấp phát mảng `byte[]`.

---

## ADR-002: Thu Thập Thông Số OS Thật, Chụp Màn Hình & Thực Thi Lệnh Bằng Python 3.14 Thuần Thư Viện Chuẩn
- **Ngày:** 2026-12-14
- **Trạng thái:** Approved & Implemented
- **Bối cảnh:** Kế hoạch Tuần 3–4 (Bảng 1.12) yêu cầu thay toàn bộ thông số giả lập (`random.uniform`, ảnh PNG mẫu `zlib`, lệnh sandbox) bằng dữ liệu và thao tác hệ điều hành thật; đồng thời Bảng 1.10 (Chương 1) và Mục 2.5.2 (Chương 2) đã cam kết máy trạm Python 3.14 chạy **không phụ thuộc thư viện ngoài**.
- **Quyết định:**
  1. Tạo mô đun độc lập `agent-python/os_monitor.py` dùng **100% thư viện chuẩn Python 3.14**:
     - Trên Windows: gọi trực tiếp Win32 API qua `ctypes` (`GetSystemTimes`, `GlobalMemoryStatusEx`, `CreateToolhelp32Snapshot`, GDI `StretchBlt`/`GetDIBits` thu nhỏ ảnh về tối đa `720×405` rồi nén PNG bằng `zlib`, `OpenProcess`/`TerminateProcess`, `LockWorkStation`, `MessageBoxW` trên daemon thread) + `shutil.disk_usage`.
     - Trên Linux: đọc `/proc/stat`, `/proc/meminfo`, `/proc/<pid>/comm`, `shutil.disk_usage("/")` và `os.kill`.
  2. Tách rõ **chế độ chạy thật mặc định** với cờ **`--sandbox`** (dùng cho kiểm thử tự động `.NET 9` E2E) và thiết lập danh sách **`PROTECTED_PROCESSES`** ngăn chặn việc vô tình dừng tiến trình hệ điều hành trọng yếu hoặc tự dừng tiến trình Agent.
  3. Kích hoạt đầy đủ `PacketType.Heartbeat (0x03)` và khám phá máy chủ LAN qua UDP Broadcast `LABGUARDIAN_DISCOVER` (`--server-ip auto`), vá 2 lỗi `SafeShortHash` và rò rỉ GDI+ `Image.FromStream`.
