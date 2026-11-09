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
