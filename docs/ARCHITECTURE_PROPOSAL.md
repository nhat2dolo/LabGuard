---
project_name: "LabGuardian"
architecture_profile: "P1-lite + P3 (Polyglot Socket Server & SecOps Endpoint Agent)"
mode: "Hybrid (Mode A Academic Constraints + Mode B SecOps Enhancement)"
status: approved
created: 2026-11-09
---

# 🏗️ BẢN ĐỀ XUẤT KIẾN TRÚC HỆ THỐNG: LABGUARDIAN

## 1. Tóm tắt Bài toán & Nhu cầu Thực tế
- **Bối cảnh:** Đồ án môn Lập trình mạng (`0101101965` — ThS. Trần Vũ Đại — HUIT), kết hợp 5 đề tài trong danh sách chính thức (Đề tài 01, 05, 10, 11, 12) thành một hệ thống Quản trị An ninh Phòng máy & Phản ứng Sự cố Điểm cuối (**SecOps Classroom Administration & Mini-EDR**).
- **Ràng buộc bắt buộc:**
  - Server & Giao diện điều khiển viết bằng **C# / .NET 9 (`TcpListener`, `Socket`, `SslStream`, Windows Forms .NET 9)**.
  - Endpoint Agent viết bằng **Python 3.14 (`socket`, `threading`, `hashlib`, `hmac`)** chạy đa nền tảng (Windows 11 & Linux Debian 13).
  - Giao tiếp thuần qua tầng **TCP Socket** và **UDP Socket**, không sử dụng HTTP Web API có sẵn.

---

## 2. Ma trận Chấm điểm Chọn Phương án (Weighted Scoring Matrix)

| Tiêu chí (Trọng số) | Phương án 1 (ĐỀ XUẤT & ĐÃ DUYỆT): Hybrid TCP Framing + UDP Telemetry (`.NET 9 Core + WinForms + Python Agent`) | Phương án 2: Chỉ dùng TCP Text-Line (`ReadLine/WriteLine`) | Phương án 3: Chỉ dùng UDP cho mọi tác vụ |
| :--- | :---: | :---: | :---: |
| **1. Đáp ứng tiêu chí chấm điểm của Giảng viên (30%)** | **10.0** (Bao phủ cả TCP lẫn UDP, đa luồng `async/await`, truyền file, giám sát & điều khiển) | 7.0 (Thiếu UDP và dễ lỗi khi truyền file nhị phân) | 5.0 (Mất gói khi truyền file đề thi) |
| **2. Độ tin cậy Giao thức & Chống dính gói (25%)** | **9.5** (Header nhị phân 5-byte `Length + Type`) | 4.0 (Dính lỗi ký tự xuống dòng `\n` trong dữ liệu ảnh/file) | 4.0 |
| **3. Tính năng Bảo mật AppSec/SecOps (25%)** | **9.5** (HMAC-SHA256 Auth, FIM SHA-256, Blacklist Process Guard, File Hash Verification) | 5.0 | 3.0 |
| **4. Khả năng Kiểm thử Tự động (20%)** | **9.5** (Tách `LabGuardian.Core` độc lập với WinForms để test tự động `.NET` ↔ `Python`) | 6.0 | 5.0 |
| **TỔNG ĐIỂM** | **9.65 / 10 (CHỌN)** | **5.55 / 10** | **4.25 / 10** |

---

## 3. Quyết định Công nghệ theo Từng Tầng

| Thành phần | Công nghệ Chọn | Lý do chọn & Đánh đổi |
| :--- | :--- | :--- |
| **Tầng Giao thức Điều khiển & Truyền File** | **TCP Socket (`Port 9000`) + 5-Byte Binary Framing (`WireFrameCodec`)** | Đảm bảo thứ tự và toàn vẹn 100% cho lệnh điều khiển, cảnh báo bảo mật và truyền file phân đoạn 64KB. |
| **Tầng Telemetry & Đo chất lượng mạng** | **UDP Socket (`Port 9001`) + `SequenceLossTracker`** | Độ trễ cực thấp (header 8 bytes), gửi chỉ số CPU/RAM mỗi giây kèm số thứ tự `SeqNum` để tính toán tỷ lệ mất gói (`Packet Loss %`). |
| **Tầng Bảo mật & Toàn vẹn** | **HMAC-SHA256 (Xác thực phiên) + SHA-256 (Kiểm tra File & FIM)** | Chống giả mạo máy chủ/máy trạm trong mạng LAN phòng máy; phát hiện sửa đổi tệp tin thi cử tức thời. |
| **Tầng Xử lý Bất đồng bộ Server** | **`System.Threading.Channels` + `async/await` TAP Pattern** | Tách biệt hoàn toàn luồng đọc Socket tốc độ cao với luồng vẽ giao diện WinForms (`UI Thread`), chống đơ màn hình khi 50 máy gửi dữ liệu cùng lúc. |
| **Tầng Giao diện Quản trị** | **Windows Forms (.NET 9) (`LabGuardian.Dashboard`)** | Đúng yêu cầu đề cương môn học, tích hợp bảng trạng thái máy trạm, biểu đồ tải, khung xem màn hình trực tiếp và bảng điều khiển phản ứng sự cố. |
| **Tầng Endpoint Agent** | **Python 3.14 Standard Library (`socket`, `struct`, `hashlib`, `hmac`)** | Không phụ thuộc thư viện ngoài khó cài đặt; chạy ngay lập tức trên cả Windows 11, Linux Debian 13 và phòng máy trường học. |
