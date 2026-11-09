# Ubiquitous Domain Language & Wire Protocol Specification (`CONTEXT.md`)

> **Project:** `LabGuardian` — SecOps Classroom Administration & Mini-EDR over Hybrid TCP/TLS + UDP Sockets  
> **Course:** Lập Trình Mạng (`0101101965` — ThS. Trần Vũ Đại — HUIT)  
> **Combined Topics:** Đề tài 01 (Secured TCP) + Đề tài 05 (UDP Packet Loss) + Đề tài 10 (Remote Resource Monitor) + Đề tài 11 (Reliable Chunked File Transfer SHA-256) + Đề tài 12 (Remote Screen & Control)

---

## 1. Core Domain Glossary (Từ điển Thuật ngữ Thống nhất)

| Thuật ngữ (Symbol) | Định nghĩa chuẩn trong Codebase |
| :--- | :--- |
| **`AgentId`** | Định danh duy nhất của một máy trạm (ví dụ: `PC-A104-01`, `DEBIAN-NODE-01`). Cho phép chạy nhiều Agent giả lập trên cùng 1 máy vật lý. |
| **`WireFrame`** | Khung gói tin nhị phân truyền trên luồng TCP gồm đúng 5 byte Header (`[4B Length Big-Endian][1B PacketType]`) theo sau bởi `Payload` (UTF-8 JSON hoặc Raw Binary). Giải quyết triệt để lỗi dính gói TCP (`TCP Sticky Packet`). |
| **`TelemetryDatagram`** | Gói tin UDP nhẹ gửi mỗi chu kỳ từ Python Agent về `.NET 9` Server trên cổng UDP `9001`, chứa `AgentId`, `SeqNum`, `CpuPercent`, `RamPercent`, `DiskPercent`, `ProcessCount`. |
| **`SequenceLossTracker`** | Bộ theo dõi số thứ tự gói tin UDP (`SeqNum`) trên từng `AgentId` để tính toán chính xác số gói nhận được, số gói bị rớt (`LostPackets`) và tỷ lệ mất gói (`PacketLossPercent`). |
| **`BlacklistPolicy`** | Danh sách các tên tiến trình bị cấm chạy trên máy trạm trong giờ thi/làm việc (ví dụ: `wireshark`, `ncat`, `cheatengine`, `mimikatz`). |
| **`FimBaseline`** | Bảng ánh xạ `Đường dẫn File -> Mã băm SHA-256` của thư mục bài thi/thư mục nhạy cảm trên máy trạm. Mọi hành vi thêm/sửa/xóa trái phép sẽ kích hoạt `SecurityAlert`. |
| **`FileTransferManifest`** | Siêu dữ liệu của tệp tin trước khi truyền qua TCP (`TransferId`, `FileName`, `FileSize`, `ChunkSize`, `TotalChunks`, `Sha256Hex`). |
| **`HmacToken`** | Chữ ký xác thực `HMAC-SHA256(AgentId + "|" + Timestamp, PreSharedSecret)` chống sinh viên giả mạo Agent hoặc giả mạo Server trong mạng LAN. |

---

## 2. Đặc tả Giao thức Nhị phân Tầng TCP (`WireFrame` — Port `9000`)

```text
+-----------------------------------------------------------------------+
|                       TCP WIRE FRAME HEADER (5 BYTES)                 |
+-----------------------------------+-----------------------------------+
|      Payload Length (4 Bytes)     |        Packet Type (1 Byte)       |
|       UInt32 Big-Endian (Net)     |          Enum PacketType          |
+-----------------------------------+-----------------------------------+
|                         Payload Bytes (N Bytes)                       |
|                   (Max Allowed Payload = 4,194,304 Bytes)             |
+-----------------------------------------------------------------------+
```

### Bảng Mã `PacketType` (1 Byte):
- `0x01` (`HelloAuth`): Agent đăng ký kết nối kèm `AgentId`, `Hostname`, `OS`, `Timestamp`, `HmacToken`.
- `0x02` (`AuthAck`): Server xác nhận hợp lệ và gửi kèm `BlacklistPolicy` khởi đầu.
- `0x03` (`Heartbeat`): Duy trì phiên kết nối TCP (`Ping/Pong`).
- `0x04` (`SecurityAlert`): Agent báo cáo phát hiện tiến trình cấm (`PROCESS_VIOLATION`) hoặc thay đổi file trái phép (`FIM_TAMPER`).
- `0x05` (`CommandRequest`): Server ra lệnh cho Agent (`KILL_PROC`, `LOCK_SCREEN`, `POPUP_MSG`, `CAPTURE_SCREEN`, `UPDATE_POLICY`).
- `0x06` (`CommandResponse`): Agent trả kết quả thực thi lệnh về Server.
- `0x07` (`FileTransferStart`): Server thông báo bắt đầu truyền file kèm `FileTransferManifest` (kích thước, tổng số chunk, mã `SHA-256`).
- `0x08` (`FileTransferChunk`): Gói tin chứa dữ liệu phân đoạn (`ChunkIndex` + `Base64/Raw Bytes`).
- `0x09` (`FileTransferEnd`): Kết thúc truyền file; Agent tự băm lại toàn bộ file bằng `SHA-256` và báo cáo `INTEGRITY_VERIFIED` hoặc `HASH_MISMATCH`.
- `0x0A` (`ScreenFrame`): Agent gửi ảnh chụp màn hình/trạng thái máy trạm (`PNG/BMP` bytes) về hiển thị trên `PictureBox` của WinForms Server.
