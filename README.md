# 🛡️ LabGuardian — Hệ Thống Quản Lý & Giám Sát Phòng Tin Học Qua Socket Kép (.NET 9 + Python 3.14)

> **Học phần:** Lập Trình Mạng (`0101101965` — Giảng viên: ThS. Trần Vũ Đại — Trường ĐH Công Thương TP.HCM — HUIT)  
> **Nhóm thực hiện (Nhóm 7):** Ngô Thanh Nhân (`2001230595`), Nguyễn Cao Long Thiên (`2033240321`), Nguyễn Xuân Minh Nhật (`2033240238`), Phan Minh Nhật (`2033240239`).  
> **Kiến trúc:** Đa ngôn ngữ — **C# / .NET 9 (`LabGuardian.Core` + `Windows Forms`)** kết hợp **Python 3.14 Agent thuần thư viện chuẩn (0 thư viện ngoài)**.

---

## 1. Các Chức Năng Đã Cài Đặt Hoàn Chỉnh

| Nhóm chức năng | Giao thức | Cơ chế kỹ thuật |
| :--- | :---: | :--- |
| **1. Đóng khung nhị phân & xác thực kết nối** | TCP `9000` | Khung 5 byte Big-Endian (`[4B Length][1B PacketType]`), giới hạn khung `4 MB`, bắt tay **HMAC-SHA256** kiểm tra lệch giờ `±300s` bằng `FixedTimeEquals` và duy trì `Heartbeat (0x03)` (`PING`/`PONG`). |
| **2. Tự tìm máy chủ LAN & giám sát tài nguyên OS thật** | UDP `9001` | Quảng bá `LABGUARDIAN_DISCOVER` (`--server-ip auto`); gửi thông số `CPU %`, `RAM %`, `Disk %`, `ProcessCount` thực tế mỗi giây bằng Win32 `ctypes` / Linux `/proc` kèm `SeqNum` tính tỷ lệ mất gói (`SequenceLossTracker`) và vá lỗi Winsock `SIO_UDP_CONNRESET`. |
| **3. Quét tiến trình cấm & giám sát thư mục bài làm (FIM)** | TCP `9000` | Đối chiếu tiến trình chạy thật với danh sách đen (`BlacklistProcessMonitor` khử trùng lặp cảnh báo) và quét mã băm `SHA-256` thư mục `exam_monitored` phát hiện `FIM_CREATED` / `FIM_MODIFIED` / `FIM_DELETED`. |
| **4. Xem màn hình trực tiếp & điều khiển từ xa an toàn** | TCP `9000` | Chụp màn hình thật qua Win32 GDI (`StretchBlt` + `GetDIBits` nén PNG bằng `zlib`), dừng tiến trình nhập từ giao diện (`KILL_PROC` có danh sách `PROTECTED_PROCESSES` bảo vệ tiến trình hệ thống), khóa màn hình (`LOCK_SCREEN`) và gửi thông báo (`POPUP_MSG`). |
| **5. Phát tệp đề bài phân đoạn `64 KB` + xác minh `SHA-256`** | TCP `9000` | Cắt mảnh `64 KB` mã hóa Base64 qua TCP, lọc tên tệp chống Path Traversal bằng `os.path.basename` và đối chiếu `SHA-256` tự động trước khi lưu đĩa. |

---

## 2. Cấu Trúc Thư Mục

```text
LabGuardian/
├── LabGuardian.sln
├── src/
│   ├── LabGuardian.Core/        # Thư viện lõi .NET 9 (WireFrameCodec, SequenceLossTracker, HmacAuthenticator, LabGuardianServer)
│   └── LabGuardian.Dashboard/   # Giao diện quản trị phòng máy Windows Forms (.NET 9)
├── agent-python/
│   ├── agent_core.py            # Đóng khung 5-byte, HMAC/SHA-256, FIM, ghép tệp 64KB, LAN Discovery
│   ├── os_monitor.py            # Thu thập CPU/RAM/Disk/Process thật, chụp màn hình Win32 GDI, thực thi lệnh an toàn
│   ├── lab_agent.py             # Chương trình máy trạm CLI đa luồng (hỗ trợ --server-ip auto và --sandbox)
│   └── tests/test_agent.py      # 10 bài kiểm thử đơn vị Python (unittest)
├── tests/
│   └── LabGuardian.Tests/       # 6 bộ kiểm thử tích lũy & E2E .NET 9 <-> Python 3.14
└── docs/                        # CONTEXT.md, ARCHITECTURE_PROPOSAL.md, DECISIONS.md, CURRENT_STATE.md, HANDOFF.md
```

---

## 3. Hướng Dẫn Biên Dịch, Kiểm Thử & Chạy Demo

### 3.1. Biên dịch & Chạy Toàn Bộ Bộ Kiểm Thử Tự Động
```powershell
dotnet build LabGuardian.sln --nologo
python -m unittest discover -s agent-python/tests -p "test_*.py" -v
dotnet run --project tests\LabGuardian.Tests\LabGuardian.Tests.csproj --no-build
```

### 3.2. Khởi Chạy Giao Diện Quản Lý Phòng Máy (Windows Forms .NET 9)
```powershell
dotnet run --project src\LabGuardian.Dashboard\LabGuardian.Dashboard.csproj
```

### 3.3. Khởi Chạy Máy Trạm Python Agent (Tự Tìm Máy Chủ Trong LAN)
```powershell
# Máy trạm 1: tự động quét tìm máy chủ qua UDP Broadcast và gửi thông số OS thật
python agent-python\lab_agent.py --agent-id PC-A104-01 --hostname MAY-TRAM-01 --server-ip auto

# Máy trạm 2: kết nối trực tiếp IP máy chủ (có thể thêm --simulate-violation khi cần thử nhanh cảnh báo)
python agent-python\lab_agent.py --agent-id PC-A104-02 --hostname MAY-TRAM-02 --server-ip 127.0.0.1
```
*(Ghi chú: Bộ test tự động sử dụng thêm cờ `--sandbox` để kiểm chứng lệnh điều khiển mà không khóa màn hình hay tắt tiến trình thật của máy phát triển.)*
