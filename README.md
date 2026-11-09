# 🛡️ LabGuardian — Hệ Thống Giám Sát An Ninh Phòng Máy & Mini-EDR Qua Socket Kép (.NET 9 + Python)

> **Đồ án môn học:** Lập Trình Mạng (`0101101965` — Giảng viên: ThS. Trần Vũ Đại — HUIT)  
> **Kiến trúc:** Đa ngôn ngữ (`C# .NET 9` + `Windows Forms .NET 9` + `Python 3.14 Socket Agent`)  
> **Tích hợp 5 Đề tài trong đề cương:**
> - **Đề tài 01:** Giao tiếp TCP bảo mật kèm xác thực chữ ký **HMAC-SHA256** chống giả mạo gói tin.
> - **Đề tài 05:** Luồng gói tin **UDP Telemetry** tốc độ cao kèm `Sequence Number` đo tỷ lệ mất gói (`Packet Loss %`).
> - **Đề tài 10:** Giám sát tài nguyên phần cứng (`CPU %`, `RAM %`, `Disk %`, `Processes`) đa máy trạm thời gian thực.
> - **Đề tài 11:** Phát đề thi / truyền tệp tin dung lượng lớn cắt mảnh **64KB Chunks** qua TCP có kiểm tra mã băm **SHA-256** tự động.
> - **Đề tài 12 & SecOps EDR:** Xem màn hình máy trạm trực tiếp (`Live Screen Stream`), tự động phát hiện tiến trình cấm (`Blacklist Process Guard`) và giám sát toàn vẹn thư mục thi (`File Integrity Monitoring - FIM`).

---

## 🚀 Hướng Dẫn Chạy & Trình Diễn Đồ Án (Demo)

### 1. Chạy Bộ Kiểm Thử Tự Động Đa Ngôn Ngữ (100% Pass)
```powershell
# Kiểm thử đơn vị Python Agent (Framing, HMAC, FIM, Chunked File SHA-256, PNG Screen)
python -m unittest discover -s agent-python/tests -p "test_*.py" -v

# Kiểm thử tích lũy .NET 9 + Giao tiếp Socket thực tế giữa .NET 9 Server và Python Agent
dotnet run --project tests/LabGuardian.Tests/LabGuardian.Tests.csproj
```

### 2. Chạy Giao Diện Quản Trị Phòng Máy SOC (Windows Forms .NET 9)
Mở Terminal 1 tại thư mục dự án:
```powershell
dotnet run --project src/LabGuardian.Dashboard/LabGuardian.Dashboard.csproj
```

### 3. Bật Nhiều Máy Trạm Python Agent Giả Lập (hoặc chạy thật trên máy Linux Debian)
Mở Terminal 2 (Máy trạm số 1):
```powershell
python agent-python/lab_agent.py --agent-id PC-A104-01 --hostname MAY-TRAM-01
```
Mở Terminal 3 (Máy trạm số 2 — kèm giả lập mở phần mềm cấm `wireshark.exe`):
```powershell
python agent-python/lab_agent.py --agent-id PC-A104-02 --hostname MAY-TRAM-02 --simulate-violation
```
*(Nếu chạy từ máy chủ Linux Debian 13 `nhatdebian` qua mạng LAN/Tailscale, chỉ cần thêm `--server-ip <IP-PC-Windows>`).*
