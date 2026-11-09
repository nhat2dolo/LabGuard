# 🛡️ LabGuardian — Agent Instructions & Runbook

## 1. Tổng quan Dự án
`LabGuardian` là Hệ thống Giám sát An ninh Phòng máy, Phát hiện Vi phạm Điểm cuối (Mini-EDR) & Truyền Tệp tin Bảo mật qua giao thức **Hybrid TCP/UDP Socket** giữa **.NET 9 (C# WinForms + Core Engine)** và **Python 3.14 Agent**.

## 2. Cấu trúc Thư mục
- `src/LabGuardian.Core/`: Thư viện lõi `.NET 9` (Binary Wire Protocol 5-byte framing, UDP Telemetry & Packet Loss Tracker, HMAC-SHA256 Auth, Dual-Socket Server Engine).
- `src/LabGuardian.Dashboard/`: Ứng dụng giao diện quản trị `Windows Forms (.NET 9)`.
- `tests/LabGuardian.Tests/`: Bộ kiểm thử tự động `.NET 9` (Unit + Socket Integration Tests).
- `agent-python/`: Endpoint Agent đa nền tảng viết bằng `Python 3.14` (`agent_core.py`, `lab_agent.py`) và bộ kiểm thử `agent-python/tests/test_agent.py`.
- `docs/`: `CONTEXT.md`, `ARCHITECTURE_PROPOSAL.md`, `DECISIONS.md`, `CURRENT_STATE.md`, `HANDOFF.md`.

## 3. Lệnh Kiểm tra & Chạy Thực tế
1. **Biên dịch toàn bộ Solution .NET 9:**
   ```powershell
   dotnet build LabGuardian.sln
   ```
2. **Chạy bộ kiểm thử tự động .NET 9 (Unit + Socket Loopback Tests):**
   ```powershell
   dotnet run --project tests/LabGuardian.Tests/LabGuardian.Tests.csproj
   ```
3. **Chạy bộ kiểm thử tự động Python Agent & Cross-Language Protocol:**
   ```powershell
   python -m unittest discover -s agent-python/tests -p "test_*.py" -v
   ```
4. **Khởi động Giao diện Quản trị WinForms (.NET 9):**
   ```powershell
   dotnet run --project src/LabGuardian.Dashboard/LabGuardian.Dashboard.csproj
   ```
5. **Khởi động Máy trạm Python Agent giả lập trên cùng máy (hoặc trên Debian):**
   ```powershell
   python agent-python/lab_agent.py --agent-id PC-A104-01 --hostname WORKSTATION-01
   ```
