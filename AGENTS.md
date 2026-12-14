# 🛡️ LabGuardian — Agent Instructions & Runbook

## 1. Tổng quan Dự án & Nhóm Thực Hiện
- **Dự án:** `LabGuardian` — Hệ thống Giám sát, Quản lý Máy tính Phòng Tin học & Truyền Tệp tin Bảo mật qua **Hybrid TCP/UDP Socket** giữa **.NET 9 (C# WinForms + Core Engine)** và **Python 3.14 Agent** (thuần thư viện chuẩn, 0 thư viện ngoài).
- **Học phần:** Lập Trình Mạng (`0101101965` — ThS. Trần Vũ Đại — HUIT) — **Nhóm 7** (Ngô Thanh Nhân, Nguyễn Cao Long Thiên, Nguyễn Xuân Minh Nhật, Phan Minh Nhật).
- **GitHub Remote:** `https://github.com/nhat2dolo/LabGuard.git`
- **Báo cáo Đồ án hiện hành:** [Nhom7-BCCK.docx](file:///C:/Users/NC/Projects/LabGuardian/Nhom7-BCCK.docx) *(đã hoàn thiện toàn bộ Bìa, 3 TOC, Mở đầu, Chương 1–3, Kết luận & Tài liệu tham khảo — `56` trang PDF; bản dự phòng cũ: [Nhom7-Chuong1+Chuong2.docx](file:///C:/Users/NC/Projects/LabGuardian/Nhom7-Chuong1+Chuong2.docx))*.

## 2. Cấu trúc Thư mục & Điểm Neo Ngữ Cảnh
- `src/LabGuardian.Core/`: Thư viện lõi `.NET 9` (Binary Wire Protocol 5-byte framing, UDP Telemetry & Packet Loss Tracker, HMAC-SHA256 Auth, Dual-Socket Server Engine).
- `src/LabGuardian.Dashboard/`: Ứng dụng giao diện quản trị `Windows Forms (.NET 9)`.
- `tests/LabGuardian.Tests/`: Bộ kiểm thử tự động `.NET 9` (Unit + Socket Integration Tests).
- `agent-python/`: Endpoint Agent đa nền tảng viết bằng `Python 3.14` (`agent_core.py`, `lab_agent.py`) và bộ kiểm thử `agent-python/tests/test_agent.py`.
- `docs/`: [CONTEXT.md](file:///C:/Users/NC/Projects/LabGuardian/docs/CONTEXT.md), [ARCHITECTURE_PROPOSAL.md](file:///C:/Users/NC/Projects/LabGuardian/docs/ARCHITECTURE_PROPOSAL.md), [DECISIONS.md](file:///C:/Users/NC/Projects/LabGuardian/docs/DECISIONS.md), [CURRENT_STATE.md](file:///C:/Users/NC/Projects/LabGuardian/docs/CURRENT_STATE.md), [HANDOFF.md](file:///C:/Users/NC/Projects/LabGuardian/docs/HANDOFF.md).

## 3. Quy tắc Bắt buộc (Code ↔ Báo cáo)
- Luôn đối chiếu [docs/CURRENT_STATE.md](file:///C:/Users/NC/Projects/LabGuardian/docs/CURRENT_STATE.md) và [docs/HANDOFF.md](file:///C:/Users/NC/Projects/LabGuardian/docs/HANDOFF.md) trước khi sửa code hoặc cập nhật báo cáo Word.
- Giữ cam kết **Python 3.14 thuần Standard Library** (không cài thư viện ngoài cho Agent trừ khi có ADR và cập nhật lại Bảng 1.10 / Mục 2.5.2 của báo cáo).
- Khi viết báo cáo Word, giữ văn phong sinh viên kỹ thuật tự nhiên, trung thực tình trạng code, tuyệt đối không dùng cụm từ phóng đại kiểu AI, giữ đúng định dạng bảng đen trắng `15.0 cm` và cập nhật `3/3` TOC qua MS Word COM.

## 4. Lệnh Kiểm tra & Chạy Thực tế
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
5. **Khởi động Máy trạm Python Agent:**
   ```powershell
   python agent-python/lab_agent.py --agent-id PC-A104-01 --hostname WORKSTATION-01
   ```
