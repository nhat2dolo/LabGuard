# Session Handoff & Unified Timeline (`HANDOFF.md`)

> **Last Updated:** 2026-12-14  
> **Primary Active Conversation:** [b3c41bde-99a6-493e-bea1-d11e95febe2a](conversation://b3c41bde-99a6-493e-bea1-d11e95febe2a)  
> **Archived Report Conversation (Merged):** [90bc8ede-0a85-4fd9-be35-abb63dfa708a](conversation://90bc8ede-0a85-4fd9-be35-abb63dfa708a)  
> **GitHub Remote:** `https://github.com/nhat2dolo/LabGuard.git`

---

## 1. Dòng Thời Gian Hợp Nhất

| Ngày | Cuộc hội thoại | Kết quả đã xác minh (`[VERIFIED FACT]`) |
| :--- | :--- | :--- |
| **09/11/2026** | `b3c41bde` | Khởi tạo `LabGuardian` (`.NET 9` + `WinForms` + `Python 3.14`); vượt qua `5/5` Python + `4/4` .NET E2E (`cb14513`). |
| **22/11/2026** | `90bc8ede` | Preflight Reality Audit + hoàn thiện **Mở đầu & Chương 1** (`4` hình, `12` bảng). |
| **05/12/2026** | `90bc8ede` | Hoàn thiện **Chương 2: Cơ sở lý thuyết** (`14` trang, `3` hình, `4` bảng), cập nhật `3/3` TOC Word COM, lưu [Nhom7-Chuong1+Chuong2.docx](file:///C:/Users/NC/Projects/LabGuardian/Nhom7-Chuong1+Chuong2.docx). |
| **14/12/2026** | `b3c41bde` | Hợp nhất ngữ cảnh 2 hội thoại; nâng cấp trọn bộ Tuần 3–4 (`os_monitor.py` thuần stdlib đọc OS thật, chụp màn hình Win32 GDI, quét tiến trình thật, `KILL_PROC`/`LOCK_SCREEN`/`POPUP_MSG` + `--sandbox`, `Heartbeat 0x03`, `LABGUARDIAN_DISCOVER`, vá 2 lỗi & hoàn thiện `MainForm.cs`); đạt **`10/10` Python + `6/6` .NET E2E PASS**; đẩy mã nguồn lên `LabGuard.git` và hoàn thiện báo cáo cuối kỳ `Nhom7-BCCK.docx`. |

---

## 2. Thông Tin Nhóm Thực Hiện (Nhóm 7 — Bảng 1.2)

| STT | Họ và tên | MSSV | Vai trò | Phạm vi phụ trách chính |
| :-: | :--- | :--- | :--- | :--- |
| 1 | Ngô Thanh Nhân | `2001230595` | Nhóm trưởng | Giao thức TCP 5 byte & UDP; lõi `LabGuardianServer.cs`, `WireFrameCodec.cs`; tổng hợp & rà soát báo cáo. |
| 2 | Nguyễn Cao Long Thiên | `2033240321` | Thành viên | Xác thực `HMAC-SHA256` & băm `SHA-256` (`HmacAuthenticator.cs`); `SequenceLossTracker.cs`; phát tệp `64 KB`. |
| 3 | Nguyễn Xuân Minh Nhật | `2033240238` | Thành viên | Giao diện `Windows Forms` (`MainForm.cs`): bảng 10 cột, nhật ký sự kiện, khung ảnh màn hình và nhóm điều khiển. |
| 4 | Phan Minh Nhật | `2033240239` | Thành viên | Máy trạm Python (`agent_core.py`, `os_monitor.py`, `lab_agent.py`): đọc OS thật, FIM, chụp màn hình, kiểm thử tự động. |

---

## 3. Lệnh Demo Thực Chiến (Bảo Vệ Đồ Án)

1. **Khởi chạy máy chủ WinForms (.NET 9):**
   ```powershell
   cd C:\Users\NC\Projects\LabGuardian
   dotnet run --project src\LabGuardian.Dashboard\LabGuardian.Dashboard.csproj
   ```
2. **Khởi chạy máy trạm tự động tìm máy chủ LAN:**
   ```powershell
   cd C:\Users\NC\Projects\LabGuardian
   python agent-python\lab_agent.py --agent-id PC-A104-01 --hostname MAY-TRAM-01 --server-ip auto
   ```
3. **Chạy toàn bộ kiểm thử tự động (`10/10` Python + `6/6` .NET 9):**
   ```powershell
   python -m unittest discover -s agent-python/tests -p "test_*.py" -v
   dotnet run --project tests\LabGuardian.Tests\LabGuardian.Tests.csproj
   ```
