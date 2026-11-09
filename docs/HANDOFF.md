# Session Handoff & Verification Log (`HANDOFF.md`)

## 1. Trạng thái Bàn giao
- **Dự án:** `LabGuardian` (`C:\Users\NC\Projects\LabGuardian`)
- **Kết quả Build `.NET 9` (`LabGuardian.sln`):** `0 Warning(s), 0 Error(s)`
- **Kết quả Kiểm thử Python Agent (`unittest`):** `5/5 tests PASS`
- **Kết quả Kiểm thử Tích lũy & Đa ngôn ngữ `.NET 9 <-> Python 3.14`:** `4/4 suites PASS`

## 2. Lệnh Khởi chạy Nhanh khi Demo cho Giảng viên
1. **Bật Giao diện Máy chủ Quản trị Phòng máy (.NET 9 WinForms):**
   ```powershell
   cd C:\Users\NC\Projects\LabGuardian
   dotnet run --project src\LabGuardian.Dashboard\LabGuardian.Dashboard.csproj
   ```
2. **Bật Máy trạm Python Agent số 1 (Bình thường):**
   ```powershell
   cd C:\Users\NC\Projects\LabGuardian
   python agent-python\lab_agent.py --agent-id PC-A104-01 --hostname MAY-SINH-VIEN-01
   ```
3. **Bật Máy trạm Python Agent số 2 (Giả lập vi phạm mở `wireshark.exe`):**
   ```powershell
   cd C:\Users\NC\Projects\LabGuardian
   python agent-python\lab_agent.py --agent-id PC-A104-02 --hostname MAY-SINH-VIEN-02 --simulate-violation
   ```
4. **Thử nghiệm tính năng FIM (Phát hiện gian lận sửa file trong thư mục thi):**
   - Trong lúc Agent đang chạy, tạo hoặc sửa bất kỳ file nào trong thư mục `C:\Users\NC\Projects\LabGuardian\agent_runtime\PC-A104-01\exam_monitored\`.
   - Ngay lập tức trong vòng `1 giây`, bảng điều khiển WinForms của Giảng viên sẽ bật cảnh báo màu đỏ `[FIM_CREATED]` hoặc `[FIM_MODIFIED]` kèm mã băm `SHA-256` mới!
