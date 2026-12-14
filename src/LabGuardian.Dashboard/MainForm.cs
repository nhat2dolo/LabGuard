using System.Drawing;
using System.IO;
using System.Windows.Forms;
using LabGuardian.Core.Engine;
using LabGuardian.Core.Protocol;

namespace LabGuardian.Dashboard;

public sealed class MainForm : Form
{
    private readonly LabGuardianServer _server;
    private readonly DataGridView _grid = new();
    private readonly RichTextBox _logBox = new();
    private readonly PictureBox _screenBox = new();
    private readonly TextBox _policyBox = new();
    private readonly TextBox _killTargetBox = new();
    private readonly TextBox _popupMsgBox = new();
    private readonly Label _lblOnline = new();
    private readonly Label _lblAlerts = new();
    private readonly Label _lblLoss = new();
    private readonly Label _lblClock = new();
    private readonly Label _lblScreenCaption = new();
    private readonly System.Windows.Forms.Timer _uiTimer = new();
    private readonly Dictionary<string, int> _rowIndexByAgent = new(StringComparer.OrdinalIgnoreCase);
    private CancellationTokenSource? _eventLoopCts;

    public MainForm(int tcpPort = 9000, int udpPort = 9001)
    {
        _server = new LabGuardianServer(tcpPort: tcpPort, udpPort: udpPort);

        Text = $"LabGuardian — Quản Lý & Giám Sát Phòng Tin Học (.NET 9 | TCP:{tcpPort} / UDP:{udpPort})";
        Size = new Size(1380, 840);
        MinimumSize = new Size(1220, 760);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(18, 22, 31);
        ForeColor = Color.FromArgb(230, 236, 245);
        Font = new Font("Segoe UI", 9.5F, FontStyle.Regular);

        InitializeLayout(tcpPort, udpPort);

        Load += OnMainFormLoad;
        FormClosing += OnMainFormClosing;
    }

    private void InitializeLayout(int tcpPort, int udpPort)
    {
        // 1. Top Header & KPI Bar
        var topPanel = new Panel
        {
            Dock = DockStyle.Top,
            Height = 82,
            BackColor = Color.FromArgb(26, 32, 44),
            Padding = new Padding(14, 10, 14, 10)
        };

        var titleLabel = new Label
        {
            Text = $"LABGUARDIAN — MÁY CHỦ QUẢN LÝ PHÒNG TIN HỌC (TCP:{tcpPort} | UDP:{udpPort})",
            Font = new Font("Segoe UI Semibold", 11.5F, FontStyle.Bold),
            ForeColor = Color.FromArgb(88, 166, 255),
            AutoSize = true,
            Location = new Point(14, 10)
        };

        _lblClock.Text = $"Giờ hệ thống: {DateTime.Now:HH:mm:ss}";
        _lblClock.ForeColor = Color.FromArgb(156, 163, 175);
        _lblClock.Font = new Font("Segoe UI", 9.5F, FontStyle.Regular);
        _lblClock.AutoSize = true;
        _lblClock.Location = new Point(1165, 12);

        _lblOnline.Text = "Máy trực tuyến: 0";
        _lblOnline.ForeColor = Color.FromArgb(63, 185, 80);
        _lblOnline.Font = new Font("Segoe UI Semibold", 9.5F, FontStyle.Bold);
        _lblOnline.AutoSize = true;
        _lblOnline.Location = new Point(14, 46);

        _lblAlerts.Text = "Cảnh báo: 0";
        _lblAlerts.ForeColor = Color.FromArgb(248, 81, 73);
        _lblAlerts.Font = new Font("Segoe UI Semibold", 9.5F, FontStyle.Bold);
        _lblAlerts.AutoSize = true;
        _lblAlerts.Location = new Point(185, 46);

        _lblLoss.Text = "Mất gói UDP TB: 0.00%";
        _lblLoss.ForeColor = Color.FromArgb(210, 153, 34);
        _lblLoss.Font = new Font("Segoe UI Semibold", 9.5F, FontStyle.Bold);
        _lblLoss.AutoSize = true;
        _lblLoss.Location = new Point(320, 46);

        var lblPolicy = new Label
        {
            Text = "Danh sách tiến trình cấm:",
            AutoSize = true,
            ForeColor = Color.FromArgb(201, 209, 217),
            Location = new Point(545, 46)
        };

        _policyBox.Text = "wireshark,ncat,cheatengine,mimikatz";
        _policyBox.Location = new Point(718, 43);
        _policyBox.Size = new Size(415, 26);
        _policyBox.BackColor = Color.FromArgb(13, 17, 23);
        _policyBox.ForeColor = Color.White;
        _policyBox.BorderStyle = BorderStyle.FixedSingle;

        var btnPushPolicy = CreateActionButton("Cập nhật chính sách", Color.FromArgb(35, 134, 54), new Point(1145, 41), 195, 29);
        btnPushPolicy.Click += async (_, _) =>
        {
            string[] list = _policyBox.Text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            int count = await _server.BroadcastPolicyAsync(list);
            AppendLog("POLICY_PUSH", "ADMIN", $"Đã gửi danh sách cấm ({string.Join(", ", list)}) tới {count} máy trạm.", Color.LightGreen);
        };

        topPanel.Controls.AddRange([titleLabel, _lblClock, _lblOnline, _lblAlerts, _lblLoss, lblPolicy, _policyBox, btnPushPolicy]);

        // 2. Bottom Event Stream Panel
        var bottomPanel = new Panel
        {
            Dock = DockStyle.Bottom,
            Height = 205,
            BackColor = Color.FromArgb(13, 17, 23),
            Padding = new Padding(12, 8, 12, 10)
        };

        var logHeader = new Label
        {
            Text = "NHẬT KÝ SỰ KIỆN SOCKET, GIÁM SÁT THƯ MỤC & CẢNH BÁO (System.Threading.Channels)",
            UseMnemonic = false,
            Dock = DockStyle.Top,
            Height = 24,
            Font = new Font("Segoe UI Semibold", 9.5F, FontStyle.Bold),
            ForeColor = Color.FromArgb(139, 148, 158)
        };

        _logBox.Dock = DockStyle.Fill;
        _logBox.BackColor = Color.FromArgb(13, 17, 23);
        _logBox.ForeColor = Color.FromArgb(201, 209, 217);
        _logBox.Font = new Font("Consolas", 9.25F);
        _logBox.ReadOnly = true;
        _logBox.BorderStyle = BorderStyle.None;

        bottomPanel.Controls.Add(_logBox);
        bottomPanel.Controls.Add(logHeader);

        // 3. Right Control & Live Screen Panel
        var rightPanel = new Panel
        {
            Dock = DockStyle.Right,
            Width = 412,
            BackColor = Color.FromArgb(22, 27, 34),
            Padding = new Padding(14)
        };

        _lblScreenCaption.Text = "XEM MÀN HÌNH & ĐIỀU KHIỂN MÁY TRẠM";
        _lblScreenCaption.UseMnemonic = false;
        _lblScreenCaption.Font = new Font("Segoe UI Semibold", 9.5F, FontStyle.Bold);
        _lblScreenCaption.ForeColor = Color.FromArgb(88, 166, 255);
        _lblScreenCaption.AutoSize = true;
        _lblScreenCaption.Location = new Point(14, 8);

        _screenBox.Location = new Point(14, 30);
        _screenBox.Size = new Size(384, 198);
        _screenBox.BackColor = Color.FromArgb(10, 12, 16);
        _screenBox.BorderStyle = BorderStyle.FixedSingle;
        _screenBox.SizeMode = PictureBoxSizeMode.Zoom;

        var btnCapture = CreateActionButton("Chụp màn hình máy chọn (TCP 0x0A)", Color.FromArgb(31, 111, 235), new Point(14, 236), 384, 31);
        btnCapture.Click += async (_, _) => await SendToSelectedAsync("CAPTURE_SCREEN", "", "Yêu cầu chụp màn hình trực tiếp");

        var lblKill = new Label
        {
            Text = "Tiến trình cần dừng (KILL_PROC):",
            UseMnemonic = false,
            ForeColor = Color.FromArgb(201, 209, 217),
            AutoSize = true,
            Location = new Point(14, 274)
        };

        _killTargetBox.Text = "notepad.exe";
        _killTargetBox.Location = new Point(14, 294);
        _killTargetBox.Size = new Size(216, 26);
        _killTargetBox.BackColor = Color.FromArgb(13, 17, 23);
        _killTargetBox.ForeColor = Color.White;
        _killTargetBox.BorderStyle = BorderStyle.FixedSingle;

        var btnKillProc = CreateActionButton("Dừng tiến trình", Color.FromArgb(218, 54, 51), new Point(238, 292), 160, 29);
        btnKillProc.Click += async (_, _) =>
        {
            string target = _killTargetBox.Text.Trim();
            if (string.IsNullOrEmpty(target))
            {
                MessageBox.Show(this, "Vui lòng nhập tên tiến trình cần dừng (ví dụ: notepad.exe).", "LabGuardian", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            await SendToSelectedAsync("KILL_PROC", target, $"Dừng tiến trình {target}");
        };

        var btnLock = CreateActionButton("Khóa màn hình máy chọn (LOCK_SCREEN)", Color.FromArgb(158, 106, 3), new Point(14, 328), 384, 31);
        btnLock.Click += async (_, _) => await SendToSelectedAsync("LOCK_SCREEN", "", "Khóa màn hình theo lệnh giảng viên");

        var lblMsg = new Label
        {
            Text = "Nội dung thông báo gửi máy trạm (POPUP_MSG):",
            UseMnemonic = false,
            ForeColor = Color.FromArgb(201, 209, 217),
            AutoSize = true,
            Location = new Point(14, 366)
        };

        _popupMsgBox.Text = "Cảnh báo: Không mở phần mềm ngoài phạm vi bài thi!";
        _popupMsgBox.Location = new Point(14, 386);
        _popupMsgBox.Size = new Size(384, 26);
        _popupMsgBox.BackColor = Color.FromArgb(13, 17, 23);
        _popupMsgBox.ForeColor = Color.White;
        _popupMsgBox.BorderStyle = BorderStyle.FixedSingle;

        var btnMsgSelected = CreateActionButton("Gửi máy chọn", Color.FromArgb(110, 64, 201), new Point(14, 418), 186, 30);
        btnMsgSelected.Click += async (_, _) =>
        {
            string msg = _popupMsgBox.Text.Trim();
            if (!string.IsNullOrEmpty(msg))
            {
                await SendToSelectedAsync("POPUP_MSG", "Thông báo giảng viên", msg);
            }
        };

        var btnMsgAll = CreateActionButton("Phát toàn phòng", Color.FromArgb(137, 87, 229), new Point(212, 418), 186, 30);
        btnMsgAll.Click += async (_, _) =>
        {
            string msg = _popupMsgBox.Text.Trim();
            if (string.IsNullOrEmpty(msg)) return;
            foreach (var id in _server.Endpoints.Keys)
            {
                await _server.SendCommandAsync(id, "POPUP_MSG", "Thông báo phòng máy", msg);
            }
        };

        var btnSendFile = CreateActionButton("Phát tệp đề bài (64 KB Chunks + SHA-256)", Color.FromArgb(35, 134, 54), new Point(14, 456), 384, 32);
        btnSendFile.Click += async (_, _) =>
        {
            using var ofd = new OpenFileDialog
            {
                Title = "Chọn tệp đề bài hoặc tài liệu cần phát cho toàn phòng máy"
            };
            if (ofd.ShowDialog(this) == DialogResult.OK)
            {
                byte[] bytes = await File.ReadAllBytesAsync(ofd.FileName);
                string fileName = Path.GetFileName(ofd.FileName);
                int count = await _server.BroadcastFileAsync(fileName, bytes);
                AppendLog("FILE_BROADCAST", "ADMIN", $"Đã phát tệp '{fileName}' ({bytes.Length:N0} byte) tới {count} máy trạm.", Color.Cyan);
            }
        };

        rightPanel.Controls.AddRange([
            _lblScreenCaption, _screenBox, btnCapture,
            lblKill, _killTargetBox, btnKillProc,
            btnLock, lblMsg, _popupMsgBox, btnMsgSelected, btnMsgAll,
            btnSendFile
        ]);

        // 4. Center Endpoint Grid
        var centerPanel = new Panel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(10)
        };

        _grid.Dock = DockStyle.Fill;
        _grid.BackgroundColor = Color.FromArgb(18, 22, 31);
        _grid.BorderStyle = BorderStyle.None;
        _grid.EnableHeadersVisualStyles = false;
        _grid.AllowUserToAddRows = false;
        _grid.ReadOnly = true;
        _grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        _grid.MultiSelect = false;
        _grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
        _grid.RowHeadersVisible = false;
        _grid.RowTemplate.Height = 28;

        _grid.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(33, 38, 45);
        _grid.ColumnHeadersDefaultCellStyle.ForeColor = Color.White;
        _grid.ColumnHeadersDefaultCellStyle.Font = new Font("Segoe UI Semibold", 9.0F, FontStyle.Bold);
        _grid.ColumnHeadersDefaultCellStyle.WrapMode = DataGridViewTriState.False;
        _grid.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
        _grid.ColumnHeadersHeight = 36;
        _grid.DefaultCellStyle.BackColor = Color.FromArgb(22, 27, 34);
        _grid.DefaultCellStyle.ForeColor = Color.FromArgb(230, 236, 245);
        _grid.DefaultCellStyle.SelectionBackColor = Color.FromArgb(31, 111, 235);

        void AddCol(string name, string header, float weight)
        {
            int idx = _grid.Columns.Add(name, header);
            _grid.Columns[idx].FillWeight = weight;
        }

        AddCol("AgentId", "Mã máy", 112);
        AddCol("Hostname", "Tên máy", 132);
        AddCol("OS", "Hệ điều hành", 125);
        AddCol("CPU", "CPU %", 72);
        AddCol("RAM", "RAM %", 74);
        AddCol("Disk", "Ổ đĩa %", 82);
        AddCol("Seq", "UDP Seq", 84);
        AddCol("Loss", "Mất gói", 82);
        AddCol("Alerts", "Cảnh báo", 86);
        AddCol("Status", "Trạng thái", 92);

        centerPanel.Controls.Add(_grid);

        Controls.Add(centerPanel);
        Controls.Add(rightPanel);
        Controls.Add(bottomPanel);
        Controls.Add(topPanel);
    }

    private static Button CreateActionButton(string text, Color backColor, Point location, int width, int height = 32)
    {
        return new Button
        {
            Text = text,
            BackColor = backColor,
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat,
            Location = location,
            Size = new Size(width, height),
            Font = new Font("Segoe UI Semibold", 9F, FontStyle.Bold),
            Cursor = Cursors.Hand
        };
    }

    private void OnMainFormLoad(object? sender, EventArgs e)
    {
        _server.Start();
        _eventLoopCts = new CancellationTokenSource();
        _ = ConsumeServerEventsAsync(_eventLoopCts.Token);

        _uiTimer.Interval = 500;
        _uiTimer.Tick += (_, _) => RefreshDashboardGrid();
        _uiTimer.Start();
    }

    private async void OnMainFormClosing(object? sender, FormClosingEventArgs e)
    {
        _uiTimer.Stop();
        if (_eventLoopCts != null)
        {
            await _eventLoopCts.CancelAsync();
            _eventLoopCts.Dispose();
            _eventLoopCts = null;
        }
        var currentImg = _screenBox.Image;
        _screenBox.Image = null;
        currentImg?.Dispose();
        await _server.DisposeAsync();
    }

    private async Task SendToSelectedAsync(string action, string target, string message)
    {
        string? agentId = GetSelectedAgentId();
        if (agentId is null)
        {
            MessageBox.Show(this, "Hãy chọn một máy trạm trong bảng trước!", "LabGuardian", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        await _server.SendCommandAsync(agentId, action, target, message);
    }

    private string? GetSelectedAgentId()
    {
        if (_grid.SelectedRows.Count > 0)
        {
            return _grid.SelectedRows[0].Cells["AgentId"].Value?.ToString();
        }
        return _server.Endpoints.Keys.FirstOrDefault();
    }

    private async Task ConsumeServerEventsAsync(CancellationToken ct)
    {
        try
        {
            await foreach (var ev in _server.Events.ReadAllAsync(ct))
            {
                Color color = ev.EventType switch
                {
                    "SECURITY_ALERT" => Color.FromArgb(255, 107, 107),
                    "FILE_VERIFIED" => Color.FromArgb(86, 211, 100),
                    "AGENT_ONLINE" => Color.FromArgb(88, 166, 255),
                    "HEARTBEAT_OK" => Color.FromArgb(126, 231, 135),
                    "UDP_TELEMETRY" => Color.FromArgb(139, 148, 158),
                    _ => Color.FromArgb(230, 236, 245)
                };

                AppendLog(ev.EventType, ev.AgentId, ev.Summary, color);

                if (ev.EventType == "SCREEN_FRAME" && _server.Endpoints.TryGetValue(ev.AgentId, out var state) && state.LastScreenBytes != null)
                {
                    UpdateScreenBox(ev.AgentId, state.LastScreenBytes);
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private void UpdateScreenBox(string agentId, byte[] imageBytes)
    {
        try
        {
            using var ms = new MemoryStream(imageBytes);
            using var img = Image.FromStream(ms);
            var copy = new Bitmap(img);
            var old = _screenBox.Image;
            _screenBox.Image = copy;
            old?.Dispose();
            _lblScreenCaption.Text = $"MÀN HÌNH TRỰC TIẾP: {agentId} ({img.Width}x{img.Height})";
        }
        catch
        {
        }
    }

    private void RefreshDashboardGrid()
    {
        _lblClock.Text = $"Giờ hệ thống: {DateTime.Now:HH:mm:ss}";
        var endpoints = _server.Endpoints.Values.OrderBy(x => x.AgentId).ToList();

        int onlineCount = 0;
        int totalAlerts = 0;
        double sumLoss = 0;

        foreach (var ep in endpoints)
        {
            if (ep.IsOnline) onlineCount++;
            totalAlerts += ep.AlertCount;
            sumLoss += ep.PacketLossPercent;

            if (!_rowIndexByAgent.TryGetValue(ep.AgentId, out int rowIdx))
            {
                rowIdx = _grid.Rows.Add(
                    ep.AgentId,
                    ep.Hostname,
                    ep.OsPlatform,
                    $"{ep.CpuPercent:F1}%",
                    $"{ep.RamPercent:F1}%",
                    $"{ep.DiskPercent:F1}%",
                    ep.LastSeqNum,
                    $"{ep.PacketLossPercent:F2}%",
                    ep.AlertCount,
                    ep.IsOnline ? "ONLINE" : "OFFLINE"
                );
                _rowIndexByAgent[ep.AgentId] = rowIdx;
            }
            else
            {
                var row = _grid.Rows[rowIdx];
                row.Cells["Hostname"].Value = ep.Hostname;
                row.Cells["OS"].Value = ep.OsPlatform;
                row.Cells["CPU"].Value = $"{ep.CpuPercent:F1}%";
                row.Cells["RAM"].Value = $"{ep.RamPercent:F1}%";
                row.Cells["Disk"].Value = $"{ep.DiskPercent:F1}%";
                row.Cells["Seq"].Value = ep.LastSeqNum;
                row.Cells["Loss"].Value = $"{ep.PacketLossPercent:F2}%";
                row.Cells["Alerts"].Value = ep.AlertCount;
                row.Cells["Status"].Value = ep.IsOnline ? "ONLINE" : "OFFLINE";
            }

            var targetRow = _grid.Rows[rowIdx];
            if (ep.AlertCount > 0)
            {
                targetRow.DefaultCellStyle.BackColor = Color.FromArgb(65, 24, 30);
            }
            else if (!ep.IsOnline)
            {
                targetRow.DefaultCellStyle.BackColor = Color.FromArgb(35, 38, 45);
            }
            else
            {
                targetRow.DefaultCellStyle.BackColor = Color.FromArgb(22, 27, 34);
            }
        }

        double avgLoss = endpoints.Count > 0 ? sumLoss / endpoints.Count : 0.0;
        _lblOnline.Text = $"Máy trực tuyến: {onlineCount}";
        _lblAlerts.Text = $"Cảnh báo: {totalAlerts}";
        _lblLoss.Text = $"Mất gói UDP TB: {avgLoss:F2}%";
    }

    private void AppendLog(string type, string agentId, string message, Color color)
    {
        if (IsDisposed) return;
        string line = $"[{DateTime.Now:HH:mm:ss}] [{type,-14}] [{agentId,-12}] {message}{Environment.NewLine}";
        _logBox.SelectionStart = _logBox.TextLength;
        _logBox.SelectionLength = 0;
        _logBox.SelectionColor = color;
        _logBox.AppendText(line);
        _logBox.ScrollToCaret();
    }
}
