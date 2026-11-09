using System.Drawing;
using System.IO;
using System.Windows.Forms;
using LabGuardian.Core.Engine;
using LabGuardian.Core.Protocol;

namespace LabGuardian.Dashboard;

public sealed class MainForm : Form
{
    private readonly LabGuardianServer _server = new(tcpPort: 9000, udpPort: 9001);
    private readonly DataGridView _grid = new();
    private readonly RichTextBox _logBox = new();
    private readonly PictureBox _screenBox = new();
    private readonly TextBox _policyBox = new();
    private readonly Label _lblOnline = new();
    private readonly Label _lblAlerts = new();
    private readonly Label _lblLoss = new();
    private readonly System.Windows.Forms.Timer _uiTimer = new();
    private CancellationTokenSource? _eventLoopCts;

    public MainForm()
    {
        Text = "🛡️ LabGuardian SOC & Classroom EDR Dashboard (.NET 9 Hybrid TCP/UDP Socket)";
        Size = new Size(1340, 820);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(18, 22, 31);
        ForeColor = Color.FromArgb(230, 236, 245);
        Font = new Font("Segoe UI", 9.5F, FontStyle.Regular);

        InitializeLayout();

        Load += OnMainFormLoad;
        FormClosing += OnMainFormClosing;
    }

    private void InitializeLayout()
    {
        // Top Header & KPI Bar
        var topPanel = new Panel
        {
            Dock = DockStyle.Top,
            Height = 76,
            BackColor = Color.FromArgb(26, 32, 44),
            Padding = new Padding(14, 10, 14, 10)
        };

        var titleLabel = new Label
        {
            Text = "🛡️ LABGUARDIAN SOC — HYBRID TCP/UDP SOCKET SERVER (PORT 9000 / 9001)",
            Font = new Font("Segoe UI Semibold", 12F, FontStyle.Bold),
            ForeColor = Color.FromArgb(88, 166, 255),
            AutoSize = true,
            Location = new Point(14, 10)
        };

        _lblOnline.Text = "Online Endpoints: 0";
        _lblOnline.ForeColor = Color.FromArgb(63, 185, 80);
        _lblOnline.Font = new Font("Segoe UI Semibold", 10F, FontStyle.Bold);
        _lblOnline.AutoSize = true;
        _lblOnline.Location = new Point(14, 42);

        _lblAlerts.Text = "Security Alerts: 0";
        _lblAlerts.ForeColor = Color.FromArgb(248, 81, 73);
        _lblAlerts.Font = new Font("Segoe UI Semibold", 10F, FontStyle.Bold);
        _lblAlerts.AutoSize = true;
        _lblAlerts.Location = new Point(210, 42);

        _lblLoss.Text = "Avg UDP Packet Loss: 0.00%";
        _lblLoss.ForeColor = Color.FromArgb(210, 153, 34);
        _lblLoss.Font = new Font("Segoe UI Semibold", 10F, FontStyle.Bold);
        _lblLoss.AutoSize = true;
        _lblLoss.Location = new Point(400, 42);

        var lblPolicy = new Label
        {
            Text = "Blacklist Policy:",
            AutoSize = true,
            Location = new Point(660, 42)
        };

        _policyBox.Text = "wireshark,ncat,cheatengine,mimikatz";
        _policyBox.Location = new Point(775, 39);
        _policyBox.Size = new Size(320, 26);
        _policyBox.BackColor = Color.FromArgb(13, 17, 23);
        _policyBox.ForeColor = Color.White;

        var btnPushPolicy = CreateActionButton("Push Policy", Color.FromArgb(35, 134, 54), new Point(1105, 37), 190);
        btnPushPolicy.Click += async (_, _) =>
        {
            string[] list = _policyBox.Text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            int count = await _server.BroadcastPolicyAsync(list);
            AppendLog("POLICY_PUSH", "ADMIN", $"Broadcasted blacklist ({string.Join(", ", list)}) to {count} endpoints.", Color.LightGreen);
        };

        topPanel.Controls.AddRange([titleLabel, _lblOnline, _lblAlerts, _lblLoss, lblPolicy, _policyBox, btnPushPolicy]);

        // Bottom Event Stream Panel
        var bottomPanel = new Panel
        {
            Dock = DockStyle.Bottom,
            Height = 230,
            BackColor = Color.FromArgb(13, 17, 23),
            Padding = new Padding(10)
        };

        var logHeader = new Label
        {
            Text = "⚡ REAL-TIME SOCKET TELEMETRY, FIM & SECURITY ALERT STREAM (System.Threading.Channels)",
            Dock = DockStyle.Top,
            Height = 24,
            Font = new Font("Segoe UI Semibold", 9.5F, FontStyle.Bold),
            ForeColor = Color.FromArgb(139, 148, 158)
        };

        _logBox.Dock = DockStyle.Fill;
        _logBox.BackColor = Color.FromArgb(13, 17, 23);
        _logBox.ForeColor = Color.FromArgb(201, 209, 217);
        _logBox.Font = new Font("Consolas", 9.5F);
        _logBox.ReadOnly = true;
        _logBox.BorderStyle = BorderStyle.None;

        bottomPanel.Controls.Add(_logBox);
        bottomPanel.Controls.Add(logHeader);

        // Right Control & Live Screen Panel
        var rightPanel = new Panel
        {
            Dock = DockStyle.Right,
            Width = 390,
            BackColor = Color.FromArgb(22, 27, 34),
            Padding = new Padding(12)
        };

        var screenTitle = new Label
        {
            Text = "🖥️ LIVE ENDPOINT SCREEN & REMOTE RESPONSE",
            Font = new Font("Segoe UI Semibold", 9.5F, FontStyle.Bold),
            ForeColor = Color.FromArgb(88, 166, 255),
            AutoSize = true,
            Location = new Point(12, 10)
        };

        _screenBox.Location = new Point(12, 36);
        _screenBox.Size = new Size(364, 210);
        _screenBox.BackColor = Color.FromArgb(10, 12, 16);
        _screenBox.BorderStyle = BorderStyle.FixedSingle;
        _screenBox.SizeMode = PictureBoxSizeMode.Zoom;

        var btnCapture = CreateActionButton("📸 Capture Live Screen (TCP 0x0A)", Color.FromArgb(31, 111, 235), new Point(12, 258), 364);
        btnCapture.Click += async (_, _) => await SendToSelectedAsync("CAPTURE_SCREEN", "", "Requesting screen frame");

        var btnKillProc = CreateActionButton("🛑 Kill Forbidden Process (Remote Response)", Color.FromArgb(218, 54, 51), new Point(12, 300), 364);
        btnKillProc.Click += async (_, _) => await SendToSelectedAsync("KILL_PROC", "wireshark", "Terminate unauthorized process");

        var btnLock = CreateActionButton("🔒 Lock Workstation Screen", Color.FromArgb(158, 106, 3), new Point(12, 342), 364);
        btnLock.Click += async (_, _) => await SendToSelectedAsync("LOCK_SCREEN", "", "Locked by Lab Proctoring Admin");

        var btnPopup = CreateActionButton("💬 Broadcast Exam Alert Message", Color.FromArgb(137, 87, 229), new Point(12, 384), 364);
        btnPopup.Click += async (_, _) =>
        {
            foreach (var id in _server.Endpoints.Keys)
            {
                await _server.SendCommandAsync(id, "POPUP_MSG", "PROCTOR", "Cảnh báo: Không mở phần mềm ngoài phạm vi bài thi!");
            }
        };

        var btnSendFile = CreateActionButton("📦 Broadcast Exam File (64KB Chunks + SHA-256)", Color.FromArgb(35, 134, 54), new Point(12, 426), 364);
        btnSendFile.Click += async (_, _) =>
        {
            using var ofd = new OpenFileDialog
            {
                Title = "Chọn Đề thi hoặc Gói cấu hình để phát cho toàn phòng máy"
            };
            if (ofd.ShowDialog(this) == DialogResult.OK)
            {
                byte[] bytes = await File.ReadAllBytesAsync(ofd.FileName);
                string fileName = Path.GetFileName(ofd.FileName);
                int count = await _server.BroadcastFileAsync(fileName, bytes);
                AppendLog("FILE_BROADCAST", "ADMIN", $"Sent '{fileName}' ({bytes.Length:N0} bytes) to {count} endpoints.", Color.Cyan);
            }
        };

        rightPanel.Controls.AddRange([screenTitle, _screenBox, btnCapture, btnKillProc, btnLock, btnPopup, btnSendFile]);

        // Center Endpoint Grid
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

        _grid.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(33, 38, 45);
        _grid.ColumnHeadersDefaultCellStyle.ForeColor = Color.White;
        _grid.ColumnHeadersDefaultCellStyle.Font = new Font("Segoe UI Semibold", 9.5F, FontStyle.Bold);
        _grid.DefaultCellStyle.BackColor = Color.FromArgb(22, 27, 34);
        _grid.DefaultCellStyle.ForeColor = Color.FromArgb(230, 236, 245);
        _grid.DefaultCellStyle.SelectionBackColor = Color.FromArgb(31, 111, 235);

        _grid.Columns.Add("AgentId", "Agent ID");
        _grid.Columns.Add("Hostname", "Hostname");
        _grid.Columns.Add("OS", "OS Platform");
        _grid.Columns.Add("CPU", "CPU %");
        _grid.Columns.Add("RAM", "RAM %");
        _grid.Columns.Add("Disk", "Disk %");
        _grid.Columns.Add("Seq", "UDP Seq #");
        _grid.Columns.Add("Loss", "Packet Loss %");
        _grid.Columns.Add("Alerts", "Alerts");
        _grid.Columns.Add("Status", "Status");

        centerPanel.Controls.Add(_grid);

        Controls.Add(centerPanel);
        Controls.Add(rightPanel);
        Controls.Add(bottomPanel);
        Controls.Add(topPanel);
    }

    private static Button CreateActionButton(string text, Color backColor, Point location, int width)
    {
        return new Button
        {
            Text = text,
            BackColor = backColor,
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat,
            Location = location,
            Size = new Size(width, 34),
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
        }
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
                    "UDP_TELEMETRY" => Color.FromArgb(139, 148, 158),
                    _ => Color.FromArgb(230, 236, 245)
                };

                AppendLog(ev.EventType, ev.AgentId, ev.Summary, color);

                if (ev.EventType == "SCREEN_FRAME" && _server.Endpoints.TryGetValue(ev.AgentId, out var state) && state.LastScreenBytes != null)
                {
                    UpdateScreenBox(state.LastScreenBytes);
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private void UpdateScreenBox(byte[] imageBytes)
    {
        try
        {
            using var ms = new MemoryStream(imageBytes);
            var img = Image.FromStream(ms);
            var old = _screenBox.Image;
            _screenBox.Image = new Bitmap(img);
            old?.Dispose();
        }
        catch
        {
        }
    }

    private void RefreshDashboardGrid()
    {
        string? selectedId = GetSelectedAgentId();
        var endpoints = _server.Endpoints.Values.OrderBy(x => x.AgentId).ToList();

        _grid.Rows.Clear();
        int onlineCount = 0;
        int totalAlerts = 0;
        double sumLoss = 0;

        foreach (var ep in endpoints)
        {
            if (ep.IsOnline) onlineCount++;
            totalAlerts += ep.AlertCount;
            sumLoss += ep.PacketLossPercent;

            int rowIdx = _grid.Rows.Add(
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

            if (ep.AlertCount > 0)
            {
                _grid.Rows[rowIdx].DefaultCellStyle.BackColor = Color.FromArgb(65, 24, 30);
            }

            if (selectedId != null && string.Equals(ep.AgentId, selectedId, StringComparison.OrdinalIgnoreCase))
            {
                _grid.Rows[rowIdx].Selected = true;
            }
        }

        double avgLoss = endpoints.Count > 0 ? sumLoss / endpoints.Count : 0.0;
        _lblOnline.Text = $"Online Endpoints: {onlineCount}";
        _lblAlerts.Text = $"Security Alerts: {totalAlerts}";
        _lblLoss.Text = $"Avg UDP Packet Loss: {avgLoss:F2}%";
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
