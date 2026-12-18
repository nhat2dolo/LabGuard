using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using LabGuardian.Core.Engine;
using LabGuardian.Core.Protocol;
using LabGuardian.Core.Security;

namespace LabGuardian.Tests;

internal static class Program
{
    private static int _passed;
    private static int _failed;

    private static async Task<int> Main()
    {
        Console.WriteLine("======================================================================");
        Console.WriteLine("🛡️ LABGUARDIAN CUMULATIVE VERTICAL-SLICE TEST SUITE (.NET 9 + PYTHON)");
        Console.WriteLine("======================================================================");

        await RunTestAsync("Slice 1: 5-Byte Binary WireFrameCodec & Sticky-Packet Stream Split", TestSlice1WireFramingAsync);
        await RunTestAsync("Slice 2: UDP SequenceLossTracker Gap & Out-of-Order Calculation", TestSlice2UdpLossTrackerAsync);
        await RunTestAsync("Slice 3: HMAC-SHA256 Auth & Tamper/Replay Guard", TestSlice3HmacSecurityAsync);
        await RunTestAsync("Slice 4: SafeShortHash Guard & UDP LAN Discovery (LABGUARDIAN_DISCOVER)", TestSlice4SafeHashAndDiscoveryAsync);
        await RunTestAsync("Slice 5: Polyglot .NET 9 Server <-> Python 3.14 Agent E2E (Auto-Discover + Heartbeat + Real Metrics)", TestSlice5PolyglotE2EAsync);
        await RunTestAsync("Slice 6: Policy Push, Protected Kill Guard & Sandbox Commands E2E", TestSlice6PolicyAndCommandsE2EAsync);

        Console.WriteLine("----------------------------------------------------------------------");
        Console.WriteLine($"TOTAL ASSERTION SUITES: {_passed} PASSED, {_failed} FAILED");
        Console.WriteLine("----------------------------------------------------------------------");
        return _failed == 0 ? 0 : 1;
    }

    private static async Task RunTestAsync(string name, Func<Task> testFn)
    {
        try
        {
            await testFn();
            _passed++;
            Console.WriteLine($"[PASS] {name}");
        }
        catch (Exception ex)
        {
            _failed++;
            Console.WriteLine($"[FAIL] {name} -> {ex.Message}");
        }
    }

    private static async Task TestSlice1WireFramingAsync()
    {
        var hello1 = new HelloAuthPayload("PC-01", "HOST-01", "Windows 11", 1700000000, "abcd");
        var hello2 = new HelloAuthPayload("PC-02", "HOST-02", "Debian 13", 1700000005, "ef01");

        byte[] frame1 = WireFrameCodec.EncodeJsonFrame(PacketType.HelloAuth, hello1);
        byte[] frame2 = WireFrameCodec.EncodeJsonFrame(PacketType.HelloAuth, hello2);

        using var ms = new MemoryStream();
        ms.Write(frame1);
        ms.Write(frame2);
        ms.Position = 0;

        var read1 = await WireFrameCodec.ReadFrameAsync(ms);
        var read2 = await WireFrameCodec.ReadFrameAsync(ms);
        var readEof = await WireFrameCodec.ReadFrameAsync(ms);

        Assert(read1.HasValue && read1.Value.Type == PacketType.HelloAuth, "Frame 1 type mismatch");
        Assert(read2.HasValue && read2.Value.Type == PacketType.HelloAuth, "Frame 2 type mismatch");
        Assert(!readEof.HasValue, "Expected clean EOF after 2 frames");

        var decoded1 = WireFrameCodec.DeserializeJson<HelloAuthPayload>(read1!.Value.Payload);
        var decoded2 = WireFrameCodec.DeserializeJson<HelloAuthPayload>(read2!.Value.Payload);
        Assert(decoded1.AgentId == "PC-01" && decoded2.AgentId == "PC-02", "Decoded payload mismatch");

        byte[] maliciousHeader = [0x01, 0x00, 0x00, 0x00, (byte)PacketType.HelloAuth]; // Tao header 16 MB vuot nguong toi da 4 MB
        bool threw = false;
        try
        {
            WireFrameCodec.DecodeHeader(maliciousHeader);
        }
        catch (InvalidDataException)
        {
            threw = true;
        }
        Assert(threw, "Expected DecodeHeader to reject >4MB frame");
    }

    private static Task TestSlice2UdpLossTrackerAsync()
    {
        var tracker = new SequenceLossTracker();
        var s1 = tracker.RecordSequence("PC-A104-01", 1);
        var s2 = tracker.RecordSequence("PC-A104-01", 2);
        var s5 = tracker.RecordSequence("PC-A104-01", 5);

        Assert(s1.Lost == 0 && s2.Lost == 0, "Expected 0 loss on sequential packets");
        Assert(s5.Received == 3 && s5.Lost == 2 && Math.Abs(s5.LossPercent - 40.0) < 0.01, $"Expected 40% loss, got {s5.LossPercent}%");

        var s3Late = tracker.RecordSequence("PC-A104-01", 3);
        Assert(s3Late.Received == 4 && s3Late.Lost == 1 && Math.Abs(s3Late.LossPercent - 20.0) < 0.01, "Expected out-of-order recovery");
        return Task.CompletedTask;
    }

    private static Task TestSlice3HmacSecurityAsync()
    {
        const string secret = "HUIT-LTM-2026-SECRET-KEY";
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string mac = HmacAuthenticator.ComputeHmacHex("PC-A104-01", now, secret);

        Assert(HmacAuthenticator.VerifyHmac("PC-A104-01", now, mac, secret), "Valid HMAC rejected");
        Assert(!HmacAuthenticator.VerifyHmac("PC-A104-02", now, mac, secret), "Tampered AgentId should fail HMAC");
        Assert(!HmacAuthenticator.VerifyHmac("PC-A104-01", now - 3600, mac, secret), "Expired timestamp should fail HMAC");
        return Task.CompletedTask;
    }

    private static async Task TestSlice4SafeHashAndDiscoveryAsync()
    {
        // Kiem tra ham rut gon ma bam khi chuoi ngan
        Assert(LabGuardianServer.SafeShortHash(null) == "N/A", "Null hash should return N/A");
        Assert(LabGuardianServer.SafeShortHash("") == "N/A", "Empty hash should return N/A");
        Assert(LabGuardianServer.SafeShortHash("abc123") == "abc123", "Short hash should not throw");
        Assert(LabGuardianServer.SafeShortHash("0123456789abcdef9999") == "0123456789ab", "Long hash prefix mismatch");

        const int tcpPort = 19088;
        const int udpPort = 19089;
        await using var server = new LabGuardianServer(tcpPort, udpPort);
        server.Start();

        using var udp = new UdpClient();
        udp.Client.ReceiveTimeout = 2000;
        byte[] probe = Encoding.UTF8.GetBytes("LABGUARDIAN_DISCOVER");
        await udp.SendAsync(probe, probe.Length, new IPEndPoint(IPAddress.Loopback, udpPort));

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        var reply = await udp.ReceiveAsync(cts.Token);
        string text = Encoding.UTF8.GetString(reply.Buffer);
        Assert(text == $"LABGUARDIAN_HERE|{tcpPort}|{udpPort}", $"Unexpected discovery reply: {text}");
    }

    private static async Task TestSlice5PolyglotE2EAsync()
    {
        const int testTcpPort = 19090;
        const int testUdpPort = 19091;

        await using var server = new LabGuardianServer(testTcpPort, testUdpPort);
        server.Start();

        string repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        string pythonScript = Path.Combine(repoRoot, "agent-python", "lab_agent.py");
        Assert(File.Exists(pythonScript), $"Python agent script not found at {pythonScript}");

        var psi = new ProcessStartInfo
        {
            FileName = "python",
            Arguments = $"\"{pythonScript}\" --agent-id PC-TEST-E2E --hostname HUIT-LAB-01 --server-ip auto --udp-port {testUdpPort} --heartbeat-interval 1.0 --simulate-violation --sandbox --duration 4.0",
            WorkingDirectory = repoRoot,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start python agent");

        bool sawOnline = false;
        bool sawAlert = false;
        bool sawUdp = false;
        bool sawHeartbeat = false;
        bool sawScreen = false;
        bool sawFileVerified = false;
        bool actionsTriggered = false;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        await foreach (var ev in server.Events.ReadAllAsync(cts.Token))
        {
            if (ev.EventType == "AGENT_ONLINE" && ev.AgentId == "PC-TEST-E2E") sawOnline = true;
            else if (ev.EventType == "SECURITY_ALERT" && ev.AgentId == "PC-TEST-E2E") sawAlert = true;
            else if (ev.EventType == "UDP_TELEMETRY" && ev.AgentId == "PC-TEST-E2E") sawUdp = true;
            else if (ev.EventType == "HEARTBEAT_OK" && ev.AgentId == "PC-TEST-E2E") sawHeartbeat = true;
            else if (ev.EventType == "SCREEN_FRAME" && ev.AgentId == "PC-TEST-E2E") sawScreen = true;
            else if (ev.EventType == "FILE_VERIFIED" && ev.AgentId == "PC-TEST-E2E" && ev.FileResult?.Verified == true) sawFileVerified = true;

            if (sawOnline && !actionsTriggered)
            {
                actionsTriggered = true;
                await server.SendCommandAsync("PC-TEST-E2E", "CAPTURE_SCREEN", "", "E2E test screen capture");
                byte[] examBytes = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("Noi dung de thi Lap Trinh Mang 2026 Socket TCP/UDP. ", 1800)));
                await server.BroadcastFileAsync("DeThi_Socket_2026.txt", examBytes);
            }

            if (sawOnline && sawAlert && sawUdp && sawHeartbeat && sawScreen && sawFileVerified)
            {
                break;
            }
        }

        await proc.WaitForExitAsync(cts.Token);

        Assert(sawOnline, "Did not receive AGENT_ONLINE via auto-discovery");
        Assert(sawAlert, "Did not receive SECURITY_ALERT from Python Agent");
        Assert(sawUdp, "Did not receive real OS UDP_TELEMETRY from Python Agent");
        Assert(sawHeartbeat, "Did not receive HEARTBEAT_OK (0x03) from Python Agent");
        Assert(sawScreen, "Did not receive SCREEN_FRAME PNG from Python Agent");
        Assert(sawFileVerified, "Did not receive SHA-256 FILE_VERIFIED from Python Agent");

        Assert(server.Endpoints.TryGetValue("PC-TEST-E2E", out var epState), "EndpointState missing");
        Assert(epState!.LastHeartbeatUtc.HasValue, "LastHeartbeatUtc was not recorded");
        Assert(epState.ProcessCount > 5, $"Expected real OS process count > 5, got {epState.ProcessCount}");
    }

    private static async Task TestSlice6PolicyAndCommandsE2EAsync()
    {
        const int testTcpPort = 19092;
        const int testUdpPort = 19093;

        await using var server = new LabGuardianServer(testTcpPort, testUdpPort);
        server.Start();

        string repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        string pythonScript = Path.Combine(repoRoot, "agent-python", "lab_agent.py");

        var psi = new ProcessStartInfo
        {
            FileName = "python",
            Arguments = $"\"{pythonScript}\" --agent-id PC-TEST-CMD --hostname HUIT-LAB-02 --tcp-port {testTcpPort} --udp-port {testUdpPort} --sandbox --duration 3.5",
            WorkingDirectory = repoRoot,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start python agent");

        bool sentCmds = false;
        int okResponses = 0;
        bool sawProtectedRefusal = false;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await foreach (var ev in server.Events.ReadAllAsync(cts.Token))
        {
            if (ev.EventType == "AGENT_ONLINE" && ev.AgentId == "PC-TEST-CMD" && !sentCmds)
            {
                sentCmds = true;
                await server.BroadcastPolicyAsync(["wireshark", "cheatengine", "notepad"]);
                await server.SendCommandAsync("PC-TEST-CMD", "KILL_PROC", "explorer.exe", "Should refuse protected OS process");
                await server.SendCommandAsync("PC-TEST-CMD", "KILL_PROC", "notepad.exe", "Sandbox kill test");
                await server.SendCommandAsync("PC-TEST-CMD", "LOCK_SCREEN", "", "Sandbox lock test");
                await server.SendCommandAsync("PC-TEST-CMD", "POPUP_MSG", "Proctor", "Sandbox popup test");
            }
            else if (ev.EventType == "CMD_RESPONSE" && ev.AgentId == "PC-TEST-CMD")
            {
                if (ev.Summary.Contains("FAIL") && ev.Summary.Contains("protected", StringComparison.OrdinalIgnoreCase))
                {
                    sawProtectedRefusal = true;
                }
                else if (ev.Summary.Contains(": OK "))
                {
                    okResponses++;
                }
            }

            if (sawProtectedRefusal && okResponses >= 4)
            {
                break;
            }
        }

        await proc.WaitForExitAsync(cts.Token);
        Assert(sawProtectedRefusal, "Expected protected process guard to refuse terminating explorer.exe");
        Assert(okResponses >= 4, $"Expected at least 4 OK command responses, got {okResponses}");
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }
    }
}
