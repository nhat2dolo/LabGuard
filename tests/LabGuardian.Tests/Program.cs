using System.Diagnostics;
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
        await RunTestAsync("Slice 4 & 5: Polyglot .NET 9 Server <-> Python 3.14 Agent E2E Socket Test", TestSlice4And5PolyglotE2EAsync);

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

        // Concatenate two frames into one stream to simulate TCP sticky packets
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

        // Verify 4MB OOM DoS Guard
        byte[] maliciousHeader = [0x01, 0x00, 0x00, 0x00, (byte)PacketType.HelloAuth]; // 16 MB > 4 MB max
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
        var s5 = tracker.RecordSequence("PC-A104-01", 5); // Missed 3 and 4 -> 2 lost out of 5 (40%)

        Assert(s1.Lost == 0 && s2.Lost == 0, "Expected 0 loss on sequential packets");
        Assert(s5.Received == 3 && s5.Lost == 2 && Math.Abs(s5.LossPercent - 40.0) < 0.01, $"Expected 40% loss, got {s5.LossPercent}%");

        // Out-of-order arrival of packet #3 reduces lost count to 1 (20%)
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

    private static async Task TestSlice4And5PolyglotE2EAsync()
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
            Arguments = $"\"{pythonScript}\" --agent-id PC-TEST-E2E --hostname HUIT-LAB-01 --tcp-port {testTcpPort} --udp-port {testUdpPort} --simulate-violation --duration 3.5",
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
        bool sawScreen = false;
        bool sawFileVerified = false;
        bool actionsTriggered = false;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await foreach (var ev in server.Events.ReadAllAsync(cts.Token))
        {
            if (ev.EventType == "AGENT_ONLINE" && ev.AgentId == "PC-TEST-E2E")
            {
                sawOnline = true;
            }
            else if (ev.EventType == "SECURITY_ALERT" && ev.AgentId == "PC-TEST-E2E")
            {
                sawAlert = true;
            }
            else if (ev.EventType == "UDP_TELEMETRY" && ev.AgentId == "PC-TEST-E2E")
            {
                sawUdp = true;
            }
            else if (ev.EventType == "SCREEN_FRAME" && ev.AgentId == "PC-TEST-E2E")
            {
                sawScreen = true;
            }
            else if (ev.EventType == "FILE_VERIFIED" && ev.AgentId == "PC-TEST-E2E" && ev.FileResult?.Verified == true)
            {
                sawFileVerified = true;
            }

            if (sawOnline && !actionsTriggered)
            {
                actionsTriggered = true;
                await server.SendCommandAsync("PC-TEST-E2E", "CAPTURE_SCREEN", "", "E2E test screen capture");
                byte[] examBytes = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("Noi dung de thi Lap Trinh Mang 2026 Socket TCP/UDP. ", 1800)));
                await server.BroadcastFileAsync("DeThi_Socket_2026.txt", examBytes);
            }

            if (sawOnline && sawAlert && sawUdp && sawScreen && sawFileVerified)
            {
                break;
            }
        }

        await proc.WaitForExitAsync(cts.Token);

        Assert(sawOnline, "Did not receive AGENT_ONLINE from Python Agent");
        Assert(sawAlert, "Did not receive SECURITY_ALERT from Python Agent");
        Assert(sawUdp, "Did not receive UDP_TELEMETRY from Python Agent");
        Assert(sawScreen, "Did not receive SCREEN_FRAME PNG from Python Agent");
        Assert(sawFileVerified, "Did not receive SHA-256 FILE_VERIFIED from Python Agent");
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }
    }
}
