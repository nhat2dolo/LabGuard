using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using LabGuardian.Core.Protocol;
using LabGuardian.Core.Security;

namespace LabGuardian.Core.Engine;

public sealed record ServerEvent(
    string EventType,
    string AgentId,
    string Summary,
    DateTime TimestampUtc,
    SecurityAlertPayload? Alert = null,
    FileTransferResultPayload? FileResult = null
);

public sealed class LabGuardianServer : IAsyncDisposable
{
    private const int SioUdpConnReset = -1744830452;
    public const int DefaultChunkSize = 64 * 1024; // Kich thuoc moi manh tep khi cat la 64 KB

    private readonly int _tcpPort;
    private readonly int _udpPort;
    private readonly string _sharedSecret;
    private readonly SequenceLossTracker _lossTracker = new();
    private readonly ConcurrentDictionary<string, EndpointState> _endpoints = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, ClientConnection> _connections = new(StringComparer.OrdinalIgnoreCase);
    private readonly Channel<ServerEvent> _eventChannel = Channel.CreateUnbounded<ServerEvent>();

    private TcpListener? _tcpListener;
    private Socket? _udpSocket;
    private CancellationTokenSource? _cts;
    private Task? _tcpAcceptTask;
    private Task? _udpReceiveTask;
    private string[] _blacklistedProcesses = ["wireshark", "ncat", "cheatengine", "mimikatz"];

    private sealed class ClientConnection(TcpClient client, NetworkStream stream)
    {
        public TcpClient Client { get; } = client;
        public NetworkStream Stream { get; } = stream;
        public SemaphoreSlim WriteLock { get; } = new(1, 1);
    }

    public const string DefaultSharedSecret = "HUIT-LTM-2026-SECRET-KEY";

    public LabGuardianServer(int tcpPort = 9000, int udpPort = 9001, string? sharedSecret = null)
    {
        _tcpPort = tcpPort;
        _udpPort = udpPort;
        _sharedSecret = string.IsNullOrWhiteSpace(sharedSecret)
            ? (Environment.GetEnvironmentVariable("LABGUARDIAN_SECRET") ?? DefaultSharedSecret)
            : sharedSecret;
    }

    public static string SafeShortHash(string? hex, int prefixLength = 12)
    {
        if (string.IsNullOrWhiteSpace(hex))
        {
            return "N/A";
        }
        string trimmed = hex.Trim();
        return trimmed.Length <= prefixLength ? trimmed : trimmed[..prefixLength];
    }

    public ChannelReader<ServerEvent> Events => _eventChannel.Reader;
    public IReadOnlyDictionary<string, EndpointState> Endpoints => _endpoints;

    public string[] BlacklistedProcesses
    {
        get => _blacklistedProcesses;
        set => _blacklistedProcesses = value ?? [];
    }

    public void Start()
    {
        if (_cts != null)
        {
            return;
        }

        _cts = new CancellationTokenSource();

        _tcpListener = new TcpListener(IPAddress.Any, _tcpPort);
        _tcpListener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        _tcpListener.Start();

        _udpSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        _udpSocket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            try
            {
                _udpSocket.IOControl((IOControlCode)SioUdpConnReset, [0, 0, 0, 0], null);
            }
            catch
            {
                // Bo qua neu he dieu hanh khong ho tro co nay
            }
        }
        _udpSocket.Bind(new IPEndPoint(IPAddress.Any, _udpPort));

        _tcpAcceptTask = Task.Run(() => AcceptTcpLoopAsync(_cts.Token));
        _udpReceiveTask = Task.Run(() => ReceiveUdpLoopAsync(_cts.Token));

        PublishEvent("SERVER_START", "SERVER", $"Started TCP:{_tcpPort} & UDP:{_udpPort}");
    }

    private async Task AcceptTcpLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _tcpListener != null)
        {
            try
            {
                TcpClient client = await _tcpListener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                client.NoDelay = true;
                _ = Task.Run(() => HandleTcpClientAsync(client, ct), ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                PublishEvent("TCP_ACCEPT_ERR", "SERVER", ex.Message);
            }
        }
    }

    private async Task HandleTcpClientAsync(TcpClient client, CancellationToken ct)
    {
        string? authenticatedAgentId = null;
        string remoteEp = client.Client.RemoteEndPoint?.ToString() ?? "unknown";

        try
        {
            using (client)
            {
                NetworkStream stream = client.GetStream();

                // Khung dau tien gui len bat buoc la goi HelloAuth
                var firstFrame = await WireFrameCodec.ReadFrameAsync(stream, ct).ConfigureAwait(false);
                if (firstFrame is null || firstFrame.Value.Type != PacketType.HelloAuth)
                {
                    PublishEvent("AUTH_REJECT", remoteEp, "First frame was not HelloAuth.");
                    return;
                }

                var hello = WireFrameCodec.DeserializeJson<HelloAuthPayload>(firstFrame.Value.Payload);
                bool validHmac = HmacAuthenticator.VerifyHmac(
                    hello.AgentId,
                    hello.TimestampUnix,
                    hello.HmacHex,
                    _sharedSecret
                );

                if (!validHmac)
                {
                    var rejectFrame = WireFrameCodec.EncodeJsonFrame(
                        PacketType.AuthAck,
                        new AuthAckPayload(false, "Invalid HMAC-SHA256 token or clock skew.", [], DateTimeOffset.UtcNow.ToUnixTimeSeconds())
                    );
                    await stream.WriteAsync(rejectFrame, ct).ConfigureAwait(false);
                    PublishEvent("AUTH_FAIL", hello.AgentId, $"HMAC verification failed from {remoteEp}");
                    return;
                }

                authenticatedAgentId = hello.AgentId;
                var conn = new ClientConnection(client, stream);
                _connections[authenticatedAgentId] = conn;

                var state = _endpoints.GetOrAdd(authenticatedAgentId, id => new EndpointState { AgentId = id });
                state.Hostname = hello.Hostname;
                state.OsPlatform = hello.OsPlatform;
                state.RemoteEndPoint = remoteEp;
                state.IsOnline = true;
                state.LastSeenUtc = DateTime.UtcNow;

                var ackFrame = WireFrameCodec.EncodeJsonFrame(
                    PacketType.AuthAck,
                    new AuthAckPayload(true, "Authenticated via HMAC-SHA256", _blacklistedProcesses, DateTimeOffset.UtcNow.ToUnixTimeSeconds())
                );
                await SendFrameSafeAsync(conn, ackFrame, ct).ConfigureAwait(false);
                PublishEvent("AGENT_ONLINE", authenticatedAgentId, $"Connected ({hello.Hostname} / {hello.OsPlatform}) @ {remoteEp}");

                while (!ct.IsCancellationRequested)
                {
                    var frame = await WireFrameCodec.ReadFrameAsync(stream, ct).ConfigureAwait(false);
                    if (frame is null)
                    {
                        break;
                    }

                    state.LastSeenUtc = DateTime.UtcNow;
                    state.IsOnline = true;

                    switch (frame.Value.Type)
                    {
                        case PacketType.Heartbeat:
                            state.LastHeartbeatUtc = DateTime.UtcNow;
                            var pong = WireFrameCodec.EncodeFrame(PacketType.Heartbeat, "PONG"u8);
                            await SendFrameSafeAsync(conn, pong, ct).ConfigureAwait(false);
                            PublishEvent("HEARTBEAT_OK", authenticatedAgentId, "TCP Heartbeat PING -> PONG");
                            break;

                        case PacketType.SecurityAlert:
                            var alert = WireFrameCodec.DeserializeJson<SecurityAlertPayload>(frame.Value.Payload);
                            state.AlertCount++;
                            PublishEvent(
                                "SECURITY_ALERT",
                                authenticatedAgentId,
                                $"[{alert.AlertType}] {alert.TargetName} — {alert.Details}",
                                alert: alert
                            );
                            break;

                        case PacketType.CommandResponse:
                            var resp = WireFrameCodec.DeserializeJson<CommandResponsePayload>(frame.Value.Payload);
                            PublishEvent(
                                "CMD_RESPONSE",
                                authenticatedAgentId,
                                $"Cmd {resp.CommandId}: {(resp.Success ? "OK" : "FAIL")} — {resp.Output}"
                            );
                            break;

                        case PacketType.FileTransferEnd:
                            var fileRes = WireFrameCodec.DeserializeJson<FileTransferResultPayload>(frame.Value.Payload);
                            string shortHash = SafeShortHash(fileRes.ComputedSha256Hex);
                            PublishEvent(
                                "FILE_VERIFIED",
                                authenticatedAgentId,
                                $"File Transfer {fileRes.TransferId}: {(fileRes.Verified ? "SHA-256 MATCH" : "HASH MISMATCH")} ({shortHash}...)",
                                fileResult: fileRes
                            );
                            break;

                        case PacketType.ScreenFrame:
                            state.LastScreenBytes = frame.Value.Payload;
                            PublishEvent(
                                "SCREEN_FRAME",
                                authenticatedAgentId,
                                $"Received live screen frame ({frame.Value.Payload.Length:N0} bytes)"
                            );
                            break;
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Dong vong lap khi may chu dung hoat dong
        }
        catch (Exception ex)
        {
            PublishEvent("AGENT_DISCONNECT", authenticatedAgentId ?? remoteEp, $"Connection closed: {ex.Message}");
        }
        finally
        {
            if (authenticatedAgentId != null)
            {
                _connections.TryRemove(authenticatedAgentId, out _);
                if (_endpoints.TryGetValue(authenticatedAgentId, out var st))
                {
                    st.IsOnline = false;
                }
                PublishEvent("AGENT_OFFLINE", authenticatedAgentId, "Endpoint disconnected.");
            }
        }
    }

    private async Task ReceiveUdpLoopAsync(CancellationToken ct)
    {
        byte[] buffer = new byte[8192];
        EndPoint remoteEp = new IPEndPoint(IPAddress.Any, 0);

        while (!ct.IsCancellationRequested && _udpSocket != null)
        {
            try
            {
                var result = await _udpSocket.ReceiveFromAsync(buffer, SocketFlags.None, remoteEp, ct).ConfigureAwait(false);
                if (result.ReceivedBytes <= 0)
                {
                    continue;
                }

                ReadOnlySpan<byte> payloadSpan = buffer.AsSpan(0, result.ReceivedBytes);

                // Phan hoi goi tim may chu trong mang LAN
                if (payloadSpan.StartsWith("LABGUARDIAN_DISCOVER"u8))
                {
                    byte[] reply = Encoding.UTF8.GetBytes($"LABGUARDIAN_HERE|{_tcpPort}|{_udpPort}");
                    await _udpSocket.SendToAsync(reply, SocketFlags.None, result.RemoteEndPoint, ct).ConfigureAwait(false);
                    continue;
                }

                var datagram = JsonSerializer.Deserialize<TelemetryDatagram>(payloadSpan, WireFrameCodec.JsonOptions);
                if (datagram is null || string.IsNullOrWhiteSpace(datagram.AgentId))
                {
                    continue;
                }

                var (received, lost, lossPct) = _lossTracker.RecordSequence(datagram.AgentId, datagram.SeqNum);
                var state = _endpoints.GetOrAdd(datagram.AgentId, id => new EndpointState { AgentId = id });
                state.Hostname = datagram.Hostname;
                state.CpuPercent = datagram.CpuPercent;
                state.RamPercent = datagram.RamPercent;
                state.DiskPercent = datagram.DiskPercent;
                state.ProcessCount = datagram.ProcessCount;
                state.LastSeqNum = datagram.SeqNum;
                state.TotalUdpReceived = received;
                state.TotalUdpLost = lost;
                state.PacketLossPercent = lossPct;
                state.LastSeenUtc = DateTime.UtcNow;

                PublishEvent(
                    "UDP_TELEMETRY",
                    datagram.AgentId,
                    $"Seq #{datagram.SeqNum} | CPU:{datagram.CpuPercent:F1}% RAM:{datagram.RamPercent:F1}% | Loss:{lossPct:F2}%"
                );
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                PublishEvent("UDP_ERR", "SERVER", ex.Message);
            }
        }
    }

    public async Task<bool> SendCommandAsync(string agentId, string action, string target = "", string message = "", CancellationToken ct = default)
    {
        if (!_connections.TryGetValue(agentId, out var conn))
        {
            return false;
        }

        var cmd = new CommandRequestPayload(
            Guid.NewGuid().ToString("N")[..8],
            action,
            target,
            message
        );
        byte[] frame = WireFrameCodec.EncodeJsonFrame(PacketType.CommandRequest, cmd);
        await SendFrameSafeAsync(conn, frame, ct).ConfigureAwait(false);
        PublishEvent("CMD_SENT", agentId, $"Sent command {action} ({target})");
        return true;
    }

    public async Task<int> BroadcastPolicyAsync(string[] blacklistedProcesses, CancellationToken ct = default)
    {
        _blacklistedProcesses = blacklistedProcesses;
        string joined = string.Join(",", blacklistedProcesses);
        int count = 0;

        foreach (var kvp in _connections)
        {
            if (await SendCommandAsync(kvp.Key, "UPDATE_POLICY", joined, "Updated blacklist policy", ct).ConfigureAwait(false))
            {
                count++;
            }
        }
        return count;
    }

    public async Task<int> BroadcastFileAsync(string fileName, byte[] fileBytes, CancellationToken ct = default)
    {
        string transferId = Guid.NewGuid().ToString("N")[..8];
        string sha256Hex = HmacAuthenticator.ComputeSha256Hex(fileBytes);
        int totalChunks = Math.Max(1, (int)Math.Ceiling((double)fileBytes.Length / DefaultChunkSize));

        var manifest = new FileTransferManifest(transferId, fileName, fileBytes.Length, totalChunks, sha256Hex);
        byte[] startFrame = WireFrameCodec.EncodeJsonFrame(PacketType.FileTransferStart, manifest);

        int sentAgents = 0;
        foreach (var (agentId, conn) in _connections)
        {
            await SendFrameSafeAsync(conn, startFrame, ct).ConfigureAwait(false);

            for (int i = 0; i < totalChunks; i++)
            {
                int offset = i * DefaultChunkSize;
                int len = Math.Min(DefaultChunkSize, fileBytes.Length - offset);
                string b64 = len > 0
                    ? Convert.ToBase64String(fileBytes, offset, len)
                    : "";

                var chunkPayload = new FileTransferChunkPayload(transferId, i, b64);
                byte[] chunkFrame = WireFrameCodec.EncodeJsonFrame(PacketType.FileTransferChunk, chunkPayload);
                await SendFrameSafeAsync(conn, chunkFrame, ct).ConfigureAwait(false);
            }

            sentAgents++;
            PublishEvent("FILE_SENT", agentId, $"Sent '{fileName}' ({fileBytes.Length:N0} bytes, {totalChunks} chunks, SHA256={SafeShortHash(sha256Hex)}...)");
        }

        return sentAgents;
    }

    private static async Task SendFrameSafeAsync(ClientConnection conn, byte[] frame, CancellationToken ct)
    {
        await conn.WriteLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await conn.Stream.WriteAsync(frame, ct).ConfigureAwait(false);
            await conn.Stream.FlushAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            conn.WriteLock.Release();
        }
    }

    private void PublishEvent(
        string eventType,
        string agentId,
        string summary,
        SecurityAlertPayload? alert = null,
        FileTransferResultPayload? fileResult = null)
    {
        _eventChannel.Writer.TryWrite(new ServerEvent(
            eventType,
            agentId,
            summary,
            DateTime.UtcNow,
            alert,
            fileResult
        ));
    }

    public async ValueTask DisposeAsync()
    {
        if (_cts != null)
        {
            await _cts.CancelAsync().ConfigureAwait(false);
        }

        try { _tcpListener?.Stop(); } catch { }
        try { _udpSocket?.Close(); } catch { }

        foreach (var kvp in _connections)
        {
            try { kvp.Value.Client.Close(); } catch { }
        }

        if (_tcpAcceptTask != null)
        {
            try { await _tcpAcceptTask.ConfigureAwait(false); } catch { }
        }
        if (_udpReceiveTask != null)
        {
            try { await _udpReceiveTask.ConfigureAwait(false); } catch { }
        }

        _cts?.Dispose();
        _cts = null;
    }
}
