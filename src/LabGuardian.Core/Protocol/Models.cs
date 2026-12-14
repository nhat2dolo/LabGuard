namespace LabGuardian.Core.Protocol;

public enum PacketType : byte
{
    HelloAuth = 0x01,
    AuthAck = 0x02,
    Heartbeat = 0x03,
    SecurityAlert = 0x04,
    CommandRequest = 0x05,
    CommandResponse = 0x06,
    FileTransferStart = 0x07,
    FileTransferChunk = 0x08,
    FileTransferEnd = 0x09,
    ScreenFrame = 0x0A,
    PolicyUpdate = 0x0B
}

public sealed record HelloAuthPayload(
    string AgentId,
    string Hostname,
    string OsPlatform,
    long TimestampUnix,
    string HmacHex
);

public sealed record AuthAckPayload(
    bool Accepted,
    string Message,
    string[] BlacklistedProcesses,
    long ServerTimeUnix
);

public sealed record TelemetryDatagram(
    string AgentId,
    string Hostname,
    uint SeqNum,
    double CpuPercent,
    double RamPercent,
    double DiskPercent,
    int ProcessCount,
    long TimestampUnix
);

public sealed record SecurityAlertPayload(
    string AgentId,
    string Hostname,
    string AlertType,
    string TargetName,
    string Details,
    string Sha256Hex,
    long TimestampUnix
);

public sealed record CommandRequestPayload(
    string CommandId,
    string Action,
    string Target,
    string Message
);

public sealed record CommandResponsePayload(
    string CommandId,
    string AgentId,
    bool Success,
    string Output
);

public sealed record FileTransferManifest(
    string TransferId,
    string FileName,
    long FileSize,
    int TotalChunks,
    string Sha256Hex
);

public sealed record FileTransferChunkPayload(
    string TransferId,
    int ChunkIndex,
    string DataBase64
);

public sealed record FileTransferResultPayload(
    string TransferId,
    string AgentId,
    bool Verified,
    string ComputedSha256Hex,
    string Message
);

public sealed class EndpointState
{
    public required string AgentId { get; init; }
    public string Hostname { get; set; } = "";
    public string OsPlatform { get; set; } = "";
    public string RemoteEndPoint { get; set; } = "";
    public double CpuPercent { get; set; }
    public double RamPercent { get; set; }
    public double DiskPercent { get; set; }
    public int ProcessCount { get; set; }
    public uint LastSeqNum { get; set; }
    public long TotalUdpReceived { get; set; }
    public long TotalUdpLost { get; set; }
    public double PacketLossPercent { get; set; }
    public int AlertCount { get; set; }
    public DateTime LastSeenUtc { get; set; } = DateTime.UtcNow;
    public DateTime? LastHeartbeatUtc { get; set; }
    public bool IsOnline { get; set; } = true;
    public byte[]? LastScreenBytes { get; set; }
}
