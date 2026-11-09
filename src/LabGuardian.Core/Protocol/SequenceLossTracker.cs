using System.Collections.Concurrent;

namespace LabGuardian.Core.Protocol;

public sealed class SequenceLossTracker
{
    private sealed class AgentSeqState
    {
        public bool Initialized;
        public uint HighestSeq;
        public long ReceivedCount;
        public long LostCount;
        public readonly object SyncRoot = new();
    }

    private readonly ConcurrentDictionary<string, AgentSeqState> _states = new(StringComparer.OrdinalIgnoreCase);

    public (long Received, long Lost, double LossPercent) RecordSequence(string agentId, uint seqNum)
    {
        var state = _states.GetOrAdd(agentId, _ => new AgentSeqState());
        lock (state.SyncRoot)
        {
            if (!state.Initialized)
            {
                state.Initialized = true;
                state.HighestSeq = seqNum;
                state.ReceivedCount = 1;
                state.LostCount = 0;
                return (1, 0, 0.0);
            }

            if (seqNum > state.HighestSeq)
            {
                uint gap = seqNum - state.HighestSeq - 1;
                state.LostCount += gap;
                state.HighestSeq = seqNum;
                state.ReceivedCount++;
            }
            else if (seqNum < state.HighestSeq)
            {
                // Out-of-order arrival that was previously counted as lost
                state.ReceivedCount++;
                if (state.LostCount > 0)
                {
                    state.LostCount--;
                }
            }
            else
            {
                // Duplicate sequence number
                state.ReceivedCount++;
            }

            long totalExpected = state.ReceivedCount + state.LostCount;
            double lossPercent = totalExpected > 0
                ? Math.Round((double)state.LostCount * 100.0 / totalExpected, 2)
                : 0.0;

            return (state.ReceivedCount, state.LostCount, lossPercent);
        }
    }
}
