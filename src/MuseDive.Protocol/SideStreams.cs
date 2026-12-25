// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

namespace MuseDive.Protocol;

/// <summary>Tracks multiplexed Noise side streams (e.g., POST /fs/upload) outside /api/gadget/control.</summary>
internal sealed class SideStreams
{
    public sealed class PendingReply
    {
        public TaskCompletionSource<HttpReply?> Reply { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int Status { get; set; }
        public MemoryStream Body { get; } = new();
    }

    private readonly object _lock = new();
    private readonly Dictionary<ulong, PendingReply> _pending = new();

    public PendingReply ExpectReply(ulong streamId)
    {
        var p = new PendingReply();
        lock (_lock) _pending[streamId] = p;
        return p;
    }

    public void Forget(ulong streamId)
    {
        lock (_lock) _pending.Remove(streamId);
    }

    public void Deliver(MuseServiceFrame frame)
    {
        PendingReply? pending;
        lock (_lock)
        {
            if (!_pending.TryGetValue(frame.StreamId, out pending)) return;
        }

        switch (frame.Payload)
        {
            case MuseServiceFrame.FramePayload.Response resp:
                pending.Status = resp.Value.Status;
                if (resp.Value.Body.Length > 0) pending.Body.Write(resp.Value.Body);
                if (resp.Value.EndBody)
                {
                    Forget(frame.StreamId);
                    pending.Reply.TrySetResult(new HttpReply(pending.Status, pending.Body.ToArray()));
                }
                break;
            case MuseServiceFrame.FramePayload.Body body:
                if (body.Value.Data.Length > 0) pending.Body.Write(body.Value.Data);
                if (body.Value.EndBody)
                {
                    Forget(frame.StreamId);
                    pending.Reply.TrySetResult(new HttpReply(pending.Status, pending.Body.ToArray()));
                }
                break;
            case MuseServiceFrame.FramePayload.Reset:
                Forget(frame.StreamId);
                pending.Reply.TrySetResult(null);
                break;
        }
    }

    public void CloseAll()
    {
        List<PendingReply> all;
        lock (_lock)
        {
            all = _pending.Values.ToList();
            _pending.Clear();
        }
        foreach (var p in all) p.Reply.TrySetResult(null);
    }
}
