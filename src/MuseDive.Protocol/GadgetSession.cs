// Portions translated from the Muse Gadget SDK (linux/src/musegadget/link_client.py),
// Copyright (c) Meta Platforms, Inc. and affiliates. Licensed under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json.Nodes;

namespace MuseDive.Protocol;

/// <summary>
/// One Noise XX + /api/gadget/control session with the Muse VM: handshake, link.register,
/// link.invoke -> link.result dispatch, and /fs/upload file transfers.
/// </summary>
public sealed class GadgetSession(
    ILinkSocket socket,
    JsonObject registerParams,
    Func<string, JsonObject, CancellationToken, Task<JsonObject>> onInvoke,
    string guideMarkdown,
    Action? onRegistered = null,
    IX25519KeySource? keys = null,
    Func<string>? newId = null,
    int handshakeTimeoutMs = GadgetSession.DefaultHandshakeTimeoutMs)
{
    public const int DefaultHandshakeTimeoutMs = 20_000;
    private const int RefusalWaitMs = 2_000;

    public abstract record Outcome
    {
        public sealed record Closed(string Reason) : Outcome;
        public sealed record AuthRejected : Outcome;
        public sealed record Forbidden : Outcome;
        public sealed record Unpaired : Outcome;
    }

    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly MuseControlDecoder _controlDecoder = new();
    private readonly SideStreams _sideStreams = new();
    private readonly IX25519KeySource _keys = keys ?? RandomX25519KeySource.Instance;
    private readonly Func<string> _newId = newId ?? (() => Guid.NewGuid().ToString());
    private volatile MuseNoiseTransport? _transport;
    private ulong _controlStreamId;
    private string _registerId = "";

    public bool IsRegistered { get; private set; }

    public async Task<Outcome> RunAsync(CancellationToken ct = default)
    {
        using var invokeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        try
        {
            var hs = await HandshakeAsync(ct).ConfigureAwait(false);
            if (hs is not null) return hs;
            var reg = await RegisterAsync(ct).ConfigureAwait(false);
            if (reg is not null) return reg;
            return await ReadLoopAsync(invokeCts.Token).ConfigureAwait(false);
        }
        finally
        {
            await invokeCts.CancelAsync().ConfigureAwait(false);
            Close();
        }
    }

    public void Close()
    {
        IsRegistered = false;
        socket.Close();
        _sideStreams.CloseAll();
    }

    public async Task<HttpReply?> RequestAsync(
        string method,
        string path,
        byte[]? body = null,
        MuseServiceType service = MuseServiceType.Daemon,
        IReadOnlyList<MuseHeader>? headers = null,
        int timeoutMs = 15_000,
        CancellationToken ct = default)
    {
        var t = _transport;
        if (t is null) return null;
        ulong streamId = 0;
        try
        {
            SideStreams.PendingReply pending;
            await _sendLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var opened = t.EncryptHttpRequest(method, path, body, service, headers);
                streamId = opened.StreamId;
                pending = _sideStreams.ExpectReply(streamId);
                foreach (var frame in opened.Frames)
                    await socket.SendAsync(frame, ct).ConfigureAwait(false);
            }
            finally
            {
                _sendLock.Release();
            }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeoutMs);
            return await pending.Reply.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return null;
        }
        finally
        {
            if (streamId != 0) _sideStreams.Forget(streamId);
        }
    }

    public async Task<bool> UploadFileAsync(string path, byte[] data, string filename, string mimeType, CancellationToken ct = default)
    {
        var form = UploadForm.Build(path, data, filename, mimeType);
        var reply = await RequestAsync(
            "POST",
            "/fs/upload",
            form.Body,
            MuseServiceType.Daemon,
            [new MuseHeader("content-type", form.ContentType)],
            timeoutMs: 20_000,
            ct: ct).ConfigureAwait(false);
        return reply is not null && reply.Status is >= 200 and <= 299;
    }

    private async Task<Outcome?> HandshakeAsync(CancellationToken ct)
    {
        var initiator = new MuseNoiseXXInitiator(_keys);
        using var hsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        hsCts.CancelAfter(handshakeTimeoutMs);
        try
        {
            initiator.Initialize();
            await socket.SendAsync(initiator.WriteMessage1(), hsCts.Token).ConfigureAwait(false);
            var msg2 = await socket.ReceiveAsync(hsCts.Token).ConfigureAwait(false);
            initiator.ReadMessage2(msg2);
            await socket.SendAsync(initiator.WriteMessage3(), hsCts.Token).ConfigureAwait(false);
            var (send, recv) = initiator.Split();
            _transport = new MuseNoiseTransport(send, recv);
            return null;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return new Outcome.Closed("handshake: no answer from Muse");
        }
        catch (Exception e)
        {
            var status = e is LinkClosedException lce ? (lce.HttpStatus ?? await RefusalStatusAsync(ct).ConfigureAwait(false)) : null;
            return status switch
            {
                401 => new Outcome.AuthRejected(),
                403 => new Outcome.Forbidden(),
                _ => new Outcome.Closed($"handshake: {(status is not null ? $"HTTP {status} " : "")}{e.Message}"),
            };
        }
    }

    private async Task<int?> RefusalStatusAsync(CancellationToken ct)
    {
        using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        waitCts.CancelAfter(RefusalWaitMs);
        try
        {
            await socket.ReceiveAsync(waitCts.Token).ConfigureAwait(false);
            return null;
        }
        catch (LinkClosedException e)
        {
            return e.HttpStatus;
        }
        catch
        {
            return null;
        }
    }

    private async Task<Outcome?> RegisterAsync(CancellationToken ct)
    {
        var t = _transport;
        if (t is null) return new Outcome.Closed("no transport");
        try
        {
            await _sendLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var opened = t.StartStreamRequest("POST", "/api/gadget/control", MuseServiceType.Gadget);
                _controlStreamId = opened.StreamId;
                foreach (var frame in opened.Frames)
                    await socket.SendAsync(frame, ct).ConfigureAwait(false);
            }
            finally
            {
                _sendLock.Release();
            }

            _registerId = _newId();
            var regMsg = new JsonObject
            {
                ["type"] = "req",
                ["id"] = _registerId,
                ["method"] = "link.register",
                ["params"] = registerParams.DeepClone(),
            };
            await SendControlAsync(regMsg, ct).ConfigureAwait(false);
            return null;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception e)
        {
            return new Outcome.Closed($"register: {e.Message}");
        }
    }

    private async Task<Outcome> ReadLoopAsync(CancellationToken ct)
    {
        var t = _transport;
        if (t is null) return new Outcome.Closed("no transport");
        while (!ct.IsCancellationRequested)
        {
            byte[] raw;
            try
            {
                raw = await socket.ReceiveAsync(ct).ConfigureAwait(false);
            }
            catch (LinkClosedException e)
            {
                return new Outcome.Closed(e.Message);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception e)
            {
                return new Outcome.Closed(e.Message);
            }

            MuseServiceFrame? frame;
            try
            {
                frame = t.DecryptFrame(raw);
            }
            catch (MuseNoiseException e)
            {
                return new Outcome.Closed($"decrypt: {e.Message}");
            }
            if (frame is null) continue;
            if (frame.StreamId != _controlStreamId)
            {
                _sideStreams.Deliver(frame);
                continue;
            }

            switch (frame.Payload)
            {
                case MuseServiceFrame.FramePayload.Reset r:
                    return new Outcome.Closed($"stream reset: {r.Value.Reason}");
                case MuseServiceFrame.FramePayload.Response resp:
                    if (resp.Value.Status is < 200 or > 299)
                        return resp.Value.Status == 403 ? new Outcome.Forbidden() : new Outcome.Closed($"control HTTP {resp.Value.Status}");
                    var outcome1 = ProcessControl(resp.Value.Body, ct);
                    if (outcome1 is not null) return outcome1;
                    if (resp.Value.EndBody) return new Outcome.Closed("control ended");
                    break;
                case MuseServiceFrame.FramePayload.Body body:
                    var outcome2 = ProcessControl(body.Value.Data, ct);
                    if (outcome2 is not null) return outcome2;
                    if (body.Value.EndBody) return new Outcome.Closed("control ended");
                    break;
            }
        }
        return new Outcome.Closed("cancelled");
    }

    private Outcome? ProcessControl(byte[] data, CancellationToken ct)
    {
        List<JsonObject> messages;
        try
        {
            messages = _controlDecoder.Feed(data);
        }
        catch (MuseNoiseException e)
        {
            return new Outcome.Closed($"control: {e.Message}");
        }

        foreach (var msg in messages)
        {
            if (msg.GetStringStrict("id") == _registerId && !msg.ContainsKey("method"))
            {
                var err = msg["error"];
                if (err is not null || msg.GetBoolStrict("ok") == false) return new Outcome.Forbidden();
                IsRegistered = true;
                onRegistered?.Invoke();
                continue;
            }
            var ev = msg.GetStringStrict("event");
            if (ev is "link.unpaired" or "node.unpaired") return new Outcome.Unpaired();
            if (msg.GetStringStrict("method") == "link.invoke") HandleInvoke(msg, ct);
        }
        return null;
    }

    private void HandleInvoke(JsonObject message, CancellationToken ct)
    {
        var invokeId = message.GetStringStrict("id");
        if (string.IsNullOrEmpty(invokeId)) return;
        var command = message.GetStringStrict("command");
        if (command is null)
        {
            _ = SendResultAsync(invokeId, LinkResult.Error("command must be a string"), ct);
            return;
        }
        if (command == "device.guide")
        {
            _ = SendResultAsync(invokeId, LinkResult.Ok(new JsonObject
            {
                ["format"] = "markdown",
                ["guide"] = guideMarkdown,
            }), ct);
            return;
        }
        var cmdParams = message.GetObjectStrict("params") ?? new JsonObject();
        _ = Task.Run(async () =>
        {
            JsonObject result;
            try
            {
                result = await onInvoke(command, cmdParams, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                result = LinkResult.Error("cancelled");
            }
            catch (Exception e)
            {
                result = LinkResult.Error(e.Message);
            }
            await SendResultAsync(invokeId, result, ct).ConfigureAwait(false);
        }, ct);
    }

    private async Task SendResultAsync(string invokeId, JsonObject result, CancellationToken ct)
    {
        var msg = LinkResult.Fitted(invokeId, result);
        try
        {
            await SendControlAsync(msg, ct).ConfigureAwait(false);
        }
        catch
        {
            // Socket gone; ReadLoop ends the session.
        }
    }

    private async Task SendControlAsync(JsonObject message, CancellationToken ct)
    {
        var t = _transport ?? throw new MuseNoiseException.Protocol("not connected");
        var framed = MuseControlFraming.Encode(message);
        if (framed.Length > MuseControlFraming.MaxControlMessageBytes)
            throw new MuseNoiseException.PayloadTooLarge(framed.Length);
        await _sendLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            foreach (var frame in t.EncryptBodyChunk(_controlStreamId, framed, MuseServiceType.Gadget))
                await socket.SendAsync(frame, ct).ConfigureAwait(false);
        }
        finally
        {
            _sendLock.Release();
        }
    }
}
