// Portions translated from the Muse Gadget SDK (linux/src/musegadget/noise/ and link_client.py),
// Copyright (c) Meta Platforms, Inc. and affiliates. Licensed under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

namespace MuseDive.Protocol;

public sealed class MuseNoiseTransport(MuseCipherState send, MuseCipherState recv)
{
    public sealed record Opened(ulong StreamId, IReadOnlyList<byte[]> Frames);

    private readonly MuseNoiseFrameDecoder _decoder = new();
    private ulong _nextStreamId = 1;
    private bool _dead;

    public Opened EncryptHttpRequest(
        string method,
        string path,
        byte[]? body = null,
        MuseServiceType service = MuseServiceType.Daemon,
        IReadOnlyList<MuseHeader>? headers = null) =>
        SendApplicationRequest(method, path, body ?? Array.Empty<byte>(), service, headers ?? Array.Empty<MuseHeader>(), endBody: true);

    public Opened StartStreamRequest(
        string method,
        string path,
        MuseServiceType service = MuseServiceType.Daemon,
        IReadOnlyList<MuseHeader>? headers = null) =>
        SendApplicationRequest(method, path, Array.Empty<byte>(), service, headers ?? Array.Empty<MuseHeader>(), endBody: false);

    public List<byte[]> EncryptBodyChunk(
        ulong streamId,
        byte[] data,
        MuseServiceType service = MuseServiceType.Daemon,
        bool endBody = false) =>
        Alive(() => EncryptRequest(service, new MuseServiceFrame(streamId, new MuseServiceFrame.FramePayload.Body(new MuseBodyChunk(data, endBody)))));

    public List<byte[]> EncryptReset(
        ulong streamId,
        MuseServiceType service = MuseServiceType.Daemon,
        MuseResetCode code = MuseResetCode.Cancelled,
        string reason = "") =>
        Alive(() => EncryptRequest(service, new MuseServiceFrame(streamId, new MuseServiceFrame.FramePayload.Reset(new MuseReset(code, reason)))));

    public MuseServiceFrame? DecryptFrame(byte[] ciphertext) => Alive(() =>
    {
        var plain = recv.Decrypt(Array.Empty<byte>(), ciphertext);
        var whole = _decoder.Decode(plain);
        if (whole is null) return null;
        var response = MuseServiceResponse.Decode(whole);
        if (response.Payload.Length == 0) throw new MuseNoiseException.Protocol("empty ServiceResponse");
        var frame = MuseServiceFrame.Decode(response.Payload);
        if (frame.Payload is MuseServiceFrame.FramePayload.Request)
            throw new MuseNoiseException.Protocol("unexpected request frame from server");
        return frame;
    });

    private Opened SendApplicationRequest(
        string method,
        string path,
        byte[] body,
        MuseServiceType service,
        IReadOnlyList<MuseHeader> headers,
        bool endBody) => Alive(() =>
    {
        var sid = _nextStreamId++;
        var request = new MuseApplicationRequest(method, path, headers, body, endBody);
        return new Opened(sid, EncryptRequest(service, new MuseServiceFrame(sid, new MuseServiceFrame.FramePayload.Request(request))));
    });

    private List<byte[]> EncryptRequest(MuseServiceType service, MuseServiceFrame frame)
    {
        var bytes = new MuseServiceRequest(service, frame.Encode()).Encode();
        return MuseNoiseFrame.Split(bytes).Select(chunk => send.Encrypt(Array.Empty<byte>(), chunk)).ToList();
    }

    private T Alive<T>(Func<T> fn)
    {
        if (_dead) throw new MuseNoiseException.Poisoned();
        try
        {
            return fn();
        }
        catch
        {
            _dead = true;
            throw;
        }
    }
}
