// Portions translated from the Muse Gadget SDK (linux/src/musegadget/noise/),
// Copyright (c) Meta Platforms, Inc. and affiliates. Licensed under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

namespace MuseDive.Protocol;

public enum MuseServiceType : ulong
{
    Daemon = 0,
    Sentinel = 1,
    Vault = 2,
    Authd = 3,
    Gadget = 6,
}

public enum MuseResetCode
{
    Unspecified = 0,
    Cancelled = 1,
    Timeout = 2,
    ProtocolError = 3,
    RefusedStream = 4,
    InternalError = 5,
    ServiceUnavailable = 6,
}

public sealed record MuseHeader(string Key, string Value)
{
    public byte[] Encode()
    {
        var w = new ProtoWriter();
        if (Key.Length > 0) w.String(1, Key);
        if (Value.Length > 0) w.String(2, Value);
        return w.ToBytes();
    }

    public static MuseHeader Decode(byte[] data)
    {
        var key = "";
        var value = "";
        var r = new ProtoReader(data);
        while (r.HasMore)
        {
            var (f, w) = r.ReadKey();
            switch (f)
            {
                case 1: r.Expect(w, MuseProto.WireDelimited, "Header.key"); key = r.ReadString(); break;
                case 2: r.Expect(w, MuseProto.WireDelimited, "Header.value"); value = r.ReadString(); break;
                default: r.Skip(w); break;
            }
        }
        return new MuseHeader(key, value);
    }
}

public sealed class MuseApplicationRequest(
    string verb,
    string path,
    IReadOnlyList<MuseHeader>? headers = null,
    byte[]? body = null,
    bool endBody = false)
{
    public string Verb { get; } = verb;
    public string Path { get; } = path;
    public IReadOnlyList<MuseHeader> Headers { get; } = headers ?? Array.Empty<MuseHeader>();
    public byte[] Body { get; } = body ?? Array.Empty<byte>();
    public bool EndBody { get; } = endBody;

    public byte[] Encode()
    {
        var w = new ProtoWriter();
        if (Verb.Length > 0) w.String(1, Verb);
        if (Path.Length > 0) w.String(2, Path);
        foreach (var h in Headers) w.Delimited(3, h.Encode());
        if (Body.Length > 0) w.Delimited(4, Body);
        if (EndBody) w.Bool(5, true);
        return w.ToBytes();
    }

    public static MuseApplicationRequest Decode(byte[] data)
    {
        var verb = "";
        var path = "";
        var headers = new List<MuseHeader>();
        var body = Array.Empty<byte>();
        var endBody = false;
        var r = new ProtoReader(data);
        while (r.HasMore)
        {
            var (f, w) = r.ReadKey();
            switch (f)
            {
                case 1: r.Expect(w, MuseProto.WireDelimited, "Req.verb"); verb = r.ReadString(); break;
                case 2: r.Expect(w, MuseProto.WireDelimited, "Req.path"); path = r.ReadString(); break;
                case 3: r.Expect(w, MuseProto.WireDelimited, "Req.headers"); headers.Add(MuseHeader.Decode(r.ReadDelimited())); break;
                case 4: r.Expect(w, MuseProto.WireDelimited, "Req.body"); body = r.ReadDelimited(); break;
                case 5: r.Expect(w, MuseProto.WireVarint, "Req.end_body"); endBody = r.ReadBool(); break;
                default: r.Skip(w); break;
            }
        }
        return new MuseApplicationRequest(verb, path, headers, body, endBody);
    }
}

public sealed class MuseApplicationResponse(
    int status,
    IReadOnlyList<MuseHeader>? headers = null,
    byte[]? body = null,
    bool endBody = false)
{
    public int Status { get; } = status;
    public IReadOnlyList<MuseHeader> Headers { get; } = headers ?? Array.Empty<MuseHeader>();
    public byte[] Body { get; } = body ?? Array.Empty<byte>();
    public bool EndBody { get; } = endBody;

    public byte[] Encode()
    {
        var w = new ProtoWriter();
        if (Status != 0) w.Int32(1, Status);
        foreach (var h in Headers) w.Delimited(2, h.Encode());
        if (Body.Length > 0) w.Delimited(3, Body);
        if (EndBody) w.Bool(4, true);
        return w.ToBytes();
    }

    public static MuseApplicationResponse Decode(byte[] data)
    {
        var status = 0;
        var headers = new List<MuseHeader>();
        var body = Array.Empty<byte>();
        var endBody = false;
        var r = new ProtoReader(data);
        while (r.HasMore)
        {
            var (f, w) = r.ReadKey();
            switch (f)
            {
                case 1: r.Expect(w, MuseProto.WireVarint, "Resp.status"); status = r.ReadInt32("Resp.status"); break;
                case 2: r.Expect(w, MuseProto.WireDelimited, "Resp.headers"); headers.Add(MuseHeader.Decode(r.ReadDelimited())); break;
                case 3: r.Expect(w, MuseProto.WireDelimited, "Resp.body"); body = r.ReadDelimited(); break;
                case 4: r.Expect(w, MuseProto.WireVarint, "Resp.end_body"); endBody = r.ReadBool(); break;
                default: r.Skip(w); break;
            }
        }
        return new MuseApplicationResponse(status, headers, body, endBody);
    }
}

public sealed class MuseBodyChunk(byte[] data, bool endBody)
{
    public byte[] Data { get; } = data;
    public bool EndBody { get; } = endBody;

    public byte[] Encode()
    {
        var w = new ProtoWriter();
        if (Data.Length > 0) w.Delimited(1, Data);
        if (EndBody) w.Bool(2, true);
        return w.ToBytes();
    }

    public static MuseBodyChunk Decode(byte[] data)
    {
        var chunk = Array.Empty<byte>();
        var endBody = false;
        var r = new ProtoReader(data);
        while (r.HasMore)
        {
            var (f, w) = r.ReadKey();
            switch (f)
            {
                case 1: r.Expect(w, MuseProto.WireDelimited, "BodyChunk.data"); chunk = r.ReadDelimited(); break;
                case 2: r.Expect(w, MuseProto.WireVarint, "BodyChunk.end_body"); endBody = r.ReadBool(); break;
                default: r.Skip(w); break;
            }
        }
        return new MuseBodyChunk(chunk, endBody);
    }
}

public sealed record MuseReset(MuseResetCode Code, string Reason)
{
    public byte[] Encode()
    {
        var w = new ProtoWriter();
        if (Code != MuseResetCode.Unspecified) w.Int32(1, (int)Code);
        if (Reason.Length > 0) w.String(2, Reason);
        return w.ToBytes();
    }

    public static MuseReset Decode(byte[] data)
    {
        var code = MuseResetCode.Unspecified;
        var reason = "";
        var r = new ProtoReader(data);
        while (r.HasMore)
        {
            var (f, w) = r.ReadKey();
            switch (f)
            {
                case 1:
                    r.Expect(w, MuseProto.WireVarint, "Reset.code");
                    var raw = r.ReadInt32("Reset.code");
                    if (!Enum.IsDefined(typeof(MuseResetCode), raw))
                        throw new MuseNoiseException.Proto("Reset.code unknown");
                    code = (MuseResetCode)raw;
                    break;
                case 2: r.Expect(w, MuseProto.WireDelimited, "Reset.reason"); reason = r.ReadString(); break;
                default: r.Skip(w); break;
            }
        }
        return new MuseReset(code, reason);
    }
}

public sealed class MuseServiceFrame(ulong streamId, MuseServiceFrame.FramePayload? payload)
{
    public abstract record FramePayload
    {
        public sealed record Request(MuseApplicationRequest Value) : FramePayload;
        public sealed record Response(MuseApplicationResponse Value) : FramePayload;
        public sealed record Body(MuseBodyChunk Value) : FramePayload;
        public sealed record Reset(MuseReset Value) : FramePayload;
    }

    public ulong StreamId { get; } = streamId;
    public FramePayload? Payload { get; } = payload;

    public byte[] Encode()
    {
        var w = new ProtoWriter();
        if (StreamId != 0) w.Varint(1, StreamId);
        switch (Payload)
        {
            case FramePayload.Request req: w.Delimited(2, req.Value.Encode()); break;
            case FramePayload.Response resp: w.Delimited(3, resp.Value.Encode()); break;
            case FramePayload.Body body: w.Delimited(4, body.Value.Encode()); break;
            case FramePayload.Reset reset: w.Delimited(5, reset.Value.Encode()); break;
        }
        return w.ToBytes();
    }

    public static MuseServiceFrame Decode(byte[] data)
    {
        ulong streamId = 0;
        FramePayload? payload = null;
        var r = new ProtoReader(data);
        while (r.HasMore)
        {
            var (f, w) = r.ReadKey();
            switch (f)
            {
                case 1: r.Expect(w, MuseProto.WireVarint, "Frame.stream_id"); streamId = r.ReadVarint(); break;
                case 2: r.Expect(w, MuseProto.WireDelimited, "Frame.request"); payload = new FramePayload.Request(MuseApplicationRequest.Decode(r.ReadDelimited())); break;
                case 3: r.Expect(w, MuseProto.WireDelimited, "Frame.response"); payload = new FramePayload.Response(MuseApplicationResponse.Decode(r.ReadDelimited())); break;
                case 4: r.Expect(w, MuseProto.WireDelimited, "Frame.body_chunk"); payload = new FramePayload.Body(MuseBodyChunk.Decode(r.ReadDelimited())); break;
                case 5: r.Expect(w, MuseProto.WireDelimited, "Frame.reset"); payload = new FramePayload.Reset(MuseReset.Decode(r.ReadDelimited())); break;
                default: r.Skip(w); break;
            }
        }
        return new MuseServiceFrame(streamId, payload);
    }
}

public sealed class MuseServiceRequest(MuseServiceType service, byte[] payload)
{
    public MuseServiceType Service { get; } = service;
    public byte[] Payload { get; } = payload;

    public byte[] Encode()
    {
        var w = new ProtoWriter();
        if (Service != MuseServiceType.Daemon) w.Varint(1, (ulong)Service);
        if (Payload.Length > 0) w.Delimited(2, Payload);
        return w.ToBytes();
    }

    public static MuseServiceRequest Decode(byte[] data)
    {
        var service = MuseServiceType.Daemon;
        var payload = Array.Empty<byte>();
        var r = new ProtoReader(data);
        while (r.HasMore)
        {
            var (f, w) = r.ReadKey();
            switch (f)
            {
                case 1:
                    r.Expect(w, MuseProto.WireVarint, "SvcReq.service");
                    var raw = r.ReadVarint();
                    if (!Enum.IsDefined(typeof(MuseServiceType), raw))
                        throw new MuseNoiseException.Proto($"unknown service {raw}");
                    service = (MuseServiceType)raw;
                    break;
                case 2: r.Expect(w, MuseProto.WireDelimited, "SvcReq.payload"); payload = r.ReadDelimited(); break;
                default: r.Skip(w); break;
            }
        }
        return new MuseServiceRequest(service, payload);
    }
}

public sealed class MuseServiceResponse(byte[] payload)
{
    public byte[] Payload { get; } = payload;

    public byte[] Encode() => Payload.Length == 0 ? Array.Empty<byte>() : new ProtoWriter().Delimited(1, Payload).ToBytes();

    public static MuseServiceResponse Decode(byte[] data)
    {
        var payload = Array.Empty<byte>();
        var r = new ProtoReader(data);
        while (r.HasMore)
        {
            var (f, w) = r.ReadKey();
            switch (f)
            {
                case 1: r.Expect(w, MuseProto.WireDelimited, "SvcResp.payload"); payload = r.ReadDelimited(); break;
                default: r.Skip(w); break;
            }
        }
        return new MuseServiceResponse(payload);
    }
}
