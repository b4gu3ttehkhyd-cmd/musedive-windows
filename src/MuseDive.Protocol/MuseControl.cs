// Portions translated from the Muse Gadget SDK (linux/src/musegadget/link_client.py),
// Copyright (c) Meta Platforms, Inc. and affiliates. Licensed under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Buffers.Binary;
using System.Text.Json.Nodes;

namespace MuseDive.Protocol;

/// <summary>Little-endian u32 length-prefixed JSON messages on /api/gadget/control.</summary>
public static class MuseControlFraming
{
    public const int MaxControlMessageBytes = 256 * 1024;
    public const int MaxInboundMessageBytes = 4 * 1024 * 1024;

    public static byte[] Encode(JsonObject message) => EncodeRaw(MuseJson.SortedUtf8(message));

    public static byte[] EncodeRaw(byte[] json)
    {
        var outBuf = new byte[4 + json.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(outBuf.AsSpan(0, 4), (uint)json.Length);
        Buffer.BlockCopy(json, 0, outBuf, 4, json.Length);
        return outBuf;
    }
}

public sealed class MuseControlDecoder
{
    private MemoryStream _buffer = new();

    public List<JsonObject> Feed(byte[] data)
    {
        if (data.Length > 0) _buffer.Write(data);
        var bytes = _buffer.ToArray();
        var start = 0;
        var outList = new List<JsonObject>();
        while (bytes.Length - start >= 4)
        {
            var length = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(start, 4));
            if (length > MuseControlFraming.MaxInboundMessageBytes)
                throw new MuseNoiseException.PayloadTooLarge((int)Math.Min(length, int.MaxValue));
            if ((uint)(bytes.Length - start) < 4u + length) break;
            var raw = bytes[(start + 4)..(start + 4 + (int)length)];
            start += 4 + (int)length;
            if (raw.Length == 0) continue;
            var parsed = MuseJson.ParseObject(raw);
            if (parsed is not null) outList.Add(parsed);
        }
        if (start > 0)
        {
            var remaining = bytes[start..];
            _buffer = new MemoryStream(remaining.Length);
            if (remaining.Length > 0) _buffer.Write(remaining);
        }
        return outList;
    }
}
