// Portions translated from the Muse Gadget SDK (linux/src/musegadget/noise/),
// Copyright (c) Meta Platforms, Inc. and affiliates. Licensed under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Text;

namespace MuseDive.Protocol;

public static class MuseProto
{
    public const int WireVarint = 0;
    public const int WireFixed64 = 1;
    public const int WireDelimited = 2;
    public const int WireFixed32 = 5;

    public static byte[] EncodeVarint(ulong value)
    {
        var outBuf = new List<byte>(10);
        var v = value;
        while (true)
        {
            var b = (byte)(v & 0x7F);
            v >>= 7;
            if (v != 0)
            {
                outBuf.Add((byte)(b | 0x80));
            }
            else
            {
                outBuf.Add(b);
                return outBuf.ToArray();
            }
        }
    }
}

public sealed class ProtoWriter
{
    private readonly MemoryStream _out = new();

    private void Key(int field, int wireType)
    {
        var keyBytes = MuseProto.EncodeVarint((ulong)((field << 3) | wireType));
        _out.Write(keyBytes);
    }

    public ProtoWriter Varint(int field, ulong value)
    {
        Key(field, MuseProto.WireVarint);
        _out.Write(MuseProto.EncodeVarint(value));
        return this;
    }

    public ProtoWriter Int32(int field, int value) => Varint(field, unchecked((ulong)(long)value));

    public ProtoWriter Bool(int field, bool value) => Varint(field, value ? 1UL : 0UL);

    public ProtoWriter Delimited(int field, byte[] payload)
    {
        Key(field, MuseProto.WireDelimited);
        _out.Write(MuseProto.EncodeVarint((ulong)payload.Length));
        _out.Write(payload);
        return this;
    }

    public ProtoWriter String(int field, string value) => Delimited(field, Encoding.UTF8.GetBytes(value));

    public byte[] ToBytes() => _out.ToArray();
}

public sealed class ProtoReader(byte[] data)
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public int Offset { get; private set; }
    public bool HasMore => Offset < data.Length;

    public ulong ReadVarint()
    {
        ulong value = 0;
        var shift = 0;
        for (var i = 0; i < 10; i++)
        {
            if (Offset >= data.Length) throw new MuseNoiseException.Proto("truncated varint");
            var b = data[Offset++];
            if (i == 9 && (b & 0xFE) != 0) throw new MuseNoiseException.Proto("malformed varint");
            value |= (ulong)(b & 0x7F) << shift;
            if ((b & 0x80) == 0) return value;
            shift += 7;
        }
        throw new MuseNoiseException.Proto("malformed varint");
    }

    public (int Field, int Wire) ReadKey()
    {
        var key = ReadVarint();
        var field = key >> 3;
        var wire = (int)(key & 0x07);
        if (field == 0 || field > (1UL << 29) - 1 || (field >= 19000 && field <= 19999))
            throw new MuseNoiseException.Proto($"invalid field number {field}");
        if (wire is not (MuseProto.WireVarint or MuseProto.WireFixed64 or MuseProto.WireDelimited or MuseProto.WireFixed32))
            throw new MuseNoiseException.Proto($"invalid wire type {wire}");
        return ((int)field, wire);
    }

    public byte[] ReadDelimited()
    {
        var length = ReadVarint();
        var remaining = (ulong)(data.Length - Offset);
        if (length > remaining) throw new MuseNoiseException.Proto("truncated delimited field");
        var len = (int)length;
        var slice = data[Offset..(Offset + len)];
        Offset += len;
        return slice;
    }

    public string ReadString()
    {
        try
        {
            return StrictUtf8.GetString(ReadDelimited());
        }
        catch (DecoderFallbackException)
        {
            throw new MuseNoiseException.Proto("invalid utf-8 string");
        }
    }

    public bool ReadBool() => ReadVarint() != 0;

    public int ReadInt32(string what)
    {
        var raw = unchecked((long)ReadVarint());
        if (raw < int.MinValue || raw > int.MaxValue) throw new MuseNoiseException.Proto($"{what} range");
        return (int)raw;
    }

    public uint ReadUInt32(string what)
    {
        var raw = ReadVarint();
        if (raw > uint.MaxValue) throw new MuseNoiseException.Proto($"{what} range");
        return (uint)raw;
    }

    public void Skip(int wireType)
    {
        switch (wireType)
        {
            case MuseProto.WireVarint: ReadVarint(); break;
            case MuseProto.WireFixed64: SkipBytes(8, "fixed64"); break;
            case MuseProto.WireDelimited: ReadDelimited(); break;
            case MuseProto.WireFixed32: SkipBytes(4, "fixed32"); break;
            default: throw new MuseNoiseException.Proto("invalid wire type");
        }
    }

    public void Expect(int wire, int wanted, string name)
    {
        if (wire != wanted) throw new MuseNoiseException.Proto(name);
    }

    private void SkipBytes(int count, string what)
    {
        if (Offset + count > data.Length) throw new MuseNoiseException.Proto($"truncated {what}");
        Offset += count;
    }
}
