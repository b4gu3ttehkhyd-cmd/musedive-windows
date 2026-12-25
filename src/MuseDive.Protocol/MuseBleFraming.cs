// Portions translated from the Muse Gadget SDK (linux/src/musegadget/ble_framing.py),
// Copyright (c) Meta Platforms, Inc. and affiliates. Licensed under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

namespace MuseDive.Protocol;

public static class MuseBleFraming
{
    public const byte ChunkMagic = 0xFE;
    public const int HeaderBytes = 3;
    public const int MaxPacketBytes = 160;
    public const int MaxChunks = 255;
    public const int MaxMessageBytes = 8192;

    public static List<byte[]> EncodeChunks(byte[] data, int mtu = 23)
    {
        var notifyMax = Math.Min(mtu > 3 ? mtu - 3 : 20, MaxPacketBytes);
        var usable = Math.Max(1, notifyMax - HeaderBytes);
        if (data.Length == 0) return [[ChunkMagic, 0, 1]];
        var total = (data.Length + usable - 1) / usable;
        if (total > MaxChunks) throw new MusePairingException("error_payload_too_large");
        var packets = new List<byte[]>(total);
        for (var i = 0; i < total; i++)
        {
            var start = i * usable;
            var len = Math.Min(usable, data.Length - start);
            var pkt = new byte[HeaderBytes + len];
            pkt[0] = ChunkMagic;
            pkt[1] = (byte)i;
            pkt[2] = (byte)total;
            Buffer.BlockCopy(data, start, pkt, HeaderBytes, len);
            packets.Add(pkt);
        }
        return packets;
    }
}

public sealed class MuseBleChunkAssembler(int maxBytes = MuseBleFraming.MaxMessageBytes)
{
    private MemoryStream _buf = new();
    private int _total;
    private int _next;

    public void Reset()
    {
        _buf = new MemoryStream();
        _total = 0;
        _next = 0;
    }

    public byte[]? Feed(byte[] packet)
    {
        if (packet.Length < MuseBleFraming.HeaderBytes || packet[0] != MuseBleFraming.ChunkMagic) return packet;
        var index = packet[1];
        var tot = packet[2];
        var fragLen = packet.Length - MuseBleFraming.HeaderBytes;
        if (tot == 0)
        {
            Reset();
            return null;
        }
        if (index == 0 || tot != _total)
        {
            Reset();
            _total = tot;
        }
        if (index != _next || index >= _total)
        {
            Reset();
            return null;
        }
        if (_buf.Length + fragLen > maxBytes)
        {
            Reset();
            return null;
        }
        if (fragLen > 0) _buf.Write(packet, MuseBleFraming.HeaderBytes, fragLen);
        _next = index + 1;
        if (_next < _total) return null;
        var message = _buf.ToArray();
        Reset();
        return message;
    }
}
