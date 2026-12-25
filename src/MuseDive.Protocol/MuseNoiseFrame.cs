// Portions translated from the Muse Gadget SDK (linux/src/musegadget/noise/),
// Copyright (c) Meta Platforms, Inc. and affiliates. Licensed under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Buffers.Binary;
using System.Diagnostics;

namespace MuseDive.Protocol;

public sealed class MuseNoiseFrame(ulong chunkId, uint chunkIndex, uint totalChunks, byte[] payload)
{
    public const int MaxChunkPayload = 65489;
    public const uint MaxTotalChunks = 256;
    public const int MaxAssemblyBytes = 16 * 1024 * 1024;
    public const int MaxPendingAssemblies = 16;
    public const long AssemblyExpiryMs = 60_000;

    public ulong ChunkId { get; } = chunkId;
    public uint ChunkIndex { get; } = chunkIndex;
    public uint TotalChunks { get; } = totalChunks;
    public byte[] Payload { get; } = payload;

    public byte[] Encode()
    {
        var w = new ProtoWriter();
        if (ChunkId != 0) w.Varint(1, ChunkId);
        if (ChunkIndex != 0) w.Varint(2, ChunkIndex);
        if (TotalChunks != 0) w.Varint(3, TotalChunks);
        if (Payload.Length > 0) w.Delimited(4, Payload);
        return w.ToBytes();
    }

    public static MuseNoiseFrame Decode(byte[] data)
    {
        ulong chunkId = 0;
        uint chunkIndex = 0;
        uint totalChunks = 1;
        var payload = Array.Empty<byte>();
        var r = new ProtoReader(data);
        while (r.HasMore)
        {
            var (f, w) = r.ReadKey();
            switch (f)
            {
                case 1: r.Expect(w, MuseProto.WireVarint, "NoiseFrame.chunk_id"); chunkId = r.ReadVarint(); break;
                case 2: r.Expect(w, MuseProto.WireVarint, "NoiseFrame.chunk_index"); chunkIndex = r.ReadUInt32("chunk_index"); break;
                case 3: r.Expect(w, MuseProto.WireVarint, "NoiseFrame.total_chunks"); totalChunks = r.ReadUInt32("total_chunks"); break;
                case 4: r.Expect(w, MuseProto.WireDelimited, "NoiseFrame.payload"); payload = r.ReadDelimited(); break;
                default: r.Skip(w); break;
            }
        }
        return new MuseNoiseFrame(chunkId, chunkIndex, totalChunks, payload);
    }

    public static List<byte[]> Split(byte[] data, ulong? chunkId = null)
    {
        var id = chunkId ?? BinaryPrimitives.ReadUInt64LittleEndian(MuseCrypto.RandomBytes(8));
        if (data.Length == 0)
            return [new MuseNoiseFrame(id, 0, 1, Array.Empty<byte>()).Encode()];
        var total = (uint)((data.Length + MaxChunkPayload - 1) / MaxChunkPayload);
        if (total > MaxTotalChunks) throw new MuseNoiseException.PayloadTooLarge(data.Length);
        var list = new List<byte[]>((int)total);
        for (uint i = 0; i < total; i++)
        {
            var start = (int)(i * MaxChunkPayload);
            var end = Math.Min(start + MaxChunkPayload, data.Length);
            list.Add(new MuseNoiseFrame(id, i, total, data[start..end]).Encode());
        }
        return list;
    }
}

public sealed class MuseNoiseFrameDecoder(Func<long>? nowMs = null)
{
    private sealed class Assembly(uint total, long createdAt)
    {
        public uint Total { get; } = total;
        public long CreatedAt { get; } = createdAt;
        public Dictionary<uint, byte[]> Chunks { get; } = new();
        public int TotalBytes { get; set; }
    }

    private readonly Func<long> _nowMs = nowMs ?? (() => Stopwatch.GetTimestamp() * 1000 / Stopwatch.Frequency);
    private readonly Dictionary<ulong, Assembly> _pending = new();
    private bool _poisoned;

    public byte[]? Decode(byte[] frameBytes)
    {
        if (_poisoned) throw new MuseNoiseException.Poisoned();
        try
        {
            return Assemble(MuseNoiseFrame.Decode(frameBytes));
        }
        catch
        {
            _poisoned = true;
            throw;
        }
    }

    private byte[]? Assemble(MuseNoiseFrame frame)
    {
        if (frame.TotalChunks < 1 || frame.TotalChunks > MuseNoiseFrame.MaxTotalChunks)
            throw new MuseNoiseException.Protocol($"invalid totalChunks {frame.TotalChunks}");
        if (frame.ChunkIndex >= frame.TotalChunks)
            throw new MuseNoiseException.Protocol("chunkIndex out of range");
        if (frame.Payload.Length > MuseNoiseFrame.MaxChunkPayload)
            throw new MuseNoiseException.PayloadTooLarge(frame.Payload.Length);

        var now = _nowMs();
        var expired = _pending.Where(kv => now - kv.Value.CreatedAt > MuseNoiseFrame.AssemblyExpiryMs).Select(kv => kv.Key).ToList();
        foreach (var k in expired) _pending.Remove(k);

        if (!_pending.TryGetValue(frame.ChunkId, out var assembly))
        {
            if (_pending.Count >= MuseNoiseFrame.MaxPendingAssemblies)
                throw new MuseNoiseException.Protocol("too many pending noise assemblies");
            assembly = new Assembly(frame.TotalChunks, now);
        }
        if (assembly.Total != frame.TotalChunks)
        {
            _pending.Remove(frame.ChunkId);
            throw new MuseNoiseException.Protocol("inconsistent totalChunks");
        }
        if (assembly.Chunks.ContainsKey(frame.ChunkIndex))
        {
            _pending.Remove(frame.ChunkId);
            throw new MuseNoiseException.Protocol("duplicate chunkIndex");
        }
        assembly.TotalBytes += frame.Payload.Length;
        if (assembly.TotalBytes > MuseNoiseFrame.MaxAssemblyBytes)
        {
            _pending.Remove(frame.ChunkId);
            throw new MuseNoiseException.PayloadTooLarge(assembly.TotalBytes);
        }
        assembly.Chunks[frame.ChunkIndex] = frame.Payload;
        if (assembly.Chunks.Count < assembly.Total)
        {
            _pending[frame.ChunkId] = assembly;
            return null;
        }
        _pending.Remove(frame.ChunkId);
        using var outStream = new MemoryStream(assembly.TotalBytes);
        for (uint i = 0; i < assembly.Total; i++) outStream.Write(assembly.Chunks[i]);
        return outStream.ToArray();
    }
}
