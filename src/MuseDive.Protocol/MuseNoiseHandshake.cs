// Portions translated from the Muse Gadget SDK (linux/src/musegadget/noise/),
// Copyright (c) Meta Platforms, Inc. and affiliates. Licensed under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

namespace MuseDive.Protocol;

/// <summary>Gadget's initiator side of Noise_XX_25519_AESGCM_SHA256: -> e; &lt;- e, ee, s, es; -> s, se.</summary>
public sealed class MuseNoiseXXInitiator(IX25519KeySource? keys = null)
{
    private enum Phase { Created, Initialized, Msg1Sent, Msg2Read, Msg3Sent, Split, Dead }

    private readonly IX25519KeySource _keys = keys ?? RandomX25519KeySource.Instance;
    private readonly MuseSymmetricState _ss = new();
    private X25519KeyPair? _e;
    private byte[]? _re;
    private Phase _phase = Phase.Created;

    public byte[] HandshakeHash => (byte[])_ss.H.Clone();

    public void Initialize(byte[]? prologue = null)
    {
        ExpectPhase(Phase.Created);
        _ss.Initialize(prologue ?? Array.Empty<byte>());
        _phase = Phase.Initialized;
    }

    public byte[] WriteMessage1(byte[]? payload = null)
    {
        ExpectPhase(Phase.Initialized);
        return Guarded(() =>
        {
            var key = _keys.Next();
            _e = key;
            _ss.MixHash(key.PublicKey);
            var body = _ss.EncryptAndHash(payload ?? Array.Empty<byte>());
            _phase = Phase.Msg1Sent;
            return Concat(key.PublicKey, body);
        });
    }

    public byte[] ReadMessage2(byte[] msg)
    {
        ExpectPhase(Phase.Msg1Sent);
        if (msg.Length < NoiseConstants.MinMsg2Len)
        {
            _phase = Phase.Dead;
            throw new MuseNoiseException.Protocol($"message 2 too short ({msg.Length})");
        }
        return Guarded(() =>
        {
            var ephemeral = _e ?? throw new MuseNoiseException.Protocol("missing ephemeral key");
            var reBytes = msg[..32];
            _re = reBytes;
            _ss.MixHash(reBytes);
            _ss.MixKey(NoiseConstants.Dh(ephemeral, reBytes));
            const int rsEnd = 32 + 32 + 16;
            var rs = _ss.DecryptAndHash(msg[32..rsEnd]);
            _ss.MixKey(NoiseConstants.Dh(ephemeral, rs));
            var payload = _ss.DecryptAndHash(msg[rsEnd..]);
            _phase = Phase.Msg2Read;
            return payload;
        });
    }

    public byte[] WriteMessage3(byte[]? payload = null)
    {
        ExpectPhase(Phase.Msg2Read);
        return Guarded(() =>
        {
            var s = _keys.Next();
            var encS = _ss.EncryptAndHash(s.PublicKey);
            var remote = _re ?? throw new MuseNoiseException.Protocol("missing remote ephemeral key");
            _ss.MixKey(NoiseConstants.Dh(s, remote));
            var encPayload = _ss.EncryptAndHash(payload ?? Array.Empty<byte>());
            _phase = Phase.Msg3Sent;
            return Concat(encS, encPayload);
        });
    }

    public (MuseCipherState Send, MuseCipherState Recv) Split()
    {
        ExpectPhase(Phase.Msg3Sent);
        _phase = Phase.Split;
        _e = null;
        _re = null;
        return _ss.Split();
    }

    private void ExpectPhase(Phase wanted)
    {
        if (_phase != wanted) throw new MuseNoiseException.Protocol("wrong phase");
    }

    private T Guarded<T>(Func<T> fn)
    {
        try
        {
            return fn();
        }
        catch
        {
            _phase = Phase.Dead;
            throw;
        }
    }

    private static byte[] Concat(byte[] a, byte[] b)
    {
        var r = new byte[a.Length + b.Length];
        Buffer.BlockCopy(a, 0, r, 0, a.Length);
        Buffer.BlockCopy(b, 0, r, a.Length, b.Length);
        return r;
    }
}

/// <summary>Responder side of Noise_XX_25519_AESGCM_SHA256 (used for end-to-end vector and session tests).</summary>
public sealed class MuseNoiseXXResponder(IX25519KeySource? keys = null)
{
    private readonly IX25519KeySource _keys = keys ?? RandomX25519KeySource.Instance;
    private readonly MuseSymmetricState _ss = new();
    private X25519KeyPair? _e;
    private byte[]? _re;

    public byte[] HandshakeHash => (byte[])_ss.H.Clone();

    public void Initialize(byte[]? prologue = null) => _ss.Initialize(prologue ?? Array.Empty<byte>());

    public byte[] ReadMessage1(byte[] msg)
    {
        if (msg.Length < 32) throw new MuseNoiseException.Protocol("message 1 too short");
        _re = msg[..32];
        _ss.MixHash(_re);
        return _ss.DecryptAndHash(msg[32..]);
    }

    public byte[] WriteMessage2(byte[]? payload = null)
    {
        var e = _keys.Next();
        var s = _keys.Next();
        _e = e;
        var re = _re ?? throw new MuseNoiseException.Protocol("missing remote ephemeral");
        _ss.MixHash(e.PublicKey);
        _ss.MixKey(NoiseConstants.Dh(e, re));
        var encS = _ss.EncryptAndHash(s.PublicKey);
        _ss.MixKey(NoiseConstants.Dh(s, re));
        var encPayload = _ss.EncryptAndHash(payload ?? Array.Empty<byte>());
        var outBuf = new byte[e.PublicKey.Length + encS.Length + encPayload.Length];
        Buffer.BlockCopy(e.PublicKey, 0, outBuf, 0, e.PublicKey.Length);
        Buffer.BlockCopy(encS, 0, outBuf, e.PublicKey.Length, encS.Length);
        Buffer.BlockCopy(encPayload, 0, outBuf, e.PublicKey.Length + encS.Length, encPayload.Length);
        return outBuf;
    }

    public byte[] ReadMessage3(byte[] msg)
    {
        if (msg.Length < NoiseConstants.MinMsg3Len) throw new MuseNoiseException.Protocol("message 3 too short");
        var e = _e ?? throw new MuseNoiseException.Protocol("missing ephemeral");
        const int rsEnd = 32 + 16;
        var rs = _ss.DecryptAndHash(msg[..rsEnd]);
        _ss.MixKey(NoiseConstants.Dh(e, rs));
        return _ss.DecryptAndHash(msg[rsEnd..]);
    }

    /// <summary>Responder's (send, receive) pair — inverted relative to initiator.</summary>
    public (MuseCipherState Send, MuseCipherState Recv) Split()
    {
        var (k1, k2) = _ss.Split();
        return (k2, k1);
    }
}
