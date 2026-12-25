// Portions translated from the Muse Gadget SDK (linux/src/musegadget/noise/),
// Copyright (c) Meta Platforms, Inc. and affiliates. Licensed under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Text;

namespace MuseDive.Protocol;

/// <summary>Noise CipherState with AES-256-GCM. Any error poisons it permanently.</summary>
public sealed class MuseCipherState
{
    public const long MaxSafeNonce = (1L << 53) - 1;

    private byte[]? _key;
    private long _nonce;
    private bool _poisoned;

    public bool HasKey => _key is not null;

    public void InitializeKey(byte[] raw)
    {
        if (_poisoned) throw new MuseNoiseException.Poisoned();
        if (raw.Length != 32) throw new MuseNoiseException.Protocol("AES-GCM key must be 32 bytes");
        _key = (byte[])raw.Clone();
        _nonce = 0;
    }

    public byte[] Encrypt(byte[] ad, byte[] plaintext)
    {
        if (_poisoned) throw new MuseNoiseException.Poisoned();
        if (_key is null) return plaintext;
        var n = NextNonce();
        try
        {
            return MuseCrypto.AesGcmSeal(_key, NonceIv(n), plaintext, ad);
        }
        catch
        {
            _poisoned = true;
            throw new MuseNoiseException.Protocol("encrypt failed");
        }
    }

    public byte[] Decrypt(byte[] ad, byte[] ciphertext)
    {
        if (_poisoned) throw new MuseNoiseException.Poisoned();
        if (_key is null) return ciphertext;
        if (ciphertext.Length < NoiseConstants.AeadTagLen)
        {
            _poisoned = true;
            throw new MuseNoiseException.Protocol("ciphertext shorter than AEAD tag");
        }
        var n = NextNonce();
        try
        {
            return MuseCrypto.AesGcmOpen(_key, NonceIv(n), ciphertext, ad);
        }
        catch
        {
            _poisoned = true;
            throw new MuseNoiseException.Protocol("decrypt failed");
        }
    }

    private long NextNonce()
    {
        if (_nonce >= MaxSafeNonce)
        {
            _poisoned = true;
            throw new MuseNoiseException.Protocol("nonce exhausted");
        }
        return _nonce++;
    }

    /// <summary>Noise AESGCM nonce: four zero bytes followed by big-endian 64-bit counter.</summary>
    public static byte[] NonceIv(long nonce)
    {
        var iv = new byte[12];
        var u = (ulong)nonce;
        for (var i = 0; i < 8; i++)
        {
            iv[4 + i] = (byte)(u >> (56 - 8 * i));
        }
        return iv;
    }
}

internal static class NoiseConstants
{
    public static readonly byte[] ProtocolName = Encoding.ASCII.GetBytes("Noise_XX_25519_AESGCM_SHA256");
    public const int DhLen = 32;
    public const int AeadTagLen = 16;
    public const int MinMsg2Len = DhLen + (DhLen + AeadTagLen) + AeadTagLen;
    public const int MinMsg3Len = DhLen + AeadTagLen + AeadTagLen;

    private static readonly byte[][] LowOrderPoints =
    [
        new byte[32],
        MakeLowOrderFirst(0x01),
        Convert.FromHexString("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        Convert.FromHexString("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        MakeLowOrderHigh(0xEC),
        MakeLowOrderHigh(0xED),
        MakeLowOrderHigh(0xEE),
    ];

    private static byte[] MakeLowOrderFirst(byte first)
    {
        var b = new byte[32];
        b[0] = first;
        return b;
    }

    private static byte[] MakeLowOrderHigh(byte first)
    {
        var b = new byte[32];
        Array.Fill(b, (byte)0xFF);
        b[0] = first;
        b[31] = 0x7F;
        return b;
    }

    public static (byte[] First, byte[] Second) Hkdf2(byte[] chainingKey, byte[] ikm)
    {
        var temp = MuseCrypto.HmacSha256(chainingKey, ikm);
        var out1 = MuseCrypto.HmacSha256(temp, [0x01]);
        var in2 = new byte[out1.Length + 1];
        Buffer.BlockCopy(out1, 0, in2, 0, out1.Length);
        in2[^1] = 0x02;
        var out2 = MuseCrypto.HmacSha256(temp, in2);
        return (out1, out2);
    }

    public static byte[] Dh(X25519KeyPair own, byte[] peerPublic)
    {
        if (peerPublic.Length != DhLen)
            throw new MuseNoiseException.Protocol("x25519 invalid public key length");
        foreach (var pt in LowOrderPoints)
        {
            if (MuseCrypto.ConstantTimeEqual(pt, peerPublic))
                throw new MuseNoiseException.Protocol("x25519 rejected low-order public key");
        }
        return own.Agree(peerPublic) ?? throw new MuseNoiseException.Protocol("x25519 DH produced all-zeros");
    }
}

internal sealed class MuseSymmetricState
{
    public byte[] Ck { get; private set; } = new byte[32];
    public byte[] H { get; private set; } = new byte[32];
    private MuseCipherState _cipher = new();

    public void Initialize(byte[] prologue)
    {
        H = new byte[32];
        Buffer.BlockCopy(NoiseConstants.ProtocolName, 0, H, 0, NoiseConstants.ProtocolName.Length);
        Ck = (byte[])H.Clone();
        MixHash(prologue);
    }

    public void MixHash(byte[] data) => H = MuseCrypto.Sha256(H, data);

    public void MixKey(byte[] ikm)
    {
        var (newCk, tempK) = NoiseConstants.Hkdf2(Ck, ikm);
        Ck = newCk;
        _cipher = new MuseCipherState();
        _cipher.InitializeKey(tempK);
    }

    public byte[] EncryptAndHash(byte[] plaintext)
    {
        var ct = _cipher.Encrypt(H, plaintext);
        MixHash(ct);
        return ct;
    }

    public byte[] DecryptAndHash(byte[] ciphertext)
    {
        var pt = _cipher.Decrypt(H, ciphertext);
        MixHash(ciphertext);
        return pt;
    }

    public (MuseCipherState Send, MuseCipherState Recv) Split()
    {
        var (k1, k2) = NoiseConstants.Hkdf2(Ck, Array.Empty<byte>());
        Ck = new byte[32];
        H = new byte[32];
        var c1 = new MuseCipherState();
        c1.InitializeKey(k1);
        var c2 = new MuseCipherState();
        c2.InitializeKey(k2);
        return (c1, c2);
    }
}
