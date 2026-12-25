// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.EC;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Security;

namespace MuseDive.Protocol;

/// <summary>
/// Cryptographic primitives required by the Muse Gadget SDK: SHA-256, HMAC-SHA256, HKDF-SHA256,
/// AES-256-GCM, X25519 (RFC 7748), and P-256 ECDH with strict curve validation.
/// </summary>
public static class MuseCrypto
{
    public static byte[] RandomBytes(int count)
    {
        var buf = new byte[count];
        RandomNumberGenerator.Fill(buf);
        return buf;
    }

    public static byte[] Sha256(params byte[][] parts)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach (var part in parts)
        {
            if (part.Length > 0) sha.AppendData(part);
        }
        return sha.GetCurrentHash();
    }

    public static byte[] HmacSha256(byte[] key, byte[] data)
    {
        var effectiveKey = key.Length == 0 ? new byte[1] : key;
        return HMACSHA256.HashData(effectiveKey, data);
    }

    public static byte[] Hkdf(byte[] ikm, byte[] salt, byte[] info, int length)
    {
        var effectiveSalt = salt.Length == 0 ? new byte[32] : salt;
        var prk = HmacSha256(effectiveSalt, ikm);
        return HkdfExpand(prk, info, length);
    }

    public static byte[] HkdfExpand(byte[] prk, byte[] info, int length)
    {
        if (length < 1 || length > 255 * 32) throw new ArgumentOutOfRangeException(nameof(length));
        var output = new byte[length];
        var previous = Array.Empty<byte>();
        var written = 0;
        byte counter = 1;
        while (written < length)
        {
            var input = new byte[previous.Length + info.Length + 1];
            Buffer.BlockCopy(previous, 0, input, 0, previous.Length);
            Buffer.BlockCopy(info, 0, input, previous.Length, info.Length);
            input[^1] = counter++;
            previous = HmacSha256(prk, input);
            var take = Math.Min(previous.Length, length - written);
            Buffer.BlockCopy(previous, 0, output, written, take);
            written += take;
        }
        return output;
    }

    /// <summary>Returns ciphertext followed by the 16-byte authentication tag.</summary>
    public static byte[] AesGcmSeal(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad)
    {
        if (key.Length != 32) throw new ArgumentException("AES-256 key must be 32 bytes.", nameof(key));
        if (nonce.Length != 12) throw new ArgumentException("AES-GCM nonce must be 12 bytes.", nameof(nonce));
        var sealedBytes = new byte[plaintext.Length + 16];
        using var gcm = new AesGcm(key, 16);
        gcm.Encrypt(nonce, plaintext, sealedBytes.AsSpan(0, plaintext.Length), sealedBytes.AsSpan(plaintext.Length, 16), aad);
        return sealedBytes;
    }

    /// <summary>Takes ciphertext followed by the 16-byte authentication tag; throws on auth failure.</summary>
    public static byte[] AesGcmOpen(byte[] key, byte[] nonce, byte[] sealedBytes, byte[] aad)
    {
        if (key.Length != 32) throw new ArgumentException("AES-256 key must be 32 bytes.", nameof(key));
        if (nonce.Length != 12) throw new ArgumentException("AES-GCM nonce must be 12 bytes.", nameof(nonce));
        if (sealedBytes.Length < 16) throw new CryptographicException("Ciphertext shorter than tag.");
        var ptLen = sealedBytes.Length - 16;
        var plaintext = new byte[ptLen];
        using var gcm = new AesGcm(key, 16);
        gcm.Decrypt(nonce, sealedBytes.AsSpan(0, ptLen), sealedBytes.AsSpan(ptLen, 16), plaintext, aad);
        return plaintext;
    }

    public static bool ConstantTimeEqual(byte[] a, byte[] b) => CryptographicOperations.FixedTimeEquals(a, b);
}

public sealed class X25519KeyPair
{
    public byte[] PrivateKey { get; }
    public byte[] PublicKey { get; }

    public X25519KeyPair(byte[] privateKey)
    {
        if (privateKey.Length != 32) throw new ArgumentException("X25519 private key must be 32 bytes.", nameof(privateKey));
        PrivateKey = (byte[])privateKey.Clone();
        PublicKey = new byte[32];
        X25519.ScalarMultBase(PrivateKey, 0, PublicKey, 0);
    }

    public byte[]? Agree(byte[] peerPublic)
    {
        if (peerPublic.Length != 32) return null;
        var shared = new byte[32];
        return X25519.CalculateAgreement(PrivateKey, 0, peerPublic, 0, shared, 0) ? shared : null;
    }

    public static X25519KeyPair Generate()
    {
        var priv = new byte[32];
        X25519.GeneratePrivateKey(new SecureRandom(), priv);
        return new X25519KeyPair(priv);
    }
}

public interface IX25519KeySource
{
    X25519KeyPair Next();
}

public sealed class RandomX25519KeySource : IX25519KeySource
{
    public static readonly RandomX25519KeySource Instance = new();
    public X25519KeyPair Next() => X25519KeyPair.Generate();
}

public sealed class FixedX25519KeySource(params byte[][] privateKeys) : IX25519KeySource
{
    private readonly Queue<X25519KeyPair> _queue = new(privateKeys.Select(k => new X25519KeyPair(k)));
    public X25519KeyPair Next() => _queue.Dequeue();
}

/// <summary>NIST P-256 key pair for BLE pairing v5; public key is 65-byte uncompressed SEC1 (0x04 || X || Y).</summary>
public sealed class P256KeyPair
{
    private static readonly X9ECParameters Curve = CustomNamedCurves.GetByName("secp256r1");
    private static readonly ECDomainParameters Domain = new(Curve.Curve, Curve.G, Curve.N, Curve.H, Curve.GetSeed());

    private readonly ECPrivateKeyParameters _privateKey;
    public byte[] PublicKey { get; }

    private P256KeyPair(ECPrivateKeyParameters privateKey, byte[] publicKey)
    {
        _privateKey = privateKey;
        PublicKey = publicKey;
    }

    public static P256KeyPair Generate()
    {
        var raw = MuseCrypto.RandomBytes(32);
        var d = new BigInteger(1, raw).Mod(Curve.N.Subtract(BigInteger.One)).Add(BigInteger.One);
        return FromBigInt(d);
    }

    public static P256KeyPair FromPrivateScalar(byte[] raw)
    {
        if (raw.Length != 32) throw new ArgumentException("P-256 private scalar must be 32 bytes.", nameof(raw));
        var d = new BigInteger(1, raw);
        if (d.SignValue <= 0 || d.CompareTo(Curve.N) >= 0) throw new ArgumentException("P-256 private scalar out of range.");
        return FromBigInt(d);
    }

    private static P256KeyPair FromBigInt(BigInteger d)
    {
        var q = Curve.G.Multiply(d).Normalize();
        var priv = new ECPrivateKeyParameters(d, Domain);
        return new P256KeyPair(priv, q.GetEncoded(false));
    }

    public byte[] Agree(byte[] peerPublic)
    {
        if (peerPublic.Length != 65 || peerPublic[0] != 0x04)
            throw new ArgumentException("Not an uncompressed P-256 point.");
        var point = Curve.Curve.DecodePoint(peerPublic);
        if (!point.IsValid() || point.IsInfinity)
            throw new ArgumentException("Point is not on P-256.");
        var pub = new ECPublicKeyParameters(point.Normalize(), Domain);
        var agreement = new ECDHBasicAgreement();
        agreement.Init(_privateKey);
        var secret = agreement.CalculateAgreement(pub);
        return Fixed32(secret);
    }

    private static byte[] Fixed32(BigInteger value)
    {
        var raw = value.ToByteArrayUnsigned();
        if (raw.Length == 32) return raw;
        if (raw.Length > 32) return raw[^32..];
        var padded = new byte[32];
        Buffer.BlockCopy(raw, 0, padded, 32 - raw.Length, raw.Length);
        return padded;
    }
}
