// Portions translated from the Muse Gadget SDK (linux/src/musegadget/pairing.py),
// Copyright (c) Meta Platforms, Inc. and affiliates. Licensed under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Text;
using System.Text.Json.Nodes;

namespace MuseDive.Protocol;

public static class MuseBase64Url
{
    public static string Encode(byte[] data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Decode(string? text, int maxChars = 4096)
    {
        if (string.IsNullOrEmpty(text) || text.Length > maxChars || text.Length % 4 == 1)
            throw new MusePairingException("error_pairing_invalid_hello");
        foreach (var c in text)
        {
            var ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
            if (!ok) throw new MusePairingException("error_pairing_invalid_hello");
        }
        var padded = text.Replace('-', '+').Replace('_', '/');
        padded += (padded.Length % 4) switch
        {
            2 => "==",
            3 => "=",
            _ => "",
        };
        try
        {
            return Convert.FromBase64String(padded);
        }
        catch
        {
            throw new MusePairingException("error_pairing_invalid_hello");
        }
    }
}

/// <summary>Muse Gadget BLE pairing protocol v5 in community mode (confirm_app).</summary>
public sealed class MusePairingSession(
    string nodeId,
    string deviceId,
    string mac,
    string firmwareVersion,
    string? sdkToken)
{
    public enum SessionState { Idle, WaitClientFinished, Ready, Provisioning }

    public sealed record SessionKeys(byte[] MobileTx, byte[] MobileRx, byte[] SessionId);

    public const int Version = 5;
    public const string Model = "hatch_link";
    public const string CipherSuite = "p256-hkdf-sha256-aes-gcm-v1";
    public const string PolicyApp = "confirm_app";
    public const string PolicyButton = "confirm_press";
    public const string AuthCommunity = "none";
    public const string AuthOfficial = "fleet_ecdsa_p256_v1";
    public const string RecordLabel = "hatch-link ble setup v1";
    private static readonly byte[] SessionIdLabel = Encoding.UTF8.GetBytes("hatch-link session id v1");
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public string NodeId { get; } = nodeId;
    public string DeviceId { get; } = deviceId;
    public string Mac { get; } = mac;
    public string FirmwareVersion { get; } = string.IsNullOrEmpty(firmwareVersion) ? "unknown" : firmwareVersion;

    public SessionState State { get; private set; } = SessionState.Idle;
    private byte[]? _rxKey;
    private byte[]? _txKey;
    private string _sessionIdB64 = "";
    private long _rxCounter;
    private long _txCounter;

    public bool IsConfirmed => State is SessionState.Ready or SessionState.Provisioning;

    public void Reset()
    {
        State = SessionState.Idle;
        _rxKey = null;
        _txKey = null;
        _sessionIdB64 = "";
        _rxCounter = 0;
        _txCounter = 0;
    }

    public JsonObject DeviceInfo(bool networkReady = true) => new()
    {
        ["type"] = "device_info",
        ["node_id"] = NodeId,
        ["version"] = FirmwareVersion,
        ["device_id"] = DeviceId,
        ["mac"] = Mac,
        ["model"] = Model,
        ["pairing_protocol"] = Version,
        ["pairing_auth"] = AuthCommunity,
        ["pairing_auth_epoch"] = 0,
        ["pairing_policy"] = PolicyApp,
        ["build_sha"] = "",
        ["network_ready"] = networkReady,
    };

    public JsonObject HandleHello(JsonObject message, P256KeyPair? deviceKey = null, byte[]? deviceNonce = null)
    {
        if (message.GetNumberStrict("version") != Version ||
            message.GetStringStrict("pairing_auth") != AuthCommunity ||
            message.GetStringStrict("pairing_policy") != PolicyApp)
        {
            throw new MusePairingException("error_pairing_invalid_hello");
        }
        Reset();
        var key = deviceKey ?? P256KeyPair.Generate();
        byte[] mobilePub;
        byte[] mobileNonce;
        byte[] shared;
        try
        {
            mobilePub = MuseBase64Url.Decode(message.GetStringStrict("mobile_pub"));
            mobileNonce = MuseBase64Url.Decode(message.GetStringStrict("mobile_nonce"));
            if (mobilePub.Length != 65 || mobilePub[0] != 0x04 || mobileNonce.Length != 16)
                throw new MusePairingException("error_pairing_invalid_hello");
            shared = key.Agree(mobilePub);
        }
        catch (MusePairingException)
        {
            Reset();
            throw;
        }
        catch
        {
            Reset();
            throw new MusePairingException("error_pairing_invalid_hello");
        }

        var devicePub = key.PublicKey;
        var devNonce = deviceNonce ?? MuseCrypto.RandomBytes(16);
        var transcript = BuildTranscript(
            community: true, authEpoch: 0, policy: PolicyApp,
            deviceId: DeviceId, nodeId: NodeId, mac: Mac, firmwareVersion: FirmwareVersion,
            mobilePub: MuseBase64Url.Encode(mobilePub), devicePub: MuseBase64Url.Encode(devicePub),
            mobileNonce: MuseBase64Url.Encode(mobileNonce), deviceNonce: MuseBase64Url.Encode(devNonce));
        var transcriptHash = MuseCrypto.Sha256(Encoding.UTF8.GetBytes(transcript));
        var keys = DeriveSessionKeys(shared, mobileNonce, devNonce, transcriptHash);
        _rxKey = keys.MobileTx;
        _txKey = keys.MobileRx;
        _sessionIdB64 = MuseBase64Url.Encode(keys.SessionId);
        State = SessionState.WaitClientFinished;
        return new JsonObject
        {
            ["type"] = "pairing_ready",
            ["version"] = Version,
            ["device_id"] = DeviceId,
            ["node_id"] = NodeId,
            ["mac"] = Mac,
            ["model"] = Model,
            ["firmware_version"] = FirmwareVersion,
            ["pairing_auth"] = AuthCommunity,
            ["pairing_auth_epoch"] = 0,
            ["pairing_policy"] = PolicyApp,
            ["device_pub"] = MuseBase64Url.Encode(devicePub),
            ["device_nonce"] = MuseBase64Url.Encode(devNonce),
            ["transcript_hash"] = MuseBase64Url.Encode(transcriptHash),
            ["session_id"] = _sessionIdB64,
        };
    }

    public string Decrypt(JsonObject envelope)
    {
        var key = _rxKey;
        if (State == SessionState.Idle || key is null)
        {
            Reset();
            throw new MusePairingException("error_pairing_decrypt");
        }
        try
        {
            var counterText = envelope.GetStringStrict("counter");
            if (string.IsNullOrEmpty(counterText) || !counterText.All(char.IsAsciiDigit) ||
                !ulong.TryParse(counterText, out var counter) ||
                envelope.GetStringStrict("session_id") != _sessionIdB64 ||
                (long)counter != _rxCounter)
            {
                throw new MusePairingException("error_pairing_decrypt");
            }
            var ct = MuseBase64Url.Decode(envelope.GetStringStrict("ciphertext"), maxChars: 16384);
            var tag = MuseBase64Url.Decode(envelope.GetStringStrict("tag"));
            if (tag.Length != 16) throw new MusePairingException("error_pairing_decrypt");
            var sealedBytes = new byte[ct.Length + tag.Length];
            Buffer.BlockCopy(ct, 0, sealedBytes, 0, ct.Length);
            Buffer.BlockCopy(tag, 0, sealedBytes, ct.Length, tag.Length);
            var nonce = RecordNonce(0, _rxCounter);
            var aad = RecordAad(_sessionIdB64, 0, _rxCounter);
            var text = StrictUtf8.GetString(MuseCrypto.AesGcmOpen(key, nonce, sealedBytes, aad));
            _rxCounter++;
            return text;
        }
        catch
        {
            Reset();
            throw new MusePairingException("error_pairing_decrypt");
        }
    }

    public bool HandleClientFinished(JsonObject command)
    {
        if (command.Count != 1 || command.GetStringStrict("action") != "pairing_client_finished" ||
            State != SessionState.WaitClientFinished || _rxCounter != 1)
        {
            Reset();
            return false;
        }
        State = SessionState.Ready;
        return true;
    }

    public bool MarkProvisioning()
    {
        if (State == SessionState.Ready) State = SessionState.Provisioning;
        return State == SessionState.Provisioning;
    }

    public JsonObject? EncryptJson(string plaintext)
    {
        var key = _txKey;
        if (State == SessionState.Idle || key is null) return null;
        var counter = _txCounter;
        var sealedBytes = MuseCrypto.AesGcmSeal(key, RecordNonce(1, counter), Encoding.UTF8.GetBytes(plaintext),
            RecordAad(_sessionIdB64, 1, counter));
        _txCounter++;
        return new JsonObject
        {
            ["type"] = "pairing_encrypted",
            ["session_id"] = _sessionIdB64,
            ["counter"] = counter.ToString(),
            ["ciphertext"] = MuseBase64Url.Encode(sealedBytes[..^16]),
            ["tag"] = MuseBase64Url.Encode(sealedBytes[^16..]),
        };
    }

    public JsonObject? EncryptStatus(string status)
    {
        var message = new JsonObject
        {
            ["type"] = "status",
            ["status"] = status,
        };
        if (!string.IsNullOrEmpty(sdkToken) && status == "pairing_confirmed")
            message["sdk_token"] = sdkToken;
        return EncryptJson(MuseJson.Sorted(message));
    }

    public static string BuildTranscript(
        bool community, int authEpoch, string policy,
        string deviceId, string nodeId, string mac, string firmwareVersion,
        string mobilePub, string devicePub, string mobileNonce, string deviceNonce)
    {
        var timeout = policy == PolicyButton ? 60 : 0;
        return string.Join("\n",
            $"hatch-link-pairing-v{Version}",
            $"version={Version}",
            "initiator_role=mobile",
            "responder_role=link",
            $"device_id={deviceId}",
            $"node_id={nodeId}",
            $"mac={mac}",
            $"model={Model}",
            $"firmware_version={firmwareVersion}",
            $"selected_cipher_suite={CipherSuite}",
            $"pairing_auth={(community ? AuthCommunity : AuthOfficial)}",
            $"pairing_auth_epoch={authEpoch}",
            $"pairing_policy={policy}",
            $"confirm_timeout_seconds={timeout}",
            $"mobile_pub={mobilePub}",
            $"device_pub={devicePub}",
            $"mobile_nonce={mobileNonce}",
            $"device_nonce={deviceNonce}");
    }

    public static SessionKeys DeriveSessionKeys(byte[] ecdhSecret, byte[] mobileNonce, byte[] deviceNonce, byte[] transcriptHash)
    {
        var salt = MuseCrypto.Sha256(mobileNonce, deviceNonce, transcriptHash);
        var sessionSecret = MuseCrypto.Hkdf(ecdhSecret, salt, Encoding.UTF8.GetBytes(RecordLabel), 32);
        return new SessionKeys(
            MobileTx: MuseCrypto.HkdfExpand(sessionSecret, Encoding.UTF8.GetBytes("mobile->device"), 32),
            MobileRx: MuseCrypto.HkdfExpand(sessionSecret, Encoding.UTF8.GetBytes("device->mobile"), 32),
            SessionId: MuseCrypto.Sha256(SessionIdLabel, transcriptHash, ecdhSecret)[..16]);
    }

    public static byte[] RecordNonce(int direction, long counter)
    {
        var iv = MuseCipherState.NonceIv(counter);
        iv[0] = (byte)direction;
        return iv;
    }

    public static byte[] RecordAad(string sessionIdB64, int direction, long counter)
    {
        var arrow = direction == 0 ? "m2d" : "d2m";
        return Encoding.UTF8.GetBytes($"{RecordLabel}|{sessionIdB64}|{arrow}|{(ulong)counter}");
    }
}
