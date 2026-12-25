// Portions adapted from the Muse Gadget SDK (linux/src/musegadget/ble_setup.py),
// Copyright (c) Meta Platforms, Inc. and affiliates. Licensed under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace MuseDive.Protocol;

/// <summary>
/// Gadget's side of BLE setup with the Muse mobile app: feed RX writes, send returned packets on TX.
/// </summary>
public sealed class PairingResponder(
    MusePairingSession session,
    string sdkToken,
    Func<P256KeyPair>? deviceKey = null,
    Func<byte[]?>? deviceNonce = null)
{
    public abstract record Outgoing
    {
        public sealed record Json(JsonObject Message) : Outgoing;
        public sealed record RawStatus(string Status) : Outgoing;

        public List<byte[]> Packets(int mtu) => this switch
        {
            Json j => MuseBleFraming.EncodeChunks(MuseJson.SortedUtf8(j.Message), mtu),
            RawStatus r => [Encoding.UTF8.GetBytes(r.Status)],
            _ => [],
        };
    }

    public sealed record Step(IReadOnlyList<Outgoing> OutgoingMessages, MusePairingRecord? Provisioned = null);

    public static readonly IReadOnlySet<string> SensitiveActions = new HashSet<string>(StringComparer.Ordinal)
    {
        "provision", "provision_v2", "wifi_scan", "ota", "device.ota", "unpair", "set_wifi", "set_auth",
    };

    private static readonly JsonObject WifiScanResult = new()
    {
        ["type"] = "wifi_scan_result",
        ["networks"] = new JsonArray(new JsonObject
        {
            ["ssid"] = "Use current connection",
            ["rssi"] = -40,
            ["secure"] = false,
        }),
    };

    private readonly Func<P256KeyPair> _deviceKey = deviceKey ?? P256KeyPair.Generate;
    private readonly Func<byte[]?> _deviceNonce = deviceNonce ?? (() => null);
    private readonly MuseBleChunkAssembler _assembler = new();
    private bool _plaintextBlocked;

    public MusePairingSession Session { get; } = session;
    public bool Completed { get; private set; }

    public Step Receive(byte[] write)
    {
        var message = _assembler.Feed(write);
        if (message is null) return new Step(Array.Empty<Outgoing>());
        var outgoing = new List<Outgoing>();
        var record = Handle(message, decrypted: false, outgoing);
        return new Step(outgoing, record);
    }

    public IReadOnlyList<Outgoing> Verified(bool ok)
    {
        if (ok) Completed = true;
        return [Status(ok ? "auth_ok" : "error_auth_failed")];
    }

    public IReadOnlyList<Outgoing> StorageFailed() => [Status("error_storage")];

    public void Disconnected()
    {
        if (Completed) return;
        _assembler.Reset();
        _plaintextBlocked = false;
        Session.Reset();
    }

    private MusePairingRecord? Handle(byte[] raw, bool decrypted, List<Outgoing> outgoing)
    {
        var obj = MuseJson.ParseObject(raw);
        if (obj is null)
        {
            outgoing.Add(Status("error_invalid_command"));
            return null;
        }
        var action = obj.GetStringStrict("action") ?? "";
        if (!decrypted && action == "pairing_client_hello")
        {
            try
            {
                outgoing.Add(new Outgoing.Json(Session.HandleHello(obj, _deviceKey(), _deviceNonce())));
                _plaintextBlocked = true;
            }
            catch (MusePairingException e)
            {
                outgoing.Add(Status(e.Status));
            }
            return null;
        }
        if (!decrypted && action == "pairing_encrypted")
        {
            try
            {
                var pt = Session.Decrypt(obj);
                return Handle(Encoding.UTF8.GetBytes(pt), decrypted: true, outgoing);
            }
            catch (MusePairingException e)
            {
                outgoing.Add(Status(e.Status));
            }
            return null;
        }
        if (action == "get_device_info")
        {
            outgoing.Add(new Outgoing.Json(Session.DeviceInfo(networkReady: true)));
            return null;
        }
        if (!decrypted && _plaintextBlocked) return null;
        if (!decrypted && SensitiveActions.Contains(action))
        {
            outgoing.Add(Status("error_encryption_required"));
            return null;
        }
        if (decrypted && action == "pairing_client_finished")
        {
            outgoing.Add(Status(Session.HandleClientFinished(obj) ? "pairing_confirmed" : "error_pairing_decrypt"));
            return null;
        }
        if (decrypted && SensitiveActions.Contains(action) && !Session.IsConfirmed)
        {
            outgoing.Add(Status("error_pairing_confirm_required"));
            return null;
        }
        if (decrypted && action == "wifi_scan")
        {
            var enc = Encrypted(WifiScanResult);
            if (enc is not null) outgoing.Add(enc);
            return null;
        }
        if (decrypted && action == "provision_v2")
        {
            return Provision(obj, outgoing);
        }
        outgoing.Add(Status("error_unknown_action"));
        return null;
    }

    private MusePairingRecord? Provision(JsonObject cmd, List<Outgoing> outgoing)
    {
        string Str(string k) => cmd.GetStringStrict(k) ?? "";
        if (cmd.GetStringStrict("ssid") is null || cmd.GetStringStrict("password") is null ||
            Str("access_token").Length == 0 || Str("refresh_token").Length == 0 || Str("token_type") != "device")
        {
            outgoing.Add(Status("error_missing_credentials"));
            return null;
        }
        var apiUrl = Str("api_url");
        var apiUrlV2 = Str("api_url_v2");
        var noiseHost = Str("noise_host");
        if (!MuseServerHosts.ApiAllowed(apiUrl) || !MuseServerHosts.ApiAllowed(apiUrlV2) || !MuseServerHosts.NoiseAllowed(noiseHost))
        {
            outgoing.Add(Status("error_invalid_host"));
            return null;
        }
        if (!Session.MarkProvisioning())
        {
            outgoing.Add(Status("error_pairing_confirm_required"));
            return null;
        }
        outgoing.Add(Status("wifi_connecting"));
        outgoing.Add(Status("wifi_connected"));
        return new MusePairingRecord(
            NodeId: Session.NodeId,
            AccessToken: Str("access_token"),
            RefreshToken: Str("refresh_token"),
            Username: Str("username"),
            ApiUrl: apiUrl,
            ApiUrlV2: string.IsNullOrEmpty(apiUrlV2) ? MuseBleConstants.DefaultApiBase : apiUrlV2,
            NoiseHost: string.IsNullOrEmpty(noiseHost) ? MuseBleConstants.DefaultNoiseHost : noiseHost,
            PreferredVmId: MuseVmSelector.SanitizePreferredVm(cmd.GetStringStrict("preferred_vm_id")),
            SdkToken: sdkToken);
    }

    private Outgoing Status(string status) =>
        Session.EncryptStatus(status) is { } enc ? new Outgoing.Json(enc) : new Outgoing.RawStatus(status);

    private Outgoing? Encrypted(JsonObject message) =>
        Session.EncryptJson(MuseJson.Sorted(message)) is { } enc ? new Outgoing.Json(enc) : null;

    public static MusePairingSession NewSession(string sdkToken, string appVersion)
    {
        var raw = RandomNumberGenerator.GetBytes(3);
        var hex6 = Convert.ToHexString(raw).ToLowerInvariant();
        var mac = $"02:ad:70:{hex6[0..2]}:{hex6[2..4]}:{hex6[4..6]}";
        return new MusePairingSession($"gadget-{hex6}", $"hatch-link:{mac}", mac, appVersion, sdkToken);
    }

    public static string AdvertisedDeviceName(string nodeId)
    {
        var suffix = nodeId.Length >= 6 ? nodeId[^6..].ToUpperInvariant() : "PC0001";
        return $"MuseGadget-{suffix}";
    }

    public static bool LooksLikeSdkToken(string? text)
    {
        var t = text?.Trim() ?? "";
        return t.StartsWith("mgst_", StringComparison.Ordinal) && t.Length >= 12;
    }
}
