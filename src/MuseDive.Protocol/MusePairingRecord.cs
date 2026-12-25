// Portions translated from the Muse Gadget SDK (linux/src/musegadget/muse_api.py and ble_setup.py),
// Copyright (c) Meta Platforms, Inc. and affiliates. Licensed under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json.Nodes;

namespace MuseDive.Protocol;

public sealed record MusePairingRecord(
    string NodeId,
    string AccessToken,
    string RefreshToken,
    string Username = "",
    string ApiUrl = "",
    string ApiUrlV2 = MuseBleConstants.DefaultApiBase,
    string NoiseHost = MuseBleConstants.DefaultNoiseHost,
    string PreferredVmId = "",
    string? SdkToken = null)
{
    public JsonObject ToJson()
    {
        var obj = new JsonObject
        {
            ["node_id"] = NodeId,
            ["access_token"] = AccessToken,
            ["refresh_token"] = RefreshToken,
            ["username"] = Username,
            ["api_url"] = ApiUrl,
            ["api_url_v2"] = ApiUrlV2,
            ["noise_host"] = NoiseHost,
            ["preferred_vm_id"] = PreferredVmId,
        };
        if (SdkToken is not null) obj["sdk_token"] = SdkToken;
        return obj;
    }

    public override string ToString() =>
        $"MusePairingRecord(nodeId={NodeId}, apiUrlV2={ApiUrlV2}, noiseHost={NoiseHost}, preferredVmId={PreferredVmId}, tokens=<redacted>)";

    public static MusePairingRecord? FromJson(JsonObject obj)
    {
        var nodeId = obj.GetStringStrict("node_id");
        var access = obj.GetStringStrict("access_token");
        var refresh = obj.GetStringStrict("refresh_token");
        if (string.IsNullOrEmpty(nodeId) || string.IsNullOrEmpty(access) || string.IsNullOrEmpty(refresh))
            return null;
        return new MusePairingRecord(
            NodeId: nodeId,
            AccessToken: access,
            RefreshToken: refresh,
            Username: obj.GetStringStrict("username") ?? "",
            ApiUrl: obj.GetStringStrict("api_url") ?? "",
            ApiUrlV2: obj.GetStringStrict("api_url_v2") ?? MuseBleConstants.DefaultApiBase,
            NoiseHost: obj.GetStringStrict("noise_host") ?? MuseBleConstants.DefaultNoiseHost,
            PreferredVmId: obj.GetStringStrict("preferred_vm_id") ?? "",
            SdkToken: obj.GetStringStrict("sdk_token"));
    }
}

public sealed record MuseVm(string VmId, string VmName, string VmUrl, string VmAuthToken, bool IsDefault)
{
    public override string ToString() => $"MuseVm(vmId={VmId}, vmName={VmName}, vmUrl={VmUrl}, isDefault={IsDefault})";
}

public static class MuseVmSelector
{
    public static string SessionId(MuseVm vm)
    {
        if (!string.IsNullOrEmpty(vm.VmId)) return vm.VmId;
        var scheme = vm.VmUrl.IndexOf("://", StringComparison.Ordinal);
        if (scheme < 0) return "";
        var host = vm.VmUrl[(scheme + 3)..];
        var dot = host.IndexOf('.');
        if (dot <= 0) return "";
        var label = host[..dot];
        var ok = label.All(c => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-');
        return ok ? label : "";
    }

    public static (MuseVm Vm, string SessionId)? Select(IReadOnlyList<MuseVm> vms, string preferred)
    {
        var valid = vms
            .Select(vm => (Vm: vm, Sid: SessionId(vm)))
            .Where(x => !string.IsNullOrEmpty(x.Sid))
            .ToList();
        if (valid.Count == 0) return null;
        if (!string.IsNullOrEmpty(preferred))
        {
            var matched = valid.FirstOrDefault(x => x.Sid == preferred);
            if (matched.Vm is not null) return matched;
        }
        var def = valid.FirstOrDefault(x => x.Vm.IsDefault);
        return def.Vm is not null ? def : valid[0];
    }

    public static string SanitizePreferredVm(object? value)
    {
        if (value is not string s || s.Length == 0 || s.Length > 64) return "";
        return s.All(c => c >= 0x21 && c <= 0x7E) ? s : "";
    }
}

public enum PairingFileError
{
    TooLarge,
    NotJson,
    MissingField,
    HostNotAllowed,
}

public static class PairingFileValidator
{
    public const int MaxFileBytes = 64 * 1024;

    public static (MusePairingRecord? Record, PairingFileError? Error) Parse(byte[] bytes)
    {
        if (bytes.Length > MaxFileBytes) return (null, PairingFileError.TooLarge);
        var obj = MuseJson.ParseObject(bytes);
        if (obj is null) return (null, PairingFileError.NotJson);
        var rec = MusePairingRecord.FromJson(obj);
        if (rec is null) return (null, PairingFileError.MissingField);
        if (!MuseServerHosts.ApiAllowed(rec.ApiUrl) ||
            !MuseServerHosts.ApiAllowed(rec.ApiUrlV2) ||
            !MuseServerHosts.NoiseAllowed(rec.NoiseHost))
        {
            return (null, PairingFileError.HostNotAllowed);
        }
        return (rec, null);
    }
}
