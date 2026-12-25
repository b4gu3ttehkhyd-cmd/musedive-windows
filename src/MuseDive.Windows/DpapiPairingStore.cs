// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using MuseDive.Core;
using MuseDive.Protocol;

namespace MuseDive.Windows;

/// <summary>
/// Persists Muse pairing tokens encrypted at rest via Windows DPAPI (CurrentUser scope)
/// with atomic temp-file replacement so token rotations survive crashes and installer upgrades.
/// </summary>
public sealed class DpapiPairingStore
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("MuseDive-Windows-Pairing-v1");
    private readonly string _filePath;
    private readonly object _lock = new();

    public event Action<bool>? PairedChanged;
    public bool IsPaired { get; private set; }

    public DpapiPairingStore(string appDataDir)
    {
        Directory.CreateDirectory(appDataDir);
        _filePath = Path.Combine(appDataDir, "pairing.dpapi");
        IsPaired = File.Exists(_filePath);
    }

    public MusePairingRecord? Load()
    {
        lock (_lock)
        {
            if (!File.Exists(_filePath)) return null;
            try
            {
                var encrypted = File.ReadAllBytes(_filePath);
                var plain = ProtectedData.Unprotect(encrypted, Entropy, DataProtectionScope.CurrentUser);
                var obj = MuseJson.ParseObject(plain);
                return obj is not null ? MusePairingRecord.FromJson(obj) : null;
            }
            catch
            {
                return null;
            }
        }
    }

    public bool Save(MusePairingRecord record)
    {
        lock (_lock)
        {
            try
            {
                var plain = MuseJson.SortedUtf8(record.ToJson());
                var encrypted = ProtectedData.Protect(plain, Entropy, DataProtectionScope.CurrentUser);
                var tmp = _filePath + ".tmp";
                File.WriteAllBytes(tmp, encrypted);
                File.Move(tmp, _filePath, overwrite: true);
                IsPaired = true;
            }
            catch
            {
                return false;
            }
        }
        PairedChanged?.Invoke(true);
        return true;
    }

    public void Clear()
    {
        lock (_lock)
        {
            try { if (File.Exists(_filePath)) File.Delete(_filePath); } catch { }
            try { if (File.Exists(_filePath + ".tmp")) File.Delete(_filePath + ".tmp"); } catch { }
            IsPaired = false;
        }
        PairedChanged?.Invoke(false);
    }
}

public sealed class JsonConfigStore
{
    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };
    private readonly string _filePath;
    private readonly object _lock = new();
    private UserPolicyConfig _current;

    public event Action<UserPolicyConfig>? ConfigChanged;

    public JsonConfigStore(string appDataDir)
    {
        Directory.CreateDirectory(appDataDir);
        _filePath = Path.Combine(appDataDir, "config.json");
        _current = LoadFromDisk();
    }

    public UserPolicyConfig Current
    {
        get { lock (_lock) return _current; }
    }

    public void Update(Action<UserPolicyConfig> mutate)
    {
        UserPolicyConfig snapshot;
        lock (_lock)
        {
            mutate(_current);
            SaveToDisk(_current);
            snapshot = _current;
        }
        ConfigChanged?.Invoke(snapshot);
    }

    private UserPolicyConfig LoadFromDisk()
    {
        try
        {
            if (File.Exists(_filePath))
            {
                var parsed = JsonSerializer.Deserialize<UserPolicyConfig>(File.ReadAllText(_filePath), Options);
                if (parsed is not null) return parsed;
            }
        }
        catch
        {
            // Fall back to safe defaults if config is corrupted.
        }
        return new UserPolicyConfig();
    }

    private void SaveToDisk(UserPolicyConfig cfg)
    {
        var tmp = _filePath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(cfg, Options));
        File.Move(tmp, _filePath, overwrite: true);
    }
}
