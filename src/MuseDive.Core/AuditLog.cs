// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace MuseDive.Core;

public sealed record AuditEntry(
    DateTimeOffset TimestampUtc,
    string InvokeId,
    string Command,
    string Tier,
    string TargetProcess,
    string SanitizedParams,
    string Outcome,
    long DurationMs,
    string? Detail = null);

public static class AuditRedactor
{
    private static readonly JsonSerializerOptions ReadableOptions = new()
    {
        WriteIndented = false,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    private static readonly Regex SecretPattern = new(
        @"(mgst_[A-Za-z0-9_\-]+|hatch_refresh:[A-Za-z0-9_\-\.]+|Bearer\s+[A-Za-z0-9_\-\.]+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly HashSet<string> SensitiveKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "password", "token", "access_token", "refresh_token", "sdk_token", "secret", "data_base64", "image_base64",
    };

    public static string SanitizeParams(string command, JsonObject? paramsObj)
    {
        if (paramsObj is null || paramsObj.Count == 0) return "{}";
        var copy = new JsonObject();
        foreach (var (key, value) in paramsObj)
        {
            if (SensitiveKeys.Contains(key))
            {
                copy[key] = "<redacted>";
            }
            else if (command is "pc.type" or "pc.clipboard_set" && key is "text")
            {
                var len = value?.ToString().Length ?? 0;
                copy[key] = $"<text:{len} chars>";
            }
            else if (value is JsonValue v && v.TryGetValue<string>(out var s))
            {
                var scrubbed = SecretPattern.Replace(s, "<redacted>");
                copy[key] = scrubbed.Length > 160 ? scrubbed[..160] + "…" : scrubbed;
            }
            else
            {
                copy[key] = value?.DeepClone();
            }
        }
        return copy.ToJsonString(ReadableOptions);
    }

    public static string ScrubText(string? input) =>
        string.IsNullOrEmpty(input) ? "" : SecretPattern.Replace(input, "<redacted>");
}

public interface IAuditLogger
{
    void Record(AuditEntry entry);
    IReadOnlyList<AuditEntry> Recent(int max = 200);
    event Action<AuditEntry>? EntryAdded;
}

public sealed class JsonlAuditLogger : IAuditLogger
{
    private readonly string _auditDir;
    private readonly int _retentionDays;
    private readonly object _lock = new();
    private readonly Queue<AuditEntry> _ring = new();
    private const int MaxRing = 500;
    private static readonly JsonSerializerOptions LineOptions = new() { WriteIndented = false };

    public event Action<AuditEntry>? EntryAdded;

    public JsonlAuditLogger(string auditDir, int retentionDays = 30)
    {
        _auditDir = auditDir;
        _retentionDays = Math.Clamp(retentionDays, 1, 365);
        Directory.CreateDirectory(_auditDir);
        PruneOldFiles();
        LoadTodayTail();
    }

    public void Record(AuditEntry entry)
    {
        var scrubbed = entry with { Detail = AuditRedactor.ScrubText(entry.Detail) };
        lock (_lock)
        {
            _ring.Enqueue(scrubbed);
            while (_ring.Count > MaxRing) _ring.Dequeue();
            try
            {
                var file = Path.Combine(_auditDir, $"{scrubbed.TimestampUtc:yyyy-MM-dd}.jsonl");
                File.AppendAllText(file, JsonSerializer.Serialize(scrubbed, LineOptions) + Environment.NewLine);
            }
            catch
            {
                // Logging must never crash command execution.
            }
        }
        EntryAdded?.Invoke(scrubbed);
    }

    public IReadOnlyList<AuditEntry> Recent(int max = 200)
    {
        lock (_lock)
        {
            return _ring.Reverse().Take(max).ToList();
        }
    }

    private void LoadTodayTail()
    {
        try
        {
            var file = Path.Combine(_auditDir, $"{DateTimeOffset.UtcNow:yyyy-MM-dd}.jsonl");
            if (!File.Exists(file)) return;
            foreach (var line in File.ReadLines(file).TakeLast(MaxRing))
            {
                var item = JsonSerializer.Deserialize<AuditEntry>(line);
                if (item is not null) _ring.Enqueue(item);
            }
        }
        catch
        {
            // Ignore malformed tail lines.
        }
    }

    private void PruneOldFiles()
    {
        try
        {
            var cutoff = DateTime.UtcNow.AddDays(-_retentionDays);
            foreach (var file in Directory.EnumerateFiles(_auditDir, "*.jsonl"))
            {
                if (File.GetLastWriteTimeUtc(file) < cutoff)
                    File.Delete(file);
            }
        }
        catch
        {
            // Ignore cleanup errors.
        }
    }
}
