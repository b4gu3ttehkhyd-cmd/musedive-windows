// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

namespace MuseDive.Core;

public sealed record ScreenDiffResult(
    long TreeRev,
    bool IsDiff,
    IReadOnlyList<UiElementInfo> Added,
    IReadOnlyList<UiElementInfo> Changed,
    IReadOnlyList<string> RemovedRefs);

/// <summary>
/// Tracks per-window UIA element snapshots keyed by stable Ref so pc.screen(diff=true, since_rev=N)
/// returns compact added/changed/removed deltas instead of resending unchanged trees.
/// </summary>
public sealed class ScreenDiffTracker
{
    private sealed record Snapshot(long Rev, Dictionary<string, UiElementInfo> ByRef, DateTimeOffset CapturedUtc);

    private readonly object _lock = new();
    private readonly Dictionary<long, Snapshot> _snapshots = new();
    private long _nextRev;

    public ScreenDiffResult RecordAndComputeDiff(long hwnd, IReadOnlyList<UiElementInfo> current, long? sinceRev)
    {
        var currentMap = new Dictionary<string, UiElementInfo>(current.Count, StringComparer.Ordinal);
        foreach (var el in current)
        {
            var key = ElementKey(el);
            currentMap[key] = el;
        }

        lock (_lock)
        {
            var newRev = ++_nextRev;
            _snapshots.TryGetValue(hwnd, out var prev);
            _snapshots[hwnd] = new Snapshot(newRev, currentMap, DateTimeOffset.UtcNow);
            PruneIfNeeded();

            if (prev is null || sinceRev is null || prev.Rev != sinceRev.Value)
            {
                return new ScreenDiffResult(newRev, IsDiff: false, Added: current, Changed: Array.Empty<UiElementInfo>(), RemovedRefs: Array.Empty<string>());
            }

            var added = new List<UiElementInfo>();
            var changed = new List<UiElementInfo>();
            var removed = new List<string>();

            foreach (var (key, el) in currentMap)
            {
                if (!prev.ByRef.TryGetValue(key, out var oldEl))
                {
                    added.Add(el);
                }
                else if (HasMeaningfulChange(oldEl, el))
                {
                    changed.Add(el);
                }
            }

            foreach (var oldKey in prev.ByRef.Keys)
            {
                if (!currentMap.ContainsKey(oldKey))
                    removed.Add(oldKey);
            }

            return new ScreenDiffResult(newRev, IsDiff: true, added, changed, removed);
        }
    }

    public void ClearWindow(long hwnd)
    {
        lock (_lock) _snapshots.Remove(hwnd);
    }

    private static string ElementKey(UiElementInfo el) =>
        !string.IsNullOrEmpty(el.Ref) ? el.Ref : $"idx:{el.Index}:{el.ControlType}:{el.AutomationId}";

    private static bool HasMeaningfulChange(UiElementInfo a, UiElementInfo b) =>
        a.Name != b.Name ||
        a.Value != b.Value ||
        a.Enabled != b.Enabled ||
        a.Focused != b.Focused ||
        a.Checked != b.Checked ||
        a.Selected != b.Selected ||
        a.RangeValue != b.RangeValue ||
        Math.Abs(a.BoundsPx.Left - b.BoundsPx.Left) > 4 ||
        Math.Abs(a.BoundsPx.Top - b.BoundsPx.Top) > 4 ||
        Math.Abs(a.BoundsPx.Width - b.BoundsPx.Width) > 4 ||
        Math.Abs(a.BoundsPx.Height - b.BoundsPx.Height) > 4;

    private void PruneIfNeeded()
    {
        if (_snapshots.Count <= 32) return;
        var oldest = _snapshots.OrderBy(kv => kv.Value.CapturedUtc).Take(_snapshots.Count - 24).Select(kv => kv.Key).ToList();
        foreach (var k in oldest) _snapshots.Remove(k);
    }
}

/// <summary>
/// Thread-safe rolling per-command latency ring buffer exposing p50, p95, and slowest recent command.
/// </summary>
public sealed class LatencyTracker
{
    private readonly object _lock = new();
    private readonly Queue<(string Command, long TotalMs)> _samples = new();
    private const int MaxSamples = 200;

    public void Record(string command, long totalMs)
    {
        lock (_lock)
        {
            _samples.Enqueue((command, Math.Max(0, totalMs)));
            while (_samples.Count > MaxSamples) _samples.Dequeue();
        }
    }

    public LatencyStats GetStats()
    {
        (string Command, long TotalMs)[] snapshot;
        lock (_lock)
        {
            if (_samples.Count == 0)
                return new LatencyStats(0, 0, 0, null, 0);
            snapshot = _samples.ToArray();
        }

        var sorted = snapshot.Select(s => s.TotalMs).OrderBy(v => v).ToArray();
        var p50 = sorted[(int)((sorted.Length - 1) * 0.50)];
        var p95 = sorted[(int)((sorted.Length - 1) * 0.95)];
        var slowest = snapshot.OrderByDescending(s => s.TotalMs).First();
        return new LatencyStats(snapshot.Length, p50, p95, slowest.Command, slowest.TotalMs);
    }
}
