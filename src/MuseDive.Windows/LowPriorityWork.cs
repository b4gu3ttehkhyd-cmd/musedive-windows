// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

namespace MuseDive.Windows;

/// <summary>
/// Runs CPU-bound background work (UIA walks, PrintWindow capture, JPEG encoding, wait checks)
/// at BelowNormal thread priority with bounded concurrency so Jeffrey's foreground apps stay responsive.
/// </summary>
internal static class LowPriorityWork
{
    private static readonly SemaphoreSlim ConcurrencyGate = new(2, 2);

    public static async Task<T> RunAsync<T>(Func<T> work, CancellationToken ct)
    {
        await ConcurrencyGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await Task.Run(() =>
            {
                var thread = Thread.CurrentThread;
                var prev = thread.Priority;
                try
                {
                    thread.Priority = ThreadPriority.BelowNormal;
                    return work();
                }
                finally
                {
                    try { thread.Priority = prev; } catch { }
                }
            }, ct).ConfigureAwait(false);
        }
        finally
        {
            ConcurrencyGate.Release();
        }
    }
}
