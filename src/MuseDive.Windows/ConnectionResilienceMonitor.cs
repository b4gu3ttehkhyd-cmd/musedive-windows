// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Net.NetworkInformation;
using Microsoft.Win32;

namespace MuseDive.Windows;

/// <summary>
/// Watches Windows sleep/wake (PowerModeChanged) and Wi-Fi/Ethernet/VPN adapter changes (NetworkChange)
/// so the Muse link drops cleanly on sleep and reconnects promptly after wake or VPN toggles.
/// </summary>
public sealed class ConnectionResilienceMonitor : IDisposable
{
    private readonly Action _onSuspend;
    private readonly Action _onNetworkOrWake;
    private readonly object _timerLock = new();
    private System.Threading.Timer? _debounceTimer;
    private volatile bool _disposed;

    public ConnectionResilienceMonitor(Action onSuspend, Action onNetworkOrWake)
    {
        _onSuspend = onSuspend;
        _onNetworkOrWake = onNetworkOrWake;
        SystemEvents.PowerModeChanged += HandlePowerModeChanged;
        NetworkChange.NetworkAddressChanged += HandleNetworkChanged;
        NetworkChange.NetworkAvailabilityChanged += HandleNetworkAvailabilityChanged;
    }

    private void HandlePowerModeChanged(object? sender, PowerModeChangedEventArgs e)
    {
        if (_disposed) return;
        if (e.Mode == PowerModes.Suspend)
        {
            _onSuspend();
        }
        else if (e.Mode == PowerModes.Resume)
        {
            ScheduleReconnect(delayMs: 1200);
        }
    }

    private void HandleNetworkChanged(object? sender, EventArgs e)
    {
        if (!_disposed) ScheduleReconnect(delayMs: 800);
    }

    private void HandleNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e)
    {
        if (!_disposed && e.IsAvailable) ScheduleReconnect(delayMs: 800);
    }

    private void ScheduleReconnect(int delayMs)
    {
        lock (_timerLock)
        {
            if (_disposed) return;
            _debounceTimer?.Dispose();
            _debounceTimer = new System.Threading.Timer(_ =>
            {
                if (!_disposed) _onNetworkOrWake();
            }, null, delayMs, Timeout.Infinite);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        SystemEvents.PowerModeChanged -= HandlePowerModeChanged;
        NetworkChange.NetworkAddressChanged -= HandleNetworkChanged;
        NetworkChange.NetworkAvailabilityChanged -= HandleNetworkAvailabilityChanged;
        lock (_timerLock)
        {
            _debounceTimer?.Dispose();
            _debounceTimer = null;
        }
    }
}
