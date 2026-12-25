// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Management;
using System.Net.NetworkInformation;
using System.Text;
using MuseDive.Core;
using MuseDive.Windows.Native;

namespace MuseDive.Windows;

/// <summary>
/// Implements Windows volume (Core Audio COM), laptop brightness (WMI), battery, network/VPN detection,
/// safe non-executable file opening, Downloads listing/saving with Mark-of-the-Web (Zone.Identifier),
/// allowlisted non-shell process execution, and locally-confirmed power actions.
/// </summary>
public sealed class SystemControls(string downloadsDirectory)
{
    private static readonly string[] VpnKeywords =
        ["vpn", "wireguard", "tailscale", "openvpn", "tap-windows", "wintun", "zerotier", "nordlynx", "mullvad", "cisco anyconnect", "fortinet", "globalprotect", "warp"];

    public Task<AudioState> GetVolumeAsync(CancellationToken ct) =>
        Task.Run(CoreAudio.GetState, ct);

    public Task<AudioState> SetVolumeAsync(int? percent, bool? mute, CancellationToken ct) =>
        Task.Run(() => CoreAudio.SetState(percent, mute), ct);

    public Task<BrightnessState> GetBrightnessAsync(CancellationToken ct) =>
        Task.Run(GetBrightnessSync, ct);

    public Task<BrightnessState> SetBrightnessAsync(int percent, CancellationToken ct) =>
        Task.Run(() => SetBrightnessSync(percent), ct);

    public Task<BatteryStatus> GetBatteryStatusAsync(CancellationToken ct) =>
        Task.Run(GetBatterySync, ct);

    public Task<NetworkStatus> GetNetworkStatusAsync(CancellationToken ct) =>
        Task.Run(GetNetworkSync, ct);

    public Task<(bool Ok, string? Error)> OpenSafeFileOrUrlAsync(string target, bool isUrl, CancellationToken ct) =>
        Task.Run<(bool Ok, string? Error)>(() =>
        {
            if (!isUrl && !File.Exists(target) && !Directory.Exists(target))
                return (false, "file_not_found");
            try
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = target,
                    UseShellExecute = true,
                });
                return (true, null);
            }
            catch (Exception ex)
            {
                return (false, ex.Message);
            }
        }, ct);

    public Task<IReadOnlyList<DownloadFileInfo>> ListDownloadsAsync(int limit, CancellationToken ct) =>
        Task.Run<IReadOnlyList<DownloadFileInfo>>(() =>
        {
            if (!Directory.Exists(downloadsDirectory)) return Array.Empty<DownloadFileInfo>();
            try
            {
                return new DirectoryInfo(downloadsDirectory)
                    .EnumerateFiles("*", SearchOption.TopDirectoryOnly)
                    .OrderByDescending(f => f.LastWriteTimeUtc)
                    .Take(Math.Clamp(limit, 1, 100))
                    .Select(f => new DownloadFileInfo(f.Name, f.FullName, f.Length, new DateTimeOffset(f.LastWriteTimeUtc, TimeSpan.Zero)))
                    .ToList();
            }
            catch
            {
                return Array.Empty<DownloadFileInfo>();
            }
        }, ct);

    public Task<(bool Ok, string? SavedPath, string? Error)> SaveDownloadFileAsync(string safeFileName, byte[] data, CancellationToken ct) =>
        Task.Run<(bool Ok, string? SavedPath, string? Error)>(() =>
        {
            try
            {
                var targetDir = Path.Combine(downloadsDirectory, "MuseDive");
                Directory.CreateDirectory(targetDir);
                var targetPath = Path.Combine(targetDir, safeFileName);
                var tmpPath = targetPath + ".tmp";
                File.WriteAllBytes(tmpPath, data);
                File.Move(tmpPath, targetPath, overwrite: true);

                // Attach Mark-of-the-Web (ZoneId=3 Internet) NTFS Alternate Data Stream so Windows SmartScreen protects it.
                try
                {
                    File.WriteAllText(targetPath + ":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\n");
                }
                catch
                {
                    // Non-NTFS volumes (e.g. exFAT) do not support ADS; file save still succeeded.
                }
                return (true, targetPath, null);
            }
            catch (Exception ex)
            {
                return (false, null, ex.Message);
            }
        }, ct);

    public async Task<ExecResult> RunAllowlistedCommandAsync(ResolvedTerminalCommand resolved, CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = resolved.ExecutablePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        if (!string.IsNullOrWhiteSpace(resolved.WorkingDirectory) && Directory.Exists(resolved.WorkingDirectory))
            psi.WorkingDirectory = resolved.WorkingDirectory;

        // Strictly pass each argument via ArgumentList — never concatenate a shell command line.
        foreach (var arg in resolved.Arguments)
            psi.ArgumentList.Add(arg);

        try
        {
            using var proc = Process.Start(psi);
            if (proc is null)
                return new ExecResult(false, -1, "", "", false, "failed_to_start_process");

            var stdoutTask = proc.StandardOutput.ReadToEndAsync(ct);
            var stderrTask = proc.StandardError.ReadToEndAsync(ct);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(resolved.TimeoutMs);

            var timedOut = false;
            try
            {
                await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                timedOut = true;
                try { proc.Kill(entireProcessTree: true); } catch { }
            }

            var stdout = "";
            var stderr = "";
            try { stdout = await stdoutTask.WaitAsync(TimeSpan.FromSeconds(1), CancellationToken.None).ConfigureAwait(false); } catch { }
            try { stderr = await stderrTask.WaitAsync(TimeSpan.FromSeconds(1), CancellationToken.None).ConfigureAwait(false); } catch { }

            return new ExecResult(true, timedOut ? -1 : proc.ExitCode, stdout, stderr, timedOut);
        }
        catch (Exception ex)
        {
            return new ExecResult(false, -1, "", "", false, ex.Message);
        }
    }

    public Task<(bool Ok, string? Error)> ExecutePowerActionAsync(string action, CancellationToken ct) =>
        Task.Run<(bool Ok, string? Error)>(() =>
        {
            try
            {
                switch (action)
                {
                    case "lock":
                        return Win32.LockWorkStation() ? (true, null) : (false, "lock_failed");
                    case "sleep":
                        return Win32.SetSuspendState(hibernate: false, forceCritical: false, disableWakeEvent: false)
                            ? (true, null)
                            : (false, "sleep_failed");
                    case "shutdown":
                        RunShutdownExe("/s", "/t", "5");
                        return (true, null);
                    case "restart":
                        RunShutdownExe("/r", "/t", "5");
                        return (true, null);
                    default:
                        return (false, $"unsupported_power_action:{action}");
                }
            }
            catch (Exception ex)
            {
                return (false, ex.Message);
            }
        }, ct);

    private static void RunShutdownExe(params string[] args)
    {
        var psi = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "shutdown.exe"),
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        Process.Start(psi);
    }

    private static BrightnessState GetBrightnessSync()
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(@"root\WMI", "SELECT CurrentBrightness FROM WmiMonitorBrightness");
            using var results = searcher.Get();
            foreach (ManagementObject obj in results)
            {
                var level = Convert.ToInt32(obj["CurrentBrightness"]);
                return new BrightnessState(true, Math.Clamp(level, 0, 100));
            }
            return new BrightnessState(false, 0, "brightness_not_supported_on_this_display");
        }
        catch
        {
            return new BrightnessState(false, 0, "brightness_not_supported_on_this_display");
        }
    }

    private static BrightnessState SetBrightnessSync(int percent)
    {
        var clamped = (byte)Math.Clamp(percent, 0, 100);
        try
        {
            using var searcher = new ManagementObjectSearcher(@"root\WMI", "SELECT * FROM WmiMonitorBrightnessMethods");
            using var results = searcher.Get();
            var any = false;
            foreach (ManagementObject obj in results)
            {
                obj.InvokeMethod("WmiSetBrightness", new object[] { 1u, clamped });
                any = true;
            }
            return any
                ? new BrightnessState(true, clamped)
                : new BrightnessState(false, 0, "brightness_not_supported_on_this_display");
        }
        catch
        {
            return new BrightnessState(false, 0, "brightness_not_supported_on_this_display");
        }
    }

    private static BatteryStatus GetBatterySync()
    {
        if (!Win32.GetSystemPowerStatus(out var s))
            return new BatteryStatus(false, null, true, false);
        var noBattery = (s.BatteryFlag & 128) != 0;
        int? pct = (!noBattery && s.BatteryLifePercent <= 100) ? s.BatteryLifePercent : null;
        return new BatteryStatus(!noBattery, pct, s.ACLineStatus == 1, (s.SystemStatusFlag & 1) != 0);
    }

    private static NetworkStatus GetNetworkSync()
    {
        var active = new List<string>();
        var vpn = false;
        var hasWifi = false;
        var hasEthernet = false;

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback) continue;

                var label = $"{nic.Name} ({nic.Description})";
                var lower = label.ToLowerInvariant();
                var isVpn = nic.NetworkInterfaceType is NetworkInterfaceType.Ppp or NetworkInterfaceType.Tunnel ||
                            VpnKeywords.Any(k => lower.Contains(k, StringComparison.Ordinal));
                if (isVpn) vpn = true;

                if (nic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211) hasWifi = true;
                else if (nic.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet or NetworkInterfaceType.FastEthernetT)
                    hasEthernet = true;

                active.Add(nic.Name);
            }
        }
        catch
        {
            // Ignore transient NIC enumeration races.
        }

        var online = active.Count > 0;
        var adapterType = hasEthernet ? "ethernet" : hasWifi ? "wifi" : online ? "other" : "offline";
        return new NetworkStatus(online, adapterType, vpn, active);
    }
}
