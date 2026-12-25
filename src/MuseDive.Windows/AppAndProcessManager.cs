// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using MuseDive.Core;
using MuseDive.Windows.Native;

namespace MuseDive.Windows;

/// <summary>
/// Discovers installed Start Menu / App Paths / system apps, opens them without UAC bypass
/// (supporting non-activating background launch with honest focus-steal detection), and lists processes.
/// </summary>
public sealed class AppAndProcessManager(Func<UserPolicyConfig> getPolicy)
{
    private static readonly (string Name, string Target)[] BuiltInApps =
    [
        ("Notepad", "notepad.exe"),
        ("Calculator", "calc.exe"),
        ("File Explorer", "explorer.exe"),
        ("Paint", "mspaint.exe"),
        ("Windows Settings", "ms-settings:"),
        ("Snipping Tool", "ms-screenclip:"),
        ("Windows Terminal", "wt.exe"),
        ("Command Prompt", "cmd.exe"),
        ("Microsoft Edge", "msedge.exe"),
    ];

    public Task<IReadOnlyList<AppEntry>> ListInstalledAppsAsync(string? filter, CancellationToken ct) =>
        LowPriorityWork.RunAsync(() => ListInstalledAppsSync(filter), ct);

    public Task<(bool Ok, string? Launched, string? Error)> OpenAppAsync(string nameOrPath, CancellationToken ct) =>
        Task.Run(() => OpenAppSync(nameOrPath), ct);

    public async Task<ActionExecutionResult> OpenAppBackgroundAsync(string nameOrPath, CancellationToken ct)
    {
        var (ok, target, displayName, err) = ResolveAppTarget(nameOrPath);
        if (!ok || target is null)
            return ActionExecutionResult.Failure(err ?? "app_not_found", "shell_no_activate", background: true);

        var fgBefore = Win32.GetForegroundWindow();
        try
        {
            var sei = new Win32.SHELLEXECUTEINFOW
            {
                cbSize = Marshal.SizeOf<Win32.SHELLEXECUTEINFOW>(),
                fMask = Win32.SEE_MASK_FLAG_NO_UI,
                lpFile = target,
                nShow = Win32.SW_SHOWNOACTIVATE,
            };
            if (!Win32.ShellExecuteExW(ref sei))
            {
                var winErr = Marshal.GetLastWin32Error();
                return ActionExecutionResult.Failure($"ShellExecuteEx failed (Win32 {winErr})", "shell_no_activate", background: true);
            }

            // Brief non-blocking wait to honestly detect whether a single-instance app self-activated anyway.
            await Task.Delay(220, ct).ConfigureAwait(false);
            var fgAfter = Win32.GetForegroundWindow();
            var focusTouched = fgBefore != IntPtr.Zero && fgAfter != IntPtr.Zero && fgAfter != fgBefore;

            return ActionExecutionResult.Success(
                route: "shell_no_activate",
                background: !focusTouched,
                focusTouched: focusTouched,
                cursorTouched: false,
                verified: true,
                detail: displayName);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return ActionExecutionResult.Failure(ex.Message, "shell_no_activate", background: true);
        }
    }

    public Task<IReadOnlyList<ProcessEntry>> ListProcessesAsync(string? filter, int limit, CancellationToken ct) =>
        LowPriorityWork.RunAsync(() => ListProcessesSync(filter, limit), ct);

    private IReadOnlyList<AppEntry> ListInstalledAppsSync(string? filter)
    {
        var policy = getPolicy();
        var byName = new Dictionary<string, AppEntry>(StringComparer.OrdinalIgnoreCase);

        foreach (var (name, target) in BuiltInApps)
        {
            if (!policy.IsBlockedProcess(Path.GetFileNameWithoutExtension(target)))
                byName[name] = new AppEntry(name, target, "builtin");
        }

        ScanStartMenuFolder(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu), "start_menu_all", byName, policy);
        ScanStartMenuFolder(Environment.GetFolderPath(Environment.SpecialFolder.StartMenu), "start_menu_user", byName, policy);
        ScanAppPaths(Registry.LocalMachine, "app_paths_hklm", byName, policy);
        ScanAppPaths(Registry.CurrentUser, "app_paths_hkcu", byName, policy);

        IEnumerable<AppEntry> query = byName.Values;
        if (!string.IsNullOrWhiteSpace(filter))
        {
            var f = filter.Trim();
            query = query.Where(a => a.Name.Contains(f, StringComparison.OrdinalIgnoreCase) ||
                                     a.LaunchTarget.Contains(f, StringComparison.OrdinalIgnoreCase));
        }
        return query.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).Take(200).ToList();
    }

    private (bool Ok, string? Target, string? DisplayName, string? Error) ResolveAppTarget(string nameOrPath)
    {
        var query = nameOrPath.Trim();
        if (string.IsNullOrEmpty(query)) return (false, null, null, "empty_app_name");

        var policy = getPolicy();
        if (policy.IsBlockedProcess(query) || policy.IsBlockedProcess(Path.GetFileNameWithoutExtension(query)))
            return (false, null, null, "blocked_app");

        var apps = ListInstalledAppsSync(null);
        var match =
            apps.FirstOrDefault(a => a.Name.Equals(query, StringComparison.OrdinalIgnoreCase)) ??
            apps.FirstOrDefault(a => Path.GetFileNameWithoutExtension(a.LaunchTarget).Equals(query, StringComparison.OrdinalIgnoreCase)) ??
            apps.FirstOrDefault(a => a.Name.StartsWith(query, StringComparison.OrdinalIgnoreCase)) ??
            apps.FirstOrDefault(a => a.Name.Contains(query, StringComparison.OrdinalIgnoreCase));

        if (match is not null)
            return (true, match.LaunchTarget, match.Name, null);

        if (File.Exists(query) && Path.GetExtension(query).Equals(".exe", StringComparison.OrdinalIgnoreCase))
        {
            var full = Path.GetFullPath(query);
            if (!IsInTrustedProgramRoot(full))
                return (false, null, null, "executable_path_outside_program_folders");
            if (policy.IsBlockedProcess(Path.GetFileNameWithoutExtension(full)))
                return (false, null, null, "blocked_app");
            return (true, full, Path.GetFileNameWithoutExtension(full), null);
        }

        return (false, null, null, $"app_not_found:{query}");
    }

    private (bool Ok, string? Launched, string? Error) OpenAppSync(string nameOrPath)
    {
        var (ok, target, displayName, err) = ResolveAppTarget(nameOrPath);
        if (!ok || target is null) return (false, null, err);

        try
        {
            // Never set Verb="runas": MuseDive strictly respects Medium IL and never triggers UAC elevation.
            Process.Start(new ProcessStartInfo
            {
                FileName = target,
                UseShellExecute = true,
            });
            return (true, displayName, null);
        }
        catch (Exception ex)
        {
            return (false, null, ex.Message);
        }
    }

    private static IReadOnlyList<ProcessEntry> ListProcessesSync(string? filter, int limit)
    {
        var results = new List<ProcessEntry>();
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                var name = proc.ProcessName;
                if (!string.IsNullOrWhiteSpace(filter) &&
                    !name.Contains(filter.Trim(), StringComparison.OrdinalIgnoreCase) &&
                    !(proc.MainWindowTitle?.Contains(filter.Trim(), StringComparison.OrdinalIgnoreCase) ?? false))
                {
                    continue;
                }
                var memMb = proc.WorkingSet64 / (1024L * 1024L);
                var elevated = Win32.IsProcessElevated((uint)proc.Id);
                results.Add(new ProcessEntry(proc.Id, name, string.IsNullOrWhiteSpace(proc.MainWindowTitle) ? null : proc.MainWindowTitle, memMb, elevated));
            }
            catch
            {
                // System/exiting processes may reject inspection.
            }
            finally
            {
                proc.Dispose();
            }
        }
        return results.OrderByDescending(p => p.WorkingSetMb).Take(Math.Clamp(limit, 1, 300)).ToList();
    }

    private static void ScanStartMenuFolder(string root, string source, Dictionary<string, AppEntry> byName, UserPolicyConfig policy)
    {
        if (string.IsNullOrWhiteSpace(root)) return;
        var programs = Path.Combine(root, "Programs");
        if (!Directory.Exists(programs)) return;

        try
        {
            foreach (var file in Directory.EnumerateFiles(programs, "*.lnk", SearchOption.AllDirectories))
            {
                var name = Path.GetFileNameWithoutExtension(file).Trim();
                if (string.IsNullOrEmpty(name)) continue;
                if (name.Contains("uninstall", StringComparison.OrdinalIgnoreCase)) continue;
                if (policy.IsBlockedProcess(name)) continue;
                byName.TryAdd(name, new AppEntry(name, file, source));
            }
        }
        catch
        {
            // Ignore unreadable Start Menu subfolders.
        }
    }

    private static void ScanAppPaths(RegistryKey hive, string source, Dictionary<string, AppEntry> byName, UserPolicyConfig policy)
    {
        try
        {
            using var key = hive.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths");
            if (key is null) return;
            foreach (var subName in key.GetSubKeyNames())
            {
                using var sub = key.OpenSubKey(subName);
                var rawPath = sub?.GetValue(null) as string;
                if (string.IsNullOrWhiteSpace(rawPath)) continue;
                var cleanPath = rawPath.Trim().Trim('"');
                var display = Path.GetFileNameWithoutExtension(subName);
                if (string.IsNullOrWhiteSpace(display) || policy.IsBlockedProcess(display)) continue;
                if (File.Exists(cleanPath))
                    byName.TryAdd(display, new AppEntry(display, cleanPath, source));
            }
        }
        catch
        {
            // Ignore registry permission errors.
        }
    }

    private static bool IsInTrustedProgramRoot(string fullPath)
    {
        var roots = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs"),
        };
        return roots.Where(r => !string.IsNullOrWhiteSpace(r)).Any(r => FileSafety.IsInsideDirectory(fullPath, r));
    }
}
