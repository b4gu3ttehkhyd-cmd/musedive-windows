// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using Microsoft.Win32;
using MuseDive.Core;
using MuseDive.Windows.Native;

namespace MuseDive.Windows;

/// <summary>
/// Manages per-user Start with Windows (HKCU Run), Windows Application Restart registration,
/// and a crash-loop-guarded self-restart helper (max 3 restarts in 5 minutes).
/// </summary>
public static class AutoStartAndRecovery
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string RunValueName = "MuseDive";
    private const int MaxRestartsInWindow = 3;
    private static readonly TimeSpan CrashWindow = TimeSpan.FromMinutes(5);

    public static bool IsStartWithWindowsEnabled()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: false);
            return key?.GetValue(RunValueName) is string s && !string.IsNullOrWhiteSpace(s);
        }
        catch
        {
            return false;
        }
    }

    public static bool SetStartWithWindows(bool enabled, string? executablePath = null)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true)
                            ?? Registry.CurrentUser.CreateSubKey(RunKeyPath);
            if (key is null) return false;

            if (enabled)
            {
                var exe = executablePath ?? Environment.ProcessPath;
                if (string.IsNullOrWhiteSpace(exe)) return false;
                key.SetValue(RunValueName, $"\"{exe}\" --minimized", RegistryValueKind.String);
            }
            else
            {
                key.DeleteValue(RunValueName, throwOnMissingValue: false);
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static void RegisterWindowsCrashRestart()
    {
        try
        {
            Win32.RegisterApplicationRestart("--minimized", Win32.RESTART_NO_PATCH | Win32.RESTART_NO_REBOOT);
        }
        catch
        {
            // Non-fatal on older builds.
        }
    }

    public static void LogCrashAndMaybeRestart(string appDataDir, Exception ex, bool allowRestart)
    {
        try
        {
            var logsDir = Path.Combine(appDataDir, "logs");
            Directory.CreateDirectory(logsDir);
            var safeMsg = AuditRedactor.ScrubText(ex.ToString());
            File.AppendAllText(
                Path.Combine(logsDir, "crash.log"),
                $"[{DateTimeOffset.UtcNow:O}] {safeMsg}{Environment.NewLine}{new string('-', 60)}{Environment.NewLine}");

            if (!allowRestart) return;

            var histPath = Path.Combine(appDataDir, "crash-history.txt");
            var now = DateTimeOffset.UtcNow;
            var recent = new List<DateTimeOffset>();
            if (File.Exists(histPath))
            {
                foreach (var line in File.ReadAllLines(histPath))
                {
                    if (DateTimeOffset.TryParse(line, out var ts) && (now - ts) < CrashWindow)
                        recent.Add(ts);
                }
            }
            if (recent.Count >= MaxRestartsInWindow) return;

            recent.Add(now);
            File.WriteAllLines(histPath, recent.Select(t => t.ToString("O")));

            var exe = Environment.ProcessPath;
            if (!string.IsNullOrWhiteSpace(exe) && File.Exists(exe))
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = exe,
                    Arguments = "--minimized --restarted-after-crash",
                    UseShellExecute = false,
                });
            }
        }
        catch
        {
            // Never throw inside an unhandled crash handler.
        }
    }
}
