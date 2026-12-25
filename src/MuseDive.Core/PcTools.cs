// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json.Nodes;

namespace MuseDive.Core;

/// <summary>
/// Registers all Windows PC tools in link.register (commands_v2) with distinct pc.* names
/// so Tofu never confuses Jeffrey's Windows laptop with his Android device (phone.*).
/// </summary>
public static class PcTools
{
    public static JsonObject Commands { get; } = BuildCommands();

    private static JsonObject BuildCommands()
    {
        var cmds = new JsonObject();

        Add(cmds, "device.health", "Report MuseDive PC status: monitors, DPI scales, battery, network/VPN, foreground app, pause state, and safety limits.", 15_000);
        Add(cmds, "device.guide", "Return the Markdown guide explaining how to inspect and control this Windows PC safely.", 15_000);
        Add(cmds, "pc.status", "Alias of device.health: live battery, network/VPN, monitors, and controller state.", 15_000);

        Add(cmds, "pc.monitors", "List all connected monitors with id, primary flag, physical virtual-desktop pixel bounds, work area, and DPI scale.", 15_000);

        Add(cmds, "pc.windows", "List visible top-level windows with hwnd, title, process, pid, bounds_px, monitor_id, state, focused, and elevated flag.", 15_000);

        Add(cmds, "pc.window", "Manage a window without guessing coordinates: focus, move, resize, minimize, maximize, restore, or graceful close.", 20_000,
            req: [("hwnd", "integer", "Window handle from pc.windows."), ("action", "string", "One of: focus, move, resize, minimize, maximize, restore, close.")],
            opt: [("x", "integer", "Target left x in virtual px (for move)."), ("y", "integer", "Target top y in virtual px (for move)."), ("width", "integer", "Target width in px (for resize)."), ("height", "integer", "Target height in px (for resize).")]);

        Add(cmds, "pc.screen", "Read the Windows UI Automation accessibility tree of the active or specified window without taking a screenshot. Password fields are redacted as [password].", 20_000,
            opt: [("hwnd", "integer", "Optional window handle from pc.windows (defaults to foreground window)."), ("max_nodes", "integer", "Max UI elements to return (default 250, max 1000).")]);

        Add(cmds, "pc.screenshot", "Capture an on-demand JPEG screenshot (only when explicitly needed for visuals/icons). Uploads to gadget-data/windows-screen.jpg and returns dimensions.", 30_000,
            opt: [
                ("mode", "string", "One of: full (default), monitor, window, region."),
                ("monitor_id", "string", "Monitor id from pc.monitors (when mode=monitor)."),
                ("hwnd", "integer", "Window handle from pc.windows (when mode=window; captures without stealing focus when possible)."),
                ("x", "integer", "Region left x in virtual px (when mode=region)."),
                ("y", "integer", "Region top y in virtual px (when mode=region)."),
                ("width", "integer", "Region width in px (when mode=region)."),
                ("height", "integer", "Region height in px (when mode=region)."),
                ("quality", "number", "JPEG quality 0.3..0.85 (default 0.65)."),
                ("max_side", "integer", "Max longest side in px (default 1440, range 320..2560)."),
                ("include_image", "boolean", "Include inline data_base64 if under 256 KiB budget (default true)."),
                ("upload", "boolean", "Upload full capture to gadget-data/windows-screen.jpg (default true)."),
            ]);

        Add(cmds, "pc.click", "Click at virtual-desktop coordinates or invoke a UI Automation element without stealing focus when supported.", 20_000,
            opt: [
                ("x", "number", "Horizontal coordinate (virtual physical px, or monitor-local if monitor_id given)."),
                ("y", "number", "Vertical coordinate (virtual physical px, or monitor-local if monitor_id given)."),
                ("monitor_id", "string", "Optional monitor id from pc.monitors; treats x,y as monitor-local."),
                ("use_dip", "boolean", "Interpret x,y as DPI-independent pixels instead of physical px (default false)."),
                ("button", "string", "left (default), right, or middle."),
                ("double", "boolean", "Double-click (default false)."),
                ("clicks", "integer", "Click count 1..3 (overrides double)."),
                ("modifiers", "string", "Optional modifier keys joined by +, e.g. ctrl, shift, alt, ctrl+shift."),
                ("hwnd", "integer", "Window handle for direct UIA element invoke."),
                ("element_index", "integer", "UI element index from pc.screen (uses UIA Invoke/Toggle before mouse click)."),
            ]);

        Add(cmds, "pc.drag", "Drag smoothly from (from_x, from_y) to (to_x, to_y) in virtual physical px.", 25_000,
            req: [
                ("from_x", "number", "Start x."),
                ("from_y", "number", "Start y."),
                ("to_x", "number", "End x."),
                ("to_y", "number", "End y."),
            ],
            opt: [
                ("monitor_id", "string", "Optional monitor id; coordinates are monitor-local."),
                ("button", "string", "left (default), right, or middle."),
                ("duration_ms", "integer", "Drag duration in ms (100..4000, default 350)."),
            ]);

        Add(cmds, "pc.scroll", "Scroll vertically and/or horizontally at an optional point (x, y).", 15_000,
            opt: [
                ("x", "number", "Optional virtual x to hover before scrolling."),
                ("y", "number", "Optional virtual y to hover before scrolling."),
                ("monitor_id", "string", "Optional monitor id for x,y."),
                ("delta_y", "integer", "Vertical notches: positive scrolls up, negative scrolls down (e.g. -3 scrolls down 3 notches)."),
                ("delta_x", "integer", "Horizontal notches: positive scrolls right, negative scrolls left."),
            ]);

        Add(cmds, "pc.zoom", "Zoom in or out using Ctrl+MouseWheel at an optional point (x, y).", 15_000,
            req: [("steps", "integer", "Positive zooms in (e.g. 2), negative zooms out (e.g. -2), range -10..10.")],
            opt: [
                ("x", "number", "Optional virtual x."),
                ("y", "number", "Optional virtual y."),
                ("monitor_id", "string", "Optional monitor id for x,y."),
            ]);

        Add(cmds, "pc.type", "Type UTF-8 text into the focused control or into a specific UIA element.", 30_000,
            req: [("text", "string", "Exact UTF-8 text to type (supports English, CJK, emoji, newlines).")],
            opt: [
                ("enter", "boolean", "Press Enter after typing (default false)."),
                ("clear", "boolean", "Select all and replace existing text (default false)."),
                ("hwnd", "integer", "Optional window handle for direct UIA ValuePattern set."),
                ("element_index", "integer", "Optional element index from pc.screen."),
            ]);

        Add(cmds, "pc.key", "Press a key, hotkey combo (e.g. ctrl+c, ctrl+shift+t, alt+tab, win+d), or media key (play_pause, next_track, prev_track, stop, mute).", 15_000,
            req: [("key", "string", "Key name or chord joined by +.")]);

        Add(cmds, "pc.apps", "List installed Start Menu / App Paths applications available to open.", 20_000,
            opt: [("filter", "string", "Optional case-insensitive substring filter.")]);

        Add(cmds, "pc.open", "Open an installed application by name from pc.apps or safe executable path.", 20_000,
            req: [("name", "string", "App name from pc.apps (e.g. Chrome, Notepad, VS Code, Spotify).")]);

        Add(cmds, "pc.processes", "List running processes with pid, name, main window title, memory MB, and elevated status.", 15_000,
            opt: [("filter", "string", "Optional substring filter."), ("limit", "integer", "Max rows (default 80, max 300).")]);

        Add(cmds, "pc.clipboard_get", "Read current Windows clipboard (text, image uploaded to VM, or file paths). Blocked if a password manager is active.", 20_000);

        Add(cmds, "pc.clipboard_set", "Set Windows clipboard to text, PNG image (base64), or local file paths.", 20_000,
            req: [("kind", "string", "One of: text, image, files.")],
            opt: [
                ("text", "string", "Text content (when kind=text)."),
                ("image_base64", "string", "Base64 PNG image (when kind=image)."),
                ("files", "string", "Newline-separated existing local file paths (when kind=files)."),
            ]);

        Add(cmds, "pc.volume", "Get or set master audio volume (0..100) and mute state.", 15_000,
            opt: [("percent", "integer", "Target volume 0..100; omit to read current volume."), ("mute", "boolean", "Mute (true) or unmute (false).")]);

        Add(cmds, "pc.brightness", "Get or set built-in laptop display brightness (0..100).", 15_000,
            opt: [("percent", "integer", "Target brightness 0..100; omit to read current brightness.")]);

        Add(cmds, "pc.file_open", "Open a safe non-executable user file (in allowed folders) or http/https URL in its default app.", 20_000,
            req: [("target", "string", "Full file path or https:// URL. Executable extensions (.exe, .bat, .ps1, .msi, etc.) are blocked.")]);

        Add(cmds, "pc.downloads", "List recent files in Downloads or save a non-executable file sent from Muse into Downloads/MuseDive (with Mark-of-the-Web).", 20_000,
            req: [("action", "string", "One of: list, save.")],
            opt: [
                ("limit", "integer", "Max files to list (default 25, max 100)."),
                ("filename", "string", "Safe filename without path separators (when action=save)."),
                ("content_base64", "string", "Base64 file bytes, max 2 MiB (when action=save)."),
            ]);

        Add(cmds, "pc.exec", "Run ONLY a pre-approved allowlisted terminal command template configured locally by the owner (never raw shell strings).", 120_000,
            req: [("template_id", "string", "Exact template id approved in MuseDive PC Settings.")],
            opt: [("args", "object", "Key/value map of regex-validated parameters defined by the template.")]);

        Add(cmds, "pc.power", "Request lock, sleep, shutdown, or restart. ALWAYS shows a local confirmation prompt to the owner each time (auto-denies after 30s).", 45_000,
            req: [("action", "string", "One of: lock, sleep, shutdown, restart.")]);

        return cmds;
    }

    private static void Add(
        JsonObject cmds,
        string name,
        string description,
        int timeoutMs,
        (string Name, string Type, string Desc)[]? req = null,
        (string Name, string Type, string Desc)[]? opt = null)
    {
        var reqObj = new JsonObject();
        if (req is not null)
        {
            foreach (var (pName, pType, pDesc) in req)
                reqObj[pName] = new JsonObject { ["type"] = pType, ["description"] = pDesc };
        }
        var optObj = new JsonObject();
        if (opt is not null)
        {
            foreach (var (pName, pType, pDesc) in opt)
                optObj[pName] = new JsonObject { ["type"] = pType, ["description"] = pDesc };
        }
        cmds[name] = new JsonObject
        {
            ["description"] = description,
            ["required"] = reqObj,
            ["optional"] = optObj,
            ["timeout_ms"] = timeoutMs,
        };
    }
}

public static class PcDeviceGuide
{
    public const string Markdown = """
        # MuseDive PC (Windows) Guide

        Use `pc.*` commands to control this Windows PC safely.

        ## Best Practices
        1. **Inspect without screenshots first:** Call `pc.windows` and `pc.screen` (Windows UI Automation tree) to read buttons, menus, tabs, and text fields cleanly without stealing focus or capturing the screen.
        2. **Screenshots only when needed:** Call `pc.screenshot` only when you need visual layout, images, or canvas elements not exposed by UI Automation. Prefer `mode="window"` or `mode="region"` over full-desktop captures.
        3. **Prefer UIA invoke before raw clicks:** When `pc.screen` returns an element with `Invoke`/`Toggle`/`Value` patterns, pass `hwnd` + `element_index` to `pc.click` or `pc.type` so you do not fight the cursor or steal focus.
        4. **Multi-monitor & DPI coordinates:** `pc.monitors` returns every monitor's physical virtual-desktop pixel rectangle (monitors left/above primary have negative coordinates). Pass virtual physical px or specify `monitor_id` for monitor-local coordinates.
        5. **Respect human activity:** If the owner starts typing or moving the mouse, MuseDive auto-pauses and returns `user_active_paused` with `retry_after_ms`. Wait politely instead of retrying aggressively.
        6. **Hard security boundaries:**
           - UAC prompts, elevated Administrator windows (`elevated=true`), and the Windows lock screen cannot be controlled or viewed — ask the owner to handle them.
           - Password fields (`is_password=true`) are redacted as `[password]`, and password managers / MuseDive's own windows are blocked.
           - `pc.exec` only runs templates the owner explicitly added to the local allowlist.
           - `pc.power` (`lock`/`sleep`/`shutdown`/`restart`) always requires the owner's local confirmation click.
        """;
}
