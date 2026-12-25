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

        Add(cmds, "device.health", "Report MuseDive PC status: input mode, monitors, DPI scales, battery, network/VPN, foreground app, pause state, latency stats (p50/p95/slowest), and safety limits.", 15_000);
        Add(cmds, "device.guide", "Return the Markdown guide explaining how to control this Windows PC fast and in the background without disturbing the owner.", 15_000);
        Add(cmds, "pc.status", "Alias of device.health: live battery, network/VPN, monitors, input mode, latency stats, and controller state.", 15_000);

        Add(cmds, "pc.monitors", "List all connected monitors with id, primary flag, physical virtual-desktop pixel bounds, work area, and DPI scale.", 15_000);

        Add(cmds, "pc.windows", "List visible top-level windows with hwnd, title, process, pid, bounds_px, monitor_id, state, focused, and elevated flag.", 15_000);

        Add(cmds, "pc.window", "Manage a window: focus (foreground only), restore_background (unminimize without stealing focus), move, resize, minimize, maximize, restore, or graceful close.", 20_000,
            req: [("hwnd", "integer", "Window handle from pc.windows."), ("action", "string", "One of: focus, restore_background, move, resize, minimize, maximize, restore, close.")],
            opt: [
                ("mode", "string", "Optional: background, foreground, or auto (default follows owner setting)."),
                ("x", "integer", "Target left x in virtual px (for move)."),
                ("y", "integer", "Target top y in virtual px (for move)."),
                ("width", "integer", "Target width in px (for resize)."),
                ("height", "integer", "Target height in px (for resize)."),
            ]);

        Add(cmds, "pc.screen", "Read the cached Windows UI Automation tree of a target or active window without stealing focus or taking a screenshot. Supports scoped search, stable element_ref, and compact diffs. Password fields are redacted as [password].", 20_000,
            opt: [
                ("hwnd", "integer", "Window handle from pc.windows (recommended for background work; defaults to foreground window)."),
                ("max_nodes", "integer", "Max UI elements to return (default 250, max 1000)."),
                ("query", "string", "Case-insensitive substring filter on element name, automation_id, or value."),
                ("automation_id", "string", "Exact UIA AutomationId filter (fast native scoped search)."),
                ("control_type", "string", "UIA ControlType filter, e.g. Button, Edit, TabItem, MenuItem, ListItem, CheckBox, Slider."),
                ("interactive_only", "boolean", "Only return elements exposing actionable UIA patterns (default false)."),
                ("root_ref", "string", "Stable element ref from an earlier pc.screen call to walk only that subtree."),
                ("max_depth", "integer", "Maximum tree depth to walk (1..20)."),
                ("force_refresh", "boolean", "Bypass short-TTL cache and walk fresh (default false)."),
                ("diff", "boolean", "Return only added/changed/removed elements when since_rev matches previous snapshot (default false)."),
                ("since_rev", "integer", "Previous tree_rev from pc.screen for diff=true."),
                ("compact", "boolean", "Omit empty/false fields for minimal payload size (default false)."),
            ]);

        Add(cmds, "pc.screenshot", "Capture an on-demand JPEG screenshot (only when needed for visuals/icons). Supports background PrintWindow, cropping around an element_ref, and skipping unchanged captures via if_changed.", 30_000,
            opt: [
                ("mode", "string", "One of: full (default), monitor, window (background PrintWindow without stealing focus), region."),
                ("monitor_id", "string", "Monitor id from pc.monitors (when mode=monitor)."),
                ("hwnd", "integer", "Window handle from pc.windows (when mode=window)."),
                ("x", "integer", "Region left x in virtual px (when mode=region)."),
                ("y", "integer", "Region top y in virtual px (when mode=region)."),
                ("width", "integer", "Region width in px (when mode=region)."),
                ("height", "integer", "Region height in px (when mode=region)."),
                ("crop", "object", "Optional window-local crop {x, y, width, height} when mode=window."),
                ("around_ref", "string", "Optional stable element_ref to tightly crop around when mode=window."),
                ("around_padding_px", "integer", "Padding around around_ref in px (default 24)."),
                ("if_changed", "boolean", "Skip encoding/upload and return unchanged=true if frame hash matches since_hash (default false)."),
                ("since_hash", "string", "Previous screenshot hash to compare against when if_changed=true."),
                ("quality", "number", "JPEG quality 0.3..0.85 (default 0.65)."),
                ("max_side", "integer", "Max longest side in px (default 1440, range 320..2560)."),
                ("include_image", "boolean", "Include inline data_base64 if under 256 KiB budget (default true)."),
                ("upload", "boolean", "Upload full capture to gadget-data/windows-screen.jpg (default true)."),
            ]);

        Add(cmds, "pc.click", "Background-first click or UIA action (invoke, toggle, select, expand, collapse, scroll_into_view, range_set, legacy_default). Targets hwnd without moving cursor or stealing focus when possible; reports route, focus_touched, and cursor_touched.", 20_000,
            opt: [
                ("mode", "string", "Optional: background, foreground, or auto (default follows owner setting; auto never steals mouse while owner is active)."),
                ("hwnd", "integer", "Target window handle from pc.windows (required for background mode)."),
                ("element_ref", "string", "Stable element ref from pc.screen (preferred over element_index)."),
                ("element_index", "integer", "UI element index from pc.screen."),
                ("action", "string", "Optional UIA action: invoke, toggle, select, expand, collapse, scroll_into_view, range_set, legacy_default."),
                ("range_value", "number", "Target numeric value when action=range_set (for sliders/RangeValue controls)."),
                ("x", "number", "Horizontal coordinate (virtual physical px, or monitor-local if monitor_id given)."),
                ("y", "number", "Vertical coordinate (virtual physical px, or monitor-local if monitor_id given)."),
                ("monitor_id", "string", "Optional monitor id from pc.monitors; treats x,y as monitor-local."),
                ("use_dip", "boolean", "Interpret x,y as DPI-independent pixels instead of physical px (default false)."),
                ("button", "string", "left (default), right, or middle."),
                ("double", "boolean", "Double-click (default false)."),
                ("clicks", "integer", "Click count 1..3 (overrides double)."),
                ("modifiers", "string", "Optional modifier keys joined by + (requires foreground mode)."),
            ]);

        Add(cmds, "pc.drag", "Drag smoothly from (from_x, from_y) to (to_x, to_y). Requires foreground SendInput (refused in strict background mode or while owner is active).", 25_000,
            req: [
                ("from_x", "number", "Start x."),
                ("from_y", "number", "Start y."),
                ("to_x", "number", "End x."),
                ("to_y", "number", "End y."),
            ],
            opt: [
                ("mode", "string", "Optional: background, foreground, or auto."),
                ("monitor_id", "string", "Optional monitor id; coordinates are monitor-local."),
                ("button", "string", "left (default), right, or middle."),
                ("duration_ms", "integer", "Drag duration in ms (100..4000, default 350)."),
            ]);

        Add(cmds, "pc.scroll", "Background-first scroll (UIA ScrollPattern or verified WM_MOUSEWHEEL/WM_MOUSEHWHEEL to target hwnd) with idle-only foreground fallback.", 15_000,
            opt: [
                ("mode", "string", "Optional: background, foreground, or auto."),
                ("hwnd", "integer", "Target window handle for background scroll."),
                ("element_ref", "string", "Optional UIA scrollable element ref."),
                ("element_index", "integer", "Optional UIA scrollable element index."),
                ("x", "number", "Optional virtual x to target/hover."),
                ("y", "number", "Optional virtual y to target/hover."),
                ("monitor_id", "string", "Optional monitor id for x,y."),
                ("delta_y", "integer", "Vertical notches: positive scrolls up, negative scrolls down."),
                ("delta_x", "integer", "Horizontal notches: positive scrolls right, negative scrolls left."),
            ]);

        Add(cmds, "pc.zoom", "Zoom in or out using Ctrl+MouseWheel (requires foreground SendInput; refused in strict background mode or while owner is active).", 15_000,
            req: [("steps", "integer", "Positive zooms in (e.g. 2), negative zooms out (e.g. -2), range -10..10.")],
            opt: [
                ("mode", "string", "Optional: background, foreground, or auto."),
                ("x", "number", "Optional virtual x."),
                ("y", "number", "Optional virtual y."),
                ("monitor_id", "string", "Optional monitor id for x,y."),
            ]);

        Add(cmds, "pc.type", "Background-first UTF-8 typing via UIA ValuePattern, LegacyIAccessible, or verified WM_CHAR (NEVER uses shared clipboard). Falls back to foreground SendInput only when idle.", 30_000,
            req: [("text", "string", "Exact UTF-8 text to type (supports English, CJK, emoji, newlines).")],
            opt: [
                ("mode", "string", "Optional: background, foreground, or auto."),
                ("hwnd", "integer", "Target window handle for background typing."),
                ("element_ref", "string", "Optional stable element ref from pc.screen."),
                ("element_index", "integer", "Optional element index from pc.screen."),
                ("enter", "boolean", "Press Enter after typing (default false)."),
                ("clear", "boolean", "Replace/clear existing text before typing (default false)."),
            ]);

        Add(cmds, "pc.key", "Press a key, hotkey combo, or media key. Simple non-modifier keys (enter, tab, esc, backspace, arrows) work in background via verified posted messages; modifier chords require foreground.", 15_000,
            req: [("key", "string", "Key name or chord joined by +.")],
            opt: [
                ("mode", "string", "Optional: background, foreground, or auto."),
                ("hwnd", "integer", "Target window handle for background key press."),
            ]);

        Add(cmds, "pc.wait_for", "Event-driven local wait for a window, UI element, or text/value to appear, disappear, or change — avoids slow screenshot/screen polling loops.", 25_000,
            req: [("kind", "string", "One of: window, element, value, text.")],
            opt: [
                ("hwnd", "integer", "Target window handle (required for element/value/text; optional for window)."),
                ("title_contains", "string", "Substring match on window title (for kind=window)."),
                ("process", "string", "Process name filter (for kind=window)."),
                ("state", "string", "Optional window state filter: normal, maximized, minimized (for kind=window)."),
                ("name_contains", "string", "Substring match on UI element name (for element/value/text)."),
                ("automation_id", "string", "Exact UIA AutomationId (for element/value/text)."),
                ("control_type", "string", "UIA ControlType filter (for element/value/text)."),
                ("element_ref", "string", "Stable element_ref from pc.screen (for value/text)."),
                ("contains", "string", "Expected substring in element name/value/text (for value/text)."),
                ("changed_from", "string", "Wait until element value/text differs from this string (for value/text)."),
                ("absent", "boolean", "If true, wait until matching window/element disappears (default false)."),
                ("timeout_ms", "integer", "Wait timeout in ms (250..20000, default 5000)."),
            ]);

        Add(cmds, "pc.batch", "Execute a short ordered sequence (up to 20 steps) in one round trip. Every step passes CommandGate and yields immediately if the owner uses the target window. Disallows pc.power, pc.exec, and nested pc.batch.", 65_000,
            req: [("steps", "array", "Array of {command, params} objects (supported: pc.click, pc.type, pc.key, pc.scroll, pc.zoom, pc.drag, pc.window, pc.open, pc.screen, pc.screenshot, pc.wait_for, sleep).")],
            opt: [
                ("mode", "string", "Default mode applied to steps that omit mode: background, foreground, or auto."),
                ("hwnd", "integer", "Default target hwnd applied to steps that omit hwnd."),
                ("stop_on_error", "boolean", "Stop immediately when a step fails or yields (default true)."),
                ("return_screen", "string", "Optional final screen snapshot on default hwnd: none (default), diff, or summary."),
                ("since_rev", "integer", "Optional tree_rev used when return_screen=diff."),
            ]);

        Add(cmds, "pc.apps", "List installed Start Menu / App Paths applications available to open.", 20_000,
            opt: [("filter", "string", "Optional case-insensitive substring filter.")]);

        Add(cmds, "pc.open", "Open an installed application. In background/auto mode launches with SW_SHOWNOACTIVATE and reports whether the app self-activated (focus_touched).", 20_000,
            req: [("name", "string", "App name from pc.apps (e.g. Chrome, Notepad, VS Code, Spotify).")],
            opt: [("mode", "string", "Optional: background, foreground, or auto.")]);

        Add(cmds, "pc.processes", "List running processes with pid, name, main window title, memory MB, and elevated status.", 15_000,
            opt: [("filter", "string", "Optional substring filter."), ("limit", "integer", "Max rows (default 80, max 300).")]);

        Add(cmds, "pc.clipboard_get", "Read current Windows clipboard (text, image uploaded to VM, or file paths). Blocked if a password manager is active.", 20_000);

        Add(cmds, "pc.clipboard_set", "Set Windows clipboard to text, PNG image (base64), or local file paths. Blocked in strict background-only mode to protect the owner's clipboard.", 20_000,
            req: [("kind", "string", "One of: text, image, files.")],
            opt: [
                ("mode", "string", "Optional: foreground or auto (background is rejected to protect shared clipboard)."),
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

        Add(cmds, "pc.exec", "Run ONLY a pre-approved allowlisted terminal command template configured locally by the owner (never raw shell strings; OFF by default; forbidden in pc.batch).", 120_000,
            req: [("template_id", "string", "Exact template id approved in MuseDive PC Settings.")],
            opt: [("args", "object", "Key/value map of regex-validated parameters defined by the template.")]);

        Add(cmds, "pc.power", "Request lock, sleep, shutdown, or restart. ALWAYS shows a local confirmation prompt to the owner each time (auto-denies after 30s; forbidden in pc.batch).", 45_000,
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
        # MuseDive PC (Windows v0.2) Guide

        Use `pc.*` commands to control this Windows PC **fast and in the background** so the owner can keep using their mouse, keyboard, and focused window freely.

        ## Background-First Workflow (Default)
        1. **Always pass `hwnd` from `pc.windows`:** Targeting a specific `hwnd` lets `pc.screen`, `pc.click`, `pc.type`, `pc.scroll`, `pc.key`, `pc.wait_for`, and `pc.screenshot(mode="window")` operate without stealing focus or moving the real cursor.
        2. **Use UI Automation + stable `element_ref` first:** Call `pc.screen(hwnd=..., interactive_only=true)` or scoped filters (`automation_id`, `control_type`, `query`, `root_ref`). Pass `element_ref` back to `pc.click` (supports `invoke`, `toggle`, `select`, `expand`, `collapse`, `scroll_into_view`, `range_set`, `legacy_default`), `pc.type`, or `pc.scroll`.
        3. **Use `pc.batch` & `pc.wait_for` for speed:** Combine short multi-step flows (e.g. type + click + wait_for) into one `pc.batch` call instead of separate turns. Use `pc.wait_for` (event-driven) instead of polling with screenshots.
        4. **Keep payloads compact:** Use `pc.screen(diff=true, since_rev=N, compact=true)` for incremental UI updates, and `pc.screenshot(mode="window", if_changed=true, since_hash=..., around_ref=...)` only when visual inspection is actually needed.
        5. **Respect owner conflicts (`window_in_use_by_user`) and free PC use:**
           - Background work on *other* windows runs normally even while the owner is typing or moving the mouse.
           - If the owner clicks, types in, or focuses the **same window/app** you are targeting, MuseDive immediately yields (`code="window_in_use_by_user"`, `retry_after_ms`) — wait politely instead of fighting them.
           - In `auto` mode, MuseDive **never** falls back to foreground `SendInput` while the owner is active.
           - Every action reports `route`, `background`, `focus_touched`, `cursor_touched`, and `verified`. If `code="unsupported_in_background"`, tell the owner or wait until they are idle if foreground input is permitted.
        6. **Hard security boundaries:**
           - UAC prompts, elevated Administrator windows (`elevated=true`), and the Windows lock screen cannot be controlled or viewed.
           - Password fields (`is_password=true`) are redacted as `[password]`, and password managers / MuseDive's own windows are blocked.
           - Background typing never uses the shared clipboard.
           - `pc.exec` is off by default and forbidden inside `pc.batch`.
           - `pc.power` always requires the owner's local confirmation click and is forbidden inside `pc.batch`.
        """;
}
