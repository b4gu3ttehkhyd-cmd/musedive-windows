# MuseDive PC (Windows)

Minimal, single-Start/Stop Windows background controller that pairs your Windows 10/11 PC once to **Tofu** (Meta Muse) using the encrypted Muse Gadget SDK protocol (`Noise_XX_25519_AESGCM_SHA256`), so Tofu can work in another window **in the background** while you keep using your mouse, keyboard, and focused apps freely — with strict local safety boundaries under your control.

## Highlights (v0.3.0)

- **Browser CDP Background Tab Control (Chrome / Edge, OFF by default):**
  - **Same-window background tabs & minimized windows:** Tofu can read DOM/text, click (including `<canvas>`/SVG coordinates), type reliably into rich-text editors (Antigravity, ProseMirror, Lexical, React `contenteditable`) via `Input.insertText` with read-back verification, send keys/scrolls, navigate, and capture tab screenshots (`pc.browser_tabs/read/click/type/key/scroll/navigate/screenshot`, also usable inside `pc.batch`) without activating the tab, moving your cursor, stealing focus, or touching the clipboard.
  - **Two opt-in connection routes (localhost `127.0.0.1` only):**
    1. **Existing Chrome 144+ window (keeps all tabs, logins, and extensions):** Open `chrome://inspect/#remote-debugging`, turn on remote debugging, and approve Chrome's one-time prompt when MuseDive connects via `DevToolsActivePort`. MuseDive **never** force-kills or restarts Chrome and **never** adds `--remote-debugging-port` to your default profile.
    2. **Isolated MuseDive Browser:** Click **Launch MuseDive Browser** in **Settings → Permissions & Safety** to open a separate profile in `%LOCALAPPDATA%\MuseDive\browser-profile` bound strictly to `127.0.0.1:<port>`.
    - If neither is enabled, `pc.browser_*` returns `cdp_not_attached` and Tofu falls back cleanly to UI Automation background control.
  - **Browser safety & same-tab yielding:** Always redacts password fields and refuses typing into them, blocks sensitive internal URLs (`chrome://settings/passwords`, `chrome://extensions`, `chrome-extension://`, `devtools://`, `file://`) plus owner-editable blocked domains, and yields (`tab_in_use_by_user`) only when you are actively using that exact visible tab — never while you use another tab in the same window.
- **Background-First Free PC Use:**
  - **Control Mode (owner override):** Choose **`Background-first (Auto)`** *(default)*, **`Background only (Strict)`**, or **`Foreground allowed`** directly from the main window, system tray menu, or Settings. Your local setting always overrides Tofu.
  - **Free use of other apps:** Typing, clicking, scrolling, opening apps, and switching windows elsewhere do **not** pause Tofu's background work on other windows.
  - **Same-window / same-app conflict yielding:** If you click, scroll, type in, or switch focus into the window or app Tofu is working on, MuseDive immediately yields (`window_in_use_by_user`) instead of fighting you for it, and resumes cleanly once you move away.
  - **No silent cursor/focus/clipboard stealing:** Background typing uses UI Automation `ValuePattern` → `oleacc.dll` (`IAccessible`) → verified `WM_CHAR` (**never** touches the shared clipboard). In `auto` mode, foreground `SendInput` fallback is only allowed when you are idle — never while you are actively using the PC.
- **Fast Automation Primitives:**
  - **`pc.batch`:** Run up to 20 ordered steps in a single round trip (including `pc.browser_*` steps with optional top-level `target_id`; every step passes `CommandGate` and yields mid-batch on user conflict; `pc.power` and `pc.exec` are strictly forbidden inside `pc.batch`).
  - **`pc.wait_for`:** Event-driven waits (`SetWinEventHook` / UIA `StructureChanged` & `PropertyChanged`) for windows, elements, or text/value changes instead of slow screenshot polling.
  - **Cached UI Automation (`CacheRequest`) + Scoped Search + Diffs:** Short-TTL per-window cache, stable `element_ref` (`RuntimeId`-validated), scoped `FindAll` (`automation_id`, `control_type`, `query`, `root_ref`, `interactive_only`), and compact `diff=true` / `since_rev` deltas.
  - **Expanded UIA Patterns + Verified Posted Messages:** Supports `Invoke`, `Toggle`, `SelectionItem`, `ExpandCollapse`, `RangeValue`, `Scroll`, `ScrollItem`, `Value`, `Text`, and built-in `oleacc.dll` (`IAccessible`), plus safe window-targeted posted messages verified adaptively (**15 → 30 → 50 → 80 ms**, waking immediately on UIA events) so ignored messages report `unsupported_in_background` honestly.
  - **Smart On-Demand Screenshots:** Background `PrintWindow` (with blank GPU/DRM detection), `around_ref` / `crop` window cropping, and `if_changed` frame hashing that skips encoding and upload when unchanged.
  - **Low-Priority Workers & Latency Telemetry:** UIA walks, captures, and waits run at `BelowNormal` thread priority so foreground apps stay smooth. Every command records `gate/exec/verify/upload` ms in the Audit Log and exposes rolling p50/p95 stats in `device.health` and the main window.
- **Minimal UI, Tray & Cursor Indicator:** One **Start / Stop** button, crisp tray status lamp, optional **Start with Windows**, and the small black fading click-through cursor (`WDA_EXCLUDEFROMCAPTURE`) shown only on foreground pointer actions.
- **One-Time Encrypted Pairing & In-Place Updates:** Pair once over Bluetooth LE or `muse-pairing.json`. Credentials are encrypted at rest via **Windows DPAPI (`CurrentUser`)** in `%LOCALAPPDATA%\MuseDive\` and preserved automatically across upgrades (including v0.1.x / v0.2.x → v0.3.0).

## Hard Security Boundaries

MuseDive PC enforces these limits locally — Tofu cannot override them:

1. **Medium Integrity (`asInvoker`) only:** Never elevates or bypasses UAC, installers, or Windows security prompts. Elevated Administrator windows and the lock screen (`secure_desktop_active`) are refused so you approve them directly.
2. **No passive screen viewing:** Screenshots only run on demand when Tofu explicitly calls `pc.screenshot` or `pc.browser_screenshot`.
3. **Emergency Stop (`Ctrl+Alt+Shift+Esc`):** Immediately cancels in-flight commands (background, CDP, and foreground), releases any held keys/mouse buttons, and pauses the controller.
4. **Blocked Apps, Blocked Browser URLs & Password Protection:** Password managers (`1Password`, `Bitwarden`, `KeePassXC`, etc.), Windows `consent`/`LockApp`/`CredentialUIBroker`, MuseDive's own windows, and sensitive browser URLs/domains are blocked; password fields are always redacted as `[password]`.
5. **Allowlisted Terminal (`pc.exec`) & Confirmed Power (`pc.power`):** `pc.exec` is **OFF by default**, forbidden inside `pc.batch`, and only runs owner-approved executable templates via `ArgumentList` (never raw shell strings). `pc.power` (`lock`/`sleep`/`shutdown`/`restart`) always requires your local confirmation click and is forbidden inside `pc.batch`.
6. **Redacted Audit Log:** Stored daily in `%LOCALAPPDATA%\MuseDive\audit\YYYY-MM-DD.jsonl` with tokens, passwords, and typed text (including `pc.browser_type` and steps inside `pc.batch`) redacted.

## Install & In-Place Updates

1. Download **`MuseDiveSetup-<version>.exe`** from GitHub Actions (**Actions → Build Windows Installer → Artifacts**).
2. Run the installer. It installs per-user into `%LOCALAPPDATA%\Programs\MuseDive\` (no Administrator UAC prompt needed).
3. **Upgrading from v0.1.x / v0.2.x to v0.3.0:** Run the newer `MuseDiveSetup-0.3.*.exe` directly over your existing install. It gracefully closes the running app and preserves `%LOCALAPPDATA%\MuseDive\` (`pairing.dpapi`, `config.json`, terminal allowlist, and audit logs) so you keep your pairing and settings.

## Pairing Once with Tofu (Muse)

1. Open **MuseDive PC** and click **Pair…**.
2. **Option A (Bluetooth LE):** In the Muse mobile app, open **Settings → Gadget SDK**, copy your SDK token (`mgst_…`), paste it into MuseDive PC, click **Start BLE Pairing**, then add your PC in the Muse app.
3. **Option B (`muse-pairing.json` fallback):** Switch to **Import `muse-pairing.json`**, pick your file, let MuseDive verify and encrypt it with DPAPI, and click **Delete Plaintext JSON**.
4. Click **Start**. Close the window to keep MuseDive running quietly in the system tray.

## Optional: Personal Code Signing for GitHub Actions

Without a signing cert, Windows SmartScreen may show "Windows protected your PC" on first run (**More info → Run anyway**). To sign binaries and installers automatically in GitHub Actions:

1. Generate a personal code-signing certificate once in PowerShell:
   ```powershell
   $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=MuseDive Personal" -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(5)
   $pwd = ConvertTo-SecureString -String "<CHOOSE_STRONG_PASSWORD>" -Force -AsPlainText
   Export-PfxCertificate -Cert $cert -FilePath musedive-sign.pfx -Password $pwd
   Export-Certificate -Cert $cert -FilePath musedive-sign.cer
   [Convert]::ToBase64String([IO.File]::ReadAllBytes("musedive-sign.pfx")) | Set-Clipboard
   ```
2. Import `musedive-sign.cer` into **Current User → Trusted Root Certification Authorities** and **Trusted Publishers**.
3. Save `WIN_CERT_PFX_BASE64` and `WIN_CERT_PASSWORD` in GitHub **Settings → Secrets and variables → Actions** and delete `musedive-sign.pfx` from disk.

## Honest Windows Limits

- **Single cursor & foreground focus:** Windows provides one cursor and one foreground window per session; background mode works via UIA + `oleacc.dll` + verified window messages rather than a second cursor.
- **Actions that still require foreground `SendInput` (when idle):** Modifier hotkey chords (`Ctrl+C`, `Alt+Tab`), drag-and-drop (`pc.drag`), `Ctrl+Wheel` zoom (`pc.zoom`), games / DirectX / RawInput apps, custom GPU canvases (Photoshop, WebGL), and **Windows Terminal (`WindowsTerminal.exe`)** whose XAML Islands host ignores unfocused posted typing (use a classic `cmd.exe`/`powershell.exe` console, allowlisted `pc.exec`, or foreground mode when idle).
- **Minimized windows:** DWM stops rendering minimized windows; call `pc.window(action="restore_background")` first to unminimize without stealing focus.
- **Single-instance self-activating apps:** Launching Chrome, Edge, VS Code, or Spotify via `pc.open(mode="background")` uses `SW_SHOWNOACTIVATE`, but some single-instance apps activate themselves anyway; MuseDive detects this and honestly reports `focus_touched: true`.
- **UAC & Administrator apps / external monitor brightness / BLE Peripheral drivers:** Medium-IL apps cannot control UAC or Administrator windows; WMI brightness applies to built-in laptop panels; use `muse-pairing.json` import if a PC Bluetooth adapter lacks BLE Peripheral role.

## Building Locally

Requires `.NET 8 SDK`:

```bash
dotnet test MuseDive.sln -c Release
dotnet build MuseDive.sln -c Release
```
