# MuseDive PC (Windows)

Minimal, single-Start/Stop Windows background controller that pairs your Windows 10/11 PC once to **Tofu** (Meta Muse) using the encrypted Muse Gadget SDK protocol (`Noise_XX_25519_AESGCM_SHA256`), so Tofu can control your laptop without repeated "allow, allow, allow" prompts — while keeping strict local safety boundaries under your control.

## Highlights

- **Minimal UI & System Tray:** One **Start / Stop** button with a crisp status lamp (`Stopped` / `Connecting` / `Connected` / `Paused`), optional **Start with Windows**, and a small black fading click-through cursor indicator (`WDA_EXCLUDEFROMCAPTURE`).
- **One-Time Encrypted Pairing:** Pair once over built-in Windows Bluetooth LE (`Pairing` → **Bluetooth Pairing**) or import `muse-pairing.json` as a fallback. Credentials are encrypted at rest with **Windows DPAPI (`CurrentUser`)** and survive in-place updates.
- **Full Desktop Control (`pc.*`):**
  - **Multi-monitor & Per-Monitor DPI v2:** Full virtual-desktop bounds (including negative coordinates for left/top monitors) and `pc.monitors`.
  - **Window Management (`pc.windows`, `pc.window`):** List visible windows (excluding cloaked UWP/virtual-desktop windows), focus, move, resize, minimize, maximize, restore, and graceful close.
  - **UI Automation First (`pc.screen`):** Read buttons, tabs, text fields, and invoke/toggle/select/set-value **without stealing focus or taking screenshots**. Password fields are automatically redacted as `[password]`.
  - **On-Demand Screenshots Only (`pc.screenshot`):** Never runs passively. Supports `full`, `monitor`, `window` (`PrintWindow` without stealing focus), and `region`, uploaded to `gadget-data/windows-screen.jpg`.
  - **Pointer & Keyboard (`pc.click`, `pc.drag`, `pc.scroll`, `pc.zoom`, `pc.type`, `pc.key`):** Left/right/middle/double/triple click + modifiers, smooth drag, vertical & horizontal scroll, `Ctrl+Wheel` zoom, Unicode typing, hotkey chords, and media keys.
  - **Apps, Processes, Clipboard, Audio, Brightness, Health:** `pc.apps`, `pc.open`, `pc.processes`, `pc.clipboard_get` / `pc.clipboard_set` (text, PNG images, file lists), `pc.volume` (Core Audio), `pc.brightness` (laptop WMI), and `device.health` / `pc.status` (battery + network/VPN).
  - **Safe Files, Downloads, Allowlisted Terminal, Confirmed Power:**
    - `pc.file_open`: Opens safe non-executable user files (inside allowed folders) or `http`/`https` URLs; blocks `.exe`, `.bat`, `.ps1`, `.msi`, scripts, etc.
    - `pc.downloads`: Lists `Downloads` or saves non-executable files into `Downloads\MuseDive\` with NTFS Mark-of-the-Web (`Zone.Identifier`, `ZoneId=3`).
    - `pc.exec`: **OFF by default.** Never runs raw shell strings — only executes user-approved templates from your local allowlist using `ProcessStartInfo.ArgumentList` + regex-validated arguments.
    - `pc.power`: `lock`, `sleep`, `shutdown`, `restart` **ALWAYS** show a local human-only confirmation prompt (auto-denies after 30 s, verifies genuine non-injected input).
- **Resilient & Self-Healing:** Reconnects automatically after laptop sleep/wake, Wi-Fi/Ethernet switches, and VPN changes; registers Windows crash restart + bounded self-restart.

## Hard Security Boundaries

MuseDive PC enforces these limits locally — Tofu cannot override them:

1. **Medium Integrity (`asInvoker`) only:** MuseDive never elevates and never bypasses UAC, installers, or Windows security prompts. Elevated Administrator windows and the Windows lock screen (`secure_desktop_active`) are refused so you approve them directly.
2. **No passive screen viewing:** Screenshots are only taken when Tofu explicitly calls `pc.screenshot` while the controller is running and unpaused.
3. **Human-First Auto-Pause & Emergency Stop:** Typing or moving your mouse pauses remote control automatically (4 s default cooldown, ignoring MuseDive's own injected events). Press **`Ctrl+Alt+Shift+Esc`** anytime (customizable) to immediately abort in-flight actions, release any held keys/mouse buttons, and pause.
4. **Blocked Apps & Password Protection:** Password managers (`1Password`, `Bitwarden`, `KeePassXC`, etc.), Windows `consent`/`LockApp`/`CredentialUIBroker`, and MuseDive's own windows cannot be read, screenshotted, or clicked remotely.
5. **Redacted Audit Log:** Every command is logged locally in `%LOCALAPPDATA%\MuseDive\audit\YYYY-MM-DD.jsonl` with tokens, passwords, and typed text automatically redacted.

## Install & In-Place Updates

1. Download **`MuseDiveSetup-<version>.exe`** from the latest GitHub Actions run (**Actions → Build Windows Installer → Artifacts**).
2. Run the installer. It installs per-user into `%LOCALAPPDATA%\Programs\MuseDive\` (no Administrator UAC prompt needed).
3. **Upgrading:** Just run any newer `MuseDiveSetup-*.exe` directly over the existing install. It signals the running app to close cleanly and preserves `%LOCALAPPDATA%\MuseDive\` (`pairing.dpapi`, `config.json`, terminal allowlist, and audit logs) so you never lose your pairing or settings.

## Pairing Once with Tofu (Muse)

1. Open **MuseDive PC** and click **Pair…**.
2. **Option A (Bluetooth LE):** Open the Muse mobile app → **Settings → Gadget SDK** → copy your SDK token (`mgst_…`), paste it into MuseDive PC, click **Start BLE Pairing**, then choose **Add Gadget** in the Muse app and pick your PC.
3. **Option B (`muse-pairing.json` fallback):** If your PC's Bluetooth driver does not support BLE Peripheral mode, switch to the **Import `muse-pairing.json`** tab, select your pairing file, let MuseDive verify and encrypt it with Windows DPAPI, and click **Delete Plaintext JSON**.
4. Click **Start** on the main window. When the status lamp turns green (**Connected to Tofu**), you can close the window to the system tray and talk to Tofu normally.

To revoke access at any time, open **Settings & Audit Log → Pairing & Security → Unpair & Revoke This PC** (and optionally remove the gadget in the Muse app).

## Optional: Personal Code Signing for GitHub Actions

Without a code-signing certificate, Windows SmartScreen may show "Windows protected your PC" on the first install (click **More info → Run anyway**). If you want signed binaries and installers automatically from GitHub Actions:

1. On your Windows laptop, generate a personal code-signing certificate once in PowerShell:
   ```powershell
   $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=MuseDive Personal" -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(5)
   $pwd = ConvertTo-SecureString -String "<CHOOSE_STRONG_PASSWORD>" -Force -AsPlainText
   Export-PfxCertificate -Cert $cert -FilePath musedive-sign.pfx -Password $pwd
   Export-Certificate -Cert $cert -FilePath musedive-sign.cer
   [Convert]::ToBase64String([IO.File]::ReadAllBytes("musedive-sign.pfx")) | Set-Clipboard
   ```
2. Import `musedive-sign.cer` into **Current User → Trusted Root Certification Authorities** and **Trusted Publishers** on your laptop (one-time trust).
3. Add two GitHub repository secrets (**Settings → Secrets and variables → Actions**):
   - `WIN_CERT_PFX_BASE64`: the base64 string copied above
   - `WIN_CERT_PASSWORD`: the password you chose
4. Delete `musedive-sign.pfx` from disk once saved in your password manager / GitHub Secrets. Never commit `.pfx` files to Git.

## Honest Windows Limits

- **UAC & Administrator windows:** Windows UIPI blocks Medium-IL apps from clicking or typing into Administrator windows or UAC prompts. Handle those directly yourself.
- **External monitor brightness:** `pc.brightness` uses Windows WMI (`WmiMonitorBrightness`), which works on built-in laptop panels; external HDMI/DisplayPort monitors that lack WMI brightness support will report `brightness_not_supported_on_this_display`.
- **Bluetooth Peripheral support:** Some older PC Bluetooth USB dongles do not expose WinRT BLE Peripheral role; use the built-in `muse-pairing.json` import tab on those machines.
- **Background focus-free control:** `pc.screen` + UIA `Invoke`/`Toggle`/`Value` and `pc.screenshot (mode="window")` work without stealing focus on standard Win32/WPF/UWP/Chrome windows, whereas raw mouse clicks (`pc.click`) and typing (`pc.type`) always target the real desktop input stream.

## Building Locally

Requires `.NET 8 SDK` (Windows 10/11 for running; builds cross-platform with `EnableWindowsTargeting=true`):

```bash
dotnet test MuseDive.sln -c Release
dotnet build MuseDive.sln -c Release
```
