; MuseDive PC — Per-User Updatable Windows Installer (Inno Setup 6)
; Installs to %LOCALAPPDATA%\Programs\MuseDive without UAC elevation and preserves
; %LOCALAPPDATA%\MuseDive (DPAPI pairing tokens, config.json, terminal allowlist, audit logs) across upgrades.

#ifndef MyAppVersion
  #define MyAppVersion "0.1.0"
#endif

#ifndef PublishDir
  #define PublishDir "..\publish\win-x64"
#endif

#define MyAppName "MuseDive PC"
#define MyAppExeName "MuseDive.exe"
#define MyAppPublisher "MuseDive"

[Setup]
; Fixed AppId ensures seamless in-place upgrades without uninstalling or losing pairing/settings.
AppId={{7E8E6C54-2E92-4D9C-B1F6-2C93B3F9E4A1}}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\MuseDive
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
; Per-user install (Medium IL, no Administrator prompt required).
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=commandline
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=Output
OutputBaseFilename=MuseDiveSetup-{#MyAppVersion}
SetupIconFile=..\src\MuseDive.App\Assets\musedive.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=force
CloseApplicationsFilter=*.exe,*.dll
RestartApplications=no
VersionInfoVersion={#MyAppVersion}.0

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "autostart"; Description: "Start MuseDive PC minimized when I sign in to Windows"; GroupDescription: "Startup:"; Flags: unchecked

[Files]
Source: "{#PublishDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "MuseDive"; ValueData: """{app}\{#MyAppExeName}"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent

[Code]
const
  EVENT_MODIFY_STATE = $0002;

function OpenEventW(dwDesiredAccess: Cardinal; bInheritHandle: Boolean; lpName: string): THandle;
  external 'OpenEventW@kernel32.dll stdcall';
function SetEvent(hEvent: THandle): Boolean;
  external 'SetEvent@kernel32.dll stdcall';
function CloseHandle(hObject: THandle): Boolean;
  external 'CloseHandle@kernel32.dll stdcall';

function InitializeSetup(): Boolean;
var
  ExitEvt: THandle;
begin
  // Ask any running MuseDive PC instance to disconnect and exit cleanly before in-place upgrade.
  ExitEvt := OpenEventW(EVENT_MODIFY_STATE, False, 'Local\MuseDive-PC-Exit');
  if ExitEvt <> 0 then
  begin
    SetEvent(ExitEvt);
    CloseHandle(ExitEvt);
    Sleep(1200);
  end;
  Result := True;
end;
