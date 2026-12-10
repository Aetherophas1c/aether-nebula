; Aether Nebula 1.5.0 (Aetherophasic) — Windows x64 Distributable Installer (Inno Setup 6)
; Zero personal data: packages ONLY Nebula.exe, Xray-core,
; Mihomo companion core, self-compiled fingerprint-chromium, setup_firewall.ps1,
; clean config.local.json template, and official Microsoft Edge WebView2 Bootstrapper.
; Community Mods (e.g. ai_login, gpt_reset) are installed on demand via the Mod Store.

#define MyAppName "Aether Nebula"
#define MyAppVersion "1.5.0"
#define MyAppPublisher "Aetherophasic"
#define MyAppExeName "Nebula.exe"
#ifndef MyAppArch
  #define MyAppArch "x64"
#endif
#ifndef StagingDir
  #define StagingDir "staging"
#endif

[Setup]
AppId={{B7E4E5A9-8F3D-4B2C-A9E7-5E1B9C6F3D01}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
PrivilegesRequired=admin
MinVersion=10.0
#if MyAppArch == "arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
OutputBaseFilename=Aether-Nebula-Setup-{#MyAppVersion}-arm64
#else
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputBaseFilename=Aether-Nebula-Setup-{#MyAppVersion}
#endif
Compression=lzma2/normal
SolidCompression=yes
WizardStyle=modern
OutputDir=..\dist
SetupIconFile=nebula.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName} {#MyAppVersion}
DisableProgramGroupPage=auto

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式 (Create a desktop shortcut)"; GroupDescription: "快捷方式 (Shortcuts):"
Name: "storagemode\local"; Description: "开箱即用本地模式 — 自动创建 %LOCALAPPDATA%\Nebula\Vault（推荐）"; GroupDescription: "数据存储模式 (Vault Storage Mode):"; Flags: exclusive
Name: "storagemode\veracrypt"; Description: "高安全 VeraCrypt 加密盘模式 — 默认指向 Z:/（需自行挂载加密卷）"; GroupDescription: "数据存储模式 (Vault Storage Mode):"; Flags: exclusive unchecked

[Dirs]
; Allow standard users to install/remove/hot-reload third-party Mods without UAC prompts
Name: "{app}\mods"; Permissions: users-modify

[Files]
; Core single-file zero-console desktop executable
Source: "{#StagingDir}\Nebula.exe"; DestDir: "{app}"; Flags: ignoreversion

; Optional built-in Mods (empty by default; community Mods install via Mod Store)
Source: "{#StagingDir}\mods\*"; DestDir: "{app}\mods"; Excludes: "__pycache__,*.pyc,*.pyo,*.db,*.sqlite,*.sqlite3"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist; Permissions: users-modify

; Clean config.local.json template (users-modify so standard users can switch vault paths inside the app)
Source: "{#StagingDir}\config.local.json"; DestDir: "{app}"; Flags: ignoreversion; Permissions: users-modify

; Verified official Xray-core and Mihomo companion binaries (arch-gated before ISCC)
Source: "{#StagingDir}\bin\xray.exe"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "{#StagingDir}\bin\mihomo.exe"; DestDir: "{app}\bin"; Flags: ignoreversion

; Self-compiled fingerprint-chromium runtime (all files, excluding any debug .pdb)
Source: "{#StagingDir}\bin\chromium\*"; DestDir: "{app}\bin\chromium"; Excludes: "*.pdb"; Flags: ignoreversion recursesubdirs createallsubdirs

; Bundled three-OS process-private font packs (windows / macos / linux / common)
Source: "{#StagingDir}\bin\fonts\*"; DestDir: "{app}\bin\fonts"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist; Permissions: users-modify

; Windows Firewall physical non-loopback kill-switch helper
Source: "{#StagingDir}\scripts\setup_firewall.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion

; Official Microsoft Edge WebView2 Evergreen Bootstrapper (only extracted & executed if runtime is missing)
Source: "redist\MicrosoftEdgeWebview2Setup.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall; Check: NeedsWebView2Install

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"
Name: "{group}\卸载 {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
; 1. Install Microsoft Edge WebView2 Runtime silently ONLY if not already present
Filename: "{tmp}\MicrosoftEdgeWebview2Setup.exe"; Parameters: "/silent /install"; StatusMsg: "正在安装 Microsoft Edge WebView2 运行时..."; Flags: runhidden waituntilterminated; Check: NeedsWebView2Install

; 2. Apply Windows Firewall physical kill-switch blocking all non-loopback outbound traffic from chrome.exe
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\setup_firewall.ps1"" -Action Apply -ChromePath ""{app}\bin\chromium\chrome.exe"""; StatusMsg: "正在配置 Windows 防火墙浏览器防直连物理锁..."; Flags: runhidden waituntilterminated

; 3. Optional post-install launch as the original non-elevated user
Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Description: "立即启动 {#MyAppName}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
; Cleanly remove the Windows Firewall physical kill-switch rule on uninstall
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\setup_firewall.ps1"" -Action Remove -ChromePath ""{app}\bin\chromium\chrome.exe"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveNebulaFirewallRule"

[Code]
const
  WEBVIEW2_CLIENT_GUID = '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';

function HasWebView2Version(const RootKey: Integer; const SubKey: String): Boolean;
var
  VersionStr: String;
begin
  Result := False;
  if RegQueryStringValue(RootKey, SubKey, 'pv', VersionStr) then
  begin
    VersionStr := Trim(VersionStr);
    if (VersionStr <> '') and (VersionStr <> '0.0.0.0') then
      Result := True;
  end;
end;

function NeedsWebView2Install(): Boolean;
begin
  if HasWebView2Version(HKEY_LOCAL_MACHINE, 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\' + WEBVIEW2_CLIENT_GUID) then
  begin
    Result := False;
    Exit;
  end;
  if HasWebView2Version(HKEY_LOCAL_MACHINE, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\' + WEBVIEW2_CLIENT_GUID) then
  begin
    Result := False;
    Exit;
  end;
  if HasWebView2Version(HKEY_CURRENT_USER, 'Software\Microsoft\EdgeUpdate\Clients\' + WEBVIEW2_CLIENT_GUID) then
  begin
    Result := False;
    Exit;
  end;
  Result := True;
end;

function JsonEscapePath(const RawPath: String): String;
var
  I, Code: Integer;
  Ch: Char;
  Escaped: String;
begin
  Escaped := '';
  for I := 1 to Length(RawPath) do
  begin
    Ch := RawPath[I];
    Code := Ord(Ch);
    if Ch = '\' then
      Escaped := Escaped + '/'
    else if Ch = '"' then
      Escaped := Escaped + '\"'
    else if Code = 8 then
      Escaped := Escaped + '\b'
    else if Code = 9 then
      Escaped := Escaped + '\t'
    else if Code = 10 then
      Escaped := Escaped + '\n'
    else if Code = 12 then
      Escaped := Escaped + '\f'
    else if Code = 13 then
      Escaped := Escaped + '\r'
    else if (Code < 32) or (Code > 127) then
      Escaped := Escaped + Format('\u%.4x', [Code])
    else
      Escaped := Escaped + Ch;
  end;
  Result := Escaped;
end;

procedure WriteCleanLocalConfig(const VaultRoot: String);
var
  ConfigPath: String;
  Lines: TArrayOfString;
begin
  ConfigPath := ExpandConstant('{app}\config.local.json');
  SetArrayLength(Lines, 9);
  Lines[0] := '{';
  Lines[1] := '  "vault_root": "' + JsonEscapePath(VaultRoot) + '",';
  Lines[2] := '  "chrome_exe": "bin/chromium/chrome.exe",';
  Lines[3] := '  "xray_exe": "bin/xray.exe",';
  Lines[4] := '  "mihomo_exe": "bin/mihomo.exe",';
  Lines[5] := '  "port_start": 20001,';
  Lines[6] := '  "port_end": 29999,';
  Lines[7] := '  "ip_check_url": "https://speed.cloudflare.com/meta"';
  Lines[8] := '}';
  SaveStringsToUTF8FileWithoutBOM(ConfigPath, Lines, False);
end;

function HasGamingOverlayHandler(): Boolean;
var
  SubKeys: TArrayOfString;
  I: Integer;
  CmdVal: String;
begin
  Result := False;
  if RegGetSubkeyNames(
    HKEY_CURRENT_USER,
    'Software\Classes\Extensions\ContractId\Windows.Protocol\PackageId',
    SubKeys
  ) then
  begin
    for I := 0 to GetArrayLength(SubKeys) - 1 do
    begin
      if Pos('microsoft.xboxgamingoverlay', LowerCase(SubKeys[I])) = 1 then
      begin
        Result := True;
        Exit;
      end;
    end;
  end;
  if RegQueryStringValue(HKEY_CLASSES_ROOT, 'ms-gamingoverlay\shell\open\command', '', CmdVal) and (Trim(CmdVal) <> '') then
  begin
    Result := True;
    Exit;
  end;
  if RegQueryStringValue(HKEY_CLASSES_ROOT, 'ms-gamingoverlay\shell\open\command', 'DelegateExecute', CmdVal) and (Trim(CmdVal) <> '') then
  begin
    Result := True;
    Exit;
  end;
end;

procedure SuppressMissingGameBarPopupIfNeeded();
begin
  { On Win10 LTSC / debloated systems lacking Xbox Game Bar, disable HKCU GameDVR
    so launching WebView2 or Chromium does not trigger the ms-gamingoverlay dialog. }
  if not HasGamingOverlayHandler() then
  begin
    RegWriteDWordValue(HKEY_CURRENT_USER, 'SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR', 'AppCaptureEnabled', 0);
    RegWriteDWordValue(HKEY_CURRENT_USER, 'System\GameConfigStore', 'GameDVR_Enabled', 0);
    RegWriteDWordValue(HKEY_CURRENT_USER, 'Software\Microsoft\GameBar', 'UseNexusForGameBarEnabled', 0);
    RegWriteDWordValue(HKEY_CURRENT_USER, 'Software\Microsoft\GameBar', 'ShowStartupPanel', 0);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  LocalVaultDir: String;
begin
  if CurStep = ssPostInstall then
  begin
    SuppressMissingGameBarPopupIfNeeded();
    if WizardIsTaskSelected('storagemode\veracrypt') then
    begin
      WriteCleanLocalConfig('Z:/');
    end
    else
    begin
      LocalVaultDir := ExpandConstant('{localappdata}\Nebula\Vault');
      ForceDirectories(LocalVaultDir);
      WriteCleanLocalConfig(AddBackslash(LocalVaultDir));
    end;
  end
  else if CurStep = ssDone then
  begin
    if NeedsWebView2Install() and (not WizardSilent()) then
    begin
      MsgBox(
        '检测到 Microsoft Edge WebView2 运行时未能完成安装（常见于离线 Windows 10 / LTSC 系统）。' + #13#10 + #13#10 +
        '请联网运行微软官方 WebView2 Evergreen 安装程序，或将固定版本 WebView2 解压至安装目录的 bin\WebView2Runtime 后再启动 Aether Nebula。',
        mbInformation,
        MB_OK
      );
    end;
  end;
end;
