; PanshFS installer (Inno Setup 6)
; Build online:  ISCC.exe installer.iss
; Build offline: ISCC.exe /DBundleWinFsp=1 installer.iss

#ifndef BundleWinFsp
  #define BundleWinFsp 0
#endif

#if BundleWinFsp
  #define SetupName "PanshFS-Setup-Offline"
#else
  #define SetupName "PanshFS-Setup-Online"
#endif

#define AppVersion "0.2.0"
#define WinFspUrl "https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-2.2.26323.msi"
#define WinFspSha "36CE01F9EEDBBE6842B7FB4BEDC79D7D4F71983E8ACEB6877B46A07B331C7E19"

[Setup]
AppId={{B2F4A1D6-9C3E-4F7A-8D21-6E5B0C9A3F18}
AppName=PanshFS
AppVersion={#AppVersion}
AppPublisher=PanshFS contributors
AppPublisherURL=https://github.com/fibriformSyrup/tongji-anyshare-panshfs
DefaultDirName={localappdata}\Programs\PanshFS
DefaultGroupName=PanshFS
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=dist
OutputBaseFilename={#SetupName}
SetupIconFile=panshfs.ico
UninstallDisplayIcon={app}\PanshFS.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
AppMutex=PanshFS_Tray
CloseApplications=yes
RestartApplications=no
LicenseFile=LICENSE
InfoBeforeFile=THIRD-PARTY-NOTICES.md
VersionInfoVersion=0.2.0.0

[Languages]
Name: "chinesesimplified"; MessagesFile: "installer-languages\ChineseSimplified.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "附加任务:"; Flags: unchecked
Name: "autostart"; Description: "登录时自动启动 PanshFS（托盘）"; GroupDescription: "启动:"

[Files]
Source: "dist\PanshFS\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
#if BundleWinFsp
Source: "vendor\winfsp-2.2.26323.msi"; DestDir: "{tmp}"; Flags: dontcopy
#endif

[Icons]
Name: "{autoprograms}\PanshFS"; Filename: "{app}\PanshFS.exe"; WorkingDir: "{app}"
Name: "{autodesktop}\PanshFS"; Filename: "{app}\PanshFS.exe"; WorkingDir: "{app}"; Tasks: desktopicon
Name: "{userstartup}\PanshFS"; Filename: "{app}\PanshFS.exe"; Parameters: "--tray"; WorkingDir: "{app}"; Tasks: autostart

[Registry]
Root: HKCU; Subkey: "Software\Classes\AllFilesystemObjects\shell\PanshShare"; ValueType: string; ValueName: "MUIVerb"; ValueData: "PanshFS 分享…"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\AllFilesystemObjects\shell\PanshShare"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\PanshFS.exe"",0"
Root: HKCU; Subkey: "Software\Classes\AllFilesystemObjects\shell\PanshShare"; ValueType: string; ValueName: "MultiSelectModel"; ValueData: "Single"
Root: HKCU; Subkey: "Software\Classes\AllFilesystemObjects\shell\PanshShare"; ValueType: string; ValueName: "AppliesTo"; ValueData: "System.ItemPathDisplay:~<""P:"""
Root: HKCU; Subkey: "Software\Classes\AllFilesystemObjects\shell\PanshShare\command"; ValueType: string; ValueName: ""; ValueData: """{app}\PanshFS.exe"" --share ""%1"""

[Run]
Filename: "{app}\PanshFS.exe"; Parameters: "--tray"; Description: "启动 PanshFS"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\PanshFS.exe"; Parameters: "--stop"; Flags: runhidden waituntilterminated; RunOnceId: "StopPanshFS"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM PanshFS.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillPanshFS"

[Code]
function WinFspVersionOk: Boolean;
var
  DirName, DllPath: string;
  MS, LS: Cardinal;
begin
  Result := RegQueryStringValue(HKLM32, 'SOFTWARE\WinFsp', 'InstallDir', DirName)
    and DirExists(DirName);
  if Result then
  begin
    DllPath := AddBackslash(DirName) + 'bin\winfsp-x64.dll';
    Result := FileExists(DllPath) and GetVersionNumbers(DllPath, MS, LS)
      and ((MS > 2) or ((MS = 2) and (LS >= 26323)));
  end;
end;

procedure InstallWinFsp;
var
  MsiPath, Params: string;
  RC: Integer;
  Started: Boolean;
begin
  if WinFspVersionOk then
    Exit;

  MsiPath := ExpandConstant('{tmp}\winfsp-2.2.26323.msi');
#if BundleWinFsp
  ExtractTemporaryFile('winfsp-2.2.26323.msi');
#else
  DownloadTemporaryFile('{#WinFspUrl}', 'winfsp-2.2.26323.msi', '{#WinFspSha}', nil);
#endif

  Params := '/i "' + MsiPath + '" /qn /norestart';
  if IsAdmin then
    Started := Exec('msiexec.exe', Params, '', SW_SHOW, ewWaitUntilTerminated, RC)
  else
    Started := ShellExec('runas', 'msiexec.exe', Params, '', SW_SHOW,
      ewWaitUntilTerminated, RC);

  if (not Started) or ((RC <> 0) and (RC <> 3010)) then
    SuppressibleMsgBox('WinFsp 安装失败。请从 https://winfsp.dev/rel/ 手动安装后重新运行 PanshFS。',
      mbError, MB_OK, IDOK);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
    InstallWinFsp;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    if SuppressibleMsgBox('是否删除本地 PanshFS 缓存和登录信息？', mbConfirmation,
      MB_YESNO or MB_DEFBUTTON2, IDNO) = IDYES then
      DelTree(ExpandConstant('{localappdata}\PanshFS\data'), True, True, True);
  end;
end;
