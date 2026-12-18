; Offline Windows 11 x64 preview installer.
#define AppVersion "0.3.6"

[Setup]
SourceDir=..
AppId={{630D8EF1-0529-40EA-BC61-B4CB2FC5EA75}
AppName=PanshFS 测试版
AppVersion={#AppVersion}
AppPublisher=PanshFS contributors
AppPublisherURL=https://github.com/furryzirui/tongji-anyshare-panshfs
DefaultDirName={localappdata}\Programs\PanshFS Test
DefaultGroupName=PanshFS 测试版
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
MinVersion=10.0.22000
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
OutputDir=dist
OutputBaseFilename=PanshFS-Setup-{#AppVersion}-Preview-x64
SetupIconFile=panshfs.ico
UninstallDisplayIcon={app}\PanshFS.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=no
RestartApplications=no
LicenseFile=LICENSE
InfoBeforeFile=THIRD-PARTY-NOTICES.md
VersionInfoVersion={#AppVersion}.0

[Languages]
Name: "chinesesimplified"; MessagesFile: "packaging\languages\ChineseSimplified.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; Flags: unchecked
Name: "autostart"; Description: "登录 Windows 时启动 PanshFS 测试版"

[Files]
Source: "dist\explorer\setup-machine.ps1"; DestDir: "{app}\explorer"; Flags: ignoreversion
Source: "dist\explorer\setup-user.ps1"; DestDir: "{app}\explorer"; Flags: ignoreversion
Source: "dist\explorer\stop-preview.ps1"; DestDir: "{app}\explorer"; Flags: ignoreversion
Source: "dist\explorer\PanshFS-LocalTest.cer"; DestDir: "{app}\explorer"; Flags: ignoreversion
Source: "dist\explorer\PanshFS.Explorer.msix"; DestDir: "{app}\explorer"; Flags: ignoreversion
Source: "dist\explorer\PanshExplorer.dll"; DestDir: "{app}\explorer"; Flags: ignoreversion
Source: "dist\explorer\unlocked-corner.ico"; DestDir: "{app}\explorer"; Flags: ignoreversion
Source: "vendor\winfsp-2.2.26323.msi"; DestDir: "{tmp}"; Flags: dontcopy
Source: "dist\PanshFS\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "THIRD-PARTY-NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "third_party\WinFsp-LICENSE.txt"; DestDir: "{app}\third_party"; Flags: ignoreversion
Source: "third_party\pystray\*"; DestDir: "{app}\third_party\pystray"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\PanshFS 测试版"; Filename: "{app}\PanshFS.exe"; Parameters: "--tray"; WorkingDir: "{app}"
Name: "{autodesktop}\PanshFS 测试版"; Filename: "{app}\PanshFS.exe"; Parameters: "--tray"; WorkingDir: "{app}"; Tasks: desktopicon
Name: "{userstartup}\PanshFS 测试版"; Filename: "{app}\PanshFS.exe"; Parameters: "--tray"; WorkingDir: "{app}"; Tasks: autostart; Check: NoExistingStartupLink

[Run]
Filename: "{app}\PanshFS.exe"; Parameters: "--tray"; WorkingDir: "{app}"; Description: "启动 PanshFS 测试版"; Flags: nowait postinstall skipifsilent

[Code]
var
  SetupError: String;

function NoExistingStartupLink: Boolean;
begin
  Result := not FileExists(ExpandConstant('{userstartup}\PanshFS.lnk'));
end;

function WinFspInstalled: Boolean;
var
  DirName, DllPath: String;
  MS, LS: Cardinal;
begin
  Result := RegQueryStringValue(HKLM32, 'SOFTWARE\WinFsp', 'InstallDir', DirName);
  if Result then
  begin
    DllPath := AddBackslash(DirName) + 'bin\winfsp-x64.dll';
    Result := GetVersionNumbers(DllPath, MS, LS) and ((MS shr 16) >= 2);
  end;
end;

function RunScript(const ScriptPath, Switches: String; Elevated: Boolean; var Code: Integer): Boolean;
var
  PowerShell, Params: String;
begin
  PowerShell := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  Params := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ScriptPath + '" ' + Switches;
  if Elevated then
    Result := ShellExec('runas', PowerShell, Params, '', SW_HIDE, ewWaitUntilTerminated, Code)
  else
    Result := ExecAndLogOutput(ExpandConstant('{sysnative}\WindowsPowerShell\v1.0\powershell.exe'),
      Params, '', SW_HIDE, ewWaitUntilTerminated, Code, nil);
  if Result then
    Log('PanshFS helper ' + ExtractFileName(ScriptPath) + ' ' + Switches + ' returned ' + IntToStr(Code))
  else
    Log('Could not start PanshFS helper ' + ExtractFileName(ScriptPath) + ' (Windows error ' + IntToStr(Code) + ').');
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
  TempPath: String;
begin
  Result := '';
  if not WinFspInstalled then ExtractTemporaryFile('winfsp-2.2.26323.msi');
  ExtractTemporaryFile('setup-machine.ps1');
  ExtractTemporaryFile('PanshFS-LocalTest.cer');
  ExtractTemporaryFile('PanshFS.Explorer.msix');
  ExtractTemporaryFile('PanshExplorer.dll');
  ExtractTemporaryFile('unlocked-corner.ico');
  TempPath := ExpandConstant('{tmp}\setup-machine.ps1');
  if RunScript(TempPath, '-Check', False, Code) and (Code = 0) then
    Result := ''
  else if not RunScript(TempPath, '', True, Code) then
    Result := '需要批准管理员授权，以安装资源管理器扩展及所需驱动。'
  else if Code = 3010 then
  begin
    NeedsRestart := True;
    Result := 'WinFsp 已安装。请重启 Windows，然后重新运行 PanshFS 安装包。';
  end
  else if Code <> 0 then
    Result := '资源管理器扩展或 WinFsp 安装失败。错误代码 ' + IntToStr(Code) + '。';
  if Result <> '' then Exit;

  ExtractTemporaryFile('stop-preview.ps1');
  TempPath := ExpandConstant('{tmp}\stop-preview.ps1');
  if not RunScript(TempPath, '', False, Code) or (Code <> 0) then
    Result := '请关闭 PanshFS 的操作窗口，并等上传结束后重试。';
end;

procedure CurStepChanged(Step: TSetupStep);
var
  Code: Integer;
begin
  if Step = ssPostInstall then
    if not RunScript(ExpandConstant('{app}\explorer\setup-user.ps1'), '-ReplaceLocalBuild', False, Code) or (Code <> 0) then
    begin
      SetupError := '已写入应用文件。Windows 11 右键菜单注册失败，请重新运行安装包。';
      SuppressibleMsgBox(SetupError, mbError, MB_OK, IDOK);
    end;
end;

function GetCustomSetupExitCode: Integer;
begin
  if SetupError <> '' then Result := 5 else Result := 0;
end;

function InitializeUninstall: Boolean;
var
  Code: Integer;
begin
  Result := RunScript(ExpandConstant('{app}\explorer\stop-preview.ps1'), '', False, Code) and (Code = 0);
  if not Result then
    SuppressibleMsgBox('请关闭 PanshFS 的操作窗口，并等上传结束后重试。', mbError, MB_OK, IDOK);
end;

procedure CurUninstallStepChanged(Step: TUninstallStep);
var
  Code: Integer;
begin
  if Step = usUninstall then
  begin
    if not RunScript(ExpandConstant('{app}\explorer\setup-user.ps1'), '-Remove', False, Code) or (Code <> 0) then
      RaiseException('Windows 11 右键菜单卸载失败。');
    if not RunScript(ExpandConstant('{app}\explorer\setup-machine.ps1'), '-Remove', True, Code) or (Code <> 0) then
      RaiseException('需要管理员授权来移除资源管理器属性页。');
  end;
end;
