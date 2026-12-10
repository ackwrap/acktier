[Setup]
AppId=io.acktier.desktop
AppName=AckTier
AppPublisher=AckTier
AppPublisherURL=https://github.com/ackwrap/acktier
AppSupportURL=https://github.com/ackwrap/acktier/issues
AppVersion={#Version}
VersionInfoVersion={#FileVersion}
DefaultDirName={commonpf64}\AckTier
UsePreviousAppDir=no
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
OutputBaseFilename={#OutputName}
SetupIconFile=..\..\..\apps\acktier\windows\runner\resources\app_icon.ico
UninstallDisplayIcon={app}\acktier_app.exe
LicenseFile={#InstallNotice}
WizardStyle=modern
CloseApplications=force
CloseApplicationsFilter=acktier_app.exe,*.dll
RestartApplications=no
Compression=lzma2
SolidCompression=yes

[Files]
Source: "{#Bundle}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#Bundle}\acktierd.exe"; Flags: dontcopy

[Icons]
Name: "{commonprograms}\AckTier"; Filename: "{app}\acktier_app.exe"

[Run]
Filename: "{app}\acktier_app.exe"; WorkingDir: "{app}"; Description: "Open AckTier"; Flags: postinstall nowait skipifsilent runasoriginaluser; Check: ServiceReady

[Code]
var
  ServiceStopped, ServiceInstalled, ServiceInstallFailed: Boolean;

function ServiceReady: Boolean;
begin
  Result := ServiceInstalled;
end;

function RunChecked(const Exe, Args: String): Boolean;
var
  ExitCode: Integer;
  Output: TExecOutput;
  I: Integer;
begin
  Result := ExecAndCaptureOutput(Exe, Args, '', SW_HIDE, ewWaitUntilTerminated, ExitCode, Output);
  for I := 0 to GetArrayLength(Output.StdOut) - 1 do Log(Output.StdOut[I]);
  for I := 0 to GetArrayLength(Output.StdErr) - 1 do Log(Output.StdErr[I]);
  Result := Result and (ExitCode = 0);
  if not Result then Log(Exe + ' ' + Args + ': exit code ' + IntToStr(ExitCode));
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Status: Integer;
begin
  Result := '';
  { Reject /DIR overrides: a LocalSystem service must run from Program Files. }
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{commonpf64}\AckTier')) <> 0 then begin
    Result := 'AckTier must be installed in the system Program Files directory.';
    Exit;
  end;
  if not Exec(ExpandConstant('{sys}\sc.exe'), 'query AckTierService', '', SW_HIDE,
      ewWaitUntilTerminated, Status) or ((Status <> 0) and (Status <> 1060)) then begin
    Result := 'Could not check the AckTier system service.';
    Exit;
  end;
  if Status = 0 then begin
    ExtractTemporaryFile('acktierd.exe');
    { Wait for SCM to report Stopped before Setup touches any installed files. }
    ServiceStopped := RunChecked(ExpandConstant('{tmp}\acktierd.exe'), 'service stop');
    if not ServiceStopped then Result := 'Could not stop the AckTier system service.';
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then begin
    ServiceInstalled := RunChecked(ExpandConstant('{app}\acktierd.exe'), 'service install --preserve-config');
    ServiceInstallFailed := not ServiceInstalled;
    if ServiceInstallFailed then
      SuppressibleMsgBox('The app was copied, but the AckTier system service could not be started. See the setup log, then rerun Setup to repair it.', mbError, MB_OK, IDOK);
  end;
end;

function GetCustomSetupExitCode: Integer;
begin
  Result := 0;
  if ServiceInstallFailed then Result := 1;
end;

procedure DeinitializeSetup;
var
  Status: Integer;
begin
  if ServiceStopped and not ServiceInstalled then
    Exec(ExpandConstant('{sys}\sc.exe'), 'start AckTierService', '', SW_HIDE, ewWaitUntilTerminated, Status);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    if not RunChecked(ExpandConstant('{app}\acktierd.exe'), 'service uninstall') then
      RaiseException('Could not remove the AckTier system service. The app files have been kept.');
end;
