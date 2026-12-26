; Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
; SPDX-License-Identifier: GPL-3.0-only

#define MyAppName "AllRuns"
#define MyAppVersion "0.1.0"
#define MyAppPublisher "HrshD1eux"
#define MyAppURL "https://github.com/HrshD1eux/AllRuns"
#define MyAppExeName "allruns.exe"
#define MyAppId "{{com.hrshd1eux.allruns}"

[Setup]
AppId={#MyAppId}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\AllRuns
DefaultGroupName=AllRuns
AllowNoIcons=yes
LicenseFile=..\..\LICENSE
OutputDir=..\..\dist
OutputBaseFilename=AllRuns-{#MyAppVersion}-win64-setup
SetupIconFile=..\assets\allruns.ico
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\..\target\release\allruns.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\release\allruns-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\locales\*.json"; DestDir: "{app}\locales"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\logo.svg"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\allruns.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\AllRuns"; Filename: "{app}\{#MyAppExeName}"; AppUserModelID: "com.hrshd1eux.allruns"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\AllRuns"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon; AppUserModelID: "com.hrshd1eux.allruns"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
