; Inno Setup script for the pcloud-rs Windows installer.
;
; Builds a per-user installer: no administrator rights and no UAC prompt by
; default. It installs pcloud-rs.exe, README.md and LICENSE, adds the
; installation folder to the user PATH (when that folder is not already on it)
; and registers a standard uninstaller, which removes that PATH entry again.
;
; Requires Inno Setup 6.3 or newer. Compile from the repository root, e.g.:
;
;   iscc /DArch=x64 /DVersion=0.3.0 ^
;        /DBinaryPath=%CD%\target\release\pcloud-rs.exe ^
;        /DOutputDir=%CD%\dist ^
;        /DOutputBaseFilename=pcloud-rs-v0.3.0-x86_64-pc-windows-msvc-setup ^
;        packaging\windows\pcloud-rs.iss
;
; Defines (/DName=Value):
;   Version             X.Y.Z, without a leading "v". Required.
;   Arch                x64 (default) or arm64.
;   BinaryPath          The pcloud-rs.exe to install. Default: the cargo
;                       release build for Arch in this repository.
;   OutputDir           Where the installer is written. Default: dist.
;   OutputBaseFilename  The installer file name without ".exe". Default:
;                       pcloud-rs-v<Version>-<target>-setup.
; Relative paths are relative to this script's folder (packaging\windows).

#if Ver < EncodeVer(6, 3, 0)
  #error Inno Setup 6.3 or newer is required to compile this script.
#endif

#ifndef Version
  #error Version is not defined: pass /DVersion=X.Y.Z (without a leading "v").
#endif
#if Version == ""
  #error Version is empty: pass /DVersion=X.Y.Z (without a leading "v").
#endif
#if Copy(Version, 1, 1) == "v" || Copy(Version, 1, 1) == "V"
  #error Pass Version without a leading "v", for example /DVersion=0.3.0.
#endif

; The Windows version resource needs a numeric version: drop a pre-release
; suffix such as "-rc.1".
#define VersionDash Pos("-", Version)
#if VersionDash > 0
  #define NumericVersion Copy(Version, 1, VersionDash - 1)
#else
  #define NumericVersion Version
#endif

#ifndef Arch
  #define Arch "x64"
#endif
#if Arch == "x64"
  #define ArchId "x64compatible"
  #define ArchLabel "x64"
  #define Target "x86_64-pc-windows-msvc"
  #define DefaultBinaryPath "..\..\target\release\pcloud-rs.exe"
#elif Arch == "arm64"
  #define ArchId "arm64"
  #define ArchLabel "ARM64"
  #define Target "aarch64-pc-windows-msvc"
  #define DefaultBinaryPath "..\..\target\aarch64-pc-windows-msvc\release\pcloud-rs.exe"
#else
  #error Unsupported Arch: pass /DArch=x64 or /DArch=arm64.
#endif

#ifndef BinaryPath
  #define BinaryPath DefaultBinaryPath
#endif
#ifndef OutputDir
  #define OutputDir "..\..\dist"
#endif
#ifndef OutputBaseFilename
  #define OutputBaseFilename "pcloud-rs-v" + Version + "-" + Target + "-setup"
#endif

[Setup]
; AppId identifies the installation for upgrades and the uninstaller. Never
; change it; it is shared by the x64 and ARM64 installers.
AppId={{BB7C8A68-E2FD-437E-AF53-469D5F9101D5}
AppName=pcloud-rs
AppVersion={#Version}
AppVerName=pcloud-rs {#Version}
AppPublisher=pcloud-rs contributors
AppPublisherURL=https://github.com/ZeusForge/pcloud-rs
AppSupportURL=https://github.com/ZeusForge/pcloud-rs/issues
AppUpdatesURL=https://github.com/ZeusForge/pcloud-rs/releases
AppComments=Unofficial pure-Rust pCloud command-line client
; Per-user install by default, so {autopf} is {localappdata}\Programs and the
; default folder is %LOCALAPPDATA%\Programs\pcloud-rs. Choosing "Install for
; all users" in the install mode dialog (or /ALLUSERS) needs administrator
; rights and installs into Program Files instead.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
DefaultDirName={autopf}\pcloud-rs
DisableProgramGroupPage=yes
ArchitecturesAllowed={#ArchId}
ArchitecturesInstallIn64BitMode={#ArchId}
MinVersion=10.0
; Broadcast WM_SETTINGCHANGE after installing and uninstalling, so that new
; terminals see the changed PATH.
ChangesEnvironment=yes
UninstallDisplayName=pcloud-rs ({#ArchLabel})
UninstallDisplayIcon={app}\pcloud-rs.exe
VersionInfoVersion={#NumericVersion}
VersionInfoProductName=pcloud-rs
VersionInfoProductVersion={#NumericVersion}
VersionInfoProductTextVersion={#Version}
VersionInfoDescription=pcloud-rs {#Version} Setup ({#ArchLabel})
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseFilename}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Messages]
FinishedLabelNoIcons=Setup has finished installing [name] on your computer.%n%nTo get started, open a new terminal and run: pcloud-rs login

[Tasks]
Name: "addtopath"; Description: "Add pcloud-rs to the &PATH environment variable (recommended)"

[Files]
Source: "{#BinaryPath}"; DestDir: "{app}"; DestName: "pcloud-rs.exe"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Code]
const
  UserEnvironmentKey = 'Environment';
  SystemEnvironmentKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

{ The PATH that belongs to the install mode: the user PATH (HKCU\Environment)
  for a per-user installation, which is the default, and the system PATH for
  an installation for all users. }
function PathRootKey: Integer;
begin
  if IsAdminInstallMode then
    Result := HKEY_LOCAL_MACHINE
  else
    Result := HKEY_CURRENT_USER;
end;

function PathSubKey: String;
begin
  if IsAdminInstallMode then
    Result := SystemEnvironmentKey
  else
    Result := UserEnvironmentKey;
end;

{ A PATH entry as compared: without surrounding blanks and quotes, with / as
  \ and without trailing backslashes. }
function NormalizePathEntry(const Entry: String): String;
begin
  Result := Trim(Entry);
  if (Length(Result) >= 2) and (Result[1] = '"') and (Result[Length(Result)] = '"') then
    Result := Trim(Copy(Result, 2, Length(Result) - 2));
  StringChangeEx(Result, '/', '\', True);
  while (Length(Result) > 0) and (Result[Length(Result)] = '\') do
    Delete(Result, Length(Result), 1);
end;

function SamePathEntry(const A, B: String): Boolean;
begin
  Result := AnsiUppercase(NormalizePathEntry(A)) = AnsiUppercase(NormalizePathEntry(B));
end;

{ Returns the ';'-separated list Paths without the entries that name AppDir
  (compared case-insensitively). Every other entry is kept exactly as it was,
  including unexpanded ones such as %USERPROFILE%\bin. Found tells whether
  any entry named AppDir. }
function PathWithoutDir(const Paths, AppDir: String; var Found: Boolean): String;
var
  Rest, Entry: String;
  P: Integer;
  IsFirst: Boolean;
begin
  Result := '';
  Found := False;
  IsFirst := True;
  Rest := Paths;
  repeat
    P := Pos(';', Rest);
    if P > 0 then
    begin
      Entry := Copy(Rest, 1, P - 1);
      Delete(Rest, 1, P);
    end
    else
    begin
      Entry := Rest;
      Rest := '';
    end;
    if SamePathEntry(Entry, AppDir) then
      Found := True
    else
    begin
      if not IsFirst then
        Result := Result + ';';
      Result := Result + Entry;
      IsFirst := False;
    end;
  until P = 0;
end;

procedure AddDirToPath(const AppDir: String);
var
  Paths, Unused: String;
  Found: Boolean;
begin
  { ';' separates PATH entries, so such a folder cannot be added. }
  if Pos(';', AppDir) > 0 then
  begin
    SuppressibleMsgBox(Format('%s contains a semicolon, so Setup cannot add it to the PATH ' +
      'environment variable.', [AppDir]), mbError, MB_OK, IDOK);
    Exit;
  end;

  Paths := '';
  if RegValueExists(PathRootKey, PathSubKey, 'Path') and
     not RegQueryStringValue(PathRootKey, PathSubKey, 'Path', Paths) then
  begin
    Log('Path is not a string value; it is left unchanged.');
    Exit;
  end;

  Unused := PathWithoutDir(Paths, AppDir, Found);
  if Found then
  begin
    Log(Format('%s is already on the Path.', [AppDir]));
    Exit;
  end;

  while (Length(Paths) > 0) and (Paths[Length(Paths)] = ';') do
    Delete(Paths, Length(Paths), 1);
  if Paths <> '' then
    Paths := Paths + ';';
  Paths := Paths + AppDir;

  { RegQueryStringValue returns the value unexpanded; writing it back as
    REG_EXPAND_SZ, the type Windows uses for Path, keeps entries such as
    %USERPROFILE%\... working. }
  if RegWriteExpandStringValue(PathRootKey, PathSubKey, 'Path', Paths) then
    Log(Format('Added %s to the Path.', [AppDir]))
  else
    SuppressibleMsgBox(Format('Setup could not add %s to the PATH environment variable. ' +
      'Add it yourself to run pcloud-rs by name.', [AppDir]), mbError, MB_OK, IDOK);
end;

procedure RemoveDirFromPath(const AppDir: String);
var
  Paths, NewPaths: String;
  Found: Boolean;
begin
  if not RegQueryStringValue(PathRootKey, PathSubKey, 'Path', Paths) then
    Exit;
  NewPaths := PathWithoutDir(Paths, AppDir, Found);
  if not Found then
    Exit;

  if (NewPaths = '') and not IsAdminInstallMode then
  begin
    { The user Path held only this folder. }
    if RegDeleteValue(PathRootKey, PathSubKey, 'Path') then
      Log(Format('Removed %s from the Path.', [AppDir]));
  end
  else if RegWriteExpandStringValue(PathRootKey, PathSubKey, 'Path', NewPaths) then
    Log(Format('Removed %s from the Path.', [AppDir]))
  else
    Log(Format('Could not remove %s from the Path.', [AppDir]));
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    AddDirToPath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveDirFromPath(ExpandConstant('{app}'));
end;
