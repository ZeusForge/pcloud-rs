# Installs pcloud-rs on Windows (x64 or ARM64) from its latest GitHub release:
#
#   irm https://raw.githubusercontent.com/ZeusForge/pcloud-rs/main/install.ps1 | iex
#
# It downloads the portable .zip for this PC and its .zip.sha256, verifies the
# SHA-256 before extracting anything, copies pcloud-rs.exe into
# %LOCALAPPDATA%\Programs\pcloud-rs and adds that folder to the user PATH.
#
# Options. "irm ... | iex" cannot pass parameters, so set these first:
#   $env:PCLOUD_RS_VERSION = 'v0.3.0'                 # default: latest release
#   $env:PCLOUD_RS_INSTALL_DIR = 'D:\Tools\pcloud-rs'
# A downloaded copy of this script takes them as parameters instead:
#   powershell -ExecutionPolicy Bypass -File .\install.ps1 -Version v0.3.0 -InstallDir D:\Tools\pcloud-rs
# or, without saving it:
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/ZeusForge/pcloud-rs/main/install.ps1))) -Version v0.3.0
#
# Works with Windows PowerShell 5.1 and PowerShell 7. Everything runs inside the
# script block below, so no variable or preference leaks into your session,
# and errors are thrown instead of calling exit, so your window stays open.

& {
    param(
        [string] $Version,
        [string] $InstallDir
    )

    Set-StrictMode -Off
    $ErrorActionPreference = 'Stop'
    # The progress bar makes downloads very slow in Windows PowerShell 5.1.
    $ProgressPreference = 'SilentlyContinue'

    # A script block without [CmdletBinding()] silently collects unknown
    # arguments in $args; refuse them, so that a typo does not go unnoticed.
    if ($args.Count -gt 0) {
        throw "Unknown argument(s): $($args -join ' '). This script takes -Version and -InstallDir."
    }

    function Assert-PcloudRsPlatform {
        if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
            throw 'This script installs pcloud-rs on Windows. For Linux, see https://github.com/ZeusForge/pcloud-rs#download-prebuilt-binaries'
        }
        $v = $PSVersionTable.PSVersion
        if ($v.Major -lt 5 -or ($v.Major -eq 5 -and $v.Minor -lt 1)) {
            throw "This script needs Windows PowerShell 5.1 or PowerShell 7, not PowerShell $v."
        }
    }

    # 'v0.3.0' or '0.3.0' -> 'v0.3.0'; '' or 'latest' -> '' (the latest release).
    function ConvertTo-PcloudRsTag([string] $Version) {
        $v = $Version.Trim()
        if ($v -eq '' -or $v -eq 'latest') { return '' }
        if ($v -notmatch '^[vV]?[0-9][0-9A-Za-z.+-]*$') {
            throw "Invalid version '$Version': use a release tag such as v0.3.0 (the leading 'v' is optional)."
        }
        return 'v' + ($v -replace '^[vV]', '')
    }

    # The CPU architecture of Windows itself, as a Rust target prefix.
    function Get-PcloudRsArch {
        # RuntimeInformation reports the OS architecture, also to a 32-bit
        # PowerShell. Windows PowerShell 5.1 has it with .NET Framework 4.7.1+.
        $arch = ''
        $runtimeInformation = 'System.Runtime.InteropServices.RuntimeInformation' -as [type]
        if ($null -ne $runtimeInformation) {
            try { $arch = [string] $runtimeInformation::OSArchitecture } catch { $arch = '' }
        }
        # Otherwise the environment: a 32-bit process on 64-bit Windows sees x86
        # in PROCESSOR_ARCHITECTURE and the OS architecture in PROCESSOR_ARCHITEW6432.
        if (-not $arch) { $arch = [string] $env:PROCESSOR_ARCHITEW6432 }
        if (-not $arch) { $arch = [string] $env:PROCESSOR_ARCHITECTURE }
        # An x86 or x64 PowerShell emulated on ARM64 Windows is told x86 or x64
        # by all of the above; the system environment in the registry names the
        # real CPU.
        if ($arch -ne 'Arm64') {
            try {
                $native = [Microsoft.Win32.Registry]::GetValue(
                    'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Environment',
                    'PROCESSOR_ARCHITECTURE', '')
                if ([string] $native -eq 'ARM64') { $arch = 'Arm64' }
            } catch {
                Write-Verbose "Could not read the native architecture: $($_.Exception.Message)"
            }
        }
        switch ($arch) {
            'X64' { return 'x86_64' }
            'AMD64' { return 'x86_64' }
            'Arm64' { return 'aarch64' }
        }
        throw "Unsupported architecture '$arch': pcloud-rs for Windows is built for x64 and ARM64."
    }

    function Get-PcloudRsLatestTag([string] $Repo) {
        $api = "https://api.github.com/repos/$Repo/releases/latest"
        try {
            $release = Invoke-RestMethod -Uri $api -UseBasicParsing -UserAgent 'pcloud-rs-install.ps1'
        } catch {
            throw "Could not look up the latest release at $api ($($_.Exception.Message)). To skip this lookup, set `$env:PCLOUD_RS_VERSION, for example to v0.3.0."
        }
        $tag = [string] $release.tag_name
        if (-not $tag) { throw "The answer from $api names no release tag." }
        return $tag
    }

    function Save-PcloudRsDownload([string] $Url, [string] $Path) {
        try {
            Invoke-WebRequest -Uri $Url -OutFile $Path -UseBasicParsing -UserAgent 'pcloud-rs-install.ps1'
        } catch {
            throw "Could not download $Url ($($_.Exception.Message))."
        }
    }

    # The checksum in a .sha256 file: its first token, as written by sha256sum.
    function Read-PcloudRsSha256([string] $Path) {
        $text = [IO.File]::ReadAllText($Path).Trim()
        $hash = ($text -split '\s+')[0].TrimStart('\')
        if ($hash -notmatch '^[0-9A-Fa-f]{64}$') {
            throw "$([IO.Path]::GetFileName($Path)) does not contain a SHA-256 checksum."
        }
        return $hash
    }

    # A PATH entry as compared: %VARIABLES% expanded, without surrounding blanks
    # and quotes, with / as \ and without trailing backslashes.
    function Format-PcloudRsPathEntry([string] $Entry) {
        $e = [Environment]::ExpandEnvironmentVariables($Entry).Trim().Trim('"').Trim()
        return $e.Replace('/', '\').TrimEnd('\')
    }

    # Whether the ';'-separated list $PathList has an entry for $Dir, compared
    # case-insensitively.
    function Test-PcloudRsPathEntry([string] $PathList, [string] $Dir) {
        $want = Format-PcloudRsPathEntry $Dir
        foreach ($entry in $PathList.Split(';')) {
            $have = Format-PcloudRsPathEntry $entry
            if ($have -ne '' -and [string]::Equals($have, $want, [StringComparison]::OrdinalIgnoreCase)) {
                return $true
            }
        }
        return $false
    }

    # Appends $Dir to the user Path (HKCU\Environment) unless it is already on
    # it, and returns whether the Path changed. The value is read without
    # expanding %VARIABLES% and written back with its registry type, so
    # REG_EXPAND_SZ entries such as %USERPROFILE%\bin keep working.
    function Add-PcloudRsUserPath([string] $Dir) {
        $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
        try {
            $current = ''
            $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
            if ($key.GetValueNames() -contains 'Path') {
                $kind = $key.GetValueKind('Path')
                if ($kind -ne [Microsoft.Win32.RegistryValueKind]::String -and
                    $kind -ne [Microsoft.Win32.RegistryValueKind]::ExpandString) {
                    throw "the user Path has the unexpected registry type $kind"
                }
                $current = [string] $key.GetValue('Path', '',
                    [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            }
            if (Test-PcloudRsPathEntry $current $Dir) { return $false }
            $new = $current.TrimEnd(';')
            if ($new -ne '') { $new += ';' }
            $key.SetValue('Path', $new + $Dir, $kind)
            return $true
        } finally {
            $key.Close()
        }
    }

    # Tells running programs, Explorer in particular, that the environment
    # changed, so that new terminals get the new Path. .NET broadcasts
    # WM_SETTINGCHANGE whenever it sets a user environment variable, so set
    # and remove a temporary one.
    function Send-PcloudRsEnvironmentChange {
        $name = 'PCLOUD_RS_INSTALL_' + [guid]::NewGuid().ToString('N')
        try {
            [Environment]::SetEnvironmentVariable($name, '1', 'User')
        } finally {
            [Environment]::SetEnvironmentVariable($name, [NullString]::Value, 'User')
        }
    }

    function Install-PcloudRsRelease([string] $Version, [string] $InstallDir) {
        $repo = 'ZeusForge/pcloud-rs'
        Assert-PcloudRsPlatform

        if (-not $Version) { $Version = [string] [Environment]::GetEnvironmentVariable('PCLOUD_RS_VERSION') }
        if (-not $InstallDir) { $InstallDir = [string] [Environment]::GetEnvironmentVariable('PCLOUD_RS_INSTALL_DIR') }
        if (-not $InstallDir) {
            $localAppData = $env:LOCALAPPDATA
            if (-not $localAppData) { $localAppData = [Environment]::GetFolderPath('LocalApplicationData') }
            $InstallDir = Join-Path $localAppData 'Programs\pcloud-rs'
        }
        # A full path (relative ones are relative to the current location),
        # without a trailing separator.
        $InstallDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InstallDir)
        if ($InstallDir.Length -gt 3) { $InstallDir = $InstallDir.TrimEnd('\', '/') }
        if ($InstallDir.Contains(';')) { throw "The install folder must not contain ';': $InstallDir" }

        $arch = Get-PcloudRsArch
        $tag = ConvertTo-PcloudRsTag $Version

        # Windows PowerShell 5.1 may not offer TLS 1.2, which GitHub requires.
        # The setting is per process, so it is put back afterwards.
        $savedProtocols = $null
        if ($PSVersionTable.PSEdition -ne 'Core') {
            $savedProtocols = [Net.ServicePointManager]::SecurityProtocol
            [Net.ServicePointManager]::SecurityProtocol = $savedProtocols -bor [Net.SecurityProtocolType]::Tls12
        }
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ('pcloud-rs-install-' + [guid]::NewGuid().ToString('N'))
        try {
            if (-not $tag) { $tag = ConvertTo-PcloudRsTag (Get-PcloudRsLatestTag $repo) }
            $zipName = "pcloud-rs-$tag-$arch-pc-windows-msvc.zip"
            $baseUrl = "https://github.com/$repo/releases/download/$tag"
            Write-Host "Downloading pcloud-rs $tag for $arch Windows: $zipName"
            $null = New-Item -ItemType Directory -Path $tmp
            $zip = Join-Path $tmp $zipName
            Save-PcloudRsDownload "$baseUrl/$zipName" $zip
            Save-PcloudRsDownload "$baseUrl/$zipName.sha256" "$zip.sha256"

            $expected = Read-PcloudRsSha256 "$zip.sha256"
            $actual = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
            if (-not [string]::Equals($expected, $actual, [StringComparison]::OrdinalIgnoreCase)) {
                throw "SHA-256 mismatch for $zipName (expected $($expected.ToLowerInvariant()), got $($actual.ToLowerInvariant())). Nothing was installed."
            }
            Write-Host "SHA-256 verified: $($actual.ToLowerInvariant())"

            $unpacked = Join-Path $tmp 'unpacked'
            Expand-Archive -LiteralPath $zip -DestinationPath $unpacked -Force
            $exe = Get-ChildItem -LiteralPath $unpacked -Recurse -File -Filter 'pcloud-rs.exe' | Select-Object -First 1
            if ($null -eq $exe) { throw "$zipName does not contain pcloud-rs.exe." }

            $null = New-Item -ItemType Directory -Path $InstallDir -Force
            $target = Join-Path $InstallDir 'pcloud-rs.exe'
            try {
                Copy-Item -LiteralPath $exe.FullName -Destination $target -Force
            } catch {
                throw "Could not write $target ($($_.Exception.Message)). If pcloud-rs is running, stop it and try again."
            }
        } finally {
            if ($null -ne $savedProtocols) { [Net.ServicePointManager]::SecurityProtocol = $savedProtocols }
            if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
        }
        Write-Host "Installed $target"

        $pathChanged = $false
        try {
            $pathChanged = Add-PcloudRsUserPath $InstallDir
        } catch {
            Write-Warning "Could not add $InstallDir to your user PATH ($($_.Exception.Message)). Add it yourself to run pcloud-rs by name."
        }
        if ($pathChanged) {
            Write-Host "Added $InstallDir to your user PATH."
            # Only affects programs started later from Explorer; not fatal.
            try {
                Send-PcloudRsEnvironmentChange
            } catch {
                Write-Verbose "Could not broadcast the environment change: $($_.Exception.Message)"
            }
        }
        # This session, too.
        if (-not (Test-PcloudRsPathEntry ([string] $env:Path) $InstallDir)) {
            $env:Path = ([string] $env:Path).TrimEnd(';') + ';' + $InstallDir
        }

        Write-Host ''
        Write-Host 'Open a new terminal and run: pcloud-rs login' -ForegroundColor Green
    }

    Install-PcloudRsRelease -Version $Version -InstallDir $InstallDir
} @args
