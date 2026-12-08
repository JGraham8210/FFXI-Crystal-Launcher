# Builds a per-user Windows Installer (.msi) for Crystal Launcher
# using Windows Installer COM + makecab.exe.
#
# Installs to: %LOCALAPPDATA%\Programs\Crystal Launcher\
# Creates    : Start Menu shortcut, Desktop shortcut, Add/Remove Programs uninstall entry.
param(
    [string]$StageDir = "dist\CrystalLauncher",
    [string]$OutMsi = "",
    [switch]$SkipBuild,
    [string]$SignThumbprint = $env:CRYSTAL_SIGN_THUMBPRINT,
    [string]$SignCertPath = $env:CRYSTAL_SIGN_CERT_PATH,
    [string]$SignCertPassword = $env:CRYSTAL_SIGN_CERT_PASSWORD,
    [string]$SignTimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    $cargoToml = Get-Content -Raw (Join-Path $root "Cargo.toml")
    if ($cargoToml -notmatch '(?m)^version\s*=\s*"([^"]+)"') {
        throw "Could not read workspace version from Cargo.toml"
    }
    $fullVersion = $Matches[1]
    $msiVersion = if ($fullVersion -match '^(\d+\.\d+\.\d+)') { $Matches[1] } else { "1.3.0" }
    $msiFileVersion = "$msiVersion.0"

    if (-not $SkipBuild) {
        & (Join-Path $PSScriptRoot "package-release.ps1") `
            -OutDir $StageDir `
            -SignThumbprint $SignThumbprint `
            -SignCertPath $SignCertPath `
            -SignCertPassword $SignCertPassword `
            -SignTimestampUrl $SignTimestampUrl
        if ($LASTEXITCODE -ne 0) { throw "package-release.ps1 failed" }
    }

    $stagePath = if ([System.IO.Path]::IsPathRooted($StageDir)) { $StageDir } else { Join-Path $root $StageDir }
    if (-not (Test-Path (Join-Path $stagePath "Crystal-Launcher.exe"))) {
        throw "Staged Crystal-Launcher.exe not found in $stagePath. Run package-release.ps1 first."
    }

    $distDir = Split-Path -Parent $stagePath
    if (-not $OutMsi) {
        $OutMsi = Join-Path $distDir "Crystal-Launcher-$fullVersion-Windows-x86_64-Setup.msi"
    } elseif (-not [System.IO.Path]::IsPathRooted($OutMsi)) {
        $OutMsi = Join-Path $root $OutMsi
    }
    if (Test-Path $OutMsi) { Remove-Item -Force $OutMsi }

    $workDir = Join-Path ([System.IO.Path]::GetTempPath()) ("crystal-msi-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $workDir -Force | Out-Null

    try {
        function New-StableGuid([string]$seed) {
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try {
                $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes("crystal-launcher-v2-msi:$seed"))
                $g = New-Object byte[] 16
                [Array]::Copy($bytes, 0, $g, 0, 16)
                $g[6] = ($g[6] -band 0x0F) -bor 0x50
                $g[8] = ($g[8] -band 0x3F) -bor 0x80
                return "{" + ([guid]::new($g)).ToString().ToUpperInvariant() + "}"
            } finally {
                $sha.Dispose()
            }
        }

        function New-StableMsiId([string]$prefix, [string]$seed) {
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try {
                $norm = $seed.Replace('/', '\').ToLowerInvariant()
                $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes("crystal-launcher-v2-msi-id:$norm"))
                $hex = [BitConverter]::ToString($bytes, 0, 8).Replace("-", "")
                return "${prefix}_$hex"
            } finally {
                $sha.Dispose()
            }
        }

        function Escape-Sql([string]$s) {
            return $s.Replace("'", "''")
        }

        function Invoke-MsiSql($db, [string]$sql) {
            try {
                $view = $db.OpenView($sql)
                $view.Execute()
                $view.Close()
                [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
            } catch {
                throw "MSI SQL failed: $sql`n$($_.Exception.Message)"
            }
        }

        $allFiles = Get-ChildItem -Path $stagePath -Recurse -File | Sort-Object FullName
        if ($allFiles.Count -eq 0) { throw "No files found under $stagePath" }

        $dirIds = @{ "" = "INSTALLDIR" }
        $dirRows = New-Object System.Collections.Generic.List[object]
        $dirCounter = 0

        function Ensure-DirRow([string]$relDir) {
            if ($dirIds.ContainsKey($relDir)) { return $dirIds[$relDir] }
            $parentRel = Split-Path -Parent $relDir
            $leaf = Split-Path -Leaf $relDir
            $parentId = Ensure-DirRow $parentRel
            $script:dirCounter++
            $id = New-StableMsiId "DIR" $relDir
            $short = "D$($script:dirCounter.ToString('00000'))"
            $dirIds[$relDir] = $id
            $dirRows.Add([pscustomobject]@{
                Id = $id
                Parent = $parentId
                DefaultDir = "$short|$leaf"
            })
            return $id
        }

        $fileEntries = New-Object System.Collections.Generic.List[object]
        $seq = 0
        foreach ($f in $allFiles) {
            $seq++
            $relPath = $f.FullName.Substring($stagePath.Length).TrimStart('\')
            $relDir = Split-Path -Parent $relPath
            $dirId = Ensure-DirRow $relDir
            $ext = ($f.Extension.TrimStart('.') -replace '[^A-Za-z0-9]', '')
            if ($ext.Length -gt 3) { $ext = $ext.Substring(0, 3) }
            $shortName = if ($ext) { "F$($seq.ToString('00000')).$($ext.ToUpperInvariant())" } else { "F$($seq.ToString('00000'))" }
            $fileId = if ($relPath -ieq "Crystal-Launcher.exe" -or $relPath -ieq "crystal.exe") {
                "CrystalExe"
            } elseif ($relPath -ieq "pol.exe") {
                "PolHostExe"
            } else {
                New-StableMsiId "FILE" $relPath
            }
            $compId = "CMP_$fileId"
            $fileEntries.Add([pscustomobject]@{
                Seq = $seq
                FileId = $fileId
                CompId = $compId
                CompGuid = New-StableGuid "comp:$relPath"
                DirId = $dirId
                FullName = $f.FullName
                RelPath = $relPath
                MsiName = "$shortName|$($f.Name)"
                Size = [int]$f.Length
            })
        }

        Write-Host "[1/3] Compressing $($fileEntries.Count) files into embedded crystal.cab..." -ForegroundColor Cyan
        $cabPath = Join-Path $workDir "crystal.cab"
        $ddfPath = Join-Path $workDir "crystal.ddf"
        $ddf = New-Object System.Collections.Generic.List[string]
        $ddf.Add(".OPTION EXPLICIT")
        $ddf.Add(".Set CabinetNameTemplate=crystal.cab")
        $ddf.Add(".Set DiskDirectoryTemplate=`"$workDir`"")
        $ddf.Add(".Set CompressionType=MSZIP")
        $ddf.Add(".Set Cabinet=on")
        $ddf.Add(".Set Compress=on")
        $ddf.Add(".Set MaxDiskSize=0")
        foreach ($e in $fileEntries) {
            $ddf.Add("`"$($e.FullName)`" $($e.FileId)")
        }
        $ddf | Set-Content -Encoding Ascii -Path $ddfPath
        & makecab.exe /V0 /F $ddfPath | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $cabPath)) {
            throw "makecab.exe failed to build crystal.cab"
        }

        Write-Host "[2/3] Authoring Windows Installer database..." -ForegroundColor Cyan
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $db = $installer.OpenDatabase($OutMsi, 3)

        $upgradeCode = "{7B4E2A91-C1D8-4C3B-9E87-54F1A20E2001}"
        $productCode = "{" + ([guid]::NewGuid()).ToString().ToUpperInvariant() + "}"
        $packageCode = "{" + ([guid]::NewGuid()).ToString().ToUpperInvariant() + "}"

        # Single-quoted DDL preserves literal backticks for MSI SQL identifiers.
        $tables = @(
            'CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL LOCALIZABLE PRIMARY KEY `Property`)',
            'CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Directory`)',
            'CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64) LOCALIZABLE, `Description` CHAR(255) LOCALIZABLE, `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)',
            'CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)',
            'CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)',
            'CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL LOCALIZABLE, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)',
            'CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64) LOCALIZABLE, `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)',
            'CREATE TABLE `Registry` (`Registry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL LOCALIZABLE, `Name` CHAR(255) LOCALIZABLE, `Value` LONGCHAR LOCALIZABLE, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Registry`)',
            'CREATE TABLE `RemoveFile` (`FileKey` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) LOCALIZABLE, `DirProperty` CHAR(72) NOT NULL, `InstallMode` SHORT NOT NULL PRIMARY KEY `FileKey`)',
            'CREATE TABLE `Shortcut` (`Shortcut` CHAR(72) NOT NULL, `Directory_` CHAR(72) NOT NULL, `Name` CHAR(128) NOT NULL LOCALIZABLE, `Component_` CHAR(72) NOT NULL, `Target` CHAR(72) NOT NULL, `Arguments` CHAR(255), `Description` CHAR(255) LOCALIZABLE, `Hotkey` SHORT, `Icon_` CHAR(72), `IconIndex` SHORT, `ShowCmd` SHORT, `WkDir` CHAR(72) PRIMARY KEY `Shortcut`)',
            'CREATE TABLE `Icon` (`Name` CHAR(72) NOT NULL, `Data` OBJECT NOT NULL PRIMARY KEY `Name`)',
            'CREATE TABLE `Upgrade` (`UpgradeCode` CHAR(38) NOT NULL, `VersionMin` CHAR(20), `VersionMax` CHAR(20), `Language` CHAR(255), `Attributes` LONG NOT NULL, `Remove` CHAR(255), `ActionProperty` CHAR(72) NOT NULL PRIMARY KEY `UpgradeCode`, `VersionMin`, `VersionMax`, `Language`, `Attributes`)',
            'CREATE TABLE `LaunchCondition` (`Condition` CHAR(255) NOT NULL, `Description` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Condition`)',
            'CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)',
            'CREATE TABLE `InstallUISequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)'
        )
        foreach ($ddl in $tables) { Invoke-MsiSql $db $ddl }

        $si = $db.SummaryInformation(20)
        $si.Property(1) = 1252
        $si.Property(2) = "Crystal Launcher"
        $si.Property(3) = "Crystal Launcher Setup"
        $si.Property(4) = "Crystal Launcher"
        $si.Property(5) = "FINAL FANTASY XI Multibox Launcher"
        $si.Property(6) = "Crystal Launcher Installer"
        $si.Property(7) = "x64;1033"
        $si.Property(9) = $packageCode
        $si.Property(14) = 500
        $si.Property(15) = 10  # 2 (compressed CAB) | 8 (LUA-safe per-user, no UAC prompt)
        $si.Property(18) = "Crystal Launcher Packager"
        $si.Property(19) = 2
        $si.Persist()

        $props = @(
            @("ProductName", "Crystal Launcher"),
            @("ProductVersion", $msiVersion),
            @("Manufacturer", "Crystal Launcher"),
            @("ProductLanguage", "1033"),
            @("ProductCode", $productCode),
            @("UpgradeCode", $upgradeCode),
            @("MSIINSTALLPERUSER", "1"),
            @("ARPNOMODIFY", "1"),
            @("ARPPRODUCTICON", "CrystalIcon.ico"),
            @("SecureCustomProperties", "WIX_UPGRADE_DETECTED;WIX_DOWNGRADE_DETECTED")
        )
        foreach ($p in $props) {
            Invoke-MsiSql $db ('INSERT INTO `Property` (`Property`, `Value`) VALUES (''{0}'', ''{1}'')' -f (Escape-Sql $p[0]), (Escape-Sql $p[1]))
        }

        $baseDirs = @(
            @("TARGETDIR", $null, "SourceDir"),
            @("LocalAppDataFolder", "TARGETDIR", ".:LocalApp"),
            @("ProgramsRoot", "LocalAppDataFolder", "Programs"),
            @("INSTALLDIR", "ProgramsRoot", "CRYSTAL|Crystal Launcher"),
            @("ProgramMenuFolder", "TARGETDIR", ".:PMenu"),
            @("StartMenuDir", "ProgramMenuFolder", "CRYSTAL|Crystal Launcher"),
            @("DesktopFolder", "TARGETDIR", ".:Desktop")
        )
        foreach ($d in $baseDirs) {
            if ($null -eq $d[1]) {
                Invoke-MsiSql $db ('INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES (''{0}'', NULL, ''{1}'')' -f $d[0], (Escape-Sql $d[2]))
            } else {
                Invoke-MsiSql $db ('INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES (''{0}'', ''{1}'', ''{2}'')' -f $d[0], $d[1], (Escape-Sql $d[2]))
            }
        }
        foreach ($d in $dirRows) {
            Invoke-MsiSql $db ('INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES (''{0}'', ''{1}'', ''{2}'')' -f $d.Id, $d.Parent, (Escape-Sql $d.DefaultDir))
        }

        Invoke-MsiSql $db 'INSERT INTO `Feature` (`Feature`, `Feature_Parent`, `Title`, `Description`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES (''MainFeature'', NULL, ''Crystal Launcher'', ''64-bit GPUI frontend with embedded 32-bit LAA host and Skyline assets.'', 1, 1, ''INSTALLDIR'', 0)'
        Invoke-MsiSql $db ('INSERT INTO `Media` (`DiskId`, `LastSequence`, `DiskPrompt`, `Cabinet`, `VolumeLabel`, `Source`) VALUES (1, {0}, NULL, ''#crystal.cab'', NULL, NULL)' -f $fileEntries.Count)
        # Attributes = 513 (MigrateFeatures | VersionMaxInclusive) allows prerelease builds with the same 3-part MSI version to upgrade in place.
        Invoke-MsiSql $db ('INSERT INTO `Upgrade` (`UpgradeCode`, `VersionMin`, `VersionMax`, `Language`, `Attributes`, `Remove`, `ActionProperty`) VALUES (''{0}'', ''0.0.1'', ''{1}'', NULL, 513, NULL, ''WIX_UPGRADE_DETECTED'')' -f $upgradeCode, $msiVersion)
        # Attributes = 2 (OnlyDetect, exclusive VersionMin) blocks downgrading over a newer installed version.
        Invoke-MsiSql $db ('INSERT INTO `Upgrade` (`UpgradeCode`, `VersionMin`, `VersionMax`, `Language`, `Attributes`, `Remove`, `ActionProperty`) VALUES (''{0}'', ''{1}'', NULL, NULL, 2, NULL, ''WIX_DOWNGRADE_DETECTED'')' -f $upgradeCode, $msiVersion)
        Invoke-MsiSql $db 'INSERT INTO `LaunchCondition` (`Condition`, `Description`) VALUES (''NOT WIX_DOWNGRADE_DETECTED'', ''A newer version of Crystal Launcher is already installed.'')'

        foreach ($e in $fileEntries) {
            $regId = "REG_$($e.FileId)"
            Invoke-MsiSql $db ('INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `Condition`, `KeyPath`) VALUES (''{0}'', ''{1}'', ''{2}'', 4, NULL, ''{3}'')' -f $e.CompId, $e.CompGuid, $e.DirId, $regId)
            Invoke-MsiSql $db ('INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES (''MainFeature'', ''{0}'')' -f $e.CompId)
            Invoke-MsiSql $db ('INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Version`, `Language`, `Attributes`, `Sequence`) VALUES (''{0}'', ''{1}'', ''{2}'', {3}, ''{4}'', ''1033'', 0, {5})' -f $e.FileId, $e.CompId, (Escape-Sql $e.MsiName), $e.Size, (Escape-Sql $msiFileVersion), $e.Seq)
            Invoke-MsiSql $db ('INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES (''{0}'', 1, ''Software\Crystal Launcher\Files'', ''{1}'', ''1'', ''{2}'')' -f $regId, (Escape-Sql $e.FileId), $e.CompId)
        }

        $scCompGuid = New-StableGuid "comp:shortcuts"
        Invoke-MsiSql $db ('INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `Condition`, `KeyPath`) VALUES (''CMP_Shortcuts'', ''{0}'', ''StartMenuDir'', 4, NULL, ''REG_Shortcuts'')' -f $scCompGuid)
        Invoke-MsiSql $db 'INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES (''MainFeature'', ''CMP_Shortcuts'')'
        Invoke-MsiSql $db ('INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES (''REG_Shortcuts'', 1, ''Software\Crystal Launcher'', ''InstalledVersion'', ''{0}'', ''CMP_Shortcuts'')' -f (Escape-Sql $fullVersion))
        Invoke-MsiSql $db 'INSERT INTO `RemoveFile` (`FileKey`, `Component_`, `FileName`, `DirProperty`, `InstallMode`) VALUES (''RM_StartMenu'', ''CMP_Shortcuts'', NULL, ''StartMenuDir'', 2)'
        Invoke-MsiSql $db 'INSERT INTO `Shortcut` (`Shortcut`, `Directory_`, `Name`, `Component_`, `Target`, `Arguments`, `Description`, `Hotkey`, `Icon_`, `IconIndex`, `ShowCmd`, `WkDir`) VALUES (''SC_StartMenu'', ''StartMenuDir'', ''CRYSTAL|Crystal Launcher'', ''CMP_Shortcuts'', ''[#CrystalExe]'', NULL, ''Crystal Launcher for FINAL FANTASY XI'', NULL, ''CrystalIcon.ico'', 0, 1, ''INSTALLDIR'')'
        Invoke-MsiSql $db 'INSERT INTO `Shortcut` (`Shortcut`, `Directory_`, `Name`, `Component_`, `Target`, `Arguments`, `Description`, `Hotkey`, `Icon_`, `IconIndex`, `ShowCmd`, `WkDir`) VALUES (''SC_Desktop'', ''DesktopFolder'', ''CRYSTAL|Crystal Launcher'', ''CMP_Shortcuts'', ''[#CrystalExe]'', NULL, ''Crystal Launcher for FINAL FANTASY XI'', NULL, ''CrystalIcon.ico'', 0, 1, ''INSTALLDIR'')'

        $icoPath = Join-Path $stagePath "assets\crystal.ico"
        if (-not (Test-Path $icoPath)) { $icoPath = Join-Path $root "assets\crystal.ico" }
        if (Test-Path $icoPath) {
            $iconView = $db.OpenView('INSERT INTO `Icon` (`Name`, `Data`) VALUES (''CrystalIcon.ico'', ?)')
            $iconRec = $installer.CreateRecord(1)
            $iconRec.SetStream(1, $icoPath)
            $iconView.Execute($iconRec)
            $iconView.Close()
        }

        $execSeq = @(
            @("FindRelatedProducts", 25),
            @("LaunchConditions", 100),
            @("ValidateProductID", 700),
            @("CostInitialize", 800),
            @("FileCost", 900),
            @("CostFinalize", 1000),
            @("InstallValidate", 1400),
            @("InstallInitialize", 1500),
            @("RemoveExistingProducts", 1525),
            @("ProcessComponents", 1600),
            @("UnpublishFeatures", 1800),
            @("RemoveRegistryValues", 2600),
            @("RemoveShortcuts", 3200),
            @("RemoveFiles", 3500),
            @("RemoveFolders", 3600),
            @("CreateFolders", 3700),
            @("InstallFiles", 4000),
            @("CreateShortcuts", 4500),
            @("WriteRegistryValues", 5000),
            @("RegisterUser", 6000),
            @("RegisterProduct", 6100),
            @("PublishFeatures", 6300),
            @("PublishProduct", 6400),
            @("InstallFinalize", 6600)
        )
        foreach ($s in $execSeq) {
            Invoke-MsiSql $db ('INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES (''{0}'', NULL, {1})' -f $s[0], $s[1])
        }
        $uiSeq = @(
            @("FindRelatedProducts", 25),
            @("LaunchConditions", 100),
            @("ValidateProductID", 700),
            @("CostInitialize", 800),
            @("FileCost", 900),
            @("CostFinalize", 1000),
            @("ExecuteAction", 1300)
        )
        foreach ($s in $uiSeq) {
            Invoke-MsiSql $db ('INSERT INTO `InstallUISequence` (`Action`, `Condition`, `Sequence`) VALUES (''{0}'', NULL, {1})' -f $s[0], $s[1])
        }

        Write-Host "[3/3] Embedding crystal.cab stream into MSI..." -ForegroundColor Cyan
        $streamView = $db.OpenView('INSERT INTO `_Streams` (`Name`, `Data`) VALUES (''crystal.cab'', ?)')
        $streamRec = $installer.CreateRecord(1)
        $streamRec.SetStream(1, $cabPath)
        $streamView.Execute($streamRec)
        $streamView.Close()

        $db.Commit()
        foreach ($comObj in @($streamRec, $streamView, $iconRec, $iconView, $si, $db, $installer)) {
            if ($null -ne $comObj) {
                [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($comObj)
            }
        }
        $streamRec = $streamView = $iconRec = $iconView = $si = $db = $installer = $null
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()

        if ($SignThumbprint -or $SignCertPath) {
            $signtoolCmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
            $signtool = if ($signtoolCmd) { $signtoolCmd.Source } else { $null }
            if (-not $signtool) {
                $kitsRoot = Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\bin"
                if (Test-Path $kitsRoot) {
                    $candidate = Get-ChildItem -Path $kitsRoot -Filter "signtool.exe" -Recurse -ErrorAction SilentlyContinue |
                        Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
                        Sort-Object FullName -Descending |
                        Select-Object -First 1
                    if ($candidate) { $signtool = $candidate.FullName }
                }
            }
            if (-not $signtool) {
                throw "Authenticode signing requested, but signtool.exe was not found in PATH or Windows Kits\10\bin"
            }
            [string[]]$signArgs = @("sign", "/fd", "SHA256", "/td", "SHA256", "/tr", $SignTimestampUrl, "/d", "Crystal Launcher Setup")
            if ($SignThumbprint) {
                $signArgs += @("/sha1", $SignThumbprint)
            } else {
                if (-not (Test-Path -LiteralPath $SignCertPath -PathType Leaf)) {
                    throw "Authenticode certificate file not found: $SignCertPath"
                }
                $signArgs += @("/f", $SignCertPath)
                if ($SignCertPassword) {
                    $signArgs += @("/p", $SignCertPassword)
                }
            }
            $signArgs += @($OutMsi)
            Write-Host "  Signing $(Split-Path -Leaf $OutMsi) with Authenticode (SHA-256)..." -ForegroundColor Cyan
            & $signtool @signArgs
            if ($LASTEXITCODE -ne 0) {
                throw "signtool.exe failed for $OutMsi (exit code $LASTEXITCODE)"
            }
        }

        $msiHash = (Get-FileHash -Algorithm SHA256 -Path $OutMsi).Hash.ToLowerInvariant()
        $msiMb = [math]::Round((Get-Item $OutMsi).Length / 1MB, 2)
        $msiLeaf = Split-Path -Leaf $OutMsi
        $sumFile = Join-Path $distDir "SHA256SUMS-Windows-x86_64.txt"
        $existing = if (Test-Path $sumFile) { @(Get-Content $sumFile | Where-Object { $_ -and ($_ -notlike "*  $msiLeaf") }) } else { @() }
        $lines = New-Object System.Collections.Generic.List[string]
        foreach ($line in $existing) { $lines.Add($line.TrimEnd("`r", "`n")) }
        $lines.Add("$msiHash  $msiLeaf")
        [IO.File]::WriteAllText($sumFile, (($lines -join "`n") + "`n"), [Text.Encoding]::ASCII)
        Write-Host "Done! Native Windows MSI ready: $OutMsi (${msiMb} MB, sha256=${msiHash})" -ForegroundColor Green
    } finally {
        if (Test-Path $workDir) { Remove-Item -Recurse -Force $workDir }
    }
} finally {
    Pop-Location
}
