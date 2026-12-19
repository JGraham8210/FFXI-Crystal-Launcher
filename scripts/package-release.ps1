# Builds a self-contained Release bundle + ZIP + SHA-256 checksum for Crystal Launcher:
#   dist\CrystalLauncher\
#     Crystal-Launcher.exe      (64-bit GPUI frontend + embedded 32-bit pol.exe host + assets)
#     README.md
#     LICENSE
#     THIRD_PARTY.md
#     THIRD_PARTY_LICENSES.txt
#   dist\Crystal-Launcher-<version>-Windows-x86_64.zip
#   dist\SHA256SUMS-Windows-x86_64.txt
#
# The 5-file ZIP layout matches Crystal Launcher 1.2.9's strict self-updater contract so
# existing 1.2.9 installations can auto-update directly to 1.3.0+ in place.
param(
    [string]$OutDir = "dist\CrystalLauncher",
    [switch]$SkipBuild,
    [string]$SignThumbprint = $env:CRYSTAL_SIGN_THUMBPRINT,
    [string]$SignCertPath = $env:CRYSTAL_SIGN_CERT_PATH,
    [string]$SignCertPassword = $env:CRYSTAL_SIGN_CERT_PASSWORD,
    [string]$SignTimestampUrl = "https://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
$prevHostEnv = $env:CRYSTAL_HOST_EXE
$prevEncodedFlags = $env:CARGO_ENCODED_RUSTFLAGS

function Assert-ReleasePeBinary {
    param(
        [Parameter(Mandatory = $true)][string]$PePath,
        [Parameter(Mandatory = $true)][string]$Label,
        [bool]$RequireLaa = $false,
        [bool]$RequireCfg = $false,
        [bool]$ForbidCfgCet = $false,
        [bool]$RequireDependentLoadFlag = $false
    )
    $peBytes = [IO.File]::ReadAllBytes($PePath)
    if ($peBytes.Length -lt 0x100 -or $peBytes[0] -ne 0x4D -or $peBytes[1] -ne 0x5A) {
        throw "$Label is not a valid MZ/PE binary: $PePath"
    }
    $nt = [BitConverter]::ToInt32($peBytes, 0x3C)
    if ($nt -lt 0 -or ($nt + 24 + 128) -gt $peBytes.Length) {
        throw "$Label has invalid PE header offset: $PePath"
    }
    if ([BitConverter]::ToUInt32($peBytes, $nt) -ne 0x00004550) {
        throw "$Label is missing PE\0\0 signature: $PePath"
    }
    if ($RequireLaa -and (([BitConverter]::ToUInt16($peBytes, $nt + 22) -band 0x20) -eq 0)) {
        throw "$Label is not /LARGEADDRESSAWARE: $PePath"
    }
    $optOff = $nt + 24
    $magic = [BitConverter]::ToUInt16($peBytes, $optOff)
    $ddBase = switch ($magic) {
        0x010B { $optOff + 96 }  # PE32 (32-bit)
        0x020B { $optOff + 112 } # PE32+ (64-bit)
        default { throw "$Label has unsupported PE OptionalHeader magic 0x$($magic.ToString('X4')): $PePath" }
    }
    $dllChars = [BitConverter]::ToUInt16($peBytes, $optOff + 70)
    if (($dllChars -band 0x0140) -ne 0x0140) {
        throw "$Label is missing DYNAMICBASE/NXCOMPAT (DllCharacteristics=0x$($dllChars.ToString('X4'))): $PePath"
    }
    if ($RequireCfg -and (($dllChars -band 0x4000) -eq 0)) {
        throw "$Label is missing /guard:cf GUARD_CF (DllCharacteristics=0x$($dllChars.ToString('X4'))): $PePath"
    }
    if ($ForbidCfgCet -and (($dllChars -band 0x4000) -ne 0)) {
        throw "$Label must NOT set GUARD_CF (breaks Windower/Ashita/external hooks; DllCharacteristics=0x$($dllChars.ToString('X4'))): $PePath"
    }
    $numSections = [BitConverter]::ToUInt16($peBytes, $nt + 6)
    $optSize = [BitConverter]::ToUInt16($peBytes, $nt + 20)
    if (($optOff + $optSize) -gt $peBytes.Length -or ($ddBase - 4 + 4) -gt ($optOff + $optSize)) {
        throw "$Label has truncated PE OptionalHeader: $PePath"
    }
    $numDirs = [BitConverter]::ToUInt32($peBytes, $ddBase - 4)
    $importRva = if ($numDirs -gt 1 -and ($ddBase + 16) -le ($optOff + $optSize)) {
        [BitConverter]::ToUInt32($peBytes, $ddBase + 8) # DataDirectory[1] (Import)
    } else { 0 }
    $debugRva = 0
    $debugSize = 0
    if ($numDirs -gt 6 -and ($ddBase + 56) -le ($optOff + $optSize)) {
        $debugRva = [BitConverter]::ToUInt32($peBytes, $ddBase + 48) # DataDirectory[6] (Debug)
        $debugSize = [BitConverter]::ToUInt32($peBytes, $ddBase + 52)
    }
    $loadCfgRva = 0
    $loadCfgDirSize = 0
    if ($numDirs -gt 10 -and ($ddBase + 88) -le ($optOff + $optSize)) {
        $loadCfgRva = [BitConverter]::ToUInt32($peBytes, $ddBase + 80) # DataDirectory[10] (Load Config)
        $loadCfgDirSize = [BitConverter]::ToUInt32($peBytes, $ddBase + 84)
    }
    $secOff = $optOff + $optSize
    $rvaToOff = {
        param([uint32]$rva)
        for ($s = 0; $s -lt $numSections; $s++) {
            $o = $secOff + $s * 40
            if (($o + 40) -gt $peBytes.Length) { break }
            $vsize = [BitConverter]::ToUInt32($peBytes, $o + 8)
            $vaddr = [BitConverter]::ToUInt32($peBytes, $o + 12)
            $rawSz = [BitConverter]::ToUInt32($peBytes, $o + 16)
            $rawPt = [BitConverter]::ToUInt32($peBytes, $o + 20)
            $span = [Math]::Max($vsize, $rawSz)
            if ($rva -ge $vaddr -and $rva -lt ($vaddr + $span)) {
                $delta = $rva - $vaddr
                if ($delta -ge $rawSz) { return -1 }
                return [int]($rawPt + $delta)
            }
        }
        return -1
    }
    if ($RequireDependentLoadFlag) {
        if ($loadCfgRva -eq 0 -or $loadCfgDirSize -lt 4) {
            throw "$Label is missing PE Load Configuration Directory (required for /DEPENDENTLOADFLAG:0x800): $PePath"
        }
        $lcOff = & $rvaToOff $loadCfgRva
        # IMAGE_LOAD_CONFIG_DIRECTORY64.DependentLoadFlags is u16 at offset 0x4E (Size >= 0x50);
        # IMAGE_LOAD_CONFIG_DIRECTORY32.DependentLoadFlags is u16 at offset 0x36 (Size >= 0x38).
        $depFlagRel = if ($magic -eq 0x020B) { 0x4E } else { 0x36 }
        $minLcSize = $depFlagRel + 2
        if ($lcOff -lt 0 -or ($lcOff + $minLcSize) -gt $peBytes.Length) {
            throw "$Label has unmapped or truncated PE Load Configuration Directory (RVA=0x$($loadCfgRva.ToString('X'))): $PePath"
        }
        $lcStructSize = [BitConverter]::ToUInt32($peBytes, $lcOff)
        if ($lcStructSize -lt $minLcSize) {
            throw "$Label PE Load Configuration Directory too small for DependentLoadFlags (Size=0x$($lcStructSize.ToString('X'))): $PePath"
        }
        $depFlags = [BitConverter]::ToUInt16($peBytes, $lcOff + $depFlagRel)
        if (($depFlags -band 0x0800) -eq 0) {
            throw "$Label is missing /DEPENDENTLOADFLAG:0x800 (DependentLoadFlags=0x$($depFlags.ToString('X4'))): $PePath"
        }
    }
    if ($ForbidCfgCet -and $debugRva -ne 0 -and $debugSize -ge 28) {
        $dbgOff = & $rvaToOff $debugRva
        if ($dbgOff -lt 0) {
            throw "$Label has unmapped PE Debug Directory (RVA=0x$($debugRva.ToString('X'))): $PePath"
        }
        for ($i = 0; ($i + 28) -le $debugSize -and ($dbgOff + $i + 28) -le $peBytes.Length; $i += 28) {
            $dbgType = [BitConverter]::ToUInt32($peBytes, $dbgOff + $i + 12)
            if ($dbgType -eq 20) { # IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS
                $exSize = [BitConverter]::ToUInt32($peBytes, $dbgOff + $i + 16)
                $exRva = [BitConverter]::ToUInt32($peBytes, $dbgOff + $i + 20)
                $exRawU = [BitConverter]::ToUInt32($peBytes, $dbgOff + $i + 24)
                $exRaw = if ($exRawU -gt 0 -and $exRawU -le [uint32]$peBytes.Length) {
                    [int]$exRawU
                } elseif ($exRva -ne 0) {
                    & $rvaToOff $exRva
                } else { -1 }
                if ($exSize -ge 4 -and $exRaw -gt 0 -and ($exRaw + 4) -le $peBytes.Length) {
                    $exChars = [BitConverter]::ToUInt32($peBytes, $exRaw)
                    if (($exChars -band 0x3) -ne 0) {
                        throw "$Label must NOT set /CETCOMPAT (breaks legacy x86 hooks; ExDllCharacteristics=0x$($exChars.ToString('X'))): $PePath"
                    }
                }
            }
        }
    }
    if ($importRva -ne 0) {
        $impOff = & $rvaToOff $importRva
        while ($impOff -ge 0 -and ($impOff + 20) -le $peBytes.Length) {
            $nameRva = [BitConverter]::ToUInt32($peBytes, $impOff + 12)
            if ($nameRva -eq 0) { break }
            $nameOff = & $rvaToOff $nameRva
            if ($nameOff -ge 0 -and $nameOff -lt $peBytes.Length) {
                $end = $nameOff
                while ($end -lt $peBytes.Length -and $peBytes[$end] -ne 0) { $end++ }
                $dllName = [Text.Encoding]::ASCII.GetString($peBytes, $nameOff, $end - $nameOff)
                foreach ($crt in @("VCRUNTIME140", "MSVCP140", "api-ms-win-crt-", "ucrtbase")) {
                    if ($dllName.IndexOf($crt, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                        throw "$Label PE Import Table imports dynamic CRT ($dllName): $PePath"
                    }
                }
            }
            $impOff += 20
        }
    }
}

function Invoke-AuthenticodeSign {
    param([Parameter(Mandatory = $true)][string]$FilePath)
    if (-not $SignThumbprint -and -not $SignCertPath) {
        return
    }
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
    [string[]]$signArgs = @("sign", "/fd", "SHA256", "/td", "SHA256", "/tr", $SignTimestampUrl, "/d", "Crystal Launcher")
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
    $signArgs += @($FilePath)
    Write-Host "  Signing $(Split-Path -Leaf $FilePath) with Authenticode (SHA-256)..." -ForegroundColor Cyan
    & $signtool @signArgs
    if ($LASTEXITCODE -ne 0) {
        throw "signtool.exe failed for $FilePath (exit code $LASTEXITCODE)"
    }
}

try {
    $cargoToml = Get-Content -Raw (Join-Path $root "Cargo.toml")
    if ($cargoToml -notmatch '(?m)^version\s*=\s*"([^"]+)"') {
        throw "Could not read workspace version from Cargo.toml"
    }
    $version = $Matches[1]
    $targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root "target" }
    $hostBin = Join-Path $targetDir "i686-pc-windows-msvc\release\pol.exe"

    if (-not $SkipBuild) {
        # Strip local user/build machine paths and configure per-binary static CRT / hardening flags.
        [string[]]$baseFlags = @()
        if ($prevEncodedFlags) {
            $baseFlags = $prevEncodedFlags.Split([char]31)
        } elseif ($env:RUSTFLAGS) {
            $baseFlags = $env:RUSTFLAGS -split '\s+'
        }
        $userProfile = [Environment]::GetFolderPath("UserProfile")
        if ($userProfile) { $baseFlags += "--remap-path-prefix=$userProfile=build" }
        $baseFlags += "--remap-path-prefix=$root=crystal-launcher"
        $baseFlags += "--remap-path-prefix=$targetDir=target"
        # 32-bit pol.exe hosts 2002-era FFXiMain.dll plus Windower/Ashita/overlay/3rd-party hooks:
        # link static CRT + LAA/ASLR/NX only (NO /guard:cf, NO /CETCOMPAT, matching stock SE
        # pol.exe, Ashita's bootloader, and Crystal 1.2.9 so external detours/injectors work).
        [string[]]$hostBuildFlags = @(
            "-C", "target-feature=+crt-static"
        )
        # 64-bit Crystal-Launcher.exe owns the vault and network stack: keep full CFG + CET + System32-only DLL search hardening.
        [string[]]$launcherHardeningFlags = @(
            "-C", "target-feature=+crt-static",
            "-C", "control-flow-guard=yes",
            "-C", "link-arg=/guard:cf",
            "-C", "link-arg=/CETCOMPAT",
            "-C", "link-arg=/DEPENDENTLOADFLAG:0x800"
        )

        Write-Host "[1/4] Building 32-bit static-CRT LAA pol.exe (i686-pc-windows-msvc release, hook-compatible)..." -ForegroundColor Cyan
        $env:CARGO_ENCODED_RUSTFLAGS = [string]::Join([char]31, $baseFlags + $hostBuildFlags)
        cargo build --release -p crystal-host --target i686-pc-windows-msvc
        if ($LASTEXITCODE -ne 0) { throw "crystal-host i686 release build failed" }
        if (-not (Test-Path $hostBin)) { throw "Missing $hostBin" }

        Assert-ReleasePeBinary -PePath $hostBin -Label "pol.exe" -RequireLaa $true -ForbidCfgCet $true
        Invoke-AuthenticodeSign -FilePath $hostBin

        Write-Host "[2/4] Building 64-bit static-CRT Crystal-Launcher.exe (release, embedding pol.exe + assets)..." -ForegroundColor Cyan
        $env:CARGO_ENCODED_RUSTFLAGS = [string]::Join([char]31, $baseFlags + $launcherHardeningFlags)
        $env:CRYSTAL_HOST_EXE = $hostBin
        cargo build --release -p crystal-app
        if ($LASTEXITCODE -ne 0) { throw "crystal-app release build failed" }
    } elseif (Test-Path $hostBin) {
        Assert-ReleasePeBinary -PePath $hostBin -Label "pol.exe" -RequireLaa $true -ForbidCfgCet $true
    }

    $appBin = Join-Path $targetDir "release\Crystal-Launcher.exe"
    if (-not (Test-Path $appBin)) { throw "Missing $appBin" }
    Assert-ReleasePeBinary -PePath $appBin -Label "Crystal-Launcher.exe" -RequireLaa $true -RequireCfg (-not $SkipBuild) -RequireDependentLoadFlag (-not $SkipBuild)

    Write-Host "[3/4] Staging self-contained 1.2.9-compatible bundle into $OutDir..." -ForegroundColor Cyan
    $stagePath = if ([System.IO.Path]::IsPathRooted($OutDir)) { $OutDir } else { Join-Path $root $OutDir }
    if (Test-Path $stagePath) { Remove-Item -Recurse -Force $stagePath }
    New-Item -ItemType Directory -Path $stagePath -Force | Out-Null
    $stagedExe = Join-Path $stagePath "Crystal-Launcher.exe"
    Copy-Item $appBin $stagedExe
    Invoke-AuthenticodeSign -FilePath $stagedExe

    $noticeDefaults = @{
        "README.md"                = "# Crystal Launcher $version`r`n`r`nFINAL FANTASY XI multibox launcher. https://github.com/Offset437/FFXI-Crystal-Launcher`r`n"
        "LICENSE"                  = "See https://github.com/Offset437/FFXI-Crystal-Launcher for license terms.`r`n"
        "THIRD_PARTY.md"           = "See THIRD_PARTY_LICENSES.txt and https://github.com/Offset437/FFXI-Crystal-Launcher.`r`n"
        "THIRD_PARTY_LICENSES.txt" = "Third-party Rust crate licenses are listed in Cargo.lock / source repository.`r`n"
    }
    foreach ($name in @("README.md", "LICENSE", "THIRD_PARTY.md", "THIRD_PARTY_LICENSES.txt")) {
        $src = Join-Path $root $name
        $dst = Join-Path $stagePath $name
        if (Test-Path -LiteralPath $src -PathType Leaf) {
            Copy-Item -LiteralPath $src -Destination $dst
        } else {
            $noticeDefaults[$name] | Set-Content -Encoding UTF8 -Path $dst
        }
    }

    Write-Host "[4/4] Archiving portable ZIP and SHA-256 manifest..." -ForegroundColor Cyan
    $distDir = Split-Path -Parent $stagePath
    $zipName = "Crystal-Launcher-$version-Windows-x86_64.zip"
    $zipPath = Join-Path $distDir $zipName
    if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
    Compress-Archive -Path (Join-Path $stagePath "*") -DestinationPath $zipPath -CompressionLevel Optimal

    $hash = (Get-FileHash -Algorithm SHA256 -Path $zipPath).Hash.ToLowerInvariant()
    $size = (Get-Item $zipPath).Length
    $sumFile = Join-Path $distDir "SHA256SUMS-Windows-x86_64.txt"
    "$hash  $zipName" | Set-Content -Encoding Ascii -Path $sumFile

    $appSize = [math]::Round((Get-Item (Join-Path $stagePath "Crystal-Launcher.exe")).Length / 1MB, 2)
    $zipMb = [math]::Round($size / 1MB, 2)
    Write-Host "Done! Crystal Launcher $version packaged:" -ForegroundColor Green
    Write-Host "  Bundle : $stagePath (Crystal-Launcher.exe ${appSize} MB, self-contained)"
    Write-Host "  Archive: $zipPath (${zipMb} MB, sha256=${hash})"
} finally {
    $env:CRYSTAL_HOST_EXE = $prevHostEnv
    $env:CARGO_ENCODED_RUSTFLAGS = $prevEncodedFlags
    Pop-Location
}
