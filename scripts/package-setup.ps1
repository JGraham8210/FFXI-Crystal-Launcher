# Builds the native Windows Setup wizard (Crystal-Launcher-<version>-Windows-x86_64-Setup.exe)
# using NSIS (makensis.exe) + scripts\installer.nsi.
#
# Features:
#   - Interactive wizard with custom install directory picker (Browse / any drive).
#   - Auto-detects existing custom installs (v1.2.9 & v1.3+) via HKCU Uninstall InstallLocation
#     or existing Crystal-Launcher.exe in a chosen folder and upgrades atomically in place.
#   - Per-user install (no UAC elevation prompt), Start Menu & Desktop shortcuts, Add/Remove Programs,
#     and clean automatic retirement of earlier Beta 1-3 UI-less MSI registrations.
param(
    [string]$StageDir = "dist\CrystalLauncher",
    [string]$OutSetup = "",
    [string]$NsisCompiler = "",
    [switch]$SkipBuild,
    [string]$SignThumbprint = $env:CRYSTAL_SIGN_THUMBPRINT,
    [string]$SignCertPath = $env:CRYSTAL_SIGN_CERT_PATH,
    [string]$SignCertPassword = $env:CRYSTAL_SIGN_CERT_PASSWORD,
    [string]$SignTimestampUrl = "https://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    $cargoToml = Get-Content -Raw -LiteralPath (Join-Path $root "Cargo.toml")
    if ($cargoToml -notmatch '(?ms)^\[workspace\.package\]\s+.*?^version\s*=\s*"([^"]+)"') {
        throw "Could not read [workspace.package] version from Cargo.toml"
    }
    $fullVersion = $Matches[1]
    if ($fullVersion -notmatch '^(\d+\.\d+\.\d+)') {
        throw "Workspace version '$fullVersion' must start with a 3-part numeric version (x.y.z)"
    }
    $appVersion = $Matches[1]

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
    $stagePath = [System.IO.Path]::GetFullPath($stagePath).TrimEnd('\', '/')
    if (-not (Test-Path -LiteralPath (Join-Path $stagePath "Crystal-Launcher.exe") -PathType Leaf)) {
        throw "Staged Crystal-Launcher.exe not found in $stagePath. Run package-release.ps1 first."
    }

    if (-not $NsisCompiler) {
        $cmd = Get-Command makensis.exe -ErrorAction SilentlyContinue
        if ($cmd) {
            $NsisCompiler = $cmd.Source
        } else {
            $nsisRoots = @(${env:ProgramFiles(x86)}, $env:ProgramFiles) | Where-Object { $_ }
            foreach ($base in $nsisRoots) {
                $candidate = Join-Path $base "NSIS\makensis.exe"
                if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                    $NsisCompiler = $candidate
                    break
                }
            }
        }
    }
    if (-not $NsisCompiler -or -not (Test-Path -LiteralPath $NsisCompiler -PathType Leaf)) {
        throw "NSIS makensis.exe not found. Install NSIS (winget install NSIS.NSIS) or pass -NsisCompiler."
    }

    $distDir = Split-Path -Parent $stagePath
    if (-not $OutSetup) {
        $OutSetup = Join-Path $distDir "Crystal-Launcher-$fullVersion-Windows-x86_64-Setup.exe"
    } elseif (-not [System.IO.Path]::IsPathRooted($OutSetup)) {
        $OutSetup = Join-Path $root $OutSetup
    }
    $OutSetup = [System.IO.Path]::GetFullPath($OutSetup)
    $outDir = Split-Path -Parent $OutSetup
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    if (Test-Path -LiteralPath $OutSetup) { Remove-Item -Force -LiteralPath $OutSetup }

    $nsiScript = Join-Path $PSScriptRoot "installer.nsi"
    if (-not (Test-Path -LiteralPath $nsiScript -PathType Leaf)) {
        throw "Missing NSIS script: $nsiScript"
    }

    Write-Host "[1/2] Compiling native Windows Setup wizard (NSIS)..." -ForegroundColor Cyan
    & $NsisCompiler /V2 "/DPACKAGE_DIR=$stagePath" "/DOUTPUT_FILE=$OutSetup" "/DAPP_VERSION=$appVersion" "/DDISPLAY_VERSION=$fullVersion" $nsiScript
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $OutSetup -PathType Leaf)) {
        throw "makensis.exe failed to build $OutSetup (exit code $LASTEXITCODE)"
    }

    if ($SignThumbprint -or $SignCertPath) {
        $signtoolCmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
        $signtool = if ($signtoolCmd) { $signtoolCmd.Source } else { $null }
        if (-not $signtool -and ${env:ProgramFiles(x86)}) {
            $kitsRoot = Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\bin"
            if (Test-Path -LiteralPath $kitsRoot -PathType Container) {
                $candidate = Get-ChildItem -LiteralPath $kitsRoot -Filter "signtool.exe" -Recurse -ErrorAction SilentlyContinue |
                    Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
                    Sort-Object {
                        if ($_.FullName -match '\\(\d+\.\d+\.\d+\.\d+)\\x64\\signtool\.exe$') { [version]$Matches[1] }
                        else { [version]"0.0.0.0" }
                    } -Descending |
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
        $signArgs += @($OutSetup)
        Write-Host "  Signing $(Split-Path -Leaf $OutSetup) with Authenticode (SHA-256)..." -ForegroundColor Cyan
        & $signtool @signArgs
        if ($LASTEXITCODE -ne 0) {
            throw "signtool.exe failed for $OutSetup (exit code $LASTEXITCODE)"
        }
    }

    Write-Host "[2/2] Updating SHA256SUMS-Windows-x86_64.txt..." -ForegroundColor Cyan
    $setupHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $OutSetup).Hash.ToLowerInvariant()
    $setupMb = [math]::Round((Get-Item -LiteralPath $OutSetup).Length / 1MB, 2)
    $setupLeaf = Split-Path -Leaf $OutSetup
    $sumFile = Join-Path $outDir "SHA256SUMS-Windows-x86_64.txt"
    $existing = if (Test-Path -LiteralPath $sumFile -PathType Leaf) {
        @(Get-Content -LiteralPath $sumFile | Where-Object {
            if (-not $_) { return $false }
            $parts = $_ -split '  ', 2
            $name = if ($parts.Count -eq 2) { $parts[1].Trim() } else { "" }
            ($name -ne $setupLeaf) -and
            (-not ($name.StartsWith("Crystal-Launcher-") -and $name.EndsWith("-Setup.msi"))) -and
            (-not ($name.StartsWith("Crystal-Launcher-") -and $name.EndsWith("-Windows-x86_64-Setup.exe")))
        })
    } else { @() }
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($line in $existing) { $lines.Add($line.TrimEnd("`r", "`n")) }
    $lines.Add("$setupHash  $setupLeaf")
    [IO.File]::WriteAllText($sumFile, (($lines -join "`n") + "`n"), [Text.Encoding]::ASCII)
    Write-Host "Done! Native Windows Setup ready: $OutSetup (${setupMb} MB, sha256=${setupHash})" -ForegroundColor Green
} finally {
    Pop-Location
}
