# Builds a self-contained Windows release executable, including its 32-bit game host.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
$previousHostExe = $env:CRYSTAL_HOST_EXE

try {
	$targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { "target" }
	$hostExe = Join-Path $targetDir "i686-pc-windows-msvc\release\pol.exe"

	Write-Host "Building 32-bit release host..." -ForegroundColor Cyan
	cargo build --release -p crystal-host --target i686-pc-windows-msvc
	if ($LASTEXITCODE -ne 0) {
		throw "crystal-host release build failed. Ensure the i686-pc-windows-msvc Rust target and MSVC build tools are installed."
	}
	if (-not (Test-Path -LiteralPath $hostExe -PathType Leaf)) {
		throw "The host build succeeded but did not produce $hostExe"
	}

	$env:CRYSTAL_HOST_EXE = $hostExe
	Write-Host "Building Crystal-Launcher with the embedded release host..." -ForegroundColor Cyan
	cargo build --release -p crystal-app
	if ($LASTEXITCODE -ne 0) {
		throw "Crystal-Launcher release build failed"
	}

	Write-Host "Release executable: $(Join-Path $targetDir 'release\Crystal-Launcher.exe')" -ForegroundColor Green
} finally {
	$env:CRYSTAL_HOST_EXE = $previousHostExe
	Pop-Location
}
