$ErrorActionPreference = "Stop"

$InstallDir = Join-Path $env:LOCALAPPDATA "Braid\bin"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

if (Test-Path ".\Cargo.toml") {
    Write-Host "Building Braid (braid, braidd, braid-relay) in release mode..." -ForegroundColor Cyan
    cargo build --release --bin braid --bin braidd --bin braid-relay
    Copy-Item "target\release\braid.exe" $InstallDir -Force
    Copy-Item "target\release\braidd.exe" $InstallDir -Force
    Copy-Item "target\release\braid-relay.exe" $InstallDir -Force
} else {
    Write-Host "Run from cloned repository root, or install via cargo:" -ForegroundColor Yellow
    Write-Host "  cargo install --git https://github.com/m9rco/braid braid-cli braid-daemon braid-relay"
    exit 1
}

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$UserPath;$InstallDir", "User")
    Write-Host "Added $InstallDir to User PATH (restart terminal to pick up)." -ForegroundColor Green
}

Write-Host "Installed! Initialize and start your Windows GPU node with:" -ForegroundColor Green
Write-Host "  braid init --name home-win --zone home --mac AA:BB:CC:DD:EE:FF"
Write-Host "  braid up"
