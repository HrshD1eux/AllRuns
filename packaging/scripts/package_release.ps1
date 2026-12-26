# Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
# SPDX-License-Identifier: GPL-3.0-only
param(
    [string]$Version = "0.1.0",
    [string]$OpenSslKeyPath = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $RepoRoot

Write-Host "Building release binaries..."
cargo build --release --workspace

$DistDir = Join-Path $RepoRoot "dist"
$PortableDir = Join-Path $DistDir "portable"
if (Test-Path $PortableDir) { Remove-Item -Recurse -Force $PortableDir }
New-Item -ItemType Directory -Force -Path $PortableDir | Out-Null

Copy-Item "target\release\allruns.exe" $PortableDir
Copy-Item "target\release\allruns-cli.exe" $PortableDir
Copy-Item -Recurse "locales" (Join-Path $PortableDir "locales")
Copy-Item "README.md" $PortableDir
if (Test-Path "LICENSE") { Copy-Item "LICENSE" $PortableDir }
if (Test-Path "logo.svg") { Copy-Item "logo.svg" $PortableDir }
New-Item -ItemType File -Force -Path (Join-Path $PortableDir "allruns.portable") | Out-Null

$ZipPath = Join-Path $DistDir "AllRuns-$Version-win64-portable.zip"
if (Test-Path $ZipPath) { Remove-Item $ZipPath }
Compress-Archive -Path "$PortableDir\*" -DestinationPath $ZipPath -Force
Write-Host "Created portable package: $ZipPath"

if (Get-Command "iscc" -ErrorAction SilentlyContinue) {
    Write-Host "Building Inno Setup 6 installer..."
    & iscc "/DMyAppVersion=$Version" "packaging\inno\AllRuns.iss"
} else {
    Write-Warning "Inno Setup (iscc) not found in PATH; skipping .exe installer generation."
}

Push-Location $DistDir
try {
    $SumsPath = Join-Path $DistDir "SHA256SUMS.txt"
    Get-ChildItem -File | Where-Object { $_.Extension -in ".zip", ".exe" } |
        ForEach-Object {
            $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
            "$h  $($_.Name)"
        } | Set-Content -Encoding ascii $SumsPath
    Write-Host "Generated $SumsPath"

    if ($OpenSslKeyPath -and (Test-Path $OpenSslKeyPath) -and (Get-Command "openssl" -ErrorAction SilentlyContinue)) {
        & openssl dgst -sha256 -sign $OpenSslKeyPath -out (Join-Path $DistDir "SHA256SUMS.txt.sig") $SumsPath
        Write-Host "Signed SHA256SUMS.txt -> SHA256SUMS.txt.sig"
    }
} finally {
    Pop-Location
}
