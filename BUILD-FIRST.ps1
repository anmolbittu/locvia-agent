param([Parameter(Mandatory=$true)][string]$WebOrigin,[string]$ReleasePublicKey="")
$ErrorActionPreference="Stop"
Set-Location $PSScriptRoot
$cfVersion="2026.12.0"
$cfSha="d0e5ea55d46d0d28e5b55029f5a960b08751594634eb75e43652aeeb0082bcba"
$file="C:\Locvia\tools\cloudflared.exe"
if (!(Test-Path -LiteralPath $file) -or (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLower() -ne $cfSha) {
  $file=Join-Path $env:TEMP "locvia-cloudflared-$cfVersion.exe"
  Invoke-WebRequest -Uri "https://github.com/cloudflare/cloudflared/releases/download/$cfVersion/cloudflared-windows-amd64.exe" -OutFile $file
}
if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLower() -ne $cfSha) { throw "Pinned Cloudflare checksum does not match." }
& "$PSScriptRoot\build-windows.ps1" -Cloudflared $file -CloudflaredSha256 $cfSha -WebOrigin $WebOrigin -ReleasePublicKey $ReleasePublicKey
