param(
  [Parameter(Mandatory=$true)][string]$Cloudflared,
  [Parameter(Mandatory=$true)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$CloudflaredSha256,
  [Parameter(Mandatory=$true)][string]$WebOrigin,
  [string]$ApiOrigin = "https://locvia-backend-uhcl.onrender.com",
  [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+(-beta\.[0-9]+)?$')][string]$Version = "2.1.0-beta.1",
  [string]$ReleasePublicKey = "",
  [ValidatePattern('^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')][string]$ReleaseRepo = "anmolbittu/locvia-agent"
)
$ErrorActionPreference="Stop"
Set-Location $PSScriptRoot
foreach ($origin in @($ApiOrigin,$WebOrigin)) {
  $uri = [Uri]$origin
  if ($uri.Scheme -ne "https" -or $origin -ne $uri.GetLeftPart([UriPartial]::Authority) -or $uri.UserInfo) { throw "Use an exact HTTPS origin, no trailing slash: $origin" }
}
if ($ReleasePublicKey -and [Convert]::FromBase64String($ReleasePublicKey).Length -ne 32) { throw "Invalid publisher public key." }
if ((Get-FileHash -LiteralPath $Cloudflared -Algorithm SHA256).Hash.ToLower() -ne $CloudflaredSha256.ToLower()) { throw "Cloudflare checksum mismatch." }
New-Item -ItemType Directory -Force assets,dist | Out-Null
Copy-Item -LiteralPath $Cloudflared -Destination assets/cloudflared.exe -Force
try {
  & go test ./...
  if ($LASTEXITCODE -ne 0) { throw "Go tests failed." }
  $env:GOOS="windows"; $env:GOARCH="amd64"; $env:CGO_ENABLED="0"
  $ld="-s -w -H windowsgui -X main.version=$Version -X main.defaultWeb=$WebOrigin -X main.defaultAPI=$ApiOrigin -X main.releasePublicKey=$ReleasePublicKey -X main.releaseRepo=$ReleaseRepo"
  & go build -trimpath -ldflags $ld -o dist/Locvia-windows-amd64.exe .
  if ($LASTEXITCODE -ne 0) { throw "Build failed." }
  Copy-Item dist/Locvia-windows-amd64.exe dist/Locvia.exe -Force
  Copy-Item assets/CLOUDFLARED-LICENSE.txt,assets/THIRD-PARTY.txt dist/ -Force
  Write-Host "Built portable executable: $PSScriptRoot\dist\Locvia.exe"
} finally {
  Remove-Item Env:GOOS,Env:GOARCH,Env:CGO_ENABLED -ErrorAction SilentlyContinue
  Remove-Item assets/cloudflared.exe -ErrorAction SilentlyContinue
}
