<#
.SYNOPSIS
  Build + publish Sentinel Antivirus and Bot as single-file executables.
.PARAMETER Output
  Publish folder (default: .\dist next to this script's repo root).
.PARAMETER Runtime
  win-x64 (this PC) or win-arm64 (Aura / Windows-on-Apple-Silicon guest).
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\build.ps1
  powershell -ExecutionPolicy Bypass -File scripts\build.ps1 -Runtime win-arm64 -Output C:\Sentinel-dist
.NOTES
  Smart App Control note: on Windows with SAC enforced, unsigned builds are blocked
  (0x800711C7) even from a normal folder. Either publish to a machine without SAC,
  or run scripts\Trust-SentinelDevCert.ps1 elevated once (see BUILD.md).
#>
param(
    [string]$Runtime = "win-x64",
    [string]$Output = ""
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if (-not $Output) { $Output = Join-Path $root "dist" }
New-Item -ItemType Directory -Force $Output | Out-Null

foreach ($proj in @("src\Sentinel.Antivirus\Sentinel.Antivirus.csproj", "src\Sentinel.Bot\Sentinel.Bot.csproj", "src\Sentinel.Host\Sentinel.Host.csproj")) {
    Write-Host "Publishing $proj ($Runtime) -> $Output"
    dotnet publish (Join-Path $root $proj) -c Release -r $Runtime --self-contained false `
        -p:PublishSingleFile=true -o $Output --nologo -v q
    if ($LASTEXITCODE -ne 0) { throw "publish failed: $proj" }
}
Write-Host "Done: $Output\Sentinel.exe , $Output\Sentinel.Bot.exe and $Output\Sentinel.Host.exe"
Write-Host "Retrain AI weights after feature changes:  py tools\train_model.py"
Write-Host "Self-test:  Sentinel.exe self-test"
