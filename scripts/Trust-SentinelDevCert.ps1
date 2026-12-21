<#
.SYNOPSIS
  OPTIONAL, ELEVATED, one-time setup for PCs where Smart App Control blocks unsigned
  local builds (error 0x800711C7 / "Application Control policy has blocked this file").
.DESCRIPTION
  Creates (or reuses) a local code-signing certificate named
  "Sentinel Dev (local self-sign)", imports its public cert into the LOCAL MACHINE
  Root and TrustedPeople stores, and signs Sentinel.exe / Sentinel.Bot.exe in .\dist.
  This changes machine trust for that one clearly-named cert only. Remove it any time
  with:  certutil -delstore Root "<thumbprint>"  and  certutil -delstore TrustedPeople "<thumbprint>"
  Do NOT run this on a machine you do not own/administer. Distribution builds should use
  a properly issued code-signing certificate instead of a self-signed dev cert.
.EXAMPLE
  (Admin PowerShell)  powershell -ExecutionPolicy Bypass -File scripts\Trust-SentinelDevCert.ps1
#>
param([string]$Dist = "")
$ErrorActionPreference = "Stop"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw "Run this script from an ELEVATED (Administrator) PowerShell. It imports a cert into LocalMachine stores." }
$root = Split-Path -Parent $PSScriptRoot
if (-not $Dist) { $Dist = Join-Path $root "dist" }

$cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object Subject -eq "CN=Sentinel Dev (local self-sign)" | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=Sentinel Dev (local self-sign)" `
        -KeyUsage DigitalSignature -FriendlyName "Sentinel Dev" -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(2)
}
Write-Host "Cert: $($cert.Thumbprint)"
$cer = Join-Path $env:TEMP "sentinel-dev.cer"
Export-Certificate -Cert $cert -FilePath $cer | Out-Null
Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\TrustedPeople | Out-Null
Write-Host "Imported into LocalMachine Root + TrustedPeople."

$signtool = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe" | Sort-Object FullName -Descending | Select-Object -First 1
if (-not $signtool) { throw "signtool.exe not found (install the Windows SDK)." }
foreach ($exe in @("Sentinel.exe", "Sentinel.Bot.exe", "Sentinel.Host.exe")) {
    $p = Join-Path $Dist $exe
    if (Test-Path $p) { & $signtool.FullName sign /fd SHA256 /s My /n "Sentinel Dev (local self-sign)" $p }
}
Write-Host "Signed dist exes. They should now run under Smart App Control on this machine."
Write-Host "Revoke anytime: certutil -delstore Root `"$($cert.Thumbprint)`" ; certutil -delstore TrustedPeople `"$($cert.Thumbprint)`""
