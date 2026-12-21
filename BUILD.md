# Build + run guide (short)

## Requirements
- Windows 10/11 (x64 host here; `win-arm64` build for the Aura/Windows-on-Apple-Silicon guest)
- .NET SDK 9 (`dotnet --info`). No other tooling, no NuGet downloads beyond the SDK's own ref packs.

## Build everything
```powershell
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
# -> dist\Sentinel.exe (Antivirus) and dist\Sentinel.Bot.exe (Bot)
```
Or by hand:
```powershell
dotnet build Sentinel.sln
dotnet publish src\Sentinel.Antivirus\Sentinel.Antivirus.csproj -c Release -r win-x64 -p:PublishSingleFile=true -o dist
dotnet publish src\Sentinel.Bot\Sentinel.Bot.csproj          -c Release -r win-x64 -p:PublishSingleFile=true -o dist
# Aura ARM64 guest:
dotnet publish src\Sentinel.Antivirus\Sentinel.Antivirus.csproj -c Release -r win-arm64 -p:PublishSingleFile=true -o dist-arm64
dotnet publish src\Sentinel.Bot\Sentinel.Bot.csproj          -c Release -r win-arm64 -p:PublishSingleFile=true -o dist-arm64
```

## Run (Antivirus)
```powershell
.\dist\Sentinel.exe self-test
.\dist\Sentinel.exe scan --output report.json          # text to console + JSON file
.\dist\Sentinel.exe scan --save-baseline baseline.json # trusted snapshot
.\dist\Sentinel.exe compare --baseline baseline.json    # exit 2 if anomalies found
.\dist\Sentinel.exe drivers                             # drivers only
.\dist\Sentinel.exe surface                             # ACPI/CPU/MSR-note only
```
Run **elevated** for: authoritative `bcdedit` testsigning value, catalog-signature checks
(`CryptCATAdmin` fails with Win32 5 non-elevated), and loaded-module base addresses.

## Run (Bot)
```powershell
.\dist\Sentinel.Bot.exe --once                          # device inventory + AI scores
.\dist\Sentinel.Bot.exe --simulate-badusb               # synthetic burst demo (no real keystrokes)
.\dist\Sentinel.Bot.exe --duration 60 --baseline baseline.json --rescan-on-alert
# alerts append to .\sentinel-bot-alerts.jsonl ; Ctrl+C stops
```

## Run (Host companion, PC authority side)
```powershell
.\dist\Sentinel.Host.exe self-test
.\dist\Sentinel.Host.exe demo
New-Item -ItemType Directory -Force C:\sentinel-watch | Out-Null
.\dist\Sentinel.exe scan --publish-dir C:\sentinel-watch
.\dist\Sentinel.Host.exe monitor --dir C:\sentinel-watch --once --pin-baseline baseline.json --out host-report.json
```
macOS EL2 backend: see `host-companion/macos/README.md` (build on a Mac; not built by `scripts\build.ps1`).

## Smart App Control (this dev PC hits it — read before calling it "broken")
Windows Smart App Control / WDAC in enforce mode blocks **unsigned** local builds
(`0x800711C7`, "Application Control policy has blocked this file"), including loose
`bin\` DLLs and fresh single-file EXEs. Options, in order:
1. Build/run on a machine/VM without SAC enforced (e.g. the Aura guest, if SAC is off there).
2. One-time elevated dev-trust: `scripts\Trust-SentinelDevCert.ps1` (imports a clearly-named
   local self-sign cert into LocalMachine Root+TrustedPeople and signs `dist\` exes; revoke
   commands are in the script header). **Admin action — do it consciously.**
3. Sign releases with a real code-signing certificate.

## Retrain the AI weights (after changing any feature in `FeatureExtractor` or `tools/train_model.py`)
```powershell
py tools\train_model.py   # rewrites src\Sentinel.Core\Ai\model.json + tools\training-report.json
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
```
`model.json` is embedded in Sentinel.Core at build time — always rebuild after retraining.
