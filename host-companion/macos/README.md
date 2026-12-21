# Sentinel host companion — macOS native backend (Apple Silicon)

**Status: source provided, NOT yet compiled/run** (developed on a Windows host with no
macOS SDK; first build must happen on a Mac — see below). The policy core it drives
(`src/Sentinel.Host.Core`) is portable C# and is fully tested on PC; this Swift layer
is the thin hardware-facing backend.

## Role in the trust model

- **This layer (host) is the authority.** It owns the VM, the memory ownership
  database, DMA mediation, and USB quarantine decisions.
- **The Windows guest is the sensor.** It publishes JSON telemetry; the host
  reconciles claims against host-owned state and never lets the guest set its own trust.

## Build (on a Mac)

```sh
xcode-select --install        # or full Xcode for the SDK
swift build -c release
# entitlements needed: com.apple.security.virtualization
# run:
./.build/release/SentinelHost /path/to/windows-arm64-disk.img /path/to/telemetry-shared-dir
# in parallel, the policy core (same machine):
dotnet publish src/Sentinel.Host -r osx-arm64 -c Release -p:PublishSingleFile=true -o sentinel-host-out
./sentinel-host-out/Sentinel.Host monitor --dir /path/to/telemetry-shared-dir --pin-baseline baseline.json
```

## What's wired / what's an integration point

- **VM start (stock `VZVirtualMachine`, UEFI boot, virtio block + NAT network):** wired.
- **Telemetry channel:** host folder shared into the guest (`VZDirectorySharingDevice`);
  guest publishes reports atomically; `Sentinel.Host monitor` consumes. Wired at the
  folder level; guest-side share path/tag must match the Aura guest config.
- **USB assignment:** stock path is `VZUSBDeviceManager` (macOS 15+). Marked
  `TODO(backend)` in `main.swift` — pin signatures against your SDK. On Aura, the
  hypervisor's own device-assignment API replaces this; the quarantine *decision*
  logic (Host.Core `UsbQuarantine`) is unchanged either way.
- **EL2 stage-2 / SPTM hooks:** stock Hypervisor.framework/VZ exposes **no** stage-2
  page-table intercept API. Full SPTM-style interception needs either Apple's internal
  EL2 components or Aura's own hypervisor exits feeding `PrivilegedOp` events into
  `Stage2Tracker`. The tracker/ownership policy is implemented and tested in Host.Core;
  the hardware event source is the remaining backend work. **Do not claim hardware
  stage-2 enforcement on stock macOS.**
- **Signing:** distribute with a Developer ID signature + notarization and the
  virtualization entitlement; local dev builds can be ad-hoc signed.

## Aura integration checklist

1. Point the telemetry shared folder at the Aura guest's shared/tagged folder.
2. Feed Aura EL2 exit events (PT writes, stage-2 faults, MMIO, DMA) into
   `PrivilegedOperationMonitor` / `Stage2Tracker` (same DTOs as `Dtos.cs`).
3. Map Aura device assignment to `UsbQuarantine` states: Staged = staging domain/VM
   with no guest route, Allowed = passthrough to guest, Killed = detach everywhere.
4. Bind ownership-DB GPA ranges to real `hv_vm_map` regions in the Aura backend.
