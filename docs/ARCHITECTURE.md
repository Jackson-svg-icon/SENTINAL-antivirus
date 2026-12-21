# Architecture — tiers, EL2, SPTM, IOMMU

## The privilege reality (read this first)

Apple Silicon runs the macOS host at EL1 with the Hypervisor framework creating
guest VMs whose vCPUs execute at EL2-entry/EL1/EL0 according to the architecture.
**Code inside the Windows guest cannot observe or control EL2.** Any design that
claims a Windows-guest binary "is the EL2 antivirus" is confused about exception
levels. Sentinel therefore splits explicitly:

| Tier | Where | Privilege | Status |
|---|---|---|---|
| 1. In-guest sensor | Windows guest user mode (`Sentinel.exe`, `Sentinel.Bot.exe`) | EL0 (guest) | **Built & verified** |
| 2a. PC host companion | `Sentinel.Host.exe` + `Sentinel.Host.Core` on a PC host | host user-mode policy authority | **Built & verified on PC** |
| 2b. Apple-Silicon EL2 backend | macOS Swift/VZ host (`host-companion/macos/`) | host / EL2-adjacent | **Source built, not yet compiled** (no macOS SDK on dev PC) |
| 3. Kernel driver | Windows guest kernel (signed) | EL1 (guest) | Future/optional, needs WHQL/attestation signing |

**Trust boundary: EL2/host is the authority; the Windows side is the sensor.**
Guest telemetry is *claims* — schema-checked, then reconciled against host-owned
state (ownership DB, host-remembered baselines). The guest never sets its own trust
level, never grants its own DMA, and never decides device fate.

## Tier 1 — in-guest sensor (built)

- **Antivirus** produces the report schema (`SentinelReport` JSON): loaded drivers +
  signature verdicts, OS integrity state (SecureBoot/VBS/HVCI/testsigning), ACPI/CPU
  surface hashes, AI risk scores, baseline anomalies.
- **Bot** reports device/keyboard facts (inventory, burst timing) — detector/reporter
  only, never enforcer: it cannot block devices or input.
- **Publish channel:** `scan --publish-dir` / Bot `--publish-dir` write JSON atomically
  (temp file + rename) into a shared folder for the host (virtio-fs/share on Aura).

## Tier 2a — PC host companion (built & verified)

`Sentinel.Host.Core` (portable C#, no Windows-only APIs) + `Sentinel.Host.exe`:

- **Telemetry transports** (`ITelemetryTransport`): `SharedFileTransport` (shared folder,
  works today incl. a real guest→host round-trip on the dev PC: 231 drivers reconciled,
  17,891 GuestCode + 231 GuestPt pages, 0 alerts vs pinned baseline) and `TcpLoopbackTransport`
  (dev/test). macOS socket/serial adapters implement the same interface in Tier 2b.
- **Memory ownership database** (`MemoryOwnershipDatabase`): page-granular (16K default)
  states `FREE, GUEST_DATA, GUEST_CODE, GUEST_PT, HV_PRIVATE, AI_PRIVATE, DMA_ALLOWED`.
  Host-allocated GuestCode placement per driver, double-ownership and protected-transition
  violations, guest-write gating (only GuestData/DmaAllowed are guest-writable).
- **Stage-2 tracker / SPTM adaptation** (`Stage2Tracker` + `PrivilegedOperationMonitor`):
  guest PT pages are host-registered; PT entries are validated (target owned, EXECUTE
  only on GuestCode, no WRITE on code, no aliasing HV_PRIVATE/AI_PRIVATE). Privileged ops
  (GuestPtWrite, MmioWrite, Hypercall, Stage2Fault, DmaAccess) get Allow/Deny/Alert
  decisions, audited. This is the SPTM policy logic: *the host owns page-table truth*.
- **DMA mediation** (`DmaMediator`, default-deny): grants only for Allowed/allowlisted
  devices into pages transitioned to `DmaAllowed` (expiring); Staging devices confined
  to staging-tagged pages; faults revoke all grants, block the device, disable the port.
- **USB quarantine** (`UsbQuarantine`): `New → Staged → Allowed | Killed`.
  Staged = staging DMA domain, behaviour window fed by guest Bot facts.
  Kill triggers: unknown-vendor HID/keyboard, machine-regular burst ≥30/s, staging
  timeout. Kill = simulate-unplug (DMA revoked, device treated as removed).
  Allowed = hand off to the Windows guest (trust=Allowed, DMA grantable).

Verified by `Sentinel.Host self-test` (23 checks, all passing on PC) and `demo` mode
(same scenario narrated). **Boundary:** on a PC *without* IOMMU-backed device assignment
into the guest, DMA grants/quarantine are tracked and reconciled by policy, not
hardware-enforced — the platform (VT-d/AMD-Vi, or Aura assignment) must consult the
mediator to make them physical. We do not claim otherwise.

## Tier 2b — Apple-Silicon EL2 native backend (source, later)

`host-companion/macos/` (Swift, Virtualization.framework): VM ownership (UEFI boot,
virtio block/NAT, directory sharing for the telemetry folder), USB assignment
execution point (`VZUSBDeviceManager`, macOS 15+), and the Aura integration points.

Hard limit, stated plainly: **stock macOS Hypervisor.framework/VZ exposes no stage-2
page-table intercept API.** A full SPTM (intercepting every guest PT update at EL2)
needs either Apple-internal EL2 components or Aura's own hypervisor exits feeding
`PrivilegedOp` events into `Stage2Tracker`/`PrivilegedOperationMonitor`. The tracker
policy is built and tested; the hardware event source on Apple Silicon is the
remaining backend work. Until that is compiled, run, and fed real exits, Sentinel
does **not** claim EL2 stage-2 enforcement — Tier 2a on PC is the working authority,
Tier 2b is the same authority with a native event source.

Device/IOMMU policy on Apple Silicon: assignment decisions (allowlist VID/PID+class,
default-deny, staging domain, kill-on-fault) are made by `UsbQuarantine`/`DmaMediator`;
the backend executes attach/detach and DMA confinement via the platform (SMMU/VTZ,
Aura assignment). Enforcement is platform hardware; *policy* is Sentinel's.

## Tier 3 — signed kernel driver (future, optional)

Kernel callbacks (process/thread/image-load notify, object callbacks) would close the
"rootkit hides from user enumeration" gap. Windows requires an attestation/WHQL-signed
driver on x64/ARM64; test-signed dev drivers are for isolated dev machines only, and
Sentinel will report testsigning=Yes as a finding. No bypasses, ever.

## AI placement & the real-data pipeline

AI scoring stays a *triage hint* in tier 1 (and can be mirrored host-side): models
score observations (driver signature states, surface drift, device/keyboard timing)
that tier 2 verifies independently. **Synthetic** weights (`tools/train_model.py`)
ship today. The **real** pipeline (`tools/collect_real.py` → `dataset/` →
`tools/train_real.py`) auto-labels from deterministic verdicts only (digest-verified
Signed=good, Unsigned/TestSigned/Invalid=bad; Unknown stays unlabelled), reports
holdout metrics on real rows *separately* from synthetic numbers, and refuses
promotion until ≥30 good + ≥30 bad real rows per kind with ≥0.80 real holdout accuracy.
Current real corpus: 148 good / 0 bad → promotion correctly refused. Deterministic
checks (digest verification, baseline diff, ownership/stage-2 validation) remain the
authority at every tier.
