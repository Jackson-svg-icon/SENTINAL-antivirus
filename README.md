# SENTINAL — EL2/Aura integrity monitor + guest antivirus (MVP)

> **PIVOT (see `hypervisor/README.md`):** the real target is now `hypervisor/` — a
> freestanding C/asm Type-1 hypervisor. **Verified in QEMU TCG:** AMD SVM + OVMF +
> SPTM v2 + CTRR update engine (x86_64 + ARM64) + guest AV `.text` tamper trap +
> strict per-device VT-d/AMD-Vi IOMMU gatekeeper + Dom1 watchdog with a 2,723-param
> 10-feature integer AI (100k-row GUIDE + BIG 2015 + trap-window dataset; real GUIDE
> held-out accuracy 83.78% @ 0.265% FPR — the ≥95% target is honestly **UNMET**,
> advisory-only, `promoted: false`); bootable UEFI USB image (`dist/sentinel-amd-usb.img`,
> 62 PASS / 0 FAIL; PVH 41 PASS / 0 FAIL; ARM64 EL2 18 PASS / 0 FAIL). Intel VMX is
> code-complete but blocked at VMXON by Hyper-V's nested feature-control lock on the
> dev PC. All results are QEMU-only; real-silicon SVM/AMD-Vi/VT-d is unverified here.
> Everything below describes the archived user-mode C# prototype in
> `archive/host-sim/`, kept for reference only.

Independent, **clean-room** Windows-side integrity monitor for Windows running on
Apple Silicon (the "Aura" stack: an ARM64 Windows guest under a host hypervisor),
also fully usable on plain x64 Windows. Built from public documentation only —
no Apple binaries, no extracted proprietary assets, no NDA material.
Defensive only: no anti-cheat bypass, no server-side work, no driver tampering.
MIT licensed (see `LICENSE`).

```
Sentinel.Antivirus (Sentinel.exe)     Sentinel.Bot (Sentinel.Bot.exe)
  scan / compare / drivers / surface    watch: USB/HID inventory + keyboard-burst
  signature verification                (BadUSB-shape) detection, JSONL alerts
  ACPI/CPU surface dump                 AI-scores device events
  baseline anomaly diff                 alert-only (never blocks input/devices)
        \                                 /
         +------ Sentinel.Core ------+
  driver enumerator · Authenticode/catalog verify · integrity state ·
  ACPI/CPU dump · comparer · tiny AI models (embedded model.json)
```

Two guest processes, not Docker containers: both must run natively inside the Windows
guest (a Linux container cannot use these Windows APIs). Run them as separate
scheduled tasks/services if you want isolation.

**Host companion (PC build, `Sentinel.Host.exe` + `Sentinel.Host.Core`)** — the
authority side, running on the PC host today:
- **Guest↔host telemetry channel**: guest publishes report JSON atomically into a
  shared folder (`Sentinel.exe scan --publish-dir DIR`, Bot `--publish-dir`); host
  consumes/validates it (`Sentinel.Host monitor --dir DIR`). TCP-loopback transport
  included for dev; macOS socket/serial adapters plug into the same interface.
- **Memory ownership database**: page-granular (16K) ownership — `FREE, GUEST_DATA,
  GUEST_CODE, GUEST_PT, HV_PRIVATE, AI_PRIVATE, DMA_ALLOWED` — with double-ownership,
  protected-transition, and guest-write violation logging. Guest claims are reconciled
  *against* this database, never the reverse.
- **Stage-2 / SPTM-adapted tracker**: guest page-table pages are host-registered;
  every guest PT entry is validated (target must be owned, EXECUTE only on GuestCode,
  no aliasing HV_PRIVATE/AI_PRIVATE, no WRITE on code). Plus a privileged-operation
  monitor (PT writes, MMIO, hypercalls, stage-2 faults, DMA) with Allow/Deny/Alert.
- **DMA mediation (default-deny)**: devices get DMA only after quarantine approval or
  allowlist, only into granted pages (expiring grants); staging devices are confined
  to staging-tagged pages; DMA faults revoke grants, block the device, disable the port.
- **USB quarantine flow**: new device → staged in staging DMA domain → behaviour
  window (guest Bot feeds burst/HID facts) → **Allowed** (handed off to Windows guest)
  or **Killed** (simulate-unplug: DMA revoked, device treated as removed). Timeout
  in staging = killed (default-deny). The guest Bot only detects/reports; the host decides.

Tier status (honest): **Tier 1 in-guest sensor — built & verified. Tier 2a PC host
companion (above) — built & verified on PC** (`Sentinel.Host self-test` 23/23, real
guest→host publish/consume round-trip reconciling 231 drivers into 17,891 GuestCode +
231 GuestPt pages). **Tier 2b Apple-Silicon EL2 native backend — source in
`host-companion/macos/` (Swift/Virtualization.framework), not yet compiled** (no macOS
SDK on the dev PC; stock macOS exposes no stage-2 intercept API, so hardware PT
interception there needs Aura's EL2 exits feeding the same tracker). **Tier 3 signed
kernel driver — still future.**

## What it does

**Antivirus (`Sentinel.exe`)**
- **Driver enumerator** — loaded kernel modules via `NtQuerySystemInformation`
  (fallback `EnumDeviceDrivers`), joined to service-registry entries
  (`ImagePath`/`Type`/`Start`) and live SCM state. SHA-256 per driver file.
- **Signature/integrity check** — per driver, in layers (each verdict records *how*
  it was reached in `signature.verificationDetail`):
  1. *Embedded* Authenticode: `CryptQueryObject`/`CryptMsg` PKCS#7, then Sentinel
     recomputes the PE Authenticode hash (public spec) itself and requires an exact
     match — tampered files fail. (`WinVerifyTrust` is deliberately not used: on the
     Windows 26200 test host it returns `TRUST_E_BAD_DIGEST` for every input.)
  2. *Catalog-signed* files: `CryptCATAdmin` hash lookup + signer from the `.cat`.
     If the catalog context can't be acquired (typical without elevation) the verdict
     is honestly **`Unknown`, not `Unsigned`**.
  3. Test-signing suspicion per driver: self-signed signer, TEST-token cert names,
     untrusted chain.
- **OS integrity state** — Secure Boot, VBS, HVCI/Memory Integrity from the public
  DeviceGuard/SecureBoot registry values; testsigning from `bcdedit` (authoritative
  only when elevated — otherwise reported `Unknown` with the bcdedit error as evidence).
- **Aura surface dump** — ACPI table headers (signature/length/revision/OEM/checksum/
  SHA-256, RSDT/XSDT pointer entries) via `GetSystemFirmwareTable`; CPUID leaves
  0/1/7/0x40000000/0x80000000+ on x86/x64 guests (raw regs + vendor/brand/hypervisor bit);
  on ARM64 guests, the registry processor identity plus an explicit "no CPUID on ARM64" note.
  MSRs: reported as **not accessible from user mode** (RDMSR is ring-0; Sentinel ships
  no kernel driver) — listed, never faked.
- **Anomaly report** — `--save-baseline` a trusted scan, then `compare` flags new/removed
  drivers, path/hash/signer/signature changes, testsigning/HVCI/SecureBoot changes, ACPI
  table add/remove/content/checksum changes, CPU identity or hypervisor-bit changes.
  JSON + human text. Exit `2` when anomalies are found in compare mode.

**Bot (`Sentinel.Bot.exe`)** — lightweight watch agent:
- Polls the guest-visible USB/HID inventory (`HKLM\SYSTEM\CurrentControlSet\Enum\{USB,HID}`);
  new devices are scored and alerted (unknown-vendor HID/keyboard = BadUSB shape).
- Low-level keyboard hook *observes* key timing (always calls `CallNextHookEx` — it never
  swallows input); a pure detector fires on sustained machine-regular bursts
  (default ≥30 keys/s for 3 s). `--simulate-badusb` demos it with synthetic timestamps.
- Optional `--rescan-on-alert` re-runs a full scan/compare on alerts.
- Alerts append to `sentinel-bot-alerts.jsonl`. `--once` = one inventory snapshot.

**AI (all local, offline)** — three tiny logistic-regression models (a soft perceptron:
dot product + sigmoid) for *driver*, *surface*, and *device* events. Features are
extracted deterministically (see `FeatureExtractor`); weights live in
`src/Sentinel.Core/Ai/model.json`, embedded at build. High score = "human, review this".
Scores flag drivers (`ai-high-risk`/`ai-suspicious`) but **never** quarantine/delete/block.

## What it does NOT do (please read before trusting it)

- **The PC host build is not EL2.** `Sentinel.Host` runs on the PC as the authority-side
  policy core today; the Apple-Silicon EL2 native backend (`host-companion/macos/`) is
  source-only until built on a Mac, and stock macOS Hypervisor.framework/VZ exposes no
  stage-2 page-table intercept API — hardware PT interception needs Aura's EL2 exits
  (or Apple-internal components) feeding the tracker. The *logic* (ownership DB,
  stage-2 validation, DMA mediation, quarantine) is built and tested; the *hardware
  event source* on Apple Silicon is the remaining backend work. Guest code at EL0/EL1
  still cannot reach EL2 — the Windows side remains the sensor, the host is the authority.
- **Signing is not optional because "it's a hypervisor".** User-mode EXEs run unsigned
  (with SmartScreen/SAC friction); kernel drivers on x64/ARM64 Windows require
  properly signed drivers regardless of hypervisors; a distributed macOS host app
  needs Apple signing/notarization. Sentinel MVP ships **no kernel driver at all** —
  therefore no MSR reads, no kernel callbacks, no "strict IOMMU enforcement".
- **No guest-side IOMMU control; host mediation is policy, hardware enforces.**
  DMA-remapping itself is enforced by the platform (VT-d/AMD-Vi on PC, SMMU on Apple
  Silicon, Aura device assignment). `DmaMediator` is the host policy brain (default-deny,
  staging confinement, fault→port-disable) that a platform backend must consult; the
  guest Bot only detects/reports. On a PC without IOMMU-backed assignment to the guest,
  grants are tracked/reconciled, not hardware-enforced — see ARCHITECTURE.md.
- **The shipped AI weights are synthetic-trained; real-data training is guardrailed, not yet promoted.**
  `tools/train_model.py` trains on synthetic templates (~97–98% held-out *synthetic* accuracy,
  `tools/training-report.json` — fit to our own generator, nothing more). The real pipeline
  (`tools/collect_real.py` → `dataset/`, `tools/train_real.py`) collects actual telemetry:
  148 digest-verified real-good drivers so far, **0 real-bad** — so the real trainer correctly
  reports `INSUFFICIENT_DATA` and refuses promotion until ≥30 good + ≥30 bad real rows per kind
  exist (`tools/training-report-real.json`, kept separate from synthetic numbers). Deterministic
  checks remain the authority; AI is triage.
- **Not an antivirus replacement.** No file scanning of user documents, no realtime
  process/interception protection, no remediation/quarantine, no cloud reputation.
  No network code at all in the MVP.
- Known surface limits: `GetSystemFirmwareTable` has no true enumeration (Sentinel probes
  known ACPI signatures and cross-checks the XSDT entry count; duplicate-signature SSDTs
  are only partially visible); RSDP is not exposed via that API on current Windows
  (XSDT/RSDT pointer entries are the substitute); module base addresses are zeroed by the
  kernel for non-elevated tokens; keyboard hooks don't fire on secure desktops/UAC prompts.

## Threat model

**Assets:** integrity of the Windows guest boot/driver set and its presented
firmware surface; early warning when the guest-visible environment changes.
**Adversaries considered:** (a) a malicious or substituted kernel driver loading in
the guest (unsigned/test-signed/tampered — caught by signature layers + AI + baseline);
(b) BadUSB-style devices (ESP32-class HID injectors) arriving via USB/USB-IP passthrough
in the Aura stack — caught as new-unknown-HID inventory events and keyboard-burst timing;
(c) unauthorised weakening of boot protections (testsigning on, HVCI/SecureBoot off);
(d) firmware/surface spoofing drift (ACPI tables or presented CPU identity changing
between trusted baseline and now — relevant when the same guest image moves between
hosts/hypervisor configs).
**Out of scope / assumed:** a compromised-but-signed driver, a malicious hypervisor host
(EL2 is trusted by construction here — see Host companion doc), kernel-resident rootkits
that hide from user-mode enumeration (Sentinel would need a signed driver or host-side
introspection to see those), physical attacks, and supply-chain compromise of the .NET
runtime itself. A local admin-level attacker can obviously tamper with baselines —
baselines are integrity *references*, store them accordingly (e.g. read-only, hashed).

## Architecture & the EL2 / SPTM / IOMMU story

`docs/ARCHITECTURE.md` has the full design. Status by tier:

| Tier | What | Status |
|---|---|---|
| 1. In-guest sensor | Antivirus scan/compare + Bot watch (this repo, Windows) | **Built & verified** |
| 2a. PC host companion | `Sentinel.Host` authority core: channel, ownership DB, stage-2 tracker, DMA mediation, USB quarantine | **Built & verified on PC** (self-test 23/23; real guest→host round-trip) |
| 2b. Apple-Silicon EL2 native backend | Swift/VZ host in `host-companion/macos/` owning the VM, feeding EL2 exits into the same core | **Source built, not yet compiled** (no macOS SDK on dev PC; stock VZ has no stage-2 intercept API — Aura exits required) |
| 3. Signed kernel driver | WHQL/attestation callbacks for in-kernel visibility | Future/optional (testsigning is reported as a finding, never bypassed) |

The SPTM adaptation: Apple's Secure Page Table Monitor sits more privileged than the
kernel and owns page-table updates. Sentinel's analogue puts *page ownership* in the
host (Tier 2): guest PT pages are host-registered, every guest PT entry is validated
before it counts, and HV_PRIVATE/AI_PRIVATE memory can never be aliased or made
executable/writable by the guest. On PC the tracker is fed by telemetry reconciliation;
on Apple Silicon it must additionally be fed by Aura EL2 exits (stock macOS exposes no
such intercept) — the policy logic is identical either way.

## Prior art (public sources this design follows)

- Microsoft Virtualization-based Security / HVCI (Memory Integrity) and DeviceGuard
  documentation; Windows driver signing & catalog verification (`CryptCATAdmin`,
  Authenticode PE hashing specification); `bcdedit` boot configuration.
- IOMMU/DMA protection prior art: Intel VT-d / AMD-Vi DMA remapping as enforced by
  hypervisors (Hyper-V, Xen/KVM device passthrough) — Sentinel's Bot is the guest-side
  *detector*, enforcement stays with the platform.
- Hypervisor introspection research: Xen AltP2M / KVM VMI and "hypervisor-based memory
  introspection" literature, which consistently places the monitor *outside* the guest
  (host/EL2) — the model for tier 2 above.
- Apple Platform Security Guide (public): Secure Boot chain, and the Secure Page Table
  Monitor concept (a more-privileged component mediating kernel page tables) that tier 2
  adapts for a Windows guest instead of macOS XNU.
- BadUSB research (Karsten Nohl et al.) for the HID-injection device model the Bot scores.

## Build + run

See **`BUILD.md`** (short guide) or:
```powershell
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
.\dist\Sentinel.exe self-test
.\dist\Sentinel.exe scan --save-baseline baseline.json
.\dist\Sentinel.exe compare --baseline baseline.json
.\dist\Sentinel.Bot.exe --once
.\dist\Sentinel.Bot.exe --simulate-badusb
# host authority side (PC): guest publishes, host consumes + reconciles
New-Item -ItemType Directory -Force C:\sentinel-watch | Out-Null
.\dist\Sentinel.exe scan --publish-dir C:\sentinel-watch
.\dist\Sentinel.Host.exe monitor --dir C:\sentinel-watch --once --pin-baseline baseline.json
.\dist\Sentinel.Host.exe demo
.\dist\Sentinel.Host.exe self-test
```
Exit codes: `0` ok · `2` anomalies/high-risk alerts · `1` usage/IO error.
Run elevated for authoritative testsigning + catalog checks. Smart App Control may block
unsigned local builds — see BUILD.md (dev-cert script included, admin-gated).

## Layout

```
Sentinel.sln
src/Sentinel.Core/        guest models, enumerator, signature/catalog verify, integrity,
                          ACPI/CPU surface, comparer, AI (Ai/), bot parts (Bot/)
src/Sentinel.Antivirus/   Sentinel.exe — scan/compare/drivers/surface/self-test (+ --publish-dir)
src/Sentinel.Bot/         Sentinel.Bot.exe — watch/once/simulate-badusb (detector/reporter only)
src/Sentinel.Host.Core/   HOST authority core: ownership DB, stage-2 tracker, privop monitor,
                          DMA mediator, USB quarantine, telemetry transports, HostMonitor
src/Sentinel.Host/        Sentinel.Host.exe — monitor/demo/self-test (PC build, authority side)
host-companion/macos/     Swift/VZ native backend source (EL2 tier, later; uncompiled on dev PC)
tools/train_model.py      synthetic AI trainer -> Ai/model.json (stdlib, seeded)
tools/collect_real.py     real telemetry -> dataset/real-collected.jsonl (deterministic auto-labels)
tools/train_real.py       real-data trainer + promotion guardrails (refuses until data suffices)
dataset/                  schema.json + real-collected.jsonl (148 real-good, 0 real-bad so far)
scripts/build.ps1         publish exes (win-x64 default; -Runtime win-arm64 for Aura guest)
scripts/Trust-SentinelDevCert.ps1   optional elevated SAC dev-signing helper
docs/ARCHITECTURE.md      tiers, EL2/SPTM/IOMMU design + honest status boundaries
sample-report.json        redacted real scan from the x64 test host
```

## Status (honest)

**Verified on the x64 dev host** (Windows 11 build 26200): guest scan (231 drivers: 148
digest-verified `Signed`, 80 catalog `Unknown` non-elevated, 3 `FileNotFound`; Secure Boot/
VBS/HVCI `Enabled`; testsigning `Unknown` non-elevated by design; 15 ACPI tables matched vs
XSDT 23 entries, duplicate SSDTs unreachable via this API; CPUID `GenuineIntel` + `Microsoft Hv`);
guest `self-test` 38/38; tampered-baseline compare exit 2; Bot once/watch/simulate all exercised
(simulated BadUSB: AI 0.99); **host** `self-test` 23/23 (ownership, stage-2 validation, DMA
default-deny/fault-kill, quarantine allow/kill/timeout, channel round-trip) and a real
guest→host publish/consume cycle (231 drivers reconciled into the ownership DB, 0 alerts vs
pinned baseline). Real-data pipeline: 148 real-good rows collected, promotion correctly refused
(0 real-bad yet). Fresh clone builds clean; `win-arm64` publish succeeds for the Aura guest.

**Not yet verified / not claimed:** macOS EL2 native backend compilation (no Mac SDK on the dev
PC); hardware stage-2 interception on stock macOS (no public API — Aura exits required);
hardware IOMMU enforcement from the PC host build (mediation logic tested, platform enforces);
real-malware AI accuracy (no real-bad corpus yet — see dataset guardrails). Smart App Control
on the dev host blocks unsigned builds; `scripts\Trust-SentinelDevCert.ps1` (elevated, reversible)
provisions the local dev cert the shipped `dist\` builds run under. Use a real code-signing
certificate for anything you distribute.
