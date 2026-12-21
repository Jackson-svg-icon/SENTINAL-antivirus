# SENTINAL — EL2/Aura integrity monitor + guest antivirus (MVP)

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

Two processes, not Docker containers: both must run natively inside the Windows
guest (a Linux container cannot use these Windows APIs). Run them as separate
scheduled tasks/services if you want isolation.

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

- **It is not an EL2 hypervisor and cannot be one from inside the Windows guest.**
  On Apple Silicon the EL2 component (Hypervisor.framework host process) is more
  privileged than the guest; guest code at EL0/EL1 cannot reach it. A true
  SPTM-style page-table monitor must live **host-side** (see Architecture). This repo's
  Windows side is the *in-guest sensor* that such a host component would consume.
- **Signing is not optional because "it's a hypervisor".** User-mode EXEs run unsigned
  (with SmartScreen/SAC friction); kernel drivers on x64/ARM64 Windows require
  properly signed drivers regardless of hypervisors; a distributed macOS host app
  needs Apple signing/notarization. Sentinel MVP ships **no kernel driver at all** —
  therefore no MSR reads, no kernel callbacks, no "strict IOMMU enforcement".
- **No real IOMMU control from user mode.** DMA-remapping policy is enforced by the
  hypervisor + OS kernel (VT-d/AMD-Vi on x86; host device assignment on Apple Silicon).
  The Bot implements the guest-visible approximation (inventory + BadUSB scoring).
- **The AI is not trained on real malware and its numbers are not real-world accuracy.**
  It was trained by `tools/train_model.py` on synthetic feature templates (seeded,
  with noise + label flips). Held-out *synthetic* accuracy is ~97–98% per model
  (`tools/training-report.json`) — that measures fit to our own generator, nothing more.
  Treat scores as triage. The deterministic checks (digest verification, baseline diff)
  are the authority; AI is a ranking hint on top.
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

`docs/ARCHITECTURE.md` is the design doc with the three tiers:
1. **In-guest (this repo, runs today):** Antivirus scan/compare + Bot watch, JSON reports.
2. **Host companion (future, macOS):** a Hypervisor.framework process that owns the VM,
   introspects guest memory/registers from EL2, and consumes this repo's JSON schema
   over a guest↔host channel (vsock/virtio-serial/shared file). *This* is where an
   SPTM-like page-table monitor, strict device-assignment policy, and true IOMMU-style
   mediation belong — mirroring, in public terms, how Apple's Secure Page Table Monitor
   sits more privileged than the OS kernel it protects.
3. **Signed kernel driver (future, optional):** WHQL/attestation-signed callbacks for
   in-kernel visibility. Explicitly not bypassed with test-signing; if testsigning is
   required for your own dev driver, Sentinel will *report* testsigning=Yes as an anomaly
   against a hardened baseline — that's a feature.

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
```
Exit codes: `0` ok · `2` anomalies/high-risk alerts · `1` usage/IO error.
Run elevated for authoritative testsigning + catalog checks. Smart App Control may block
unsigned local builds — see BUILD.md (dev-cert script included, admin-gated).

## Layout

```
Sentinel.sln
src/Sentinel.Core/        models, enumerator, signature/catalog verify, integrity,
                          ACPI/CPU surface, comparer, AI (Ai/), bot parts (Bot/)
src/Sentinel.Antivirus/   Sentinel.exe — scan/compare/drivers/surface/self-test
src/Sentinel.Bot/         Sentinel.Bot.exe — watch/once/simulate-badusb
tools/train_model.py      trains Ai/model.json (stdlib only, seeded synthetic data)
scripts/build.ps1         publish both exes (win-x64 default; -Runtime win-arm64 for Aura)
scripts/Trust-SentinelDevCert.ps1   optional elevated SAC dev-signing helper
docs/ARCHITECTURE.md      EL2 host-companion / SPTM / IOMMU design
sample-report.json        redacted real scan from the x64 test host (AI scores injected)
```

## Status (MVP, honest)

Compiled and exercised on the x64 dev host (Windows 11 build 26200): 230 loaded drivers
enumerated; 147 embedded-signature digest-verified `Signed`, 80 catalog-signed reported
`Unknown` (catalog check needs elevation), 3 dump drivers `FileNotFound`; Secure Boot/VBS/
HVCI all `Enabled`; testsigning `Unknown` non-elevated (bcdedit access denied — by design);
ACPI: 7 probed tables matched (XSDT lists 23 entries — duplicate SSDTs are unreachable via
this API, see report note); CPUID shows `GenuineIntel` + `Microsoft Hv` hypervisor.
`self-test` (38 checks) covers ACPI parsing, CPUID decoders, comparer, AI scoring, and the
burst detector with synthetic inputs; end-to-end verified on the dev host including a tampered-
baseline compare (exit 2, anomalies flagged) and a 6-second Bot watch with the real keyboard hook.
That host enforces Smart App Control, so unsigned builds are blocked there until signed —
`scripts\Trust-SentinelDevCert.ps1` (elevated, reversible) provisions a local dev cert for this;
the shipped `dist\` builds on the dev host run under that cert. Prefer a real code-signing
certificate for anything you distribute.
