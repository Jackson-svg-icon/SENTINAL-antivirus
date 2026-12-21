# Architecture — tiers, EL2, SPTM, IOMMU

## The privilege reality (read this first)

Apple Silicon runs the macOS host at EL1 with the Hypervisor framework creating
guest VMs whose vCPUs execute at EL2-entry/EL1/EL0 according to the architecture.
**Code inside the Windows guest cannot observe or control EL2.** Any design that
claims a Windows-guest binary "is the EL2 antivirus" is confused about exception
levels. Sentinel therefore splits explicitly:

| Tier | Where | Privilege | Status |
|---|---|---|---|
| 1. In-guest sensor | Windows guest user mode (this repo) | EL0 (guest) | **Implemented** |
| 2. Host companion | macOS host app using Hypervisor.framework | host / EL2-adjacent | **Designed here, not implemented** |
| 3. Kernel driver | Windows guest kernel (signed) | EL1 (guest) | Future/optional, needs WHQL/attestation signing |

## Tier 1 — in-guest (implemented)

- **Antivirus** produces the report schema (`SentinelReport` JSON): loaded drivers +
  signature verdicts, OS integrity state (SecureBoot/VBS/HVCI/testsigning), ACPI/CPU
  surface hashes, AI risk scores, baseline anomalies.
- **Bot** consumes device/keyboard events in-guest and can trigger rescans.
- Data flows guest→host easily; the reverse (host telling the guest "your page tables
  changed") would need a guest agent channel — tier 2 defines one.

## Tier 2 — host companion (design)

**Job:** be the SPTM-like monitor *for the guest*: watch guest memory state from
outside the guest's control, so a compromised guest kernel cannot lie to it.

**Mechanism (public Hypervisor.framework concepts):**
- The macOS host process creates the VM (`hv_vm_create`), maps guest RAM, and runs
  vCPUs (`hv_vcpu_run`). From the host it can read guest physical memory and vCPU
  register state at exit points — the standard VMI (virtual machine introspection)
  toolkit used by Xen AltP2M / KVM introspection research.
- **SPTM adaptation:** Apple's Secure Page Table Monitor (see Apple Platform Security
  Guide) mediates the OS kernel's page-table updates from a more privileged level so
  kernel text/data mappings can't be silently swapped. The Windows-guest analogue:
  the host companion periodically walks the *guest's* page tables (via guest physical
  memory), fingerprints the mappings backing `ntoskrnl` and loaded drivers, and
  compares them against the tier-1 baseline hashes. Guest page-table walks are
  architecture-specific (ARM64 VMSA translation tables for a Windows ARM64 guest) and
  expensive if done naively — sample on vCPU exits / timer, fingerprint incremental.
- **Channel:** guest agent (tier 1, extended) publishes signed/attested reports over
  vsock (Hypervisor.framework has no vsock; use a virtio-serial or a shared-memory
  file in a host-shared folder) — the host *verifies* guest claims against its own
  memory view instead of trusting them. Disagreement = high-severity alert.
- **Device/IOMMU policy:** assignment of physical devices to the guest (USB passthrough,
  etc.) is decided host-side: allowlist VID/PID + class, deny unknown HID devices by
  default, and treat "new HID keyboard appeared" events from tier 1 as host-verifiable
  facts. DMA isolation itself is enforced by the platform (SMMU on Apple Silicon,
  VT-d/AMD-Vi on x86) — Sentinel policy *configures/requests*, the platform *enforces*.
- **Signing:** a distributable host app needs a Developer ID signature + notarization
  and the Hypervisor entitlement; local dev builds can be ad-hoc signed. "No signing
  because hypervisor" is not a thing on either OS.

**Why not implemented in this MVP:** it requires building/running on macOS against a
live Aura VM, which the Windows dev host cannot do. The tier-1 JSON schema is the
contract; tier 2 should be a separate macOS repo/project consuming it.

## Tier 3 — signed kernel driver (optional future)

Kernel callbacks (process/thread/image-load notify, object callbacks) would close the
"rootkit hides from user enumeration" gap. Windows requires an attestation/WHQL-signed
driver on x64/ARM64; test-signed dev drivers are for isolated dev machines only, and
Sentinel will report testsigning=Yes as a finding. No bypasses, ever.

## AI placement

AI scoring stays in tier 1 (and can be mirrored host-side): the models score
*observations* (driver signature states, surface drift ratios, device/keyboard timing)
that tier 2 can independently verify. Training data is synthetic templates
(`tools/train_model.py`) — the honest next step is a labelled dataset from tier-2
verified incidents, at which point weights must be retrained and re-reported.
