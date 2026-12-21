# Architecture — SENTINEL Core (bare-metal hypervisor) + archived sensor prototype

## Pivot note

The user-mode C#/.NET prototype (in-guest sensor, PC host companion simulators,
synthetic/real AI trainers) has been **archived to `archive/host-sim/`** and is no
longer the target. The real target is `hypervisor/`: a freestanding C/asm Type-1
hypervisor (x86_64 VMX/EPT first, ARM64 EL2 second) verified in QEMU. This document
describes that, and where the archived prototype fits historically.

## Privilege model

| Layer | Where | Status |
|---|---|---|
| L0 hypervisor (HV) | VMX root operation (x86) / EL2 (ARM) | **Built**: x86_64 code-complete (M1–M3), ARM64 verified in QEMU TCG (M3 Dom1 + M4) |
| Dom1 watchdog | Second guest domain, own EPT/stage-2, raw ring buffer | **Built**: ARM verified; x86 code-complete |
| Main guest (Dom0 payload) | EL1 / VMX non-root Ring-0 payload in QEMU tests | Test payloads in `guest.S` |
| Windows in-guest sensor (former Tier 1) | Windows user mode | **Archived** (`archive/host-sim/`); a future Windows guest agent can feed a real HV, but is not the HV |
| macOS host companion (former Tier 2) | Swift/VZ | Archived with the prototype (`archive/host-sim/` had the C# host; Swift sketch in `host-companion/`) — superseded by the bare-metal HV |

Trust boundary: the hypervisor (L0) is the authority. It owns second-level tables,
unmaps its own RAM from guests, locks its text read-only+execute (CR0.WP/EFER.NXE;
SCTLR_EL2.WXN), traps writes to its code pages via EPT/stage-2 permissions, and
traps sensitive MSRs via bitmaps. A Ring-0 rootkit in the guest can blind any
user-mode sensor; it cannot blind L0 — its reads of HV RAM and writes to locked
code fault in hardware and are reported to Dom1.

## x86_64 (hypervisor/x86_64) — M1–M3

- Boot: Multiboot2 header → 32-bit entry builds identity tables → Long Mode.
- Self-protection: fine-grained host tables (kernel .text/.rodata RO), CR0.WP=1,
  EFER.NXE=1, CR4.VMXE set; IA32_FEATURE_CONTROL set to LOCK|OUTSIDE when unlocked.
- EPT: hypervisor RAM `[1MiB,8MiB)` unmapped; guest payload pages R+X (writes trap);
  MSR bitmap traps WRMSR to `IA32_LSTAR` (0xC0000082) with the write suppressed.
- Dom1: second VMCS/EPTP domain; `common/ringbuf.h` carries trap records
  (EPT/MSR/VMCALL) from VMX root to the watchdog payload (COM1 output, VMCALL done).

**Verification status:** boots to VMXON on the dev PC; VMXON is denied by the
Hyper-V L0 feature-control lock (see `hypervisor/README-x86.md` for the measured
evidence). M1–M3 PASS lines are expected on a bare-metal KVM host and are **not
claimed** until that run exists.

## ARM64 (hypervisor/arm64) — M4 + Dom1, verified in QEMU TCG

- Entry at EL2 (`-machine virt,virtualization=on -cpu cortex-a76`); EL3→EL2 drop
  handled if started higher.
- EL2 stage-1: identity tables, kernel pages RO+X (4K split), `SCTLR_EL2.WXN=1`.
- Stage-2: 4K granule, SL0=1 start-at-L1 (SL0=2/L0 requires 44-bit PA per ARM
  S2InvalidSL; QEMU cortex-a76 is 40-bit — measured `PARange=0x2`), HV RAM
  `[0x40000000,0x42000000)` unmapped, payload RX, UART device-mapped.
- Traps: HVC from EL1 (resumed), stage-2 data abort on HV-RAM read (DFSC L2
  translation fault) — both printed `[PASS]` on PL011 serial in QEMU.
- Dom1: separate stage-2 (VTTBR switch), ring page at IPA `0x43000000` mapped to
  the HV-owned ring page only; watchdog prints each trap record and HVCs done.
  Verified serial transcript is in `hypervisor/README.md`.

## IOMMU / DMA fences

Policy in the HV: guest mappings are the fence — device DMA from a guest domain
can only reach pages its stage-2/EPT maps, and HV RAM / locked code are unmapped
or read-only there, so DMA to them faults in hardware. On x86 targets this pairs
with QEMU's `intel-iommu` (VT-d) and on ARM with `smmuv3` when devices are passed
through; the hypervisor itself contains no device drivers, no USB stack, and no
NIC — devices are assigned by the platform/QEMU, and Dom1 is the reporting domain.
(Former user-mode "DMA mediation/quarantine simulators" are archived; they were
policy mock-ups, not enforcement.)

## AI

No ML in the hypervisor (TCB rule). The archived trainers/synthetic weights remain
in `archive/host-sim/tools/` for the former sensor-research thread only; they make
no claims about the HV. Any future AI belongs in a Dom1-adjacent *non-HV* component
consuming trap records — explicitly out of the HV TCB.

## Prior art

Intel VT-x/EPT and ARM VMSAv8 (stage-2) architecture references; Linux KVM's
nested-VMX feature-control handling and stage-2 pgtable definitions (used as
encodings references during bring-up); Apple SPTM concept (EL2 page-table
ownership) adapted here as HV-owned stage-2/EPT ownership for a Windows-class
guest; Xen/KVM device-assignment DMA isolation literature.
