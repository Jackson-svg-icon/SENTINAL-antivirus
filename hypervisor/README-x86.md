# x86_64 bring-up notes — Intel VMX nested-block on the dev PC; AMD SVM + VT-d gatekeeper verified in QEMU TCG

The Intel VMX path (`main.c`) is complete C/asm and boots Multiboot2 → Long Mode →
self-protection checks pass on serial, but stops at VMXON on this particular PC.
The AMD SVM path (`svm.c`, same hypervisor, vendor-dispatched in `kmain`) is
verified end-to-end in QEMU TCG — see "AMD SVM path" and "Part 2 — IOMMU
gatekeeper" below.

```
[PASS] self-protection: CR0.WP=1, EFER.NXE=1, hypervisor text pages RO in host tables
featctl_before=0x100005
[CHK] CR0 adjusted
[CHK] CR4 adjusted (VMXE set)
[CHK] issuing VMXON
[FAIL] VMXON failed (CF)
```
(without the dev shim; with early experiments it #GP'd at the same instruction —
`HOSTEXC vec=0d rip=<vmxon>` from the built-in host IDT handler).

## Root cause (measured, not guessed)

The dev PC runs Windows with Hyper-V. Every nested level inherits Hyper-V's
presentation of `IA32_FEATURE_CONTROL` (MSR 0x3A): **lock=1, VMX-outside-SMX=0,
inside-SMX=1** (`0x100005` under KVM-in-WSL2, `0x5` under WHPX — both read directly
from the guest). Consequences, each verified empirically:

1. Guest `WRMSR(0x3A, …)` → #GP (locked MSR; KVM's `is_vmx_feature_control_msr_valid`
   rejects guest writes when its copy is locked — checked in KVM source).
2. `VMXON` nested permission check in KVM (`handle_vmxon`: copy must have
   `LOCKED|VMX_ENABLED_OUTSIDE_SMX`) fails, and/or hardware pre-checks fault —
   either way L2 VMXON is denied below our code.
3. TCG cannot substitute: QEMU TCG does not expose/execute VMX for this CPU model
   (`TCG doesn't support requested feature: CPUID.1.ECX.vmx`).

`tools/kvm_featctl_shim.c` (LD_PRELOAD) can set KVM's *virtual copy* of the MSR to
`LOCK|OUTSIDE` at vCPU creation, which fixes KVM's own check, but QEMU under WSL2
then dies/reset-loops before GRUB for reasons not fully diagnosed — and it cannot
override the hardware-level lock in any case. It is kept as an experiment, not used
by `make run`.

## What to do on a real host

Run on bare-metal Linux with KVM (nested or not — our hypervisor is L1 there, the
normal case): BIOS/firmware presents feature control unlocked or locked-with-outside,
guest `WRMSR(0x3A, LOCK|OUTSIDE)` (kernel does this only when unlocked+disabled)
succeeds, VMXON proceeds, and M1–M3 `serial` [PASS] lines should fire exactly as the
ARM64 path does in TCG. Expected first-run serial (bare-metal KVM):

```
[PASS] VMX + EPT available (MSR-gated)
[PASS] self-protection: CR0.WP=1, EFER.NXE=1, hypervisor text pages RO in host tables
[PASS] VMXON
[PASS] VMCS ready (EPT hides hypervisor RAM 1..8 MiB, guest payload at 8 MiB)
[GUEST] ring0 payload executing (guest mode)
[PASS] VMCALL from guest Ring-0
[PASS] MSR-bitmap trap: WRMSR to IA32_LSTAR blocked
[PASS] EPT write-violation on locked R+X code page trapped
[PASS] EPT violation: guest access to hypervisor RAM trapped
[PASS] MILESTONE2 COMPLETE
[PASS] MILESTONE1 COMPLETE
... Dom1 ...
[PASS] MILESTONE3 COMPLETE
```

Until that run exists, x86 M1–M3 are **code-complete but not verified** — unlike
ARM64 M3/M4, which are verified in QEMU TCG today (see `README.md`).

## AMD SVM path — verified in QEMU TCG (`-cpu EPYC,+svm`)

QEMU TCG implements AMD-V (SVM), so the same x86_64 M1–M3 milestones are verified
there on the AMD path (`svm.c`, `svm_launch.S`, `guest_svm.S`, `guest2_svm.S`;
`kmain` dispatches on CPUID vendor: AuthenticAMD → `svm_main`, GenuineIntel → VMX).
Run: `make run-svm-tcg` (q35, `-accel tcg -cpu EPYC,+svm`, `-device intel-iommu`).

```
[SENTINEL] AMD SVM path (AuthenticAMD)
svm_features_edx=0x1 (NRIPS=0: using insn decoder)
[PASS] EFER.SVME enabled
hsave_pa=0x1f2000
[PASS] HSAVE configured
[PASS] NPT built (HV RAM unmapped, payload R+X)
[PASS] VMRUN launching Dom0 guest (NPT isolation active)
[GUEST] ring0 payload executing (SVM guest)
[PASS] VMMCALL trap from guest
[PASS] WRMSR to IA32_LSTAR trapped via MSR bitmap (suppressed)
  sptm_state=0x2 (DOM0_KERNEL_RX)
[PASS] NPF write violation trapped (R+X code locked)
  gpa=0x800000
  sptm_state=0x6 (HV_PRIVATE)
[PASS] NPF read violation trapped (hypervisor RAM hidden)
  gpa=0x100000
[PASS] MILESTONE1 COMPLETE (SVM)
[PASS] MILESTONE2 COMPLETE (SVM)
[SENTINEL] launching Dom1 watchdog (SVM)...
[DOM1] trap type=0x0000000000000003 reason=0x0000000000000081 gpa=0x0000000000000000 seq=0x0000000000000001
[DOM1] trap type=0x0000000000000002 reason=0x000000000000007c gpa=0x00000000c0000082 seq=0x0000000000000002
[DOM1] trap type=0x0000000000000001 reason=0x0000000000000400 gpa=0x0000000000800000 seq=0x0000000000000003
[DOM1] trap type=0x0000000000000001 reason=0x0000000000000400 gpa=0x0000000000100000 seq=0x0000000000000004
[DOM1] watchdog consumed all traps, signalling host
[PASS] VMMCALL trap from guest
[GUEST] payload signalled end
[PASS] MILESTONE3 COMPLETE (SVM Dom1)
```

What the bring-up required (all verified in the serial above):

- **VMCB layout** cross-checked against Linux `asm/svm.h` and QEMU 10.2
  `target/i386/svm.h` (`nested_ctl` = NP-enable at 0x90, `nested_cr3` at 0xB0).
- **Intercepts**: `intercepts[3]` bit 28 = MSR_PROT (bit 124), `intercepts[4]`
  bit 0 = VMRUN (128), bit 1 = VMMCALL (129). TCG's `helper_vmrun` requires the
  VMRUN intercept bit set in the VMCB or exits `SVM_EXIT_ERR` (-1).
- **MSRPM**: 8 KiB, 2 bits per MSR; LSTAR (`0xC0000082`) write bit = byte `0x820`,
  bit 5 (TCG `svm_helper.c` formula; same as AMD APM).
- **Guest EFER**: `LME|LMA|NXE|SVME`. LMA must be present in the VMCB EFER field
  for a 64-bit guest (otherwise TCG walks 32-bit PAE tables); TCG's
  `is_efer_invalid_state` also requires SVME set in guest EFER.
- **NPT**: U/S bit (bit 2) on every level — TCG walks NPT with `MMU_USER64_IDX`.
- **Guest memory placement** (fixes a latent bug in the VMX path too): guest page
  tables, GDT and IDT live at fixed GPAs in the guest data window (`guestmem.h`:
  0x830000.., Dom1 GDT/IDT 0x8A0000..) instead of `.bss`, because both EPT and NPT
  deliberately hide hypervisor RAM [1 MiB, 8 MiB) and the guest MMU could never
  walk tables placed there. Dom1's EPT/NPT map those shared page tables RW (the
  CPU's guest page-walk A/D updates are writes through stage 2), plus a 64 KiB
  Dom1 stack at 0x8F0000..0x900000.
- **RIP advance**: QEMU TCG does not fill VMCB `insn_len` or `next_rip`
  (NRIPS=0 in TCG; CPUID 8000000A:EDX=0x1). `svm.c` uses `next_rip` on hardware
  with NRIPS and otherwise decodes the intercepted instruction (VMMCALL 3 bytes,
  WRMSR/RDMSR 2 bytes, MOV r/m,imm for the code-page write).
- **MSR number**: hardware writes it to `exit_info_2`; TCG leaves that 0 and keeps
  the guest's RCX live across VMEXIT (VMRUN/VMEXIT don't swap GPRs), so
  `svm_launch.S` captures RCX right after `vmrun` and passes it to `svm_dispatch`.

Still not verified on this dev PC: the Intel VMX path end-to-end (blocked by
Hyper-V's nested `IA32_FEATURE_CONTROL` as described above), including its copy
of the Part 2 probe/verdict flow (compiled, not executed).

## Part 2 — IOMMU gatekeeper (verified in QEMU TCG, OVMF firmware)

All inside the hypervisor + Dom1, no guest drivers, no JSON/FS:

1. **Probe** (`x86_64/pci.c`, `hv_probe_pci_devices()` in `main.c`): after the
   second-level tables are built and before Dom0 launches, scan PCI bus 0 via
   ports 0xCF8/0xCFC and push one `RING_TYPE_DEVICE_PROBE` (type 4) record per
   device into the shared trap ring (`gpa` = BDF, `reason` = vendor:device,
   `aux` = class-code dword).
2. **Dom1 policy** (`guest2_svm.S` / `guest2.S`): for each type-4 record allow
   base class 0x06 (bridge), 0x03 (display) or 0x01 (mass storage) with
   `did = 0x10 + idx`; quarantine everything else. Verdicts go to the same
   shared ring page at offset `0xC00` (`struct verdict_area` in
   `common/ringbuf.h`: count, done, 24 × `{bdf, action, did, class_code}`),
   then Dom1 sets `done = 1`. Only non-device records count toward the 4-trap
   completion condition.
3. **Enforce** (`vtd.c`, `vtd_apply_verdicts()`): on Dom1's `VMMCALL(0xDEAD)`
   the hypervisor reads the verdict area and applies each verdict:
   - ALLOW → one-time `sptm_dma_allow(0x810000, 0x10000)` (DOM0_DATA →
     DMA_ALLOWED), programs the device's legacy-mode context entry
     (`lo = P | TT(0 = multi-level) | SLPTPTR`, `hi = AW(2 = 48-bit AGAW,
     4-level) | DID<<8`) pointing at a shared 4-level second-level table that
     maps only the 64 KiB identity window 0x810000..0x820000 RW (everything
     else unmapped), then device-selective CCMD invalidation + global IOTLB
     flush (0xF8);
   - QUARANTINE → zeroes the context entry (present = 0, default-deny) + flush.
   Every context entry is read back from the table and checked (present, S2
   root pointer, AW=2, DID) before printing `[PASS]`.

Run: `make -C x86_64 run-svm-efi` (q35, OVMF pflash, GRUB-EFI ISO, `-accel tcg
-cpu EPYC,+svm -device intel-iommu,intremap=on`, 512 MiB, ~45 s timeout).

Verified serial transcript (real run, 2026-12-21; OVMF/GRUB lines before the
hypervisor banner omitted):

```
[SENTINEL] x86_64 hypervisor starting (Multiboot2, Long Mode)
hv_start=0x100000
guest_payload=0x800000
cpu_vendor_ebx=0x68747541
cpu_vendor_edx=0x69746e65
cpu_vendor_ecx=0x444d4163
max_ext_leaf=0x8000001e
[PASS] AMD SVM available (CPUID.80000001:ECX.SVM)
max_cpuid_leaf=0xd
cpuid7_ebx=0x209c01a9
[PASS] self-protection: CR0.WP=1, EFER.NXE=1, hypervisor text pages RO in host tables
vtd_cap=0x80d2008c222f0606
vtd_ecap=0xf00f4a
vtd_base=0xfed90000
[PASS] VT-d enabled (GCMD.TE=1, root table programmed, default-deny)
[PASS] VT-d DMA fence armed (default-deny)
[SENTINEL] AMD SVM path (AuthenticAMD)
svm_features_edx=0x1 (NRIPS=0: using insn decoder)
[PASS] EFER.SVME enabled
hsave_pa=0x1f6000
[PASS] HSAVE configured
[PASS] NPT built (HV RAM unmapped, payload R+X)
[HV] PCI device bdf=0x0 id=0x808629c0 class=0x6000000
[HV] PCI device bdf=0x8 id=0x12341111 class=0x3000002
[HV] PCI device bdf=0x10 id=0x808610d3 class=0x2000000
[HV] PCI device bdf=0xf8 id=0x80862918 class=0x6010002
[HV] PCI device bdf=0xfa id=0x80862922 class=0x1060102
[HV] PCI device bdf=0xfb id=0x80862930 class=0xc050002
[HV] device probes queued=0x6
[PASS] VMRUN launching Dom0 guest (NPT isolation active)
[GUEST] ring0 payload executing (SVM guest)
[PASS] VMMCALL trap from guest
[PASS] WRMSR to IA32_LSTAR trapped via MSR bitmap (suppressed)
  sptm_state=0x2 (DOM0_KERNEL_RX)
[PASS] NPF write violation trapped (R+X code locked)
  gpa=0x800000
  sptm_state=0x6 (HV_PRIVATE)
[PASS] NPF read violation trapped (hypervisor RAM hidden)
  gpa=0x100000
[PASS] MILESTONE1 COMPLETE (SVM)
[PASS] MILESTONE2 COMPLETE (SVM)
[SENTINEL] launching Dom1 watchdog (SVM)...
[DOM1] trap type=0x0000000000000004 reason=0x00000000808629c0 gpa=0x0000000000000000 seq=0x0000000000000001
[DOM1] verdict bdf=0x0000000000000000 class=0x0000000006000000 -> allow
[DOM1] trap type=0x0000000000000004 reason=0x0000000012341111 gpa=0x0000000000000008 seq=0x0000000000000002
[DOM1] verdict bdf=0x0000000000000008 class=0x0000000003000002 -> allow
[DOM1] trap type=0x0000000000000004 reason=0x00000000808610d3 gpa=0x0000000000000010 seq=0x0000000000000003
[DOM1] verdict bdf=0x0000000000000010 class=0x0000000002000000 -> quarantine
[DOM1] trap type=0x0000000000000004 reason=0x0000000080862918 gpa=0x00000000000000f8 seq=0x0000000000000004
[DOM1] verdict bdf=0x00000000000000f8 class=0x0000000006010002 -> allow
[DOM1] trap type=0x0000000000000004 reason=0x0000000080862922 gpa=0x00000000000000fa seq=0x0000000000000005
[DOM1] verdict bdf=0x00000000000000fa class=0x0000000001060102 -> allow
[DOM1] trap type=0x0000000000000004 reason=0x0000000080862930 gpa=0x00000000000000fb seq=0x0000000000000006
[DOM1] verdict bdf=0x00000000000000fb class=0x000000000c050002 -> quarantine
[DOM1] trap type=0x0000000000000003 reason=0x0000000000000081 gpa=0x0000000000000000 seq=0x0000000000000007
[DOM1] trap type=0x0000000000000002 reason=0x000000000000007c gpa=0x00000000c0000082 seq=0x0000000000000008
[DOM1] trap type=0x0000000000000001 reason=0x0000000000000400 gpa=0x0000000000800000 seq=0x0000000000000009
[DOM1] trap type=0x0000000000000001 reason=0x0000000000000400 gpa=0x0000000000100000 seq=0x000000000000000a
[DOM1] watchdog consumed all traps, signalling host
[PASS] VMMCALL trap from guest
[GUEST] payload signalled end
[IOMMU] applying device verdicts count=0x6 done=1
[PASS] SPTM DMA window 0x810000..0x820000 state=0x5 (DMA_ALLOWED)
[PASS] IOMMU allow bdf=0x0 class=0x6000000 did=0x10 ctx_lo=0x154001 ctx_hi=0x1002
[PASS] IOMMU allow bdf=0x8 class=0x3000002 did=0x11 ctx_lo=0x154001 ctx_hi=0x1102
[PASS] IOMMU quarantine bdf=0x10 class=0x2000000 ctx_lo=0x0 ctx_hi=0x0
[PASS] IOMMU allow bdf=0xf8 class=0x6010002 did=0x13 ctx_lo=0x154001 ctx_hi=0x1302
[PASS] IOMMU allow bdf=0xfa class=0x1060102 did=0x14 ctx_lo=0x154001 ctx_hi=0x1402
[PASS] IOMMU quarantine bdf=0xfb class=0xc050002 ctx_lo=0x0 ctx_hi=0x0
[PASS] IOMMU GATEKEEPER COMPLETE: allowed=0x4 quarantined=0x2 s2_root=0x154000
[IOMMU] verdicts applied=0x6
[PASS] MILESTONE3 COMPLETE (SVM Dom1)
```

Devices seen on this q35/OVMF/TCG machine: 00:00.0 host bridge 8086:29c0
(0600), 00:01.0 stdvga 1234:1111 (0300), 00:02.0 e1000 NIC 8086:10d3 (0200),
00:1f.0 ISA bridge 8086:2918 (0601), 00:1f.2 SATA AHCI 8086:2922 (0106),
00:1f.3 SMBus 8086:2930 (0c05). The NIC and SMBus are quarantined; the context
readback shows `ctx_lo = s2_root | 1 = 0x154001`, `ctx_hi = 2 | DID<<8`
(e.g. `0x1002` for DID 0x10) for allowed devices and `0x0 / 0x0` for
quarantined ones.

Scope / honesty notes:
- The transcript proves PCI enumeration, Dom1 device-class verdicts, VT-d
  context-entry programming and readback, CCMD + IOTLB invalidation acceptance
  (QEMU logged no VT-d errors), the SPTM DOM0_DATA → DMA_ALLOWED transition and
  completion of M1–M3.
- It does **not** yet exercise a live bus-mastering DMA through an allowed
  device's second-level window: no guest driver programs the NIC/SATA/AHCI in
  this test, so only table-level programming + readback is verified.
- The Intel VMX copy of the flow is compiled but not executed here (same
  nested-VMX block as above).
- `make run-svm-tcg` (PVH `-kernel`, no firmware) has no patched RSDP in RAM:
  `vtd_init()` prints `[VTD] no RSDP found (ACPI scan)`, `vtd_apply_verdicts()`
  returns 0, and the M1–M3 transcript still passes.

## TCG check (measured 2026-12-21, for the record)

`qemu-system-x86_64 -accel tcg -cpu Skylake-Server,+vmx` (QEMU 10.2 WSL and 11.2
Windows builds) both warn `TCG doesn't support requested feature: CPUID.ECX.vmx`
and clear the bit — TCG has no VT-x implementation in these builds, so TCG cannot
be used to verify M1–M3 here. `-cpu max,+vmx` behaves identically.

## VT-d (verified on q35 with OVMF; runs pre-VMXON)

`vtd.c` runs before VMXON/VMRUN in the hypervisor, so it is verifiable even
while Intel VMXON is blocked. On q35 + OVMF + `-device intel-iommu,intremap=on`
under KVM (earlier run):

```
vtd_cap=0x80d2008c222f0606
vtd_ecap=0xf00f5a
vtd_base=0xfed90000
[PASS] VT-d enabled (GCMD.TE=1, root table programmed, default-deny)
[PASS] VT-d DMA fence armed (default-deny)
```

TCG + SVM run (Part 2, `make run-svm-efi`): `vtd_ecap=0xf00f4a` (TCG exposes
no interrupt-remapping bit here), same capability/base and PASS lines.

ACPI discovery details (measured):
- QEMU's fw_cfg `etc/acpi/rsdp` blob is **unpatched** (checksum 0, RSDT address
  0); the firmware's ACPI linker-loader fills those fields at boot. With PVH
  `-kernel` boot no firmware runs, so neither fw_cfg nor RAM contains a valid
  RSDP and VT-d stays disabled (`[VTD] no RSDP found (ACPI scan)`).
- With OVMF the patched RSDP sits in RAM near the top of low RAM; `find_rsdp()`
  scans the EBDA / 0xE0000 region, then top-down from the fw_cfg RAM size
  (`FW_CFG_RAM_SIZE`, selector 0x0003).

Legacy root/context tables and the shared second-level tables live in
HV_PRIVATE frames (SPTM-marked). Layouts were cross-checked against QEMU 10.2
`intel_iommu_internal.h`/`intel_iommu.c` and Linux
`drivers/iommu/intel/iommu.h`: root lo = context-table | P (hi = 0); context lo
= P | TT(0 = multi-level) | SLPTPTR, hi = AW (2 = 48-bit AGAW, 4-level) |
DID<<8; S2 entries need only R(1) | W(2) | address (bit 7 large-page is
reserved in PML4 entries). CCMD device-selective invalidation: 64-bit write
`ICC(1<<63) | CIRG(3<<61) | DID | SID<<16` at 0x28, poll ICC clear; global
IOTLB flush: `IVT(1<<63) | IIRG(1<<60)` at 0xF8, poll IVT clear.

Boot path note: q35 CD boot doesn't reach GRUB in these QEMU builds; the working
q35 paths are PVH `-kernel` (ELF note type 18, desc[0]=entry32 — see `pvh.S`;
`run-svm-tcg`) or OVMF+GRUB-EFI ISO (`run-svm-efi`).
