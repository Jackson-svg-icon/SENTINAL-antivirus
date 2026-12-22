# x86_64 bring-up notes — why M1/M2/M3 don't print [PASS] on the dev PC (yet)

The x86_64 hypervisor (`x86_64/`) is complete C/asm and boots Multiboot2 → Long Mode →
self-protection checks pass on serial. It stops at VMXON on this particular PC:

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
Hyper-V's nested `IA32_FEATURE_CONTROL` as described above).

## TCG check (measured 2026-12-21, for the record)

`qemu-system-x86_64 -accel tcg -cpu Skylake-Server,+vmx` (QEMU 10.2 WSL and 11.2
Windows builds) both warn `TCG doesn't support requested feature: CPUID.ECX.vmx`
and clear the bit — TCG has no VT-x implementation in these builds, so TCG cannot
be used to verify M1–M3 here. `-cpu max,+vmx` behaves identically.

## VT-d (verified on q35, pre-VMXON)

`vtd.c` runs before VMXON in the hypervisor, so it is verifiable even while VMXON
is blocked. On q35 + OVMF + `-device intel-iommu,intremap=on` under KVM:

```
vtd_cap=0x80d2008c222f0606
vtd_ecap=0xf00f5a
vtd_base=0xfed90000
[PASS] VT-d enabled (GCMD.TE=1, root table programmed, default-deny)
[PASS] VT-d DMA fence armed (default-deny)
```
DMAR is discovered via fw_cfg/RAM ACPI scan (PVH boot has no BIOS to copy tables
into RAM — fw_cfg `etc/acpi/rsdp` is the firmware-independent source). Root and
context tables live in HV_PRIVATE pages (SPTM-marked); `vtd_quarantine_device()`
zeroes a device's context entry for Dom1-triggered quarantine.
Boot path note: q35 CD boot doesn't reach GRUB in these QEMU builds; the working
q35 path is PVH `-kernel` (ELF note type 18, desc[0]=entry32 — see `pvh.S`) or
OVMF+GRUB-EFI ISO. `make run` uses PVH `-kernel`.
