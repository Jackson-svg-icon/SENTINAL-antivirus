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
