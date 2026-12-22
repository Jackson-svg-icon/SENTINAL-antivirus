# SENTINEL Core — bare-metal hypervisor

Freestanding C + assembly (`-ffreestanding -nostdlib`), no OS, no libc, no .NET,
no JSON IPC. Type-1 design: the hypervisor owns CPU virtualization (VMX/EPT on
x86_64, EL2/stage-2 on ARM64), second-level page tables hiding its own RAM,
MSR-trap policy, and a second watchdog domain (Dom1) fed by a raw shared-memory
trap ring (`common/ringbuf.h`). <5 kLoC of hypervisor code; no USB/NIC/FS stacks.

## Status (verified, not aspirational)

| Milestone | Target | Status |
|---|---|---|
| M1: Multiboot2→Long Mode→VMXON→self-protection→EPT hides HV RAM→guest VMCALL + EPT-violation trap | x86_64 | **Code complete; boots to VMXON on dev PC. Blocked there by environment** — Hyper-V (L0) presents `IA32_FEATURE_CONTROL` locked with VMX-outside-SMX=0 (`0x100005`) to every nested level, so VMXON is denied below our code (evidence in `README-x86.md`). QEMU TCG also cannot substitute: it masks the VMX CPUID bit entirely (`TCG doesn't support requested feature: CPUID.ECX.vmx`, measured on QEMU 10.2 + 11.2). Needs a bare-metal KVM host to execute. |
| M2b: VT-d driver (DMAR discovery, root table, GCMD.TE enable, default-deny) | x86_64 | **Verified init on q35** (`-device intel-iommu`): `[PASS] VT-d enabled (GCMD.TE=1, root table programmed, default-deny)` — runs pre-VMXON in the hypervisor itself |
| SPTM ownership engine (`common/sptm.c`) | both | **Built + wired**: frame states marked by EPT/stage-2 builders on both arches; trap handlers consult it (`sptm_state=HV_PRIVATE` on ARM serial) |
| M2: 4K EPT locked RX code pages + MSR-bitmap trap on WRMSR IA32_LSTAR + EPT write-violation | x86_64 | Code complete (same verification caveat as M1) |
| M3: Dom1 watchdog domain, separate EPTP, raw ring buffer | x86_64 + ARM64 | **ARM64: verified in QEMU TCG** (below). x86: code complete, same caveat |
| M4: ARM64 EL2 port (VTTBR stage-2, SCTLR_EL2.WXN, HVC + stage-2 fault traps) | ARM64 | **Verified in QEMU TCG** (`qemu-system-aarch64 -machine virt,virtualization=on -cpu cortex-a76`) |

### ARM64 verified serial output (QEMU TCG, this repo's dev run)

```
[SENTINEL] ARM64 EL2 hypervisor starting (QEMU virt)
[PASS] running at EL2
hv=0x40000000
guest=0x42000000
[PASS] EL2 stage-1 + stage-2 tables built (HV RAM hidden from guest)
[PASS] self-protection: SCTLR_EL2.WXN=1, EL2 MMU on (kernel pages RO+X)
[SENTINEL] launching EL1 guest via ERET...
[GUEST] EL1 payload executing (stage-2 guest)
[PASS] HVC trap from EL1 guest
[PASS] Stage-2 fault trapped (guest access outside owned RAM)
  far_el2=0x40001e73
  esr_el2=0x93c18006
[PASS] MILESTONE4 COMPLETE
[DOM1] trap type=3 reason=16 gpa=0x0000000000000000 seq=1
[DOM1] trap type=1 reason=24 gpa=0x0000000040001e73 seq=2
[DOM1] watchdog consumed all traps, signalling EL2
[PASS] MILESTONE3 (ARM Dom1 watchdog) COMPLETE
```

## Build + run

x86_64 (needs gcc, GRUB tools, QEMU with KVM; see `README-x86.md`):
```sh
make -C x86_64        # kernel.elf + sentinel.iso (grub-mkrescue)
make -C x86_64 run    # timeout 8 qemu-system-x86_64 -accel kvm -cpu host -cdrom sentinel.iso ...
```
ARM64 (needs aarch64-linux-gnu-gcc, QEMU TCG is enough):
```sh
make -C arm64
make -C arm64 run     # timeout 10 qemu-system-aarch64 -machine virt,virtualization=on -cpu cortex-a76 -kernel kernel.elf ...
```
Dev tools in `tools/` (not part of the hypervisor image): `kvm_harness.c` (direct-KVM
launcher used during x86 bring-up) and `kvm_featctl_shim.c` (LD_PRELOAD experiment, see
`README-x86.md`). QEMU on this Windows/WSL dev PC was run from user-space-extracted .debs
in `~/qemu-root` because the WSL user has no passwordless sudo; on a normal Linux host
just install `qemu-system-x86 qemu-system-arm grub-pc-bin xorriso gcc-aarch64-linux-gnu`
and use the system binaries (`QEMU_BIN=`, `GRUB_MKRESCUE=` overrides exist).

## Layout

```
hypervisor/
  common/ringbuf.h     raw trap ring (VMX-root/EL2 -> Dom1), zero JSON/FS
  x86_64/              boot.S (Multiboot2+Long Mode), main.c (EPT/VMCS/Dom1),
                       vmx.S (VMX wrappers + exit stub), guest.S, guest2.S (Dom1), serial.c
  arm64/               boot.S (EL2 entry + vectors), main.c (EL2/stage-1/stage-2/Dom1),
                       guest.S (EL1 payload), dom1.S (watchdog), uart.c (PL011)
  tools/               dev harness/shim (not shipped in images)
```
The previous user-mode .NET prototype lives in `../archive/host-sim/` and is not built
by this tree.
