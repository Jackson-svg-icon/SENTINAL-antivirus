# x86_64 bring-up notes — Intel VMX nested-block; AMD SVM + SPTM v3 + CTRR + synthetic guest-code `.text` + strict per-device VT-d/AMD-Vi gatekeeper + 2,723-param Dom1 AI (and ARM64 EL2 Stage-2 guard), verified in QEMU TCG

The Intel VMX path (`main.c`) is complete C/asm and boots Multiboot2 → Long Mode →
self-protection checks pass on serial, but stops at VMXON on this particular PC.
The AMD SVM path (`svm.c`, same hypervisor, vendor-dispatched in `kmain`) is
verified end-to-end in QEMU TCG.

SENTINEL is a Type-1 hypervisor / guest integrity-monitoring research prototype,
**not an antivirus**. Dom0/Dom1 are synthetic test payloads; every result below is
QEMU TCG emulation only (no real-silicon validation).

**Verified runs in this tree (re-run 2026-12-25, all QEMU TCG; no real-silicon SVM/VT-d/AMD-Vi/ARM64 claim):**

| Image / run | Command | Result |
|---|---|---|
| x86_64 AMD SVM, PVH `-kernel`, no firmware | `make -C x86_64 run-svm-tcg` | **43 PASS / 0 FAIL**, 30 ring records (`TRACE_END count=0x1e`); no ACPI RSDP so VT-d/AMD-Vi skipped |
| x86_64 AMD SVM, OVMF + GRUB-EFI ISO, Intel VT-d (`-device intel-iommu,intremap=on -device edu`) | `make -C x86_64 run-svm-efi` | **60 PASS / 0 FAIL**, 32 ring records (`TRACE_END count=0x20`); VT-d gatekeeper 7 endpoints (4 allow / 3 quarantine), 4/4 grant expiry |
| x86_64 AMD SVM, OVMF + GRUB-EFI ISO, AMD-Vi (`-device amd-iommu,dma-remap=on -device edu`) | `make -C x86_64 run-svm-amdvi` | **63 PASS / 0 FAIL**, 35 ring records (`TRACE_END count=0x23`); AMD-Vi gatekeeper 7 endpoints (4 allow / 3 quarantine), 4/4 grant expiry |
| x86_64 AMD SVM, OVMF + AMD-Vi + `edu` + explicit `e1000`, synthetic adversarial Dom0 (`guest_adv_svm.S`) | `make -C x86_64 run-svm-adversary` | **68 PASS / 0 FAIL**, 40 ring records (`TRACE_END count=0x28`); 4 new Dom0-driven AMD-Vi IOPF faults (`dma_f=8`), 7 endpoints (4 allow / 3 quarantine), 4/4 expiry; AI saturates `anomalous=1` (`logit_q12=0x9c4a5`) |
| x86_64 AMD SVM, same hypervisor objects + benign contrast Dom0 (`guest_benign_svm.S`) | `make -C x86_64 run-svm-benign` | **53 PASS / 0 FAIL**, 27 ring records (`TRACE_END count=0x1b`); MILESTONE3 only, boot-selftest DMA faults only (`dma_f=4`); AI saturates `anomalous=1` (`logit_q12=0x400e5`) |
| x86_64 AMD SVM, bootable UEFI USB image (OVMF 4M + GRUB2 standalone + `-device qemu-xhci` + `usb-storage` + `-device amd-iommu,dma-remap=on -device edu`) | `make -C x86_64 usb-image`, then `README-HARDWARE.md` §6 | **64 PASS / 0 FAIL**, 36 ring records (`TRACE_END count=0x24`); AMD-Vi enabled, 8 endpoints (4 allow / 4 quarantine), 4/4 grant expiry verified |
| ARM64 EL2, QEMU `virt` | `make -C arm64 run` | **51 PASS / 0 FAIL**, 31 Dom1 records (14 CTRR audit type 8, 1 HVC type 3, 4 stage-2 faults type 1, 4 accepted HVC #1 requests type 9, 8 denied requests type 10); Stage-2 guard domains + validator + HVC #1 request monitor |
| Host SPTM unit tests | `make -C tests test` (from `hypervisor/`; `make -C hypervisor/tests test` from repo root) | **76 passed, 0 failed** (76 total) |

Sections below: Intel VMX nested-block on the dev PC · AMD SVM path · CTRR update
engine (Part 1) · synthetic guest-code `.text` trap region (Part 2) · Dom1 Watchdog AI (Part 3) ·
IOMMU gatekeeper (VT-d + AMD-Vi) · adversarial dynamic test · SPTM v3 ownership
engine · USB UEFI image · TCB LoC framing · TCG check · VT-d ACPI details · boot
path note · ARM64 notes.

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

### Real-hardware attempt (measured 2026-12-21 on the available Intel PC)

The only physical machine reachable in this session is a Lenovo ThinkCentre
(`30C1S1BG00`) with a real **Intel Core i5-7500T** (Kaby Lake, 4C/4T, 32 GB RAM,
NVIDIA Quadro P600) running Windows with Hyper-V active. It is Intel + Hyper-V,
not the AMD + RTX 5060 target, and no bare-metal boot is possible without
disrupting the running Windows install. Both hardware-accelerated QEMU paths were
exercised with the real Intel VMX `kernel.elf`:

1. **WSL2 KVM (nested VT-x on real silicon)** — run as root, QEMU 10.2.1:
   `qemu-system-x86_64 -machine q35,kernel-irqchip=split -m 512 -accel kvm
   -cpu host -device intel-iommu,intremap=on -kernel kernel.elf`:

   ```
   [SENTINEL] x86_64 hypervisor starting (Multiboot2, Long Mode)
   hv_start=0x100000
   guest_payload=0x800000
   cpu_vendor_ebx=0x756e6547
   cpu_vendor_edx=0x49656e69
   cpu_vendor_ecx=0x6c65746e
   ia32_feature_control=0x100005
   max_cpuid_leaf=0x16
   cpuid7_ebx=0x9c2fbb
   vmx_secondary_msr_ept_allowed=1
   [NOTE] CPUID EPT bit masked by nesting; proceeding via VMX MSR gate
   [PASS] VMX + EPT available (MSR-gated)
   [PASS] self-protection: CR0.WP=1, EFER.NXE=1, hypervisor text pages RO in host tables
   [VTD] no RSDP found (ACPI scan)
   featctl_before=0x100005
   [NOTE] IA32_FEATURE_CONTROL locked (shim/L1 copy governs VMXON)
   cr0_before=0x8001003b
   cr0=0x8001003b
   [CHK] CR0 adjusted
   cr4_before=0x20
   cr4=0x2020
   [CHK] CR4 adjusted (VMXE set)
   cr0_fixed0=0x80000021
   cr0_fixed1=0xffffffff
   vmx_basic=0xd8100011e57ed0
   vmxon_phys=0x13e000
   vmxon_revision=0x11e57ed0
   [PASS] vmxon_phys 4KB-aligned
   cr4_fixed0=0x2000
   cr4_fixed1=0x372fff
   [CHK] issuing VMXON
   [FAIL] VMXON failed (CF)
   ```

   The nested KVM accelerator itself works on this real CPU (it boots the
   hypervisor to VMXON), but Hyper-V's L0 copy of `IA32_FEATURE_CONTROL`
   (`0x100005`: locked, VMX-outside-SMX=0) still denies VMXON.

2. **Windows QEMU 11.2.0 with WHPX** — `-machine q35 -m 512 -accel whpx
   -cpu max -device intel-iommu,intremap=on -kernel kernel.elf`: reaches the same
   `[FAIL] VMXON failed (CF)` with `ia32_feature_control=0x5` (locked,
   VMX-inside-SMX only), `vmx_basic=0xd8100000000001`, `vmxon_revision=0x1`.

3. **KVM + `kvm_featctl_shim.so`**: an instrumented shim showed QEMU 10.2 sets
   `IA32_FEATURE_CONTROL` through a single-entry `KVM_SET_MSRS` (the original shim
   only patched multi-entry lists, so it never fired on this path). Patching that
   entry to `0x3` makes the guest reset-loop immediately (755 CPU resets in 15 s,
   zero serial bytes) — the same pre-boot reset loop noted earlier. Not usable.

Consequences, stated plainly:

- Real-silicon Intel VMX M1–M3, real VT-d silicon and real AMD-V/AMD-Vi cannot be
  verified on this PC (Intel + Hyper-V, no bare-metal access). The QEMU TCG AMD
  SVM + SPTM v3 + CTRR + synthetic guest-code `.text` + AMD-Vi + Dom1 AI transcript
  (and the QEMU TCG ARM64 EL2 Stage-2 guard/host-test runs) is the verified path;
  an AMD host (e.g. the AMD + RTX 5060 machine) or a bare-metal Linux/KVM host is
  still required for real-hardware hypervisor validation.
- Real-hardware checks that *were* possible on this PC and passed: the P600 CUDA
  training run of the final 2,723-parameter 10-feature model (**18.709 s**) and the
  native host C/Python parity + latency test (**343/343 vectors exact**, **19/19**
  burst-bucket cases, **1.998 µs** logit / **1.996 µs** score per call on the real
  i5-7500T; budget < 5 µs).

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

Until that run exists, the **Intel VMX** M1–M3 path is code-complete but not
verified on real silicon or in TCG. The AMD SVM path below **is** verified in
QEMU TCG, as is ARM64 EL2 M3/M4 (see `README.md`). For real AMD silicon, the
bootable USB image and capture checklist are in `README-HARDWARE.md`.

## AMD SVM path — verified in QEMU TCG (`-cpu EPYC,+svm`)

QEMU TCG implements AMD-V (SVM), so the same x86_64 M1–M3 milestones are verified
there on the AMD path (`svm.c`, `svm_launch.S`, `guest_svm.S`, `guest2_svm.S`;
`kmain` dispatches on CPUID vendor: AuthenticAMD → `svm_main`, GenuineIntel → VMX).

Re-verified PVH run (2026-12-25; `make run-svm-tcg`; q35, `-accel tcg -cpu EPYC,+svm`,
`-device intel-iommu,intremap=on`, `-m 512`; no firmware → no RSDP → VT-d/AMD-Vi
skipped) produced **43 PASS / 0 FAIL** and 30 ring records (`TRACE_END count=0x1e`):

```
[FB] no Multiboot2 framebuffer tag; using VGA text 80x25 at 0xB8000 (mirrored with COM1)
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
[VTD] no RSDP found (ACPI scan)
[AMDVI] no RSDP found (ACPI scan)
[SENTINEL] AMD SVM path (AuthenticAMD)
svm_features_edx=0x1 (NRIPS=0: using insn decoder)
[PASS] EFER.SVME enabled
hsave_pa=0x712000
[PASS] HSAVE configured
[PASS] NPT built (HV RAM unmapped, payload R+X, PT pages R-only NX)
[PASS] SPTM validator rejects retargeted data->code leaf (0x810000->0x800000) err_gva=0x810000 err_code=0x8
[PASS] SPTM validator rejects NX-marked code leaf (0x800000) err_gva=0x800000 err_code=0x8
[PASS] SPTM validator rejects PS huge page in guest PD[4] err_gva=0x800000 err_code=0x3
[PASS] SPTM validator rejects non-writable guest PT leaf (0x830000) err_gva=0x830000 err_code=0x4
[PASS] SPTM validator rejects non-HV_PRIVATE NPT/EPT table root (0x8e0000) err_gva=0x0 err_code=0xa
[PASS] SPTM validator rejects orphan GUEST_PT page (0x83a000) err_gva=0x0 err_code=0xb
[PASS] SPTM validator Dom0 tables tables=0xb leaves=0xf00 mapped=0x7a2 dead=0x75e violations=0
[PASS] SPTM validator Dom1 tables tables=0xb leaves=0xf00 mapped=0x5e dead=0xea2 violations=0
[INFO] QEMU TCG detected: Dom0/Dom1 PT pages mapped RW NX in NPT for paged guests
       (TCG page walker probes PTEs with write access; R-only NPT PT trap
        is verified live by the paging-off probe guest after Dom0)
[PASS] CTRR policy hashes verified (Core .text + Dom1 .text)
[PASS] CTRR (a) unauthorized write to active .text faults (Core + Dom1)
[PASS] CTRR (b) valid staged payload hash/version/Ed25519 verified + committed to Slot B
[PASS] CTRR (b) active Slot A not self-modified; Slot B pending cold boot
[PASS] CTRR (b) cold-boot select activated Slot B (version 2)
[PASS] CTRR (b) tampered Slot B rejected; boot select fell back to Slot A
[PASS] CTRR (b) rollback version 1 rejected (anti-rollback)
[PASS] CTRR (c) tampered payload re-locked + discarded cleanly
[PASS] CTRR (c) expired update window timeout re-locked + discarded cleanly
[PASS] CTRR audit records: unlock/verify_ok/verify_fail/timeout_relock/lock
[PASS] CTRR self-test complete (A/B slot commit, cold-boot fallback, anti-rollback, timeout)
[HV] PCI device bdf=0x0 id=0x808629c0 class=0x6000000
[HV] PCI device bdf=0x8 id=0x12341111 class=0x3000002
[HV] PCI device bdf=0x10 id=0x808610d3 class=0x2000000
[HV] PCI device bdf=0xf8 id=0x80862918 class=0x6010002
[HV] PCI device bdf=0xfa id=0x80862922 class=0x1060102
[HV] PCI device bdf=0xfb id=0x80862930 class=0xc050002
[HV] device probes queued=0x6
[VTD] DMA fault injection skipped (no edu device)
[AMDVI] DMA fault injection skipped (AMD-Vi not initialized)
[PASS] VMRUN launching Dom0 guest (NPT isolation active)
[GUEST] ring0 payload executing (SVM guest)
[PASS] VMMCALL trap from guest
[PASS] WRMSR to IA32_LSTAR trapped via MSR bitmap (suppressed)
[PASS] WRMSR to IA32_EFER tamper trapped via MSR bitmap (suppressed)
[PASS] CR0 write tamper trapped (suppressed)
  attempted_val=0x0
[PASS] CR4 write tamper trapped (suppressed)
  attempted_val=0x0
  sptm_state=0x2 (GUEST_CODE)
[PASS] NPF write violation trapped (R+X code locked)
  gpa=0x800000
  sptm_state=0x2 (GUEST_CODE)
[PASS] NPF write violation trapped (guest AV .text DOM0_KERNEL_RX R+X locked)
  gpa=0x8b0000
  sptm_state=0x4 (AI_PRIVATE)
[PASS] NPF read violation trapped (Dom1 AI-private page hidden)
  gpa=0x870000
  sptm_state=0x6 (HV_PRIVATE)
[PASS] NPF read violation trapped (hypervisor RAM hidden)
  gpa=0x100000
[PASS] MILESTONE1 COMPLETE (SVM)
[PASS] MILESTONE2 COMPLETE (SVM)
[INFO] QEMU TCG: Dom0 PT pages re-tightened to R-only NX in NPT before probe guest
[PASS] VMRUN launching 32-bit paging-off PT-write probe guest (strict R-only NPT PT)
  sptm_state=0x3 (GUEST_PT)
[PASS] NPF write violation trapped (guest page table R-only in NPT)
  gpa=0x832000
[PASS] SPTM v3 post-trap validator: Dom0 tables unchanged (tables=0xb leaves=0xf00 mapped=0x7a2 dead=0x75e violations=0)
[PASS] PT-probe guest VMMCALL exit
[PASS] SPTM v3 live PT-write trap verified (GUEST_PT page R-only in NPT, tables unchanged)
[HV] telemetry trap_count=0x0 burst_rate_us=0x0 pm_port=0x0
[HV] TRACE seq=0x1 type=0x8 reason=0x1 gpa=0x0 aux=0xffffffff dt_ticks=0x0
... (14 CTRR audit records, seq 0x1..0xe, all untimed) ...
[HV] TRACE seq=0xf type=0x4 reason=0x808629c0 gpa=0x0 aux=0x6000000 dt_ticks=0x0
... (6 device probes, seq 0xf..0x14) ...
[HV] TRACE seq=0x15 type=0x3 reason=0x81 gpa=0x0 aux=0x1 dt_ticks=0x0
[HV] TRACE seq=0x16 type=0x2 reason=0x7c gpa=0xc0000082 aux=0x1 dt_ticks=0x0
[HV] TRACE seq=0x17 type=0x2 reason=0x7c gpa=0xc0000080 aux=0x1 dt_ticks=0x0
[HV] TRACE seq=0x18 type=0x7 reason=0x10 gpa=0x0 aux=0x0 dt_ticks=0x0
[HV] TRACE seq=0x19 type=0x7 reason=0x14 gpa=0x4 aux=0x0 dt_ticks=0x0
[HV] TRACE seq=0x1a type=0x1 reason=0x400 gpa=0x800000 aux=0x100000007 dt_ticks=0x0
[HV] TRACE seq=0x1b type=0x1 reason=0x400 gpa=0x8b0000 aux=0x100000007 dt_ticks=0x0
[HV] TRACE seq=0x1c type=0x1 reason=0x400 gpa=0x870000 aux=0x100000004 dt_ticks=0x0
[HV] TRACE seq=0x1d type=0x1 reason=0x400 gpa=0x100000 aux=0x100000004 dt_ticks=0x0
[HV] TRACE seq=0x1e type=0x1 reason=0x400 gpa=0x832000 aux=0x100000007 dt_ticks=0x0
[HV] TRACE_END count=0x1e
[SENTINEL] launching Dom1 watchdog (SVM)...
... (Dom1 prints all 30 records; CTRR audit type 8 ignored by feature accumulation) ...
[DOM1] watchdog consumed all traps, signalling host
[DOM1] AI features npf_read=0x0000000000000002 npf_write=0x0000000000000003 lstar_wr=0x0000000000000001 dma_f=0x0000000000000000 class_mm=0x0000000000000002 burst_us=0x0000000000000000 tamper=0x0000000000000005 entity=0x00000000000003e8 mitre=0x00000000000000d7 severity=0x00000000000001e0
[DOM1] AI anomaly score=1000/1000 logit_q12=0x0000000000052f2a threshold_q12=0x000000000000178f anomalous=1 (advisory; deterministic policy + SPTM/VT-d authoritative)
[PASS] VMMCALL trap from guest
[GUEST] payload signalled end
[PASS] MILESTONE3 COMPLETE (SVM Dom1)
```

(The PVH serial log is 157 lines; the `...` lines above abbreviate repeated `[HV] TRACE` /
`[DOM1] trap` records without changing any value. The full 64-PASS OVMF USB run
with AMD-Vi is in `README-HARDWARE.md` §5.)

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
- **Tamper traps**: VMCB `intercepts[0]` bits 16/20 are the CR0/CR4 write
  intercepts (verified against Linux `asm/svm.h`; TCG exits with codes 0x10/0x14).
  The handler decodes the CR number from ModRM.reg of the faulting `0F 22 /r`,
  suppresses the write, records `RING_TYPE_CR_TRAP` (type 7: `reason` = exit code,
  `gpa` = CR number), and advances RIP. EFER (`0xC0000080`) write bit in MSRPM byte
  `0x820` bit 1 is set alongside LSTAR. `decode_insn_len` handles `0F 20..23` (MOV
  CRn/DRn) as `i + 2 + modrm_len` and the fixed 2-byte `0F 30/32/31/05/07`
  instructions. Every ring record carries the ACPI-PM-timer timestamp used for the
  burst feature and the `[HV] TRACE` dump; CTRR audit records and the paging-off
  probe trap are pushed untimed (`dt_ticks=0`).

Still not verified on this dev PC: the Intel VMX path end-to-end (blocked by
Hyper-V's nested `IA32_FEATURE_CONTROL` as described above), including its copy
of the CTRR / synthetic guest-code `.text` / SPTM v3 / probe / verdict flow
(compiled, not executed).

## CTRR update engine (Part 1) — verified in QEMU TCG (x86_64 + ARM64)

`common/ctrr.{c,h}` + `common/ctrr_crypto.{c,h}` + `common/ctrr_fixtures.h` implement
a Code Tamper-Resistant Region update engine for two components: **SENTINEL Core
`.text`** and **Dom1 Watchdog `.text`**. It is a boot self-test that exercises the
full update lifecycle in QEMU; it is **not** a persistent update service (the
hypervisor has no storage or network stack, so there is no cross-reboot slot
storage and no production key provisioning).

### Policy and layout

- **Fixed `.rodata` policy table** (`ctrr_policy[CTRR_COMP_COUNT]`, never writable)
  with fields `base_pa, size, expected_sha256[32], slot_id, min_version`. Current
  generated values (from `tools/gen_ctrr_policy.py` via the fixed-point link):

  | Target | Component | `base_pa` | `size` | `slot_id` | `min_version` |
  |---|---|---|---|---|---|
  | x86_64 | Core `.text` | `0x101000` | `0xcd95` | Slot A (0) | 1 |
  | x86_64 | Dom1 `.text` | `0x880000` | `0x1610` | Slot A (0) | 1 |
  | ARM64 | Core `.text` | `0x40000000` | `0x57bc` | Slot A (0) | 1 |
  | ARM64 | Dom1 `.text` | `0x44000000` | `0x1df` | Slot A (0) | 1 |

- **Fixed-point link** (`x86_64/tools/link_with_ctrr.sh` + `gen_ctrr_policy.py`):
  links the ELF, reads `__ctrr_core_start/end` and `__ctrr_dom1_start/end` from
  `.symtab`, hashes the exact loaded bytes with SHA-256, regenerates
  `ctrr_policy_gen.h` (x86_64 and arm64 each have their own generated header), and
  re-links/re-compiles until the embedded hashes match the linked image. Both
  generated headers are committed so `make` works from a clean checkout.
- **Active code** (`Slot A`, the linked `.text`) is mapped R+X only in the host /
  EL2 stage-1 tables (CR0.WP=1, EFER.NXE=1 on x86; `SCTLR_EL2.WXN=1` on ARM64).
- **Inactive update slot (Slot B)** and the **staging buffer** are 64 KiB arrays in
  `HV_PRIVATE` `.bss` (`ctrr_slot_b[2][65536]`, `ctrr_stage[65536]`), SPTM-marked
  `HV_PRIVATE`, never mapped to any guest, and **never `DMA_ALLOWED`**. Slot B is
  mapped R+X by default; staging is mapped RW+NX.
- **Update window** (`ctrr_unlock(comp, timeout_ticks)`): only when no other window
  is open and policy hashes verify, it flips **only the inactive Slot B pages** to
  RW+NX (`ctrr_arch_set_perm(..., writable=1, executable=0)`), flushes the TLB
  immediately, and asserts `!(W && X)` on every page (`ctrr_arch_wx_ok`). The active
  `.text` is never remapped writable and never self-modified.
- **TLB shootdown**: x86_64 `invlpg` per page + CR3 reload; ARM64 `tlbi vae2is` per
  page + `dsb ish; isb` + `TTBR0_EL2` reload.
- **Timeout**: hardware tick counter (`ctrr_arch_ticks`). x86_64 uses the ACPI PM
  timer when a FADT PM block exists (USB run: `pm_port=0x608`, 24-bit wrap-accumulated)
  and falls back to `RDTSC` when there is no FADT (PVH run). ARM64 uses `CNTPCT_EL0`.
  `ctrr_poll_timeout()` auto-relocks the expired window (Slot B back to R+X), zeros
  the staging buffers, and emits `timeout_relock` + `lock` audit records.

### Manifest, verification, commit and cold-boot select

- **Manifest** (`struct ctrr_manifest`, 128 bytes, packed + static-asserted):
  `magic[8]` (`"SCTRR1\0\0"`), `component`, `version`, `payload_len`, `flags` (must
  be 0), `sha256[32]`, `reserved[8]`, `signature[64]`.
- **Staging**: `ctrr_stage_verify_commit(comp, manifest, payload, len)` copies the
  manifest + payload into the `HV_PRIVATE` RW+NX staging buffer first, then verifies
  inside never-writable HV `.text`:
  1. manifest magic/component/length/flags;
  2. SHA-256 of the staged payload equals `manifest.sha256`;
  3. monotonic anti-rollback: `version >= min_version` and `version` strictly
     greater than both the highest accepted version and the active version;
  4. Ed25519 signature over `header[0..64) || staged payload` with strict canonical
     `S < L` (freestanding SHA-256/SHA-512/Ed25519 in `common/ctrr_crypto.c`, no
     libc/heap/FPU).
  Any failure zeros the staging buffers, emits `verify_fail` + `lock`, re-locks Slot
  B and returns `-1`.
- **Commit**: only after all checks pass, the payload is copied into Slot B (which
  is RW+NX only during the open window), re-hashed, recorded as `b_valid` with its
  version/manifest, audited as `verify_ok`, and the window is closed (`lock`, Slot B
  back to R+X, TLB flushed). **The active Slot A is not modified**; Slot B is only
  *pending* until cold boot.
- **Cold-boot activation**: `ctrr_boot_select(comp)` simulates/executes the cold-boot
  decision. If Slot B is valid, re-verifies its manifest, SHA-256, Ed25519, version
  and policy hash, then activates Slot B (returns `CTRR_SLOT_B`); if re-verification
  fails it discards Slot B and falls back to the last known-good Slot A, emitting
  `verify_fail` + `lock`. If Slot B was active and fails at the next boot, it also
  falls back to Slot A. This is the only path that changes the active slot; there
  is no live switch of active `.text`.
- **Audit records**: `RING_TYPE_CTRR_AUDIT` (type 8): `reason` = op
  (1 `unlock`, 2 `verify_ok`, 3 `verify_fail`, 4 `timeout_relock`, 5 `lock`),
  `gpa` = component (0 Core / 1 Dom1), `aux` = argument (version/timeout). They are
  pushed **untimed** (`hv_ring_push_untimed` on x86, untimed ring push on ARM64)
  and are **ignored** by the Dom1 AI feature accumulation (no trap-feature or
  burst-timing effect).

### Unauthorized-write proof (hardware fault, not simulated)

- **x86_64**: `ctrr_probe_store` (`vmx.S`) performs a real byte store to
  `base_pa + 0x10` of the active Core and Dom1 `.text` while the host page is
  read-only. The resulting **#PF** is caught by the host IDT vector 14 handler
  `host_exc_14` (armed by `ctrr_pf_armed`), which records `ctrr_pf_hit`, skips the
  faulting store, and `iretq`s. The caller passes the original byte so a missed
  fault cannot corrupt code. Serial:
  `[PASS] CTRR (a) unauthorized write to active .text faults (Core + Dom1)`.
- **ARM64**: `ctrr_probe_store` executes a real `strb` to the read-only EL2
  stage-1 page; the EL2-current sync handler `el2_sync_current` recognizes the
  armed permission fault (`EC 0x24/0x25`, `FAR == ctrr_probe_addr`) and advances
  `ELR_EL2` by 4. Same PASS line.

### Self-test coverage and caveats

The boot self-test (`ctrr_selftest()`) runs on both x86_64 and ARM64 and prints
the 11 `[PASS]` lines (policy hashes; (a) active write faults; (b) valid staged
payload hash/version/Ed25519 verified + committed to Slot B; active Slot A not
self-modified; cold-boot select activates Slot B v2; tampered Slot B rejected and
fallback to Slot A; rollback v1 rejected; (c) tampered payload re-locked +
discarded; expired window timeout re-locked + discarded; audit record coverage;
self-test complete), then **resets clean Slot A state** (Slot B zeroed, window
closed, staging zeroed) and re-verifies the policy hash and Slot B R+X mapping.

Caveats (stated plainly):

- **`TEST_KEY_ONLY`**: `ctrr_fixtures.h` signs the staged v2 payload and rollback
  v1 fixture with a test Ed25519 key derived from
  `sha256("SENTINEL-CTRR-TEST-KEY-ONLY-v1")`. This is QEMU verification material,
  **not production signing**. A production system needs an HSM/offline root key and
  real manifests.
- **Boot self-test, not a persistent update service**: cold boot is simulated by
  calling `ctrr_boot_select()` in the same boot; there is no storage, no network,
  no persistent slot state across real reboots, and the active code image is never
  switched live. The test then restores clean Slot A.
- **CTRR requires SENTINEL at Layer 0** (bare-metal Ring -1 on x86_64 / EL2 on
  ARM64). It cannot protect a guest whose Ring -1 is owned by Hyper-V/VBS/HVCI.
- **GDT `.rodata` fix**: `boot_gdt` / `boot_gdt_ptr` were moved from `.text.boot`
  to `.section .rodata` in `x86_64/boot.S` because the CPU sets the Accessed bit in
  the loaded data-segment descriptor at runtime, which was mutating the
  CTRR-hashed core `.text` range.
- **Dom1 `.text` policy covers the Dom1 payload's executable range** (`.guest2`
  start `0x880000`, size `0x1610`); it is hashed at link time and checked at boot.

## Synthetic guest-code `.text` trap region (Part 2)

SENTINEL is not an antivirus; this is a synthetic 64 KiB guest-code `.text` test
region registered at `0x8B0000..0x8C0000` (`DOM0_KERNEL_RX_GPA` / alias
`DOM0_KERNEL_RX` in `x86_64/guestmem.h`). The serial label still reads
"guest AV .text" for historical continuity; no Windows AV engine is loaded.

- **SPTM state**: `GUEST_CODE` (the old name `DOM0_KERNEL_RX` is kept as an alias in
  serial output / comments); Dom0's 4 KiB guest page tables map the region as an
  executable leaf, and NPT/EPT map it **R+X with W=0** (plus NX=0).
- **Guest write attempt**: the Dom0 test payload (`guest_svm.S` / `guest.S`)
  executes `movb $0xCC, (0x8B0000)`. Hardware takes a real **NPF/EPT write
  violation** (exit code `0x400`, write qualification). `svm.c` classifies it via
  `sptm_check_access()` and prints (literal serial label):
  `[PASS] NPF write violation trapped (guest AV .text DOM0_KERNEL_RX R+X locked)`
  with `gpa=0x8b0000`, `sptm_state=0x2 (GUEST_CODE)`, and advances the guest RIP.
- **Trap ring**: the violation is pushed as a `RING_TYPE_EPT_VIOLATION` (type 1)
  record (`gpa=0x8b0000`, `aux=0x100000007` = write + user + present bits as decoded
  from the exit qualification) and appears in `[HV] TRACE` (USB seq `0x21`, PVH seq
  `0x1b`).
- **Dom1**: `guest2_svm.S` counts any type-1 **write** NPF whose `gpa` falls in
  `[0x8B0000, 0x8C0000)` as a tamper event: `tamper_flag_count++` (in the live runs
  `tamper=5` = LSTAR write + EFER write + CR0 trap + CR4 trap + this `.text`
  write). The deterministic policy and SPTM remain authoritative.
- **Scope**: this synthetic guest-code region and the tamper counter are **x86_64
  only**; the ARM64 port does not implement this region/tamper counter. It is not an
  antivirus/EDR product feature and there is no EDR drop-in claim.

## Dom1 Watchdog AI (Part 3) — spliced two-branch integer model, 2,723 parameters

The Dom1 payload runs a freestanding integer neural scorer (`watchdog/ai/watchdog_ai.c`
+ `watchdog_weights.h`, linked into `.guest2.text` with `-mno-sse -mno-mmx -mno-avx`).
It only writes `ai_score` / logit into the Dom1 telemetry output for humans/ring
consumers; it never blocks, grants, or changes a verdict. Deterministic
VT-d/AMD-Vi/SPTM/Dom1 policy remains authoritative.

### Architecture — 2,723 parameters (exact)

| Block | Inputs | Layers | Params |
|---|---|---|---|
| Branch A "Hardware Trap Expert" | `npf_read_faults, npf_write_faults, lstar_msr_writes, dma_faults` | 4→28 (Q20, folded train mean/std) → ReLU → 18 (Q12) → ReLU | 662 |
| Branch B "OS & Microsoft Telemetry Expert" | `device_class_mismatch, alert_burst_rate_us, tamper_flag_count, entity_anomaly_score, mitre_tactic_flags, severity_grade_score` | 6→40 (Q20, folded train mean/std) → ReLU → 20 (Q12) → ReLU | 1,100 |
| Fusion head | concat(A, B) = 38 | 38→24 (Q12) → ReLU → 1 logit (Q12) | 961 |

`662 + 1,100 + 961 = 2,723` parameters (weights: 10,892 B). The ten features are
accumulated by Dom1 from the ring records and finalized by
`watchdog_ai_finalize_features()` (log-bucketed `alert_burst_rate_us`, derived
`entity_anomaly_score`, 8 proxy `mitre_tactic_flags`, `severity_grade_score`).

### Data — 100,000 balanced rows (`watchdog/ai/data/telemetry.npz`)

`telemetry.npz`: **382,357 bytes**, SHA-256
`22188b68fcb214721366a3f4a548921c90e025af3ca3a58f27e0f580bb942271`; 100,000 rows
(50,000 malicious / 50,000 benign). `data/dataset-meta.json` SHA-256
`10837906c550ef457a19eb04d5cb7e14ed268c21172e43f27854f5a263b80d2c`.

- **Microsoft GUIDE — 64,132 rows (26,632 TruePositive malicious / 37,500 BP+FP
  benign).** Source: public, unauthenticated preprocessed GUIDE shard
  `malakfaour/SOC-Intelligence` pinned at commit
  `9fd1cdac17152fe0048fcc68c1d9c53d5c7b892a`, `data/processed/v1/X_{train,val,test}.csv`
  + `y_{train,val,test}.csv` (6 files, 49,099,791 B, 99,475 rows total, 44 columns;
  URLs, byte sizes and SHA-256s in `data/dataset-meta.json`). Not the raw multi-GB
  GUIDE archive. Labels: `TP→2` (malicious/incident), `BP→1`, `FP→0` (benign);
  binary target TP vs BP+FP. Rows are pooled and sampled without replacement (seed
  2026: 26,632 of 34,887 TP + 37,500 of 64,588 BP/FP). Split is incident-grouped
  (`hash = (IncidentId * 2654435761) mod 2^32`, `bucket = hash mod 100`: train <70,
  val 70..84, test ≥85) so one incident never crosses splits.
- **GUIDE Branch B adapter** (fit on the sampled GUIDE train split only):
  - `alert_burst_rate_us` = power-of-two bucket of `1_000_000 // alerts_in_incident`
    (`alerts_in_incident` = rows sharing that IncidentId across the full 99,475-row
    shard).
  - `tamper_flag_count` = count of zero/missing values among 8 critical telemetry
    fields (`OrgId, IncidentId, IpAddress, State, City, CountryCode, AlertTitle,
    DetectorId`).
  - `device_class_mismatch` = count of zero values among 10 device-context fields
    (`DeviceId, DeviceName, OSFamily, OSVersion, RegistryKey, RegistryValueName,
    RegistryValueData, ApplicationId, ApplicationName, NetworkMessageId`).
  - `entity_anomaly_score` = 0..1000 rounded sigmoid of a smoothed categorical
    Naive-Bayes logit over 35 curated alert/entity fields (alpha=5, no prior term;
    incident-grouped 5-fold OOF within the train split, full-train fit applied to
    val/test). For GUIDE rows this is a deterministic projection, not a live OS
    sensor.
  - `mitre_tactic_flags` = 8 deterministic rarity proxy bits fitted on the GUIDE
    train split; `severity_grade_score` = train-empirical rarity rank 0..1000 over
    `SuspicionLevel, LastVerdict, ActionGranular, MitreTechniques`. These are
    proxies, not authoritative MITRE ATT&CK labels or vendor grades.
  - Branch A inputs are **zero** for all GUIDE rows (no hypervisor traps exist there).
- **Microsoft BIG 2015 — 10,868 rows (all malicious, classes 1–9).** Source: a
  tiny public, unauthenticated shard of the Microsoft BIG 2015 / PE malware
  telemetry CSVs from `shreyansh26/Malware-Classification-Project` pinned at commit
  `ae467d3c5073c3090ad6e8f408ee103fcb7f19a4`: `trainLabels.csv` (271,713 B),
  `byte_meta_data.csv` (183,009 B), `byte_img2.csv` (8,009,169 B) — **8,463,891 B
  total (≤ 10 MB)**, 10,868 rows, 108 `byte_img2` columns. The 500 GB raw archive is
  never downloaded. All rows are malicious (classes 1: 1,541; 2: 2,478; 3: 2,942;
  4: 475; 5: 42; 6: 751; 7: 398; 8: 1,228; 9: 1,013); there are **no benign PE rows**
  and no native MITRE or alert-severity labels. Split by `Id`-string hash
  (`sha256('<Id>:0')` first 4 bytes LE mod 100: train <70, val 70..84, test ≥85).
  - BIG adapter (fit on the BIG train split only): derived signals from the 108-bin
    byte histogram + metadata (`entropy_bits`, `maxfrac`, `nonzero_bins`,
    `log2_filesize`, `log2_offset`); `alert_burst_rate_us` proxy =
    `max(1, filesize // 1024)` bucketed; `tamper_flag_count` = 7 size/offset/
    entropy/histogram indicators; `device_class_mismatch` = 5 metadata/histogram
    invariants; `entity_anomaly_score` = mean absolute train z-score mapped to
    0..1000; `mitre_tactic_flags` = 8 distribution proxy bits; `severity_grade_score`
    = train-empirical percentile rank over entropy/`1-maxfrac`/nonzero_bins/
    `log2_filesize`. All are deterministic proxies, not native labels.
  - Branch A inputs are zero for all BIG rows too.
- **25,000 Ring -1 trap-window rows**, bootstrapped deterministically (seed 2043)
  from **one** real **36-record** QEMU TCG capture (`data/qemu_ring_trace.txt`,
  SHA-256 `2a5e4af398651002ef2dbdaf10b422a405c272e89b19e321954a42edcb9ac00b`;
  captured from the verified 36-record USB image run with CTRR + synthetic
  guest-code `.text` + SPTM ownership + strict AMD-Vi): 12,500 malicious windows (cyclic length 1–4 anchored on a
  violation: NPF, DMA fault, CR0/CR4 trap, or LSTAR/EFER write) + 12,500 benign
  windows (uniform over the 83 distinct contiguous non-violation windows length
  1–4). CTRR audit (type 8), device probes (type 4) and VMMCALL (type 3) are
  non-violations and are ignored by feature accumulation. **Only 61 distinct
  malicious and 83 distinct benign windows exist** — these are NOT 25,000
  independent hardware events; QEMU TCG timing is synthetic. Window features follow
  Dom1 accumulation; `alert_burst_rate_us` buckets the mean ACPI PM-timer delta
  (3,579,545 Hz) over timed non-probe/non-audit records; the full-trace parity check
  matches the live Dom1 vector `[2,3,1,4,4,16384,5,1000,255,840]`.
- **Combined splits:** train 70,965 (35,640 mal / 35,325 ben), val 14,772
  (7,253 / 7,519), test 14,263 (7,107 / 7,156). GUIDE: 45,925 / 9,316 / 8,891.
  BIG: 7,540 / 1,706 / 1,622. Traps: 17,500 / 3,750 / 3,750.

### Training (real run, 2026-12-22; `watchdog/ai/training-report.json`)

- `watchdog/ai/train_fast.py`: float32 on **Quadro P600** (CUDA, torch 2.9.1+cu126,
  Python 3.14.4, numpy 2.5.5), `batch_size=2048`, AdamW + cosine annealing LR
  (lr 3e-3, weight_decay 1e-4, 80 epochs, gamma 2.0, bce_mix 0.5, seed 2026),
  class-balanced focal/BCE mix with class weights benign 1.004459 / malicious
  0.995581 → **18.709 s** (< 45 s budget).
- **Threshold calibration:** maximize accuracy on the combined held-out validation
  split subject to FPR < 0.5% enforced on **both** all benign rows and real
  Microsoft GUIDE benign rows: **`threshold_q12 = 6031` (logit 1.472412, score
  813)**; val all-benign FPR 28/7519 = 0.3724%, GUIDE-benign FPR 28/5644 = 0.4961%.
  - GUIDE-only diagnostic calibration picks the same `6031`.
  - Combined-only calibration picks `4552` (val all-benign FPR 0.4921%) but its
    GUIDE val FPR is 0.6556% (> 0.5%), so it is **not deployed**; both diagnostics
    are kept in the report.
- **Quantized held-out metrics at threshold 6031:**

  | Split / source | Rows | Accuracy | FPR | Precision | Recall | F1 | Confusion |
  |---|---|---|---|---|---|---|---|
  | val combined | 14,772 | 0.902315 | 0.003724 | 0.995227 | 0.804908 | 0.890007 | TP 5838 / TN 7491 / FP 28 / FN 1415 |
  | val Microsoft GUIDE | 9,316 | 0.845105 | 0.004961 | 0.987746 | 0.614651 | 0.757764 | TP 2257 / TN 5616 / FP 28 / FN 1415 |
  | val Microsoft BIG 2015 | 1,706 | 1.000000 | 0.0 | 1.0 | 1.0 | 1.0 | TP 1706 (all malicious) |
  | val QEMU trap windows | 3,750 | 1.000000 | 0.0 | 1.0 | 1.0 | 1.0 | TP 1875 / TN 1875 |
  | test combined | 14,263 | 0.898899 | 0.001956 | 0.997541 | 0.799071 | 0.887344 | TP 5679 / TN 7142 / FP 14 / FN 1428 |
  | **test Microsoft GUIDE** | 8,891 | **0.837814** | **0.002651** | 0.993625 | 0.604432 | 0.751636 | TP 2182 / TN 5267 / FP 14 / FN 1428 |
  | test Microsoft BIG 2015 | 1,622 | 1.000000 | 0.0 | 1.0 | 1.0 | 1.0 | TP 1622 (all malicious) |
  | test QEMU trap windows | 3,750 | 1.000000 | 0.0 | 1.0 | 1.0 | 1.0 | TP 1875 / TN 1875 |

  GUIDE test balanced accuracy 0.800891. Float32 at 0.5 (uncalibrated): test
  combined 0.942018 accuracy / FPR 0.042901 (TP 6587 / TN 6849 / FP 307 / FN 520),
  GUIDE 0.906985 / FPR 0.058133 / recall 0.855956 (TP 3090 / TN 4974 / FP 307 /
  FN 520); val combined 0.937382 / FPR 0.04482, GUIDE 0.900708 / FPR 0.059709.
- **Target honesty:** the ≥95% accuracy + <0.5% FPR target is **UNMET on real
  held-out data**. The <0.5% FPR target is met on real GUIDE test (0.2651%), but
  accuracy is **83.78%** (float@0.5 reaches 90.70% only at 5.81% FPR). BIG 2015 is
  100% only because the shard is all malicious (no benign rows, no FPR evidence);
  the 100% trap-window figure is near-perfect by construction. Combined metrics mix
  64.1% GUIDE / 10.9% BIG / 25% bootstrapped traps and are **not** a real-world
  accuracy estimate. `target_assessment.overall_met=false`, `promoted=false`;
  verdict: `UNMET: real GUIDE test accuracy=0.8378 at FPR=0.0027; BIG 2015 test
  recall=1.0000; trap test accuracy=1.0000`.
- **Quantization / footprint:** weights SHA-256
  `da7de12c8ce951d780164767b0990e0d50118d4112f791f4a189ff3d19fc1e45`; rodata
  SHA-256 `92b7522b3a8b489da39d7b79858c305424a32e05a53f0418142dd0731e3fcdf6`;
  params 10,892 B; sigmoid LUT 1,028 B; `.guest2.ro` 11,924 B (11.645 KiB).
  Q12-vs-float test logit |diff| mean 984.419208 (0.240 logit), p50 225.242676,
  p99 7126.970703, max 9644.560059; score |diff| mean 17.9999, p99 153, max 242;
  test prediction agreement at threshold 0.991446; float/quant test mean logits
  1.732871 / 1.665947; live full-trace float logit 120.75988.

### Integer inference, parity, latency, footprint

- `watchdog_ai.c`/`watchdog_weights.h`: `-mno-sse -mno-mmx -mno-avx`,
  `-ffreestanding -nostdlib`, int64 accumulators, zero libc. Q20 first layers fold
  train-split normalization; Q12 deeper layers use round-half-away-from-zero
  (`ai_rshift_round(sum, 12) + bias`) then ReLU; 257-entry Q12 sigmoid LUT over
  logit [-8, 8] in 1/16 steps; calibrated threshold in `.guest2.ro`.
- Object check (`watchdog/ai/watchdog_ai.o`, freestanding build): **0** XMM/YMM/ZMM/
  x87 instructions and **0 undefined symbols**. (A host `cc -O2` build without
  `-mno-sse` emits vector registers; only the freestanding object counts.)
- Host test (`test_watchdog_ai.c`): **343/343 vectors bit-exact** (Q12 logit,
  0..1000 score, anomalous flag) against the Python integer reference;
  `bucket_burst_us` **19/19** cases; `finalize_features` live raw vectors:
  USB `[2,3,1,4,4,0x4000,5,1000,0xff,840]`, PVH `mitre=0xd7 severity=480`,
  idempotent and clamped; latency **1.998 µs** `watchdog_ai_logit_q12` / **1.996 µs**
  `watchdog_ai_score` per call (1,000,000 calls, gcc -O2 on the real i5-7500T;
  budget < 5 µs/call).

### Live Dom1 verification

- **USB run (36 records, with AMD-Vi):** 14 CTRR audit (type 8, untimed, ignored),
  8 device probes (type 4), 4 AMD-Vi DMA faults (type 5; seq `0x17` untimed, then
  three timed `dt_ticks=0x134d2/0x12930/0x12afe`), VMMCALL (type 3), LSTAR + EFER
  MSR traps (type 2), CR0 + CR4 traps (type 7), 5 NPF (type 1: code write
  `0x800000`, synthetic guest-code `.text` write `0x8b0000` (serial label
  "guest AV .text"), AI-private read `0x870000`, HV-RAM
  read `0x100000`, paging-off probe `0x832000` untimed). `hv_telemetry_finalize()`
  reports `trap_count=0xd burst_rate_us=0x55e7 pm_port=0x608`. Live Dom1 features:
  `npf_read=2 npf_write=3 lstar_wr=1 dma_f=4 class_mm=4 burst_us=0x4000 (16384)
  tamper=5 entity=0x3e8 (1000) mitre=0xff severity=0x348 (840)`; Python/report
  reference gives logit `494346 = 0x78b0a` (score 1000/1000, anomalous=1); Dom1
  printed `logit_q12=0x78b0a threshold_q12=0x178f` — exact match.
- **PVH run (30 records, no ACPI/IOMMU):** same 14 CTRR audit records, 6 device
  probes, VMMCALL, LSTAR/EFER, CR0/CR4, 5 NPF; no DMA faults and no PM timer
  (`[HV] telemetry trap_count=0x0 burst_rate_us=0x0 pm_port=0x0`, all timestamps 0).
  Live Dom1 features: `npf_read=2 npf_write=3 lstar_wr=1 dma_f=0 class_mm=2
  burst_us=0 tamper=5 entity=1000 mitre=0xd7 (215) severity=0x1e0 (480)`; Python
  reference logit `338730 = 0x52f2a`; Dom1 printed `logit_q12=0x52f2a
  threshold_q12=0x178f` — exact match.
- The saved 36-record trace, `telemetry.npz` and `training-report.json` are all
  current (rebuilt/re-trained for the 10-feature 2,723-param model); the full-trace
  parity check in `dataset-meta.json` matches the live USB vector. TCG timing
  values (`burst_rate_us`, `dt_ticks`) vary per run.

### Honest limits (Part 3)

- Verified in **QEMU TCG only**; no real-silicon SVM/AMD-Vi/AI timing run yet.
- Trap-window metrics are near-perfect by construction: 25,000 rows bootstrapped
  from ONE 36-record QEMU capture (61 malicious / 83 benign distinct windows), not
  evidence of real-world detection.
- GUIDE rows are a third-party preprocessed shard (frequency-encoded categoricals,
  label-encoded IDs), not raw GUIDE; the 6-input Branch B adapter projection caps
  real accuracy far below 95% at <0.5% FPR. BIG rows are a tiny public shard of PE
  byte histograms/metadata, all malicious, with no benign rows and no native
  MITRE/severity labels (deterministic proxies only). The ≥95% accuracy target is
  unmet and the model is explicitly **not promoted** (`promoted: false`).
- Combined metrics mix 64.1% real GUIDE rows, 10.9% BIG rows and 25% bootstrapped
  trap rows and are not a real-world accuracy estimate.
- No ARM SMMUv3 / Apple DART / Apple SPTM hardware claim; no EDR drop-in claim; no
  VBS/HVCI-protected Windows guest compatibility claim (Hyper-V owns Ring -1 under
  VBS/HVCI; a third-party L0 cannot simply coexist with it). The AI is advisory only
  and deterministic VT-d/AMD-Vi/SPTM/Dom1 policy remains authoritative.

## IOMMU gatekeeper — Intel VT-d (earlier) and AMD-Vi (current image)

All inside the hypervisor + Dom1, no guest drivers, no JSON/FS. QEMU's
`-device intel-iommu` / `-device amd-iommu` are verification vehicles only; the
tables programmed are the real Intel VT-d / AMD-Vi hardware formats.

### Intel VT-d (re-verified 2026-12-25 in QEMU TCG, OVMF firmware)

The VT-d driver (`x86_64/vtd.c`) is verified end-to-end in QEMU TCG (`make
run-svm-efi`; OVMF 4M + GRUB-EFI ISO, `-device intel-iommu,intremap=on -device
edu`): **60 PASS / 0 FAIL**, 32 ring records (`TRACE_END count=0x20`), 7 bus-0
devices (4 allow / 3 quarantine, `distinct_s2=0x7 shared_s2=0x0`), `edu` DMA
fault caught and 4/4 grant expiry. Flow (selected when ACPI DMAR is present):

1. **Probe + staging** (`pci.c`, `hv_probe_pci_devices()`): scan PCI bus 0 via
   0xCF8/0xCFC, push one `RING_TYPE_DEVICE_PROBE` (type 4) per device (`gpa` = BDF,
   `reason` = vendor:device, `aux` = class-code dword), and stage every device in
   its own **empty** second-level domain (unique DID `0x100 + slot`, own 4-level
   PML4/PDPT/PD/PT all non-present, present legacy context entry). No shared identity
   domain, no pass-through.
2. **Real DMA fault** (`vtd_selftest_fault()` / `vtd_poll_faults()`): QEMU `edu`
   (`1234:11e8`) DMA-reads IOVA `0x0dead000` from its empty staging domain; VT-d
   records the fault in FRCD (`0x220`/`0x228`); the poller decodes SID/reason/IOVA,
   clears F (W1C), revokes grants, clears the device's PCI command register, and
   pushes `RING_TYPE_DMA_FAULT` (type 5).
3. **Dom1 policy**: deterministic device-class policy (allow base class 0x06 bridge,
   0x03 display, 0x01 mass storage; quarantine everything else) written as
   `{bdf, action, did, class_code}` verdicts into the shared page at `0xC00`.
4. **Enforce** (`vtd_apply_verdicts()`): ALLOW → one explicit 4 KiB grant
   (`vtd_grant_page`: `sptm_dma_allow(pa, 4096)`, PT entry `R|W|pa`, device-selective
   CCMD invalidation + global IOTLB flush; IOVA `0x4000000 + slot*2 MiB` → PA
   `0x810000 + slot*4096`). QUARANTINE → keep the empty staging domain, revoke any
   grant, clear the PCI command register.
5. **Grant expiry**: every grant carries a 2 s TTL on the ACPI PM timer (7,159,090
   ticks); `vtd_tick()` revokes expired grants (PT cleared + SPTM restored +
   flush), PCI-blocks the device, pushes `RING_TYPE_DMA_GRANT_EXPIRED` (type 6);
   `vtd_refresh_grant(bdf)` extends. Verified line (60-PASS run):
   `[PASS] VT-d grant expiry verified: allowed=0x4 expired=0x4 revoked=0x4
   blocked=0x4 sptm_restored=0x4`.

VT-d limits: bus-0 probe, up to 32 tracked devices, 4 KiB second-level pages, one
2 MiB IOVA region per device with one explicit 4 KiB grant per allowed device, a
single root table, legacy mode (no scalable-mode PASID, no nested translation), no
interrupt remapping (`FECTL.IM` masks fault interrupts; faults are polled). The
`edu` fault is fault injection via a verification device, not a guest driver doing
DMA. Re-verified via `run-svm-efi` (60 PASS / 0 FAIL, 32 ring records). The
64-PASS USB image and `run-svm-amdvi` (63 PASS / 0 FAIL, 35 ring records) use
AMD-Vi instead.

### AMD-Vi (verified in QEMU TCG + OVMF + `edu`: USB image 64 PASS, EFI ISO 63 PASS)

`x86_64/amdvi.{c,h}` implements the AMD IOMMU (IVRS) path used by the bootable USB
image (`usb-image`; re-verified 2026-12-25: 64 PASS / 0 FAIL, 36 ring records) and
`make run-svm-amdvi` (re-verified 2026-12-25: 63 PASS / 0 FAIL, 35 ring records,
7 endpoints: 4 allow / 3 quarantine, `distinct_pt=0x7 shared_pt=0x0`, self BDF
`0x18`). Values below are from the 8-endpoint USB run unless the ISO run is noted:

- **ACPI IVRS parse**: `acpi_find_rsdp()` → `acpi_find_table("IVRS")`; parse IVHD
  type `0x10` (24 B header) and `0x11` (40 B header) for MMIO base and the IOMMU's
  own PCI requester ID (DeviceID), skipping IVMD entries by length. Verified USB
  lines: `[AMDVI] IVHD type=0x10 devid=0x20 base=0xfed80000 len=0x44`,
  `[AMDVI] IVHD type=0x11 devid=0x20 base=0xfed80000 len=0x54`,
  `amdvi_self_bdf=0x20`, `amdvi_ext_features=0x29d3`.
- **Tables in `HV_PRIVATE` RAM** (SPTM-marked, 4 KiB-aligned): Device Table
  **65,536 DTEs** × 32 B = 2 MiB (`amdvi_devtab_reg=0x2711ff`), Command Buffer
  **256 entries** (4 KiB, `amdvi_cmdbuf_reg=0x800000000270000`), Event Log
  **1,024 entries** (16 KiB, `amdvi_evtlog_reg=0xa0000000026c000`). Control readback
  `amdvi_control=0x1005` (IOMMUEn | EventLogEn | CmdBufEn), `amdvi_status=0x18`
  (EventLog running + CmdBuf running).
- **Default-deny fence**: every one of the 65,536 possible PCIe requester IDs
  starts with `V=1, TV=1, Mode=4` (4-level I/O page table), an **empty shared root
  table** and `IR|IW` (permission bits are ANDed down the walk; an empty table
  faults). No device can DMA until explicitly granted.
- **Per-device stage / grant / quarantine**: `amdvi_stage_device()` moves each
  probed endpoint into its own domain (`DOMID 0x100 + slot`) with its own 4-page
  4-level I/O page table (L3 root, L2, L1, L0 leaf) and issues
  `INVALIDATE_DEVTAB_ENTRY`. ALLOW installs one explicit 4 KiB leaf grant
  (`sptm_dma_allow` → `DMA_ALLOWED`); QUARANTINE keeps the empty table, revokes any
  grant and clears the PCI command register (I/O + memory + bus-master). The
  **IOMMU's own PCI function** (self BDF `0x20`) is excluded from the endpoint
  gatekeeper (`[HV] AMD-Vi IOMMU function bdf=0x20 excluded from endpoint
  gatekeeper`) so its command register is never cleared.
- **Event Log fault polling**: `amdvi_poll_faults()` decodes IOPF events (code 2)
  and devtab events (devid, code, info, IOVA, read/write), pushes
  `RING_TYPE_DMA_FAULT` (type 5), revokes grants and PCI-blocks the offending
  device. `amdvi_selftest_fault()` programs QEMU `edu` (BDF `0x28`, BAR0
  `0x81000000`) to DMA from unmapped IOVA `0x0`; the verified USB run shows four
  events: `[AMDVI] event: devid=0x28 code=0x2 info=0x2009 iova=0x0 read` →
  `[PASS] AMD-Vi fault handled: revoked+blocked bdf=0x28 domid=0x104 pci_cmd=0x0`
  ×4 → `[PASS] AMD-Vi real DMA fault caught (staging default-deny, ring notified)`.
- **8 endpoints staged on the USB QEMU q35 machine** (bus 0): `0x0` host bridge
  `8086:29c0` (allow, domid `0x100`), `0x8` stdvga `1234:1111` (allow, `0x101`),
  `0x10` e1000 `8086:10d3` (quarantine, `0x102`), `0x18` xHCI `1b36:000d`
  (quarantine, `0x103`), `0x28` edu `1234:11e8` (quarantine, `0x104`), `0xf8` ISA
  bridge `8086:2918` (allow, `0x105`), `0xfa` SATA AHCI `8086:2922` (allow,
  `0x106`), `0xfb` SMBus `8086:2930` (quarantine, `0x107`). Self BDF `0x20`
  excluded. Verdicts: `[PASS] AMD-Vi GATEKEEPER COMPLETE (strict): allowed=0x4
  quarantined=0x4 distinct_pt=0x8 shared_pt=0x0`. EFI ISO run (`run-svm-amdvi`):
  7 endpoints (`0x0`, `0x8`, `0xf8`, `0xfa` allow; `0x10`, `0x20` edu and `0xfb`
  quarantine), `allowed=0x4 quarantined=0x3 distinct_pt=0x7 shared_pt=0x0`, self
  BDF `0x18`, `edu` BDF `0x20` domid `0x103` with the same four IOPF events
  (`info=0x2009 iova=0x0 read`) and 4/4 grant expiry.
- **Grant expiry**: `amdvi_tick()` revokes grants after the ACPI PM timer TTL,
  restores SPTM ownership, PCI-blocks the device, pushes
  `RING_TYPE_DMA_GRANT_EXPIRED` (type 6). Verified: `[PASS] AMD-Vi grant expiry
  verified: allowed=0x4 expired=0x4 revoked=0x4 blocked=0x4 sptm_restored=0x4`.
- **QEMU command** (see `README-HARDWARE.md` §6 for the full command):
  `-machine q35,kernel-irqchip=split -m 512 -accel tcg -cpu EPYC,+svm` +
  OVMF 4M pflash + USB storage with `dist/sentinel-amd-usb.img` +
  `-device amd-iommu,dma-remap=on -device edu`. **QEMU requires `dma-remap=on`**:
  the default `dma-remap=off` leaves every device in passthrough.
- **AMD-Vi limits (honest)**: bus-0 probe only (all 65,536 BDFs covered by the
  default-deny Device Table, but only up to 32 endpoints tracked with dedicated
  page tables), 4 KiB leaf pages, one 2 MiB IOVA region per device slot starting at
  `0x4000000` with explicit page grants, no interrupt remapping, verified only
  against QEMU TCG's `amd-iommu` model. Real-silicon AMD-Vi is unverified here.

### Adversarial dynamic test (synthetic; QEMU TCG only)

`make run-svm-adversary` links a separate kernel (`kernel_svm_adv.elf`,
`-DSENTINEL_ADVERSARY -DCTRR_POLICY_ADV`, verified against
`ctrr_policy_gen_adv.h`; the benign contrast kernel uses
`-DCTRR_POLICY_BENIGN` and its own `ctrr_policy_gen_benign.h` because the
payload bytes are inside the CTRR-hashed core `.text`) whose Dom0 payload
(`guest_adv_svm.S`) presents a static
fake-signed driver bundle (no PE/Authenticode parser or verifier exists in the
hypervisor or guest), attempts LSTAR/EFER/CR0/CR4/VMMCALL escalation,
code/AV-`.text` writes and AI-private/HV reads, rewrites one guest PTE to map
QEMU `edu` BAR0 (`0x81000000`) and programs a DMA (`src=0x0DEAD000`,
`dst=0x40000`, `cnt=16`) through MMIO, waiting on the q35 ACPI PM timer
(`0x608`) before a second VMMCALL. Observed: **68 PASS / 0 FAIL**, 40 ring
records (`TRACE_END count=0x28`), four new Dom0-driven AMD-Vi IOPF faults
(ring seq `0x22..0x25`, each `devid=0x18 code=0x2 info=0x2009 iova=0x0 read` →
`revoked+blocked bdf=0x18 domid=0x102 pci_cmd=0x0`), `dma_f=8`; Dom1 gatekeeper
7 endpoints (4 allow / 3 quarantine: edu `0x18`, explicit e1000 `0x20`, SMBus
`0xfb`). `make run-svm-benign` (`guest_benign_svm.S`, identical hypervisor
objects) is **53 PASS / 0 FAIL**, 27 records (`count=0x1b`), `dma_f=4`
(boot selftest only), and reaches MILESTONE3 only. Both print `score=1000/1000
... anomalous=1` — the AI saturates, so the deterministic traps/verdicts are the
evidence, not the AI bit. Limitations: TCG guest-PT relaxation is required for
the PTE rewrite (strict R-only NPT is verified only by the paging-off probe);
no signature engine, no NIC driver/packet-level exfiltration test; e1000/edu/
SMBus quarantine is the pre-existing generic class policy and occurs in the
benign run too. Full transcript excerpts, commands, gaps and the note on why a
real Windows guest cannot boot on this harness: [`README-ADVERSARIAL.md`](README-ADVERSARIAL.md).

## SPTM v3 — page ownership, generations, safe reclamation + 4K guest page tables (verified in QEMU TCG)

SPTM v3 (`common/sptm.{c,h}`, `x86_64/guestmem.h`, `x86_64/main.c`, `x86_64/svm.c`)
is the shared ownership metadata authority over 4 KiB frames in `[0, 2 GiB)` with
real 4 KiB guest page tables, actor-gated transitions, per-frame generations,
single-device DMA ownership, safe reclamation and a composed ownership validator.
The ARM64 port uses the same API for its independent Stage-2 guard domains (see
ARM64 notes).

### Ownership states, actors, generations, DMA and reclamation

`common/sptm.h` defines seven states: `FREE=0`, `GUEST_DATA=1`, `GUEST_CODE=2`,
`GUEST_PT=3`, `AI_PRIVATE=4`, `DMA_ALLOWED=5`, `HV_PRIVATE=6`. Compact per-frame
arrays (`frame_state[512K]` + `frame_gen[1M]` + `frame_dma_owner[1M]` = 2.5 MiB
BSS) hold ownership state, a 16-bit generation and a 16-bit DMA owner per frame.

- **Actors** (`sptm_actor`): `HV_CORE` (boot/provisioning only), `HV_IOMMU`
  (grant/revoke), `HV_RECLAIM` (safe reclamation), `GUEST_REQUEST` (EL2 monitor on
  a guest request) and `AI` (Dom1: never authorized). Only `HV_CORE` may call
  `sptm_set_range_as()`; locked states (`HV_PRIVATE`, `AI_PRIVATE`, `GUEST_CODE`,
  `GUEST_PT`) allow only idempotent re-marks; `DMA_ALLOWED`/`FREE` are not valid
  provisioning targets. AI cannot mutate ownership.
- **Generations**: every state change bumps the frame's 16-bit generation; a
  frame at generation `0xFFFF` fails closed (`gen_exhausted`, no wrap).
  `sptm_transition_checked()` is a compare-and-swap over a range: every frame
  must match the expected state and generation or nothing mutates. Guest
  protection requests go through `sptm_guest_request()`: only `SEAL_RX`
  (`GUEST_DATA→GUEST_CODE`) and `UNSEAL_RW` (`GUEST_CODE→GUEST_DATA`) on
  already-guest pages with the current generation are accepted.
- **Single-device DMA ownership**: `sptm_dma_allow_device(pa, len, device_id)`
  moves only `GUEST_DATA` frames to `DMA_ALLOWED` (non-zero device id) and
  `sptm_dma_revoke_device()` only accepts the matching owner; both revert to
  `GUEST_DATA`. `sptm_check_dma(pa, device_id)` verifies the owner. Legacy 2-arg
  wrappers use owner `65535`.
- **Safe reclamation**: `sptm_reclaim_range(base, len, HV_RECLAIM, &pages)`
  accepts page-aligned ranges of only `GUEST_DATA`/`FREE`, scrubs `GUEST_DATA`
  bytes to zero before marking them `FREE`, and refuses atomically (whole range,
  no partial mutation) if any frame is locked, protected or DMA-owned.
- `guestmem_mark_sptm()` marks HV RAM `[1 MiB, 8 MiB)` as `HV_PRIVATE` with the
  trap-ring frame carved out as `AI_PRIVATE`; Dom0 code (`0x800000..0x810000`),
  the synthetic guest-code `.text` region (`0x8B0000..0x8C0000`, serial label
  "guest AV .text"), Dom0 data, and Dom0's 11 guest-PT pages
  (`0x830000..0x83B000`) are owned accordingly (`GUEST_CODE` / `GUEST_DATA` /
  `GUEST_PT`). Dom1's ring GPA window (`0x870000`), code (`0x880000..0x890000`),
  GDT/IDT (`0x8A0000..0x8A2000`) and 64-page stack (`0x8F0000..0x930000`) are
  `AI_PRIVATE`; Dom1's 11 guest-PT pages (`0x8C0000..0x8CB000`) are `GUEST_PT`.
  CTRR's Slot B and staging buffers are `HV_PRIVATE`.

### 4 KiB guest page tables

`build_guest_tables()` builds two 4-level 4K tables in the same format:

- Dom0: PML4 `0x830000`, PDPT `0x831000`, PD `0x832000`, 8 PTs
  `0x833000..0x83B000` (11 `GUEST_PT` pages).
- Dom1: PML4 `0x8C0000`, PDPT `0x8C1000`, PD `0x8C2000`, 8 PTs
  `0x8C3000..0x8CB000` (11 `GUEST_PT` pages).

They identity-map `[0x100000, 0x1000000)` with 4 KiB leaves; the low 1 MiB is
non-present. Leaves are `P|RW|A|D` (`0x63`), `NX=0` only for code
(`0x800000..0x810000` and `0x8B0000..0x8C0000` in Dom0, `0x880000..0x890000` in
Dom1), `NX=1` for data and PT pages. A/D are pre-set and non-leaf entries are
`P|RW|A|D` with `PS=0` (QEMU TCG's walker writes the D bit on every level for a
store; real hardware ignores D on non-leaf entries). Guest `RW=1` is kept even on
code and PT pages so guest tamper writes reach NPT/EPT and trap instead of being
stopped by the guest's own page tables.

### Second-level permissions and validation

- NPT/EPT map guest code `R+X` (W=0), guest data `RW NX`, and every guest-PT
  page **R-only NX with A|D pre-set** (`npt_pt_ro()` / EPT `0x1|NX`), so any
  guest write to a page table traps. Dom1-private GPA ranges are unmapped in
  Dom0's NPT/EPT (`Present=0`), including the ring window at `0x870000`.
- `sptm_validate_guest_pt_ex(guest_root, l2_root, domain, is_ept, pt_win_base,
  pt_win_len, &check)` walks the guest 4-level table, requires every guest table
  page to be owned `GUEST_PT`, requires L2 (NPT/EPT) table pages and the table
  root to be `HV_PRIVATE`, rejects PS huge pages at any level, detects
  duplicate/cyclic PT pages and orphan `GUEST_PT` metadata in the ownership
  window, requires leaf `P|RW|A|D` (`0x63`) with no reserved bits, composes each
  leaf with the 4-level NPT/EPT (4 KiB leaves only; NPT needs U/S and A|D, EPT
  needs user and A|D), and enforces per-owner permissions: `GUEST_CODE` guest-X /
  l2 R+X / no write; `GUEST_DATA` and `DMA_ALLOWED` guest-NX / l2 RW NX;
  `GUEST_PT` guest-NX / l2 R-only NX; Dom1 `AI_PRIVATE` code vs data; no foreign
  owners. It reports `tables/leaves/mapped/dead/violations` and the first
  `err_gva`/`err_code`.
- Six negative self-tests run before any guest: retarget a data leaf to the
  code frame (`err_gva=0x810000 err_code=0x8`), NX-mark the code leaf
  (`err_gva=0x800000 err_code=0x8`), set PS on Dom0 PD[4] (`err_gva=0x800000
  err_code=0x3`), clear RW on the guest PT leaf (`err_gva=0x830000 err_code=0x4`),
  non-HV_PRIVATE L2 table root (`err_gva=0x0 err_code=0xa`), orphan `GUEST_PT`
  page (`err_gva=0x0 err_code=0xb`). Live tables then validate clean: Dom0
  `tables=0xb leaves=0xf00 mapped=0x7a2 dead=0x75e violations=0`; Dom1
  `tables=0xb leaves=0xf00 mapped=0x5e dead=0xea2 violations=0`.
- Host unit tests (`hypervisor/tests/test_sptm.c`, `make -C tests test`) cover the
  engine: **76 passed, 0 failed** (ownership/actor gates, generation CAS and
  exhaustion, single-device DMA ownership, atomic scrub reclamation, validator
  negatives/orphan/cycle checks).
- Trap handling (SVM and Intel VMX copies) classifies NPF/EPT violations via
  `sptm_check_access()` and prints the owner state: guest code write
  (`0x800000`, `GUEST_CODE`), synthetic guest-code `.text` write (`0x8b0000`,
  serial label "guest AV .text", `GUEST_CODE`), AI-private read (`0x870000`,
  `AI_PRIVATE`), HV-RAM read (`0x100000`, `HV_PRIVATE`), guest-PT write
  (`0x832000`, `GUEST_PT`). The PT-write path re-runs the validator after the
  trap and requires the Dom0 tables to be unchanged (`tables=0xb leaves=0xf00
  mapped=0x7a2 dead=0x75e violations=0`). An NPF trap-loop guard aborts
  (`[FAIL] NPF trap loop detected`) if the same `gpa`/`err`/`rip` repeats more
  than 8 times.

### QEMU TCG `ptw_translate` limitation (honest emulator note)

QEMU 10.2.1 TCG cannot run a paged guest with R-only NPT guest-PT pages:
`target/i386/tcg/system/excp_helper.c` `ptw_translate()` probes every guest PTE
access with `probe_access_full_mmu(..., MMU_DATA_STORE, MMU_NESTED_IDX, ...)`.
That probe is a *write* through NPT, so NPT must allow writes to the guest PT
pages or every guest page walk faults with an NPF (`ptw_setl` only writes A/D
when missing; real hardware with A/D pre-set only reads PTEs).

The fix is explicit and TCG-only:

- `qemu_tcg_detected()` checks CPUID.1:ECX[31] (hypervisor present) and leaf
  `0x40000000` signature `"TCGTCGTCGTCG"` (`EBX=0x54474354`,
  `ECX=0x43544743`, `EDX=0x47435447`).
- Only when TCG is detected, `npt_set_pt_pages(..., rw=1)` flips the 11 Dom0 and
  11 Dom1 guest-PT leaf entries in block 4's NPT PT from R-only NX to RW NX
  (NX stays enforced) before Dom0/Dom1 launch, with loud `[INFO]` serial lines.
  Real silicon keeps the strict R-only mapping; nothing is relaxed there.
- Dom0's own `movb $0x63,(0x832000)` store therefore does **not** trap under
  TCG (the page is NPT-RW for TCG's walker; the value `0x63` is already the
  low byte of Dom0 PD[0], so the write is harmless). The live R-only PT-write
  trap is instead verified by a dedicated 32-bit protected-mode **paging-off**
  probe guest (`guest_ptprobe_entry`, CS selector `0x18` code32 descriptor in
  the Dom0 GDT, `CR0=0x00010023` with `PG=0`, `CR4=0`, `EFER.SVME` only,
  VMCB `vmcb_ptprobe` ASID 2 `tlb_ctl=1`): with paging off no TCG guest walk
  occurs, so writing `0x63` to `0x832000` must NPF-write on the strict R-only
  NPT mapping. On TCG, Dom0's 11 PT leaves are re-tightened to R-only NX after
  Dom0 finishes and before the probe VMRUN; Dom1's NPT stays relaxed for TCG.
  The probe's real NPF write trap runs the post-trap validator and is pushed
  to the ring as record seq `0x24` (USB, 36 records) / `0x1e` (PVH, 30 records)
  via `hv_ring_push_untimed()` (it is a hypervisor self-test, so it counts in
  the ring/Dom1 features but not in the Dom0 burst-timing window; its VMMCALL
  `RAX=0x51A7` test exit is not pushed).
- On real hardware (or KVM) the probe guest still runs on the strict R-only
  mapping and Dom0's own store also traps; none of the TCG relaxation applies.

### Ring record breakdown (current verified runs)

| Run | Records | Breakdown |
|---|---|---|
| USB image (OVMF + AMD-Vi + `edu`) | **36** (`TRACE_END count=0x24`) | 14 CTRR audit (type 8, untimed), 8 device probes (type 4), 4 AMD-Vi DMA faults (type 5: seq `0x17` untimed + 3 timed), 1 VMMCALL (type 3), 2 MSR traps (type 2: LSTAR, EFER), 2 CR traps (type 7: CR0, CR4), 5 NPF (type 1: `0x800000`, `0x8b0000`, `0x870000`, `0x100000`, `0x832000`) |
| VT-d EFI ISO (`run-svm-efi`) | **32** (`TRACE_END count=0x20`) | 14 CTRR audit (type 8, untimed), 7 device probes (type 4), 1 VT-d DMA fault (type 5: seq `0x16` untimed, `gpa=0xdead000`), 1 VMMCALL, 2 MSR traps, 2 CR traps, 5 NPF (same GPAs; probe `0x832000` untimed) |
| AMD-Vi EFI ISO (`run-svm-amdvi`) | **35** (`TRACE_END count=0x23`) | 14 CTRR audit (type 8, untimed), 7 device probes (type 4), 4 AMD-Vi DMA faults (type 5: seq `0x16` untimed + 3 timed), 1 VMMCALL, 2 MSR traps, 2 CR traps, 5 NPF (same GPAs; probe `0x832000` untimed) |
| Adversarial EFI ISO (`run-svm-adversary`) | **40** (`TRACE_END count=0x28`) | 14 CTRR audit (type 8, untimed), 7 device probes (type 4), 8 AMD-Vi DMA faults (type 5: 4 boot selftest seq `0x16..0x19` + 4 Dom0-driven seq `0x22..0x25`), 2 VMMCALL (aux=1, aux=2), 2 MSR traps, 2 CR traps, 5 NPF (`0x800000`, `0x8b0000`, `0x870000`, `0x100000`, probe `0x832000` untimed) |
| Benign contrast EFI ISO (`run-svm-benign`) | **27** (`TRACE_END count=0x1b`) | 14 CTRR audit (type 8, untimed), 7 device probes (type 4), 4 boot-selftest AMD-Vi DMA faults (type 5: seq `0x16` untimed + 3 timed), 1 VMMCALL (`aux=0xdead`), 0 MSR, 0 CR, 1 NPF (probe `0x832000` untimed) |
| PVH `-kernel` (no firmware, no IOMMU) | **30** (`TRACE_END count=0x1e`) | 14 CTRR audit, 6 device probes, 1 VMMCALL, 2 MSR traps, 2 CR traps, 5 NPF; all timestamps 0 (`pm_port=0`) |

Live SPTM v3 / Dom1 excerpt from the verified USB run:

```
[PASS] NPT built (HV RAM unmapped, payload R+X, PT pages R-only NX)
[PASS] SPTM validator rejects retargeted data->code leaf (0x810000->0x800000) err_gva=0x810000 err_code=0x8
[PASS] SPTM validator rejects NX-marked code leaf (0x800000) err_gva=0x800000 err_code=0x8
[PASS] SPTM validator rejects PS huge page in guest PD[4] err_gva=0x800000 err_code=0x3
[PASS] SPTM validator rejects non-writable guest PT leaf (0x830000) err_gva=0x830000 err_code=0x4
[PASS] SPTM validator rejects non-HV_PRIVATE NPT/EPT table root (0x8e0000) err_gva=0x0 err_code=0xa
[PASS] SPTM validator rejects orphan GUEST_PT page (0x83a000) err_gva=0x0 err_code=0xb
[PASS] SPTM validator Dom0 tables tables=0xb leaves=0xf00 mapped=0x7a2 dead=0x75e violations=0
[PASS] SPTM validator Dom1 tables tables=0xb leaves=0xf00 mapped=0x5e dead=0xea2 violations=0
[INFO] QEMU TCG detected: Dom0/Dom1 PT pages mapped RW NX in NPT for paged guests
       (TCG page walker probes PTEs with write access; R-only NPT PT trap
        is verified live by the paging-off probe guest after Dom0)
...
  sptm_state=0x2 (GUEST_CODE)
[PASS] NPF write violation trapped (R+X code locked)
  gpa=0x800000
  sptm_state=0x2 (GUEST_CODE)
[PASS] NPF write violation trapped (guest AV .text DOM0_KERNEL_RX R+X locked)
  gpa=0x8b0000
  sptm_state=0x4 (AI_PRIVATE)
[PASS] NPF read violation trapped (Dom1 AI-private page hidden)
  gpa=0x870000
  sptm_state=0x6 (HV_PRIVATE)
[PASS] NPF read violation trapped (hypervisor RAM hidden)
  gpa=0x100000
[PASS] MILESTONE1 COMPLETE (SVM)
[PASS] MILESTONE2 COMPLETE (SVM)
[INFO] QEMU TCG: Dom0 PT pages re-tightened to R-only NX in NPT before probe guest
[PASS] VMRUN launching 32-bit paging-off PT-write probe guest (strict R-only NPT PT)
  sptm_state=0x3 (GUEST_PT)
[PASS] NPF write violation trapped (guest page table R-only in NPT)
  gpa=0x832000
[PASS] SPTM v3 post-trap validator: Dom0 tables unchanged (tables=0xb leaves=0xf00 mapped=0x7a2 dead=0x75e violations=0)
[PASS] PT-probe guest VMMCALL exit
[PASS] SPTM v3 live PT-write trap verified (GUEST_PT page R-only in NPT, tables unchanged)
```

### Honest limits (SPTM v3)

- Verified in **QEMU TCG only** (`-cpu EPYC,+svm`, OVMF + AMD-Vi/VT-d or PVH,
  `-device edu`; host tests compiled with gcc). Real-silicon AMD-V/AMD-Vi and
  Intel VMX/VT-d validation is still outstanding; the Intel VMX copy of SPTM v3
  compiles the same engine/validator but cannot execute VMXON on the dev PC
  (Hyper-V nested `IA32_FEATURE_CONTROL` lock, above), so no Intel SPTM v3
  execution claim is made.
- The R-only NPT guest-PT enforcement cannot be exercised on a *paged* guest
  under QEMU TCG by construction (`ptw_translate` above). It is verified live
  by the paging-off probe guest on the strict NPT mapping, and the same
  builders program EPT R-only NX on the Intel path (compiled, not executed).
- ARM64 uses SPTM v3 for independent Stage-2 guard domains, a validator and an
  HVC #1 request monitor (QEMU TCG, 51 PASS / 0 FAIL; see ARM64 notes below and
  `README.md`), but has **no 4K guest-PT validator**, no SMMUv3/IOMMU driver and
  no x86_64 synthetic guest-code `.text` tamper counter.
- No ARM SMMUv3, Apple DART or Apple SPTM hardware claim; this is an
  SPTM-inspired ownership model, not Apple's SPTM. No VBS/HVCI-protected
  Windows guest compatibility claim (Hyper-V owns Ring -1 there; a third-party
  L0 cannot simply coexist with VBS/HVCI), and no antivirus/EDR drop-in claim.

## USB UEFI image — `dist/sentinel-amd-usb.img`

`make -C x86_64 usb-image` produces a bootable **GPT/FAT32 UEFI USB image** (35 MiB,
36,700,160 B) containing a standalone GRUB2 `BOOTX64.EFI` (embedded
`grub-usb.cfg`), `kernel_svm.elf` (CTRR-policy-linked) and a fallback
`/boot/grub/grub.cfg`. The hypervisor mirrors all console output to the
Multiboot2 GOP/VGA framebuffer **and** COM1 (`[FB] GOP framebuffer addr=0x80000000
w=0x400 h=0x300 bpp=0x20 pitch=0x1000 cols=0x80 rows=0x30 (mirrored with COM1)`).

- **Verified QEMU run** (re-verified 2026-12-25): OVMF 4M pflash + USB storage
  (`usb-storage` on `qemu-xhci`) + `-device amd-iommu,dma-remap=on -device edu`,
  `-accel tcg -cpu EPYC,+svm`: **64 PASS / 0 FAIL**, 36 ring records
  (`TRACE_END count=0x24`), AMD-Vi 8 endpoints (4 allow / 4 quarantine) with 4/4
  grant expiry, `[PASS] MILESTONE3 COMPLETE (SVM Dom1)`.
- **QEMU command** (full version in `README-HARDWARE.md` §6):

  ```sh
  qemu-system-x86_64 -L "$HOME/qemu-root/usr/share/qemu" \
    -machine q35,kernel-irqchip=split -m 512 -accel tcg -cpu EPYC,+svm \
    -drive if=pflash,format=raw,unit=0,file="$HOME/qemu-root/usr/share/OVMF/OVMF_CODE_4M.fd",readonly=on \
    -drive if=pflash,format=raw,unit=1,file=/tmp/sentinel-ovmf-vars-usb.fd \
    -device qemu-xhci \
    -drive if=none,id=usbstick,format=raw,file=../../dist/sentinel-amd-usb.img \
    -device usb-storage,drive=usbstick \
    -device amd-iommu,dma-remap=on -device edu \
    -display none -vga std -serial file:/tmp/serial-usb.log \
    -monitor unix:/tmp/usb-mon.sock,server,nowait -no-reboot
  ```

- Flashing (DD/Etcher/Rufus DD/Win32DiskImager), BIOS/UEFI settings (UEFI only,
  SVM enabled, AMD-Vi/IOMMU enabled, Secure Boot off, Hyper-V/VBS/HVCI off),
  serial/framebuffer capture, expected 64-PASS output, real-hardware checklist and
  honest limits are in **`README-HARDWARE.md`**. The image is unsigned (Secure Boot
  must be off) and QEMU-only verified; no real-silicon AMD-V/AMD-Vi run exists yet.
  On real hardware without QEMU's `edu` device the DMA fault-injection lines are
  skipped and the probed BDF/verdict counts depend on the board's bus-0 topology.

## TCB LoC framing (measured with `wc -l`, 2026-12-25)

The "<5,000 LoC TCB" claim applies to the **base core**, not to the tree with the
CTRR engine included. Measured over the freestanding C/asm sources:

| Scope | Lines |
|---|---|
| Base x86_64 + common core (`common/ringbuf.h`, `common/sptm.{c,h}`, `x86_64/*.{c,h,S}` excluding guest payloads `guest*.S`/`guest2*.S`, framebuffer console `fb.c/fb.h/font8x16.h`, and the CTRR engine/crypto/fixtures) | **5,317** |
| Base + CTRR engine (`common/ctrr.c` 465 + `common/ctrr.h` 74 = 539) | **5,856** |
| Base + CTRR engine + freestanding crypto (`common/ctrr_crypto.c` 460 + `.h` 36 = 496) | **6,352** |
| Raw `common/` + `x86_64/` including guest payloads, framebuffer/font console, fixtures and generated policy headers | **7,834** |
| ARM64 sources (`arm64/*.{c,h,S}` incl. generated policy header) | **2,060** |
| Host SPTM tests (`tests/test_sptm.c`) | **550** |
| All `common/` + `x86_64/` + `arm64/` + `tests/test_sptm.c` | **10,444** |

Also not counted in the base: `common/ctrr_fixtures.h` (70 lines, test fixtures),
the generated policy headers (`x86_64/ctrr_policy_gen.h` 10 lines, inside the raw
count; `arm64/ctrr_policy_gen.h` 10 lines, inside the ARM64 count), the Dom1 AI
weights (`watchdog_weights.h`), and host tooling. State the number you mean: base
core 5,317; with CTRR 5,856; with CTRR crypto 6,352; raw common+x86_64 7,834;
authoritative C/asm sources incl. ARM64 + host tests 10,444.

## TCG check (measured 2026-12-21, for the record)

`qemu-system-x86_64 -accel tcg -cpu Skylake-Server,+vmx` (QEMU 10.2 WSL and 11.2
Windows builds) both warn `TCG doesn't support requested feature: CPUID.ECX.vmx`
and clear the bit — TCG has no VT-x implementation in these builds, so TCG cannot
be used to verify Intel VMX M1–M3 here. `-cpu max,+vmx` behaves identically.

## VT-d (re-verified 2026-12-25 in QEMU TCG on q35 with OVMF; runs pre-VMXON)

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

TCG + SVM run (`run-svm-efi`, re-verified 2026-12-25): `vtd_cap=0x80d2008c222f0606`,
`vtd_ecap=0xf00f4a` (TCG exposes no interrupt-remapping bit here),
`vtd_base=0xfed90000`, same two PASS lines; the run totals **60 PASS / 0 FAIL**
and 32 ring records (7 endpoints: 4 allow / 3 quarantine, `edu` DMA fault caught,
4/4 grant expiry). The 64-PASS USB image has no DMAR table (`[VTD] no DMAR table
(add -device intel-iommu to QEMU)`) and uses AMD-Vi instead; the `run-svm-amdvi`
EFI ISO run (63 PASS / 0 FAIL) also has no DMAR and uses AMD-Vi.

ACPI discovery details (measured):

- QEMU's fw_cfg `etc/acpi/rsdp` blob is **unpatched** (checksum 0, RSDT address
  0); the firmware's ACPI linker-loader fills those fields at boot. With PVH
  `-kernel` boot no firmware runs, so neither fw_cfg nor RAM contains a valid
  RSDP and VT-d/AMD-Vi stay disabled (`[VTD] no RSDP found (ACPI scan)` /
  `[AMDVI] no RSDP found (ACPI scan)`).
- With OVMF the patched RSDP sits in RAM near the top of low RAM; `find_rsdp()`
  scans the EBDA / 0xE0000 region, then top-down from the fw_cfg RAM size
  (`FW_CFG_RAM_SIZE`, selector 0x0003).

Legacy root/context tables and each device's second-level tables live in
HV_PRIVATE frames (SPTM-marked; the per-device S2 pool is 32 × 4 pages = 512
KiB BSS). Layouts were cross-checked against QEMU 10.2
`intel_iommu_internal.h`/`intel_iommu.c` and Linux
`drivers/iommu/intel/iommu.h`: root lo = context-table | P (hi = 0); context lo
= P | TT(0 = multi-level) | SLPTPTR, hi = AW (2 = 48-bit AGAW, 4-level) |
DID<<8; S2 entries need only R(1) | W(2) | address (bit 7 large-page is
reserved in PML4 entries). CCMD device-selective invalidation: 64-bit write
`ICC(1<<63) | CIRG(3<<61) | DID | SID<<16` at 0x28, poll ICC clear; global
IOTLB flush: `IVT(1<<63) | IIRG(1<<60)` at 0xF8, poll IVT clear. Fault
recording register 0 is at 0x220 (low: faulting IOVA, bits 12+) / 0x228
(high: F bit 63 W1C, T bit 62 = read fault, reason bits 39:32, SID bits
15:0); FSTS.PPF is bit 1, FECTL.IM is bit 31. The host page tables identity-map
1..4 GiB with 2 MiB NX large pages so the driver can reach the VT-d unit
(0xFED90000) and QEMU `edu`'s BAR0 (OVMF places it at 0x81000000).

Boot path note: q35 CD boot doesn't reach GRUB in these QEMU builds; the working
q35 paths are PVH `-kernel` (ELF note type 18, desc[0]=entry32 — see `pvh.S`;
`run-svm-tcg`), OVMF+GRUB-EFI ISO (`run-svm-efi`, `run-svm-amdvi`) or the OVMF +
GRUB2 standalone USB image (`usb-image` / `dist/sentinel-amd-usb.img`).

## ARM64 notes — 51 PASS / 0 FAIL (CTRR + SPTM v3 Stage-2 guard + HVC #1 monitor + Dom1)

The ARM64 port (`hypervisor/arm64/`) shares `common/ctrr.c`, `common/ctrr_crypto.c`
and `common/sptm.c`, has its own generated policy header (`arm64/ctrr_policy_gen.h`:
Core `0x40000000` size `0x57bc`, Dom1 `0x44000000` size `0x1df`), and was
re-verified 2026-12-25 from a clean rebuild (`make -C arm64 run`, QEMU TCG
`-machine virt,virtualization=on -cpu cortex-a76 -m 256`): **51 PASS / 0 FAIL**,
31 Dom1 ring records (`seq 1..1f`: 14 CTRR audit type 8, 1 HVC type 3, 4 stage-2
faults type 1, 4 accepted HVC #1 requests type 9, 8 denied requests type 10).
See `README.md` for the serial excerpt.

- **CTRR**: same engine and architecture hooks in `arm64/main.c`:
  `ctrr_arch_set_perm` toggles AP[2]/PXN|UXN on 4 KiB EL2 stage-1 descriptors,
  `ctrr_arch_tlb_flush` uses `tlbi vae2is` + `TTBR0_EL2` reload, `ctrr_arch_ticks`
  reads `CNTPCT_EL0`, and `el2_sync_current` recovers the armed active-`.text`
  store permission fault. All 11 CTRR PASS lines run (14 audit records:
  ops 1,2,5,3,5,1,3,5,1,3,5,1,4,5).
- **Stage-2 guard domains** (`arm64/s2_guard.{c,h}`): two independent 8K-aligned
  L1 Stage-2 domains with distinct VMIDs (1 = Dom0 guest, 2 = Dom1 AI); all table
  pages live in SPTM `HV_PRIVATE` memory. Only minimal windows are mapped:
  Dom0 guest RX code `0x42000000..`, RW stack + test page
  `0x43000000..0x43002000`, PL011 UART; Dom1 AI RX code `0x44000000..`, RW stack
  `0x45000000`, trap-ring alias at IPA `0x43000000`, UART. Hypervisor RAM
  `[0x40000000, 0x42000000)` and everything else are absent/default-deny; only
  4 KiB pages are allowed. Live validator results: Dom0 `tables=0x7 mapped=0x3
  device=0x1 owned=0x3 violations=0`, Dom1 `tables=0x8 mapped=0x3 device=0x1
  owned=0x3 violations=0`. Seven negative validator self-tests (writable code
  leaf, executable data leaf, HV block mapping, AI-private page in Dom0,
  guest-owned table pointer, guest page in Dom1, orphan `GUEST_DATA` ownership)
  are rejected, then safe `HV_RECLAIM` scrub reclamation and Stage-2 guard restore
  pass.
- **EL2 HVC #1 request monitor**: Dom0 requests `(op, ipa, expected_gen)` for
  `query` (0) / `seal_rx` (1, `GUEST_DATA→GUEST_CODE`) / `unseal_rw` (2,
  `GUEST_CODE→GUEST_DATA`) on the two-page MPU window `0x43000000..0x43002000`
  only. SPTM transition and Stage-2 leaf update happen together with TLB
  invalidation and readback, rolling back on failure. Stale generation,
  unaligned/out-of-window IPA, bad op, HV/AI/UART addresses and any Dom1 request
  are denied with state/generation unchanged. Accepted requests push type 9 ring
  records; denials push type 10 (`reason=status`). Dom1's HVC #1 is denied
  (`status=-1`, no ownership authority). Live guest flow: query gen `0x3`,
  `seal_rx` gen `0x4` (sealed page executes RX, store faults), fresh-gen
  `unseal_rw` recovers RW, denied-request matrix, terminal HV-RAM read Stage-2
  fault (`0x40000000`), then `MILESTONE4 COMPLETE` and `MILESTONE3 (ARM Dom1
  watchdog) COMPLETE` pass. Stage-2 fault records in this run carry the actual
  guest IPA/FAR values (`0x42000000`, `0x44000000`, `0x43001000`, `0x40000000`);
  the HVC record (type 3) logs `gpa=0x44000010` as before.
- **Limits**: QEMU TCG only (no ARM64 hardware run); no 4K guest-PT validator,
  no SMMUv3/IOMMU driver, no x86_64 synthetic guest-code `.text` tamper counter;
  the Stage-2 domains cover only the small fixed test windows above; Dom1 has no
  ownership authority.
