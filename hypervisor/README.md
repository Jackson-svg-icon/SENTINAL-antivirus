# SENTINEL Core — bare-metal hypervisor

Freestanding C + assembly (`-ffreestanding -nostdlib`), no OS, no libc, no .NET,
no JSON IPC. Type-1 design: the hypervisor owns CPU virtualization (VMX/EPT on
x86_64, EL2/stage-2 on ARM64), second-level page tables hiding its own RAM,
MSR-trap policy, and a second watchdog domain (Dom1) fed by a raw shared-memory
trap ring (`common/ringbuf.h`). <5 kLoC of hypervisor code; no USB/NIC/FS stacks.

## Status (verified, not aspirational)

| Milestone | Target | Status |
|---|---|---|
| M1: VMXON/EPT hides HV RAM/guest VMCALL + EPT-violation trap (Intel VMX) | x86_64 | **Code complete; Intel VMX blocked on dev PC** — Hyper-V (L0) presents `IA32_FEATURE_CONTROL` locked with VMX-outside-SMX=0 (`0x100005`), so VMXON is denied below our code; real-silicon WSL2-KVM and WHPX runs on the available Intel i5-7500T reach `[CHK] issuing VMXON` → `[FAIL] VMXON failed (CF)` for the same reason (`README-x86.md` "Real-hardware attempt"); QEMU TCG masks the VMX CPUID bit. **AMD SVM path verified in QEMU TCG** (`-cpu EPYC,+svm`): VMRUN, VMMCALL trap, NPT read/write violations (transcript in `README-x86.md`) |
| M2b: VT-d driver (DMAR discovery, root table, GCMD.TE enable, default-deny) | x86_64 | **Verified init on q35** (`-device intel-iommu`): `[PASS] VT-d enabled (GCMD.TE=1, root table programmed, default-deny)` — runs pre-VMXON in the hypervisor itself |
| SPTM ownership engine (`common/sptm.c`) | both | **SPTM v2 built + verified on x86 SVM (QEMU TCG)**: seven states (`FREE=0, GUEST_DATA=1, GUEST_CODE=2, GUEST_PT=3, AI_PRIVATE=4, DMA_ALLOWED=5, HV_PRIVATE=6`), 4 KiB guest page tables for Dom0/Dom1, R-only NX NPT/EPT guest-PT pages with A/D pre-set, composed guest-PT + NPT/EPT validator (`sptm_validate_guest_pt`), 4 negative self-tests + live Dom0/Dom1 table checks, live GUEST_PT write trap via paging-off probe guest (`gpa=0x832000`), AI-private read trap (`gpa=0x870000`), and NPF trap-loop guard. QEMU TCG's `ptw_translate` write-probes PTEs, so TCG-only detection relaxes paged guests' PT leaves to NPT-RW NX with loud `[INFO]` lines; ARM64 marks use the same states but the 4K guest-PT validator is x86-only (`README-x86.md` SPTM v2 section) |
| M2: 4K EPT/NPT locked RX code pages + MSR-bitmap trap on WRMSR IA32_LSTAR/EFER + CR0/CR4 write traps + write-violation | x86_64 | **SVM verified in QEMU TCG**: `[PASS] WRMSR to IA32_LSTAR trapped via MSR bitmap (suppressed)`, `[PASS] WRMSR to IA32_EFER tamper trapped via MSR bitmap (suppressed)`, `[PASS] CR0/CR4 write tamper trapped (suppressed)`, `[PASS] NPF write violation trapped (R+X code locked)`, `[PASS] NPF read violation trapped (Dom1 AI-private page hidden)`, `[PASS] SPTM v2 live PT-write trap verified`; Intel VMX code complete (same caveat as M1) |
| M3: Dom1 watchdog domain, separate EPTP/NPT, raw ring buffer | x86_64 + ARM64 | **ARM64 verified in QEMU TCG** (below). **x86 SVM verified in QEMU TCG**: Dom1 consumes all 17 ring records (7 probes, edu DMA fault, VMMCALL, LSTAR/EFER writes, CR0/CR4 traps, 4 NPF: code write, AI-private read, HV read, and the paging-off GUEST_PT write probe) and signals via VMMCALL, `[PASS] MILESTONE3 COMPLETE (SVM Dom1)`. Intel VMX code complete, same caveat |
| Part 2: strict per-device IOMMU gatekeeper (PCI bus-0 probe → own empty staging domain per device → Dom1 device-class policy → explicit per-device page grants, FRCD fault decode + revoke/block, grant TTL expiry, SPTM DMA_ALLOWED) | x86_64 | **SVM + OVMF verified in QEMU TCG** (transcript in `README-x86.md`): 7 bus-0 devices (incl. QEMU `edu`), each with its own empty 4-level S2 table and DID `0x100+slot`; real `edu` DMA fault caught (`sid=0x18 reason=0x6 iova=0xdead000 read`) → grants revoked + PCI-blocked + ring → Dom1 consumes it (`dma_f=1`); `[PASS] IOMMU GATEKEEPER COMPLETE (strict): allowed=0x4 quarantined=0x3 distinct_s2=0x7 shared_s2=0x0`; grant expiry verified (`allowed=0x4 expired=0x4 revoked=0x4 blocked=0x4 sptm_restored=0x4`). AMD-Vi and ARM SMMUv3 not implemented yet. Intel VMX copy compiled, unverified |
| Part 3: Dom1 spliced two-branch integer watchdog AI (1,465 params: Branch A 4→20→14, Branch B 4→24→14, Fusion 28→20→1) | x86_64 | **Verified in QEMU TCG (OVMF + AMD SVM + strict VT-d + SPTM v2 + Dom1 AI)** — freestanding `-mno-sse` C, Q20/Q12, 257-entry sigmoid LUT, int64 accumulators, zero libc; trained 13.895 s on Quadro P600 on 75,000 rows (50,000 real Microsoft GUIDE shard via pinned adapter + 25,000 trap windows bootstrapped from one **pre-SPTM-v2** 15-record QEMU capture); **228/228 bit-exact C/Python parity, ~0.97–1.1 µs/call**; live SPTM v2 Dom1 scores 17 records as `[2,2,1,1,3,256,4,1000]` → `score=1000/1000 logit_q12=0x2ed84 threshold_q12=0x2e8f anomalous=1` (matches Python; saved 15-record dataset/training report were not retrained and are reported separately). Real GUIDE held-out test: **79.27% acc @ 0.278% FPR** — the ≥98.5% accuracy target is **UNMET** and the model is advisory-only / `promoted: false` (see `README-x86.md` Part 3 and SPTM v2 section) |
| M4: ARM64 EL2 port (VTTBR stage-2, SCTLR_EL2.WXN, HVC + stage-2 fault traps) | ARM64 | **Verified in QEMU TCG** (`qemu-system-aarch64 -machine virt,virtualization=on -cpu cortex-a76`) |

### SPTM v2 + QEMU TCG `ptw_translate` note

SPTM v2 builds 4 KiB guest page tables for Dom0/Dom1 (11 `GUEST_PT` pages each)
with NPT/EPT mapping those PT pages **R-only NX** (A/D pre-set) so guest page-table
writes trap, and validates the composed guest-PT + second-level tables with
`sptm_validate_guest_pt()` (4 negative self-tests + live Dom0/Dom1 checks).
QEMU 10.2.1 TCG's paged guest walker (`target/i386/tcg/system/excp_helper.c`
`ptw_translate()`) probes every guest PTE with **write** access through NPT, so
a paged guest cannot run with R-only NPT PT pages under TCG. The hypervisor
therefore detects TCG (CPUID.1:ECX[31] + leaf 0x40000000 `"TCGTCGTCGTCG"`),
temporarily relaxes only the paged Dom0/Dom1 PT leaves to RW NX with loud
`[INFO]` lines, re-tightens Dom0's PT leaves to R-only after Dom0, and verifies
the strict R-only trap live with a 32-bit **paging-off** probe guest writing
`0x832000` (NPF write, post-trap validator, VMMCALL exit). Real hardware/KVM
keeps the strict R-only mapping throughout; the probe's NPF trap is pushed to
the ring untimed as record 17 so Dom1 still sees all 17 records while the Dom0
burst-timing window stays intact. The Intel VMX copy is compiled but not
executed here; verified in **QEMU TCG only** (no real-silicon SVM/VT-d claim,
no AMD-Vi/SMMUv3/DART/SPTM hardware claim, no VBS/HVCI-protected Windows guest
or EDR drop-in claim). Full transcript and limits: `README-x86.md`.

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
# AMD SVM variant, verified under QEMU TCG (no KVM / no AMD hardware needed):
make -C x86_64 kernel_svm.elf
make -C x86_64 run-svm-tcg   # q35 + intel-iommu, -accel tcg -cpu EPYC,+svm (PVH: no firmware → VT-d off)
make -C x86_64 run-svm-efi   # OVMF + GRUB-EFI ISO, TCG: VT-d enabled + IOMMU gatekeeper verified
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
  common/ringbuf.h     raw trap ring + Dom1 verdict area (VMX-root/EL2 -> Dom1), zero JSON/FS
  common/sptm.c/.h     SPTM v2 page-ownership states + composed guest-PT/NPT/EPT validator
  x86_64/              boot.S (Multiboot2+Long Mode), main.c (EPT/VMCS/Dom1/SPTM v2),
                       svm.c/svm_launch.S (AMD SVM path + paging-off PT-write probe),
                       vtd.c (strict per-device VT-d: staging, S2, grants, FRCD faults, expiry),
                       pci.c (bus-0 probe + PCI config write/block),
                       vmx.S (VMX wrappers + exit stub), guest.S/guest_svm.S, guest2.S/guest2_svm.S
                       (Dom1 watchdog + device verdicts), serial.c
  arm64/               boot.S (EL2 entry + vectors), main.c (EL2/stage-1/stage-2/Dom1),
                       guest.S (EL1 payload), dom1.S (watchdog), uart.c (PL011)
  watchdog/ai/         freestanding integer Dom1 model (watchdog_ai.c/.h, watchdog_weights.h),
                       build_dataset.py (pinned GUIDE shard + QEMU trap bootstrap),
                       train_fast.py (P600 trainer/quantizer/exporter), training-report.json,
                       test_watchdog_ai.c (host parity + latency), data/ (npz, meta, trace)
  tools/               dev harness/shim (not shipped in images)
```
The previous user-mode .NET prototype lives in `../archive/host-sim/` and is not built
by this tree.
