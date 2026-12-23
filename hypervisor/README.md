# SENTINEL Core — bare-metal hypervisor

Freestanding C + assembly (`-ffreestanding -nostdlib`), no OS, no libc, no .NET,
no JSON IPC. Type-1 design: the hypervisor owns CPU virtualization (VMX/EPT on
x86_64, EL2/stage-2 on ARM64), second-level page tables hiding its own RAM,
MSR-trap policy, and a second watchdog domain (Dom1) fed by a raw shared-memory
trap ring (`common/ringbuf.h`). No USB/NIC/FS stacks.

**TCB LoC (measured, honest framing):** the `<5,000 LoC` figure is the **base
core** — 4,668 lines of common + x86_64 freestanding C/asm excluding the guest test
payloads, framebuffer/font console, and the CTRR engine/crypto. With the CTRR
update engine (`common/ctrr.c` 465 + `ctrr.h` 74) it is **5,207**; with the
freestanding SHA-256/Ed25519 crypto (`ctrr_crypto.c` 460 + `.h` 36) it is **5,703**;
raw `common/` + `x86_64/` including guest payloads, framebuffer/font console and
generated policy headers is **7,185** (see `README-x86.md` "TCB LoC framing").

## Status (verified, not aspirational)

| Milestone | Target | Status |
|---|---|---|
| M1: VMXON/EPT hides HV RAM/guest VMCALL + EPT-violation trap (Intel VMX) | x86_64 | **Code complete; Intel VMX blocked on dev PC** — Hyper-V (L0) presents `IA32_FEATURE_CONTROL` locked with VMX-outside-SMX=0 (`0x100005`), so VMXON is denied below our code; real-silicon WSL2-KVM and WHPX runs on the available Intel i5-7500T reach `[CHK] issuing VMXON` → `[FAIL] VMXON failed (CF)` for the same reason (`README-x86.md` "Real-hardware attempt"); QEMU TCG masks the VMX CPUID bit. **AMD SVM path verified in QEMU TCG** (`-cpu EPYC,+svm`): VMRUN, VMMCALL trap, NPT read/write violations, 41 PASS PVH / 62 PASS USB |
| M2b: VT-d driver (DMAR discovery, root table, GCMD.TE enable, default-deny) | x86_64 | **Verified earlier in QEMU TCG on q35** (`-device intel-iommu,intremap=on`): `[PASS] VT-d enabled (GCMD.TE=1, root table programmed, default-deny)`, 7-device gatekeeper, `edu` fault, grant expiry. Still compiled and selected when ACPI DMAR is present (`run-svm-efi`); the final 62-PASS USB image uses AMD-Vi |
| AMD-Vi gatekeeper (ACPI IVRS, 65,536-DTE default-deny, per-device domains, Event Log faults, grant TTL) | x86_64 | **Verified in QEMU TCG + OVMF + USB image** (`-device amd-iommu,dma-remap=on -device edu`): IVHD types 0x10/0x11 parsed, self BDF `0x20` excluded, 8 endpoints staged (4 allow / 4 quarantine, `distinct_pt=8 shared_pt=0`), 4 real `edu` IOPF events caught (`devid=0x28 code=0x2 info=0x2009 iova=0x0 read`), 4/4 grant expiry (`allowed=4 expired=4 revoked=4 blocked=4 sptm_restored=4`). QEMU requires `dma-remap=on`; real silicon unverified |
| SPTM ownership engine (`common/sptm.c`) | both | **SPTM v2 built + verified on x86 SVM (QEMU TCG)**: seven states (`FREE=0, GUEST_DATA=1, GUEST_CODE=2, GUEST_PT=3, AI_PRIVATE=4, DMA_ALLOWED=5, HV_PRIVATE=6`), 4 KiB guest page tables for Dom0/Dom1, R-only NX NPT/EPT guest-PT pages with A/D pre-set, composed guest-PT + NPT/EPT validator (`sptm_validate_guest_pt`), 4 negative self-tests + live Dom0/Dom1 table checks, live GUEST_PT write trap via paging-off probe guest (`gpa=0x832000`), AI-private read trap (`gpa=0x870000`), and NPF trap-loop guard. QEMU TCG's `ptw_translate` write-probes PTEs, so TCG-only detection relaxes paged guests' PT leaves to NPT-RW NX with loud `[INFO]` lines; ARM64 marks use the same states but the 4K guest-PT validator is x86-only (`README-x86.md` SPTM v2 section) |
| M2: 4K EPT/NPT locked RX code pages + MSR-bitmap trap on WRMSR IA32_LSTAR/EFER + CR0/CR4 write traps + write-violation | x86_64 | **SVM verified in QEMU TCG**: `[PASS] WRMSR to IA32_LSTAR trapped via MSR bitmap (suppressed)`, `[PASS] WRMSR to IA32_EFER tamper trapped via MSR bitmap (suppressed)`, `[PASS] CR0/CR4 write tamper trapped (suppressed)`, `[PASS] NPF write violation trapped (R+X code locked)`, `[PASS] NPF read violation trapped (Dom1 AI-private page hidden)`, `[PASS] SPTM v2 live PT-write trap verified`; Intel VMX code complete (same caveat as M1) |
| M3: Dom1 watchdog domain, separate EPTP/NPT, raw ring buffer | x86_64 + ARM64 | **ARM64 verified in QEMU TCG** (18 PASS; 16 records: 14 CTRR audit + stale HVC + stage-2 fault). **x86 SVM verified in QEMU TCG**: Dom1 consumes all 36 ring records on USB (14 CTRR audit, 8 probes, 4 AMD-Vi DMA faults, VMMCALL, LSTAR/EFER writes, CR0/CR4 traps, 5 NPF: code write, guest AV `.text` write, AI-private read, HV read, paging-off GUEST_PT probe) / 30 records on PVH, and signals via VMMCALL, `[PASS] MILESTONE3 COMPLETE (SVM Dom1)`. Intel VMX code complete, same caveat |
| Part 1: CTRR update engine (fixed `.rodata` policy, fixed-point link, HV_PRIVATE Slot B/staging, RW+NX window with `!(W&&X)`, TLB shootdown, tick timeout, SHA-256+Ed25519+anti-rollback, cold-boot select/fallback, audit type 8) | x86_64 + ARM64 | **Verified in QEMU TCG on both**: x86_64 (PVH + USB) and ARM64 print all 11 CTRR `[PASS]` lines (policy hashes, real fault on active `.text` write, valid v2 commit to Slot B, active Slot A untouched, cold-boot select Slot B, tampered Slot B fallback, rollback v1 reject, tampered/expired payload relock+discard, audit coverage). QEMU fixtures use **`TEST_KEY_ONLY`**; boot self-test, not a persistent update service (`README-x86.md` CTRR section) |
| Part 2: guest AV `.text` tamper protection (`0x8B0000..0x8C0000`, NPT/EPT R+X, real write fault → ring → Dom1 `tamper_flag_count`) | x86_64 | **Verified in QEMU TCG** (PVH + USB): `[PASS] NPF write violation trapped (guest AV .text DOM0_KERNEL_RX R+X locked)` with `gpa=0x8b0000`, ring record type 1, Dom1 `tamper=5`. ARM64 does not implement this region/counter. Synthetic protected test region, not an EDR |
| Bootable UEFI USB image (`make usb-image` → `dist/sentinel-amd-usb.img`, GPT/FAT32, GRUB2 `BOOTX64.EFI` + `kernel_svm.elf`, GOP/VGA + COM1 mirror) | x86_64 | **Built and verified in QEMU TCG** (OVMF 4M + USB storage + AMD-Vi + `edu`): **62 PASS / 0 FAIL**, 36 ring records, 35 MiB image. Flashing, BIOS settings, capture steps and limits: `README-HARDWARE.md`. Unsigned (Secure Boot off); real silicon unverified |
| Part 3: Dom1 spliced two-branch integer watchdog AI (2,723 params: Branch A 4→28→18 = 662, Branch B 6→40→20 = 1,100, Fusion 38→24→1 = 961) | x86_64 | **Verified in QEMU TCG** — freestanding `-mno-sse` C, Q20/Q12, 257-entry sigmoid LUT, int64 accumulators, zero libc, 0 vector regs / 0 undefined symbols; trained **18.709 s** on Quadro P600 on 100,000 balanced rows (64,132 real Microsoft GUIDE shard + 10,868 pinned BIG 2015 PE shard + 25,000 trap windows bootstrapped from one 36-record QEMU capture); **343/343 bit-exact C/Python parity, 19/19 bucket cases, 1.998/1.996 µs/call**; live Dom1 USB `[2,3,1,4,4,16384,5,1000,255,840]` → `score=1000/1000 logit_q12=0x78b0a threshold_q12=0x178f`, PVH `[2,3,1,0,2,0,5,1000,0xd7,480]` → `0x52f2a` (both match Python). Real GUIDE held-out test: **83.78% acc @ 0.265% FPR** — the ≥95% accuracy target is **UNMET**; model is advisory-only / `promoted: false` (`README-x86.md` Part 3) |
| M4: ARM64 EL2 port (VTTBR stage-2, SCTLR_EL2.WXN, HVC + stage-2 fault traps, CTRR) | ARM64 | **Verified in QEMU TCG** (`qemu-system-aarch64 -machine virt,virtualization=on -cpu cortex-a76`): **18 PASS / 0 FAIL**, 16 Dom1 records |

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
the ring untimed as the last record so Dom1 still sees all records while the Dom0
burst-timing window stays intact — 36 records on the USB image (`TRACE_END
count=0x24`), 30 on PVH (`count=0x1e`). The Intel VMX copy is compiled but not
executed here; verified in **QEMU TCG only** (no real-silicon SVM/VT-d/AMD-Vi
claim, no SMMUv3/DART/SPTM hardware claim, no VBS/HVCI-protected Windows guest
or EDR drop-in claim). Full transcripts and limits: `README-x86.md` and
`README-HARDWARE.md`.

### ARM64 verified serial output (QEMU TCG, this repo's dev run)

```
[SENTINEL] ARM64 EL2 hypervisor starting (QEMU virt)
[PASS] running at EL2
hv=0x40000000
guest=0x42000000
[PASS] EL2 stage-1 + stage-2 tables built (HV RAM hidden from guest)
[PASS] self-protection: SCTLR_EL2.WXN=1, EL2 MMU on (kernel pages RO+X)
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
[SENTINEL] launching EL1 guest via ERET...
[GUEST] EL1 payload executing (stage-2 guest)
[PASS] HVC trap from EL1 guest
  sptm_state=HV_PRIVATE
[PASS] Stage-2 fault trapped (guest access outside owned RAM)
  far_el2=0x400064bb
  esr_el2=0x93c18006
[PASS] MILESTONE4 COMPLETE
[DOM1] trap type=8 reason=1 gpa=0x0000000000000000 seq=1
... (14 CTRR audit type-8 records total, ops 1/2/5/3/5/1/3/5/1/3/5/1/4/5) ...
[DOM1] trap type=3 reason=16 gpa=0x0000000044000010 seq=f
[DOM1] trap type=1 reason=24 gpa=0x00000000400064bb seq=10
[DOM1] watchdog consumed all traps, signalling EL2
[PASS] MILESTONE3 (ARM Dom1 watchdog) COMPLETE
```

18 PASS / 0 FAIL. Note on the last two guest-trap records: they carry stale
`FAR_EL2`/HVC register values from the last EL2 `uart_puts` string
(`far_el2=0x400064bb`; the guest actually read `0x40000000`; HVC record carries
`0x44000010`). The stale values are reported honestly and not hidden. The ARM64
port does not implement the guest AV `.text` region/tamper counter or the 4K
guest-PT validator.

## Build + run

x86_64 (needs gcc, GRUB tools, QEMU; see `README-x86.md`):
```sh
make -C x86_64        # kernel.elf (Intel VMX) + sentinel.iso (grub-mkrescue)
make -C x86_64 run    # timeout 8 qemu-system-x86_64 -accel kvm -cpu host -cdrom sentinel.iso ...
# AMD SVM variant, verified under QEMU TCG (no KVM / no AMD hardware needed):
make -C x86_64 kernel_svm.elf
make -C x86_64 run-svm-tcg    # q35 + intel-iommu, -accel tcg -cpu EPYC,+svm (PVH: no firmware → VT-d/AMD-Vi off) → 41 PASS
make -C x86_64 run-svm-efi    # OVMF + GRUB-EFI ISO, TCG: VT-d enabled + IOMMU gatekeeper (earlier verified path)
make -C x86_64 run-svm-amdvi  # OVMF + GRUB-EFI ISO, TCG + amd-iommu,dma-remap=on + edu: AMD-Vi gatekeeper
make -C x86_64 usb-image      # → ../dist/sentinel-amd-usb.img (GPT/FAT32 UEFI USB image, 35 MiB)
```
QEMU reproduction of the verified 62-PASS USB image run, flashing, BIOS/UEFI
settings and real-hardware capture: `README-HARDWARE.md`.

ARM64 (needs aarch64-linux-gnu-gcc, QEMU TCG is enough):
```sh
make -C arm64
make -C arm64 run     # timeout 10 qemu-system-aarch64 -machine virt,virtualization=on -cpu cortex-a76 -kernel kernel.elf ...
```
Dev tools in `tools/` (not part of the hypervisor image): `kvm_harness.c` (direct-KVM
launcher used during x86 bring-up) and `kvm_featctl_shim.c` (LD_PRELOAD experiment, see
`README-x86.md`). QEMU on this Windows/WSL dev PC was run from user-space-extracted .debs
in `~/qemu-root` because the WSL user has no passwordless sudo; on a normal Linux host
just install `qemu-system-x86 qemu-system-arm grub-pc-bin grub-efi-amd64-bin mtools xorriso gcc-aarch64-linux-gnu`
and use the system binaries (`QEMU_BIN=`, `GRUB_MKRESCUE=` overrides exist).

## Layout

```
hypervisor/
  README-HARDWARE.md   bootable UEFI USB image: build, flashing, BIOS settings, capture, limits
  README-x86.md        x86_64 bring-up notes, transcripts, CTRR/guest AV/IOMMU/AI/SPTM details
  common/ringbuf.h     raw trap ring + Dom1 verdict area (VMX-root/EL2 -> Dom1), zero JSON/FS
  common/sptm.c/.h     SPTM v2 page-ownership states + composed guest-PT/NPT/EPT validator
  common/ctrr.c/.h     CTRR update engine (fixed .rodata policy, A/B slots, window, manifest, audit)
  common/ctrr_crypto.c/.h  freestanding SHA-256/SHA-512/Ed25519 (strict S < L), never-writable .text
  common/ctrr_fixtures.h   TEST_KEY_ONLY CTRR self-test fixtures (not production keys)
  x86_64/              boot.S (Multiboot2+Long Mode), pvh.S (PVH note), main.c (EPT/VMCS/Dom1/SPTM v2/CTRR hooks),
                       svm.c/svm_launch.S (AMD SVM path + paging-off PT-write probe + CTRR hooks),
                       vtd.c (strict per-device VT-d: staging, S2, grants, FRCD faults, expiry),
                       amdvi.c/.h (strict per-device AMD-Vi: IVRS, 65,536 DTEs, per-device domains, IOPF faults, expiry),
                       pci.c (bus-0 probe + PCI config write/block), fb.c/.h + font8x16.h (GOP/VGA console mirror),
                       vmx.S (VMX wrappers + exit stub + CTRR #PF probe), guest.S/guest_svm.S (Dom0 payload incl. guest AV
                       .text write), guest2.S/guest2_svm.S (Dom1 watchdog + device verdicts + 10-feature AI),
                       serial.c, grub-usb.cfg (GRUB2 standalone USB config),
                       ctrr_policy_gen.h (generated CTRR policy), tools/ (gen_ctrr_policy.py, link_with_ctrr.sh, mkusbimg.py)
  arm64/               boot.S (EL2 entry + vectors), main.c (EL2/stage-1/stage-2/Dom1/CTRR hooks),
                       guest.S (EL1 payload), dom1.S (watchdog), uart.c (PL011), ctrr_policy_gen.h
  watchdog/ai/         freestanding integer Dom1 model (watchdog_ai.c/.h, watchdog_weights.h),
                       build_dataset.py (pinned GUIDE shard + pinned BIG 2015 shard + QEMU trap bootstrap),
                       train_fast.py (P600 trainer/quantizer/exporter), training-report.json,
                       test_watchdog_ai.c (host parity + latency), data/ (npz, meta, 36-record trace)
  tools/               dev harness/shim (not shipped in images)
```
The previous user-mode .NET prototype lives in `../archive/host-sim/` and is not built
by this tree.
