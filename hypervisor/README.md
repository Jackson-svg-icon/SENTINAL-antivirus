# SENTINEL Core — bare-metal hypervisor

Freestanding C + assembly (`-ffreestanding -nostdlib`), no OS, no libc, no .NET,
no JSON IPC. Type-1 design: the hypervisor owns CPU virtualization (VMX/EPT on
x86_64, EL2/stage-2 on ARM64), second-level page tables hiding its own RAM,
MSR-trap policy, and a second watchdog domain (Dom1) fed by a raw shared-memory
trap ring (`common/ringbuf.h`). No USB/NIC/FS stacks.

**TCB LoC (measured, honest framing):** the `<5,000 LoC` figure is **no longer
met**. The **base core** is **5,317** lines of common + x86_64 freestanding C/asm
(excluding guest test payloads, framebuffer/font console, and the CTRR
engine/crypto/fixtures) — already over 5,000. With the CTRR update engine
(`common/ctrr.c` 465 + `ctrr.h` 74 = 539) it is **5,856**; with the freestanding
SHA-256/Ed25519 crypto (`ctrr_crypto.c` 460 + `.h` 36 = 496) it is **6,352**; raw
`common/` + `x86_64/` including guest payloads, framebuffer/font console and
generated policy headers is **7,834**. ARM64 sources are **2,060** lines; host
tests are **550** lines in `tests/test_sptm.c` (+17 Makefile). All
common+x86_64+arm64 plus `test_sptm.c` is **10,444** lines (see `README-x86.md`
"TCB LoC framing"). Do not describe the current hypervisor as under 5,000 LoC.

## Status (verified, not aspirational)

| Milestone | Target | Status |
|---|---|---|
| M1: VMXON/EPT hides HV RAM/guest VMCALL + EPT-violation trap (Intel VMX) | x86_64 | **Code complete; Intel VMX blocked on dev PC** — Hyper-V (L0) presents `IA32_FEATURE_CONTROL` locked with VMX-outside-SMX=0 (`0x100005`), so VMXON is denied below our code; real-silicon WSL2-KVM and WHPX runs on the available Intel i5-7500T reach `[CHK] issuing VMXON` → `[FAIL] VMXON failed (CF)` for the same reason (`README-x86.md` "Real-hardware attempt"); QEMU TCG masks the VMX CPUID bit. **AMD SVM path verified in QEMU TCG** (`-cpu EPYC,+svm`): VMRUN, VMMCALL trap, NPT read/write violations; **43 PASS / 0 FAIL PVH**, **64 PASS / 0 FAIL USB image**, OVMF EFI **60 PASS VT-d** / **63 PASS AMD-Vi** |
| M2b: VT-d driver (DMAR discovery, root table, GCMD.TE enable, default-deny) | x86_64 | **Verified in QEMU TCG + OVMF (`make run-svm-efi`)** (`-device intel-iommu,intremap=on -device edu`): 60 PASS / 0 FAIL, 32 ring records (`count=0x20`), 7 bus-0 endpoints staged (4 allow / 3 quarantine, `distinct_s2=0x7 shared_s2=0x0`), `edu` DMA fault caught, single-owner SPTM grant checks, 4/4 grant expiry verified (`sptm=0x1 sptm_owner=0x0`). The USB image selects AMD-Vi when IVRS is present; real silicon unverified |
| AMD-Vi gatekeeper (ACPI IVRS, 65,536-DTE default-deny, per-device domains, Event Log faults, grant TTL) | x86_64 | **Verified in QEMU TCG + OVMF** (`-device amd-iommu,dma-remap=on -device edu`): EFI ISO (`run-svm-amdvi`) 63 PASS / 0 FAIL, 35 ring records (`count=0x23`), 7 endpoints (4 allow / 3 quarantine, `distinct_pt=7`), 4 `edu` IOPF events, 4/4 grant expiry; USB image 64 PASS / 0 FAIL, 36 records (`count=0x24`), 8 endpoints (4 allow / 4 quarantine, `distinct_pt=8 shared_pt=0`), 4/4 expiry. Device owner IDs `0x100+slot` verified on grant/revoke/expiry. QEMU requires `dma-remap=on`; real silicon unverified |
| SPTM ownership engine (`common/sptm.c`) | both | **SPTM v3 built + verified on x86 SVM and ARM64 EL2 (QEMU TCG)**: seven states (`FREE=0, GUEST_DATA=1, GUEST_CODE=2, GUEST_PT=3, AI_PRIVATE=4, DMA_ALLOWED=5, HV_PRIVATE=6`); compact per-frame metadata (`frame_state[512K]` + `frame_gen[1M]` + `frame_dma_owner[1M]` = 2.5 MiB BSS); actor-gated transitions (`HV_CORE`, `HV_IOMMU`, `HV_RECLAIM`, `GUEST_REQUEST`, `AI`), 16-bit per-frame generations with fail-closed `0xFFFF` exhaustion, single-device DMA ownership (`DMA_ALLOWED` only from `GUEST_DATA`, owner-only revoke, always returns `GUEST_DATA`), and safe atomic `HV_RECLAIM` scrub reclamation. x86 validator `sptm_validate_guest_pt_ex()` requires NPT/EPT table/root pages `HV_PRIVATE` (`err_code=0xa`), detects orphan `GUEST_PT` metadata (`err_code=0xb`), rejects duplicate/cyclic tables and huge pages; 6 negative self-tests + live Dom0/Dom1 `tables=0xb` checks, post-trap validator `tables=0xb`, live GUEST_PT write trap via paging-off probe guest (`gpa=0x832000`). Host unit tests: **76/76 passed**. ARM64 has independent Stage-2 domains + validator (Dom0/Dom1, default-deny, 7 negative validator tests + orphan scrub reclamation + Stage-2 guard restore) and an EL2 HVC #1 request monitor (`query`/`seal_rx`/`unseal_rw`, generation-checked, rollback on readback failure; 7 negative request self-tests); verified in QEMU TCG (`README-x86.md` SPTM v3 section) |
| M2: 4K EPT/NPT locked RX code pages + MSR-bitmap trap on WRMSR IA32_LSTAR/EFER + CR0/CR4 write traps + write-violation | x86_64 | **SVM verified in QEMU TCG**: `[PASS] WRMSR to IA32_LSTAR trapped via MSR bitmap (suppressed)`, `[PASS] WRMSR to IA32_EFER tamper trapped via MSR bitmap (suppressed)`, `[PASS] CR0/CR4 write tamper trapped (suppressed)`, `[PASS] NPF write violation trapped (R+X code locked)`, `[PASS] NPF read violation trapped (Dom1 AI-private page hidden)`, `[PASS] SPTM v3 live PT-write trap verified`; Intel VMX code complete (same caveat as M1) |
| M3: Dom1 watchdog domain, separate EPTP/NPT, raw ring buffer | x86_64 + ARM64 | **ARM64 verified in QEMU TCG** (51 PASS / 0 FAIL; 31 Dom1 records: 14 CTRR audit + 1 HVC + HVC #1 guard type 9/a records + stage-2 faults). **x86 SVM verified in QEMU TCG**: Dom1 consumes all 36 ring records on USB (14 CTRR audit, 8 probes, 4 AMD-Vi DMA faults, VMMCALL, LSTAR/EFER writes, CR0/CR4 traps, 5 NPF), 32 on OVMF VT-d, 35 on OVMF AMD-Vi, 30 on PVH; signals via VMMCALL, `[PASS] MILESTONE3 COMPLETE (SVM Dom1)`. Intel VMX code complete, same caveat |
| Part 1: CTRR update engine (fixed `.rodata` policy, fixed-point link, HV_PRIVATE Slot B/staging, RW+NX window with `!(W&&X)`, TLB shootdown, tick timeout, SHA-256+Ed25519+anti-rollback, cold-boot select/fallback, audit type 8) | x86_64 + ARM64 | **Verified in QEMU TCG on both**: x86_64 (PVH + USB) and ARM64 print all 11 CTRR `[PASS]` lines (policy hashes, real fault on active `.text` write, valid v2 commit to Slot B, active Slot A untouched, cold-boot select Slot B, tampered Slot B fallback, rollback v1 reject, tampered/expired payload relock+discard, audit coverage). QEMU fixtures use **`TEST_KEY_ONLY`**; boot self-test, not a persistent update service (`README-x86.md` CTRR section) |
| Part 2: guest AV `.text` tamper protection (`0x8B0000..0x8C0000`, NPT/EPT R+X, real write fault → ring → Dom1 `tamper_flag_count`) | x86_64 | **Verified in QEMU TCG** (PVH + USB): `[PASS] NPF write violation trapped (guest AV .text DOM0_KERNEL_RX R+X locked)` with `gpa=0x8b0000`, ring record type 1, Dom1 `tamper=5`. ARM64 does not implement this region/counter. Synthetic protected test region, not an EDR |
| Bootable UEFI USB image (`make usb-image` → `dist/sentinel-amd-usb.img`, GPT/FAT32, GRUB2 `BOOTX64.EFI` + `kernel_svm.elf`, GOP/VGA + COM1 mirror) | x86_64 | **Built and verified in QEMU TCG** (OVMF 4M + USB storage + AMD-Vi + `edu`): **64 PASS / 0 FAIL**, 36 ring records (`TRACE_END count=0x24`), 35 MiB image. Flashing, BIOS settings, capture steps and limits: `README-HARDWARE.md`. Unsigned (Secure Boot off); real silicon unverified |
| Part 3: Dom1 spliced two-branch integer watchdog AI (2,723 params: Branch A 4→28→18 = 662, Branch B 6→40→20 = 1,100, Fusion 38→24→1 = 961) | x86_64 | **Verified in QEMU TCG** — freestanding `-mno-sse` C, Q20/Q12, 257-entry sigmoid LUT, int64 accumulators, zero libc, 0 vector regs / 0 undefined symbols; trained **18.709 s** on Quadro P600 on 100,000 balanced rows (64,132 real Microsoft GUIDE shard + 10,868 pinned BIG 2015 PE shard + 25,000 trap windows bootstrapped from one 36-record QEMU capture); **343/343 bit-exact C/Python parity, 19/19 bucket cases, 1.998/1.996 µs/call**; live Dom1 USB `[2,3,1,4,4,16384,5,1000,255,840]` → `score=1000/1000 logit_q12=0x78b0a threshold_q12=0x178f`, PVH `[2,3,1,0,2,0,5,1000,0xd7,480]` → `0x52f2a` (both match Python). Real GUIDE held-out test: **83.78% acc @ 0.265% FPR** — the ≥95% accuracy target is **UNMET**; model is advisory-only / `promoted: false` (`README-x86.md` Part 3) |
| M4: ARM64 EL2 port (VTTBR stage-2, SCTLR_EL2.WXN, HVC + stage-2 fault traps, CTRR, guarded Stage-2 domains, EL2 request monitor) | ARM64 | **Verified in QEMU TCG** (`qemu-system-aarch64 -machine virt,virtualization=on -cpu cortex-a76`): **51 PASS / 0 FAIL**, 31 Dom1 records (`seq 0x1..0x1f`: 14 CTRR audit type 8, 1 HVC type 3, 4 stage-2 faults type 1, 4 guard requests type 9, 8 guard denials type 10). Dom0 and Dom1 have separate 8K-aligned L1 Stage-2 domains with distinct VMIDs, HV_PRIVATE tables, default-deny outside minimal windows, an independent validator with 8 negative tests + reclaim scrub, and an EL2 HVC #1 monitor for restricted `query`/`seal_rx`/`unseal_rw` requests on Domain 0 |

### SPTM v3 + QEMU TCG `ptw_translate` note

SPTM v3 builds 4 KiB guest page tables for Dom0/Dom1 (11 `GUEST_PT` pages each)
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

### Adversarial dynamic test (synthetic, QEMU TCG only)

`make -C x86_64 run-svm-adversary` (**68 PASS / 0 FAIL**, 40 ring records,
`TRACE_END count=0x28`) links a synthetic fake-signed-driver Dom0 payload that
attempts privilege escalation, one guest-PT remap + real QEMU `edu` device-DMA
programming, and a hidden HV-RAM read; `make -C x86_64 run-svm-benign` (**53 PASS
/ 0 FAIL**, 27 records) runs the identical hypervisor objects with a
non-escalating payload. The four extra Dom0-driven AMD-Vi IOPF faults are
caught/revoked, e1000/edu/SMBus are quarantined by the pre-existing class policy,
and the AI score saturates at `anomalous=1` for baseline, adversarial and benign
alike (feature counts/logits differ; AI advisory-only). This is not a real
Windows guest, driver loader or signature engine (no signature verifier exists
or is faked). Commands, evidence, TCG PT-relaxation dependency and limits:
[`README-ADVERSARIAL.md`](README-ADVERSARIAL.md).

### ARM64 verified serial output (QEMU TCG, this repo's dev run)

Re-verified 2026-12-25 from a clean rebuild (`make -C hypervisor/arm64 clean` then
`make -C hypervisor/arm64 run QEMU_BIN=$HOME/qemu-root/usr/bin/qemu-system-aarch64`):
**51 PASS / 0 FAIL**, 31 Dom1 ring records (`seq 0x1..0x1f`: 14 CTRR audit type 8,
1 HVC type 3, 4 stage-2 faults type 1, 4 accepted HVC #1 requests type 9, 8 denied
requests type 10). Representative excerpt:

```
[SENTINEL] ARM64 EL2 hypervisor starting (QEMU virt)
[PASS] running at EL2
[PASS] SPTM v3 ownership provisioned (HV_PRIVATE/guest/AI/DMA-free windows)
[PASS] EL2 stage-1 + stage-2 tables built (HV RAM hidden from guest)
[PASS] self-protection: SCTLR_EL2.WXN=1, EL2 MMU on (kernel pages RO+X)
[PASS] Stage-2 validator accepts Dom0 tables=0x7 mapped=0x3 device=0x1 owned=0x3 violations=0
[PASS] Stage-2 validator accepts Dom1 tables=0x8 mapped=0x3 device=0x1 owned=0x3 violations=0
[PASS] Stage-2 validator rejects writable code leaf
[PASS] Stage-2 validator rejects executable data leaf
[PASS] Stage-2 validator rejects HV block mapping
[PASS] Stage-2 validator rejects AI-private page mapped into Dom0
[PASS] Stage-2 validator rejects guest-owned table pointer
[PASS] Stage-2 validator rejects guest page mapped into Dom1
[PASS] Stage-2 validator rejects orphan GUEST_DATA ownership
[PASS] Orphan ownership cleaned via safe HV_RECLAIM scrub reclamation
[PASS] Stage-2 guard restored after negative tests (Dom0+Dom1 valid)
[PASS] EL2 guard query returns GUEST_DATA + generation
[PASS] EL2 guard denies AI/HV/AI-page/UART/unaligned/invalid-op/stale-gen requests
[PASS] Rejected requests leave SPTM state/generation and Stage-2 leaf unchanged
[PASS] EL2 guard seal_rx updates SPTM + Stage-2 leaf (validated RX)
[PASS] EL2 guard stale-gen unseal denied, sealed page stays RX
[PASS] EL2 guard recovers after denial: fresh-gen unseal restores RW data
[PASS] CTRR policy hashes verified (Core .text + Dom1 .text)
... (11 CTRR PASS lines total, same engine as x86_64) ...
[SENTINEL] launching EL1 guest via ERET...
[GUEST] EL1 payload executing (stage-2 guarded domain)
[PASS] HVC trap from EL1 guest
[PASS] Stage-2 write violation trapped (W^X)
[PASS] guest W^X: write to RX code blocked, resumed, code intact
[PASS] Dom0 read of AI-private page trapped
[PASS] guest Dom0: AI-private read trapped and resumed
[GUEST] HVC #1 query -> GUEST_DATA gen=0x3
[PASS] HVC #1 stale-gen seal denied, state/gen unchanged
[PASS] HVC #1 seal_rx -> GUEST_CODE gen=0x4
[PASS] sealed page executes RX via Stage-2
[PASS] sealed page store trapped (RX enforced)
[PASS] HVC #1 stale-gen unseal denied, still RX
[PASS] HVC #1 fresh-gen unseal recovered CODE->DATA
[PASS] unsealed page writable: store/readback succeeded
[PASS] HVC #1 denied HV/AI/UART/unaligned/op; state/gen unchanged
[PASS] Stage-2 fault trapped (guest access outside owned RAM)
[PASS] MILESTONE4 COMPLETE
[PASS] AI-domain HVC #1 denied (no ownership authority)
[PASS] Dom1 AI-domain HVC #1 denied status=-1 (no ownership authority)
[DOM1] ... (31 records; CTRR audit ignored by Dom1 feature accumulation) ...
[PASS] MILESTONE3 (ARM Dom1 watchdog) COMPLETE
```

Honest limits: the ARM64 port still has no 4K guest-PT validator, no IOMMU driver
(no SMMUv3), and no synthetic guest-code `.text` tamper counter (the x86_64 Part 2
test region). Its Stage-2 domains cover only small fixed guest/AI test windows;
hypervisor RAM is hidden default-deny. The memory-protection window is two 4K pages
at IPA `0x43000000..0x43002000`, and Dom1 has no ownership authority (its HVC #1 is
denied). Verified in QEMU TCG only; no ARM64 hardware run.

## Build + run

x86_64 (needs gcc, GRUB tools, QEMU; see `README-x86.md`):
```sh
make -C x86_64        # kernel.elf (Intel VMX) + sentinel.iso (grub-mkrescue)
make -C x86_64 run    # timeout 8 qemu-system-x86_64 -accel kvm -cpu host -cdrom sentinel.iso ...
# AMD SVM variant, verified under QEMU TCG (no KVM / no AMD hardware needed):
make -C x86_64 kernel_svm.elf
make -C x86_64 run-svm-tcg    # q35 + intel-iommu, -accel tcg -cpu EPYC,+svm (PVH: no firmware → VT-d/AMD-Vi off) → 43 PASS
make -C x86_64 run-svm-efi    # OVMF + GRUB-EFI ISO, TCG: VT-d enabled + IOMMU gatekeeper → 60 PASS
make -C x86_64 run-svm-amdvi  # OVMF + GRUB-EFI ISO, TCG + amd-iommu,dma-remap=on + edu → 63 PASS
make -C x86_64 run-svm-adversary  # OVMF + AMD-Vi + edu + explicit e1000; synthetic adversarial Dom0 → 68 PASS
make -C x86_64 run-svm-benign     # same hypervisor objects, benign Dom0 contrast payload → 53 PASS
make -C x86_64 usb-image      # → ../dist/sentinel-amd-usb.img (GPT/FAT32 UEFI USB image, 35 MiB; boot check 64 PASS)
```
QEMU reproduction of the verified 64-PASS USB image run, flashing, BIOS/UEFI
settings and real-hardware capture: `README-HARDWARE.md`.

ARM64 (needs aarch64-linux-gnu-gcc, QEMU TCG is enough):
```sh
make -C arm64
make -C arm64 run     # timeout 10 qemu-system-aarch64 -machine virt,virtualization=on -cpu cortex-a76 -kernel kernel.elf ... → 51 PASS
```
Host SPTM unit tests (gcc, no QEMU):
```sh
make -C tests test    # → SPTM host tests: 76 passed, 0 failed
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
  README-x86.md        x86_64 bring-up notes, transcripts, CTRR/synthetic guest-code/IOMMU/AI/SPTM v3 details
  README-ADVERSARIAL.md adversarial dynamic test: synthetic fake-signed-driver/DMA payload, benign contrast, evidence, limits
  common/ringbuf.h     raw trap ring + Dom1 verdict area (VMX-root/EL2 -> Dom1), zero JSON/FS
  common/sptm.c/.h     SPTM v3 ownership/generation/reclaim engine + composed guest-PT/NPT/EPT validator
  common/ctrr.c/.h     CTRR update engine (fixed .rodata policy, A/B slots, window, manifest, audit)
  common/ctrr_crypto.c/.h  freestanding SHA-256/SHA-512/Ed25519 (strict S < L), never-writable .text
  common/ctrr_fixtures.h   TEST_KEY_ONLY CTRR self-test fixtures (not production keys)
  x86_64/              boot.S (Multiboot2+Long Mode), pvh.S (PVH note), main.c (EPT/VMCS/Dom1/SPTM v3/CTRR hooks),
                       svm.c/svm_launch.S (AMD SVM path + paging-off PT-write probe + CTRR hooks),
                       vtd.c (strict per-device VT-d: staging, S2, grants, FRCD faults, expiry),
                       amdvi.c/.h (strict per-device AMD-Vi: IVRS, 65,536 DTEs, per-device domains, IOPF faults, expiry),
                       pci.c (bus-0 probe + PCI config write/block), fb.c/.h + font8x16.h (GOP/VGA console mirror),
                       vmx.S (VMX wrappers + exit stub + CTRR #PF probe), guest.S/guest_svm.S (Dom0 payload incl. synthetic
                       guest-code `.text` region printed as "guest AV .text"),
                       guest2.S/guest2_svm.S (Dom1 watchdog + device verdicts + 10-feature AI),
                       serial.c, grub-usb.cfg (GRUB2 standalone USB config),
                       ctrr_policy_gen.h (generated CTRR policy), tools/ (gen_ctrr_policy.py, link_with_ctrr.sh, mkusbimg.py)
  arm64/               boot.S (EL2 entry + vectors + full register-frame save for HVC #1 replies),
                       main.c (EL2/stage-1/stage-2/Dom1/CTRR hooks), s2_guard.c/.h (two guarded Stage-2
                       domains, independent validator, EL2 HVC #1 request monitor, negative self-tests),
                       guest.S (EL1 payload + HVC #1 requests), dom1.S (watchdog + denied HVC #1),
                       uart.c (PL011), ctrr_policy_gen.h
  tests/               host SPTM unit tests (test_sptm.c 550 lines, Makefile): `make -C tests test` → 76/76
  watchdog/ai/         freestanding integer Dom1 model (watchdog_ai.c/.h, watchdog_weights.h),
                       build_dataset.py (pinned GUIDE shard + pinned BIG 2015 shard + QEMU trap bootstrap),
                       train_fast.py (P600 trainer/quantizer/exporter), training-report.json,
                       test_watchdog_ai.c (host parity + latency), data/ (npz, meta, 36-record trace)
  tools/               dev harness/shim (not shipped in images)
```
The previous user-mode .NET prototype lives in `../archive/host-sim/` and is not built
by this tree.
