# Architecture — SENTINEL Core (bare-metal hypervisor) + archived sensor prototype

## Pivot note

The user-mode C#/.NET prototype (in-guest sensor, PC host companion simulators,
synthetic/real AI trainers) has been **archived to `archive/host-sim/`** and is no
longer the target. The real target is `hypervisor/`: a freestanding C/asm Type-1
hypervisor (x86_64 VMX/EPT first, ARM64 EL2 second) verified in QEMU. This document
describes that, and where the archived prototype fits historically.

**Current milestone:** CTRR (Code Tamper-Resistant Region) update engine on x86_64
and ARM64, protected guest AV `.text` tamper trap, AMD-Vi per-device IOMMU
gatekeeper, bootable UEFI USB image (`dist/sentinel-amd-usb.img`), and a
2,723-parameter 10-feature Dom1 integer AI trained on a 100,000-row dataset (real
Microsoft GUIDE shard + pinned Microsoft BIG 2015 shard + QEMU trap windows). All
results are QEMU TCG only; the ≥95% AI accuracy target is honestly **unmet**.

## Privilege model

| Layer | Where | Status |
|---|---|---|
| L0 hypervisor (HV) | VMX root operation (x86) / EL2 (ARM) | **Built**: x86_64 Intel VMX code-complete (unverified here); AMD SVM path verified in QEMU TCG (M1–M3 + SPTM v2 + CTRR + guest AV `.text` + strict VT-d/AMD-Vi + Dom1 AI; 62 PASS USB / 41 PASS PVH); ARM64 verified in QEMU TCG (M3 Dom1 + M4 + CTRR; 18 PASS) |
| Dom1 watchdog | Second guest domain, own EPT/stage-2, raw ring buffer, advisory integer AI | **Built**: ARM verified; x86 SVM verified in QEMU TCG |
| Main guest (Dom0 payload) | EL1 / VMX non-root Ring-0 payload in QEMU tests | Test payloads in `guest.S` / `guest_svm.S` |
| Windows in-guest sensor (former Tier 1) | Windows user mode | **Archived** (`archive/host-sim/`); a future Windows guest agent can feed a real HV, but is not the HV |
| macOS host companion (former Tier 2) | Swift/VZ | Archived with the prototype (`archive/host-sim/` had the C# host; Swift sketch in `host-companion/`) — superseded by the bare-metal HV |

**Trust boundary:** the hypervisor (L0) is the authority. It owns second-level
tables, unmaps its own RAM from guests, locks its text read-only+execute
(CR0.WP/EFER.NXE; SCTLR_EL2.WXN), traps writes to its code pages via
EPT/stage-2 permissions, and traps sensitive MSRs via bitmaps. A Ring-0 rootkit in
the guest can blind any user-mode sensor; it cannot blind L0 — its reads of HV RAM
and writes to locked code fault in hardware and are reported to Dom1.

**CTRR trust requirement:** CTRR requires SENTINEL to be the **Layer 0**
hypervisor (bare-metal Ring -1 on x86_64 / EL2 on ARM64). It never
live-self-modifies the active `.text`; updates are staged in `HV_PRIVATE`, committed
only to the inactive A/B slot, and activated only at **cold boot** with fallback to
the last known-good Slot A. The current verification is a boot self-test using
**`TEST_KEY_ONLY`** fixtures and simulated cold boot via `ctrr_boot_select()`;
there is no persistent update service or production key provisioning yet. It cannot
protect a guest whose Ring -1 is owned by Hyper-V/VBS/HVCI.

## x86_64 (hypervisor/x86_64) — verified in QEMU TCG

**Verified runs:**

- **Bootable UEFI USB image** (`dist/sentinel-amd-usb.img`; OVMF 4M + GRUB2
  standalone + `-device amd-iommu,dma-remap=on -device edu`, `-accel tcg -cpu
  EPYC,+svm`): **62 PASS / 0 FAIL**, 36 ring records (`TRACE_END count=0x24`),
  AMD-Vi enabled and 4/4 grant expiry verified, framebuffer + COM1 mirror.
- **PVH `-kernel`** (`make run-svm-tcg`; no firmware → no ACPI RSDP → VT-d/AMD-Vi
  skipped): **41 PASS / 0 FAIL**, 30 ring records (`TRACE_END count=0x1e`).
- **Intel VMX path**: code-complete; VMXON is denied on the dev PC by the Hyper-V
  L0 feature-control lock (`IA32_FEATURE_CONTROL=0x100005`; WSL2-KVM and WHPX both
  reach `[FAIL] VMXON failed (CF)`); QEMU TCG masks VMX. Not claimed until a
  bare-metal KVM/real-silicon run exists. Details: `hypervisor/README-x86.md`.

Milestones exercised by both verified AMD SVM runs:

- **Boot**: Multiboot2 header → 32-bit entry builds identity tables covering 0..4
  GiB (so the GOP framebuffer MMIO BAR is reachable) → Long Mode; PVH note type 18
  entry for direct `-kernel` boot; `fb.c` mirrors console output to the Multiboot2
  GOP/VGA framebuffer and COM1 (falls back to VGA text `0xB8000`).
- **Self-protection**: fine-grained host tables (kernel `.text`/`.rodata` RO),
  CR0.WP=1, EFER.NXE=1; VMCB intercepts; `IA32_LSTAR`/`IA32_EFER` MSR-bitmap write
  traps and CR0/CR4 write traps (write suppressed, ring record, RIP advanced).
- **NPT/EPT**: hypervisor RAM `[1 MiB, 8 MiB)` unmapped (`Present=0`); guest code
  `R+X` (writes trap); guest AV `.text` `0x8B0000..0x8C0000` `R+X` (writes trap);
  Dom1-private pages unmapped in Dom0; MSR/CR tamper traps.
- **Dom1**: second VMCB domain; `common/ringbuf.h` carries trap records from
  hypervisor to the watchdog payload (COM1 output, deterministic device verdicts,
  10-feature accumulation, advisory integer AI, VMMCALL done).
- **M1–M3**: VMRUN, VMMCALL trap, NPF read/write violations, LSTAR/EFER/CR0/CR4
  traps, code write lock, AI-private read, HV-RAM read, paging-off GUEST_PT write
  probe, `MILESTONE1/2/3 COMPLETE` lines.

## CTRR update engine (Part 1) — x86_64 + ARM64, verified in QEMU TCG

`common/ctrr.{c,h}` + `common/ctrr_crypto.{c,h}` + `common/ctrr_fixtures.h`:

- **Fixed `.rodata` policy table** (`base_pa, size, expected_sha256[32], slot_id,
  min_version`) for SENTINEL Core `.text` and Dom1 Watchdog `.text`. Current values:
  x86_64 Core `0x101000` / `0xcd95`, Dom1 `0x880000` / `0x1610`; ARM64 Core
  `0x40000000` / `0x57bc`, Dom1 `0x44000000` / `0x1df`.
- **Fixed-point link**: `x86_64/tools/link_with_ctrr.sh` + `gen_ctrr_policy.py`
  link the ELF, hash the exact linked `.text` bytes (SHA-256), regenerate the
  per-architecture `ctrr_policy_gen.h`, and re-link/re-compile until the embedded
  hashes match. Both generated headers are committed.
- **Memory permissions**: active Slot A `.text` is normal R+X only. Slot B and the
  staging buffer are 64 KiB arrays in `HV_PRIVATE` `.bss` (never mapped to guests,
  never `DMA_ALLOWED`); Slot B is R+X by default and staging is RW+NX. An
  authorized update window flips **only the inactive Slot B pages** to RW+NX,
  flushes the TLB immediately (`invlpg`+CR3 reload on x86_64; `tlbi vae2is` +
  `TTBR0_EL2` reload on ARM64), and asserts `!(WRITE && EXEC)` on every page.
- **Timeout**: hardware tick counter (ACPI PM timer when FADT exists, `RDTSC`
  fallback on x86_64; `CNTPCT_EL0` on ARM64); `ctrr_poll_timeout()` auto-relocks
  and discards expired windows.
- **Manifest & verification**: 128-byte manifest (`magic "SCTRR1"`, component,
  version, payload_len, flags, sha256[32], reserved[8], signature[64]). Staged
  payloads are verified inside never-writable HV `.text` by freestanding SHA-256 +
  Ed25519 (strict canonical `S < L`) + monotonic anti-rollback (`version` strictly
  greater than active/highest accepted and policy floor). Failures discard staging,
  emit `verify_fail` + `lock`, and re-lock Slot B.
- **Commit / activation**: valid payloads commit only to inactive Slot B; the active
  Slot A is never self-modified. `ctrr_boot_select()` is the only activation path
  (cold-boot decision): re-verifies Slot B and activates it, or falls back to the
  last known-good Slot A on any failure. The boot self-test exercises commit →
  cold-boot select → tamper fallback → rollback reject → timeout, then resets clean
  Slot A state.
- **Audit**: `RING_TYPE_CTRR_AUDIT` (type 8) records `unlock=1`, `verify_ok=2`,
  `verify_fail=3`, `timeout_relock=4`, `lock=5`; pushed untimed and ignored by the
  Dom1 AI feature accumulation.
- **Unauthorized-write proof**: x86_64 real store to active `.text` raises a host
  `#PF` recovered by `host_exc_14` (`ctrr_probe_store`); ARM64 real `strb` raises
  an EL2 permission fault recovered by `el2_sync_current`.
- **Caveat**: QEMU verification uses **`TEST_KEY_ONLY`** fixtures (test Ed25519 key
  from `sha256("SENTINEL-CTRR-TEST-KEY-ONLY-v1")`), not production signing. It is a
  boot self-test, not a persistent update service (no storage/network in the HV).
- **GDT fix**: `boot_gdt`/`boot_gdt_ptr` moved from `.text.boot` to `.rodata`
  because the CPU's Accessed-bit update was mutating the CTRR-hashed `.text`.

## Guest AV `.text` tamper protection (Part 2)

x86_64 only: a 64 KiB protected guest AV `.text` region at `0x8B0000..0x8C0000`
(`DOM0_KERNEL_RX_GPA` / alias `DOM0_KERNEL_RX`) is registered as SPTM
`GUEST_CODE`, mapped executable in Dom0's 4 KiB guest page tables and locked
**R+X (W=0)** in NPT/EPT. The Dom0 test payload writes `0xCC` to `0x8B0000`; the
hardware NPF/EPT write violation is classified by `sptm_check_access()`, pushed to
the trap ring as type 1 (`gpa=0x8b0000`, write qualification), and increments Dom1
`tamper_flag_count` (live runs: `tamper=5` including LSTAR/EFER/CR0/CR4 tamper
traps). The ARM64 port does not implement this guest AV region/tamper counter. The
region is a synthetic protected test region; no Windows AV engine is loaded and no
EDR drop-in claim is made.

## ARM64 (hypervisor/arm64) — M4 + Dom1 + CTRR, verified in QEMU TCG

- Entry at EL2 (`-machine virt,virtualization=on -cpu cortex-a76 -m 256`); EL3→EL2
  drop handled if started higher.
- EL2 stage-1: identity tables, kernel pages RO+X (4K split), `SCTLR_EL2.WXN=1`.
- Stage-2: 4K granule, SL0=1 start-at-L1 (SL0=2/L0 requires 44-bit PA per ARM
  S2InvalidSL; QEMU cortex-a76 is 40-bit — measured `PARange=0x2`), HV RAM
  `[0x40000000,0x42000000)` unmapped, payload RX, UART device-mapped.
- Traps: HVC from EL1 (resumed), stage-2 data abort on HV-RAM read (DFSC L2
  translation fault) — both printed `[PASS]` on PL011 serial in QEMU.
- **CTRR**: same `common/ctrr.c` + crypto with ARM64 hooks (`ctrr_arch_set_perm`
  AP[2]/PXN|UXN, `tlbi vae2is` + `TTBR0_EL2`, `CNTPCT_EL0`, `el2_sync_current`
  probe recovery) and `arm64/ctrr_policy_gen.h`.
- Dom1: separate stage-2 (VTTBR switch), ring page at IPA `0x43000000` mapped to
  the HV-owned ring page only; watchdog prints each trap record and HVCs done.
- **Verified run: 18 PASS / 0 FAIL**, 16 Dom1 records: 14 CTRR audit (type 8) +
  1 HVC (type 3, `gpa=0x44000010`) + 1 stage-2 fault (type 1,
  `gpa=0x400064bb`). The latter two carry stale `FAR_EL2`/register values from the
  last EL2 `uart_puts` string (guest actually read `0x40000000`; logged
  `far_el2=0x400064bb`, `esr_el2=0x93c18006`); reported honestly. The ARM64 port
  has no 4K guest-PT validator or IOMMU driver.

## SPTM v2 page ownership (x86_64)

SPTM v2 (`common/sptm.c/.h`, x86_64 `guestmem.h`/`main.c`/`svm.c`) makes the
ownership model concrete over 4 KiB frames in `[0, 2 GiB)` with seven states:
`FREE=0, GUEST_DATA=1, GUEST_CODE=2, GUEST_PT=3, AI_PRIVATE=4, DMA_ALLOWED=5,
HV_PRIVATE=6`. Locked states (`HV_PRIVATE`, `AI_PRIVATE`, `GUEST_CODE`,
`GUEST_PT`) cannot be reassigned; `DMA_ALLOWED` is only reachable from
`FREE`/`GUEST_DATA` and reverts only to `GUEST_DATA`.

- **4 KiB guest page tables**: Dom0 and Dom1 each get 11 `GUEST_PT` pages
  (PML4/PDPT/PD + 8 PTs) identity-mapping `[0x100000, 0x1000000)`, low 1 MiB
  non-present, leaves `P|RW|A|D` with `NX=0` only on code; guest RW=1 on
  code/PT leaves so tamper writes reach the second-level tables.
- **Second-level permissions**: guest code R+X, data RW NX, guest-PT pages
  **R-only NX with A|D pre-set** (writes trap). Dom1-private GPA ranges (ring
  window `0x870000`, code `0x880000..0x890000`, GDT/IDT, Dom1 PTs, stack) are
  unmapped in Dom0's NPT/EPT. CTRR Slot B/staging are `HV_PRIVATE`.
- **Validator**: `sptm_validate_guest_pt()` walks the guest 4-level table and
  composes each 4 KiB leaf with NPT/EPT, enforcing owner classes, no PS huge
  pages, guest leaf `0x63`, table pages owned `GUEST_PT`, and per-owner R/W/X
  invariants. Four negative self-tests run before guest launch, followed by
  live Dom0 (`leaves=0xf00 mapped=0x7a2 dead=0x75e violations=0`) and Dom1
  (`leaves=0xf00 mapped=0x5e dead=0xea2 violations=0`) validation.
- **Trap policy**: NPF/EPT violations are classified by owner (`GUEST_CODE`
  writes `0x800000` and guest AV `0x8b0000`, `AI_PRIVATE` read `0x870000`,
  `HV_PRIVATE` read `0x100000`, `GUEST_PT` write `0x832000`) and the PT-write path
  re-validates the tables post-trap. An NPF trap-loop guard aborts after >8
  identical faults.
- **QEMU TCG caveat (honest)**: QEMU 10.2.1 `target/i386/tcg/system/excp_helper.c`
  `ptw_translate()` probes every guest PTE with write access through NPT
  (`probe_access_full_mmu(..., MMU_DATA_STORE, MMU_NESTED_IDX, ...)`), so a
  *paged* guest cannot run with R-only NPT guest-PT pages under TCG. TCG is
  detected (CPUID.1:ECX[31] + leaf 0x40000000 signature `"TCGTCGTCGTCG"`), the
  11 Dom0 + 11 Dom1 PT leaves are relaxed to RW NX (NX still enforced) with
  loud `[INFO]` lines, and after Dom0 finishes the Dom0 leaves are re-tightened
  to R-only NX before a 32-bit paging-off probe guest (`guest_ptprobe_entry`,
  CR0.PG=0, CS 0x18 code32, VMCB ASID 2/tlb_ctl=1) writes `0x832000` and takes
  a real NPF write trap, validates the tables unchanged, and exits via VMMCALL
  `RAX=0x51A7`. Its trap is pushed untimed as the last ring record (USB seq
  `0x24` of 36 records; PVH seq `0x1e` of 30 records); the VMMCALL exit is not
  pushed. On real silicon/KVM the R-only mapping is never relaxed and Dom0's
  own PT-write store traps as well.
- **Intel VMX**: same builders/validator/trap handling compiled into `kernel.elf`
  (including the `.code32` probe symbol), but VMX cannot execute on the dev PC
  (Hyper-V nested feature-control lock); no Intel SPTM v2 execution claim.
  **ARM64**: ownership marks renamed to the shared states with the ring frame
  carved as `AI_PRIVATE`; the 4K guest-PT validator is x86_64-only so far.
- **Verified in QEMU TCG only** (USB image: OVMF + AMD SVM + AMD-Vi + Dom1 AI;
  PVH: no firmware/IOMMU): all four validator negative self-tests, live Dom0/Dom1
  table validation, `[PASS] SPTM v2 live PT-write trap verified`, 36-record USB /
  30-record PVH telemetry flow, Dom1 live vectors (USB `[2,3,1,4,4,16384,5,1000,
  255,840]` → logit `0x78b0a`; PVH `[2,3,1,0,2,0,5,1000,0xd7,480]` → logit
  `0x52f2a`; both match Python; advisory), IOMMU gatekeeper/expiry and M1–M3 all
  PASS. Real-silicon AMD-V/AMD-Vi/Intel VT-d remains unverified here. No
  AMD-Vi/SMMUv3/DART/SPTM hardware claim, no VBS/HVCI-protected Windows guest
  compatibility claim (Hyper-V owns Ring -1 there), no EDR drop-in claim. Full
  transcripts: `hypervisor/README-x86.md` and `hypervisor/README-HARDWARE.md`.

## IOMMU / DMA fences

Policy in the HV: guest mappings are the fence — device DMA from a guest domain
can only reach pages its stage-2/EPT maps, and HV RAM / locked code are unmapped
or read-only there, so DMA to them faults in hardware. On x86 the hypervisor has
two IOMMU drivers selected from ACPI tables:

- **Intel VT-d** (`x86_64/vtd.c`, verified earlier in QEMU TCG with
  `-device intel-iommu,intremap=on`): PCI bus-0 probe, one empty staging
  second-level domain per device (unique DID `0x100+slot`, default-deny), real
  FRCD fault decode → revoke + PCI block + ring record, explicit 4 KiB per-device
  grants after Dom1's deterministic verdict, and 2 s grant TTL expiry. Verified in
  an earlier OVMF run (pre-CTRR/AMD-Vi): 7 devices, 4 allow / 3 quarantine,
  `edu` DMA fault caught, grant expiry verified.
- **AMD-Vi** (`x86_64/amdvi.{c,h}`, current verified image): parse ACPI IVRS (IVHD
  types 0x10/0x11), 4 KiB-aligned Device Table (65,536 DTEs = 2 MiB), Command
  Buffer (256 entries = 4 KiB) and Event Log (1,024 entries = 16 KiB) in
  `HV_PRIVATE`; **default-deny all PCIe BDFs** (empty shared root table); every
  probed endpoint staged in its own domain (`DOMID 0x100+slot`) with its own
  4-page 4-level I/O page table and `INVALIDATE_DEVTAB_ENTRY`; ALLOW grants only
  explicitly listed 4 KiB pages into that device's leaf + SPTM `DMA_ALLOWED`;
  QUARANTINE keeps the empty table, revokes grants and clears the PCI command
  register; Event Log IOPF/devtab polling revokes + blocks + pushes
  `RING_TYPE_DMA_FAULT`; grants carry a PM-timer TTL and expire/restore SPTM;
  the IOMMU's own PCI function (self BDF, `0x20` in QEMU) is excluded. Verified on
  the USB image (QEMU `-device amd-iommu,dma-remap=on -device edu`): 8 endpoints
  (4 allow / 4 quarantine, `distinct_pt=8 shared_pt=0`), 4 `edu` IOPF events
  (`devid=0x28 code=0x2 info=0x2009 iova=0x0 read`), 4/4 grant expiry
  (`allowed=4 expired=4 revoked=4 blocked=4 sptm_restored=4`). QEMU requires
  `dma-remap=on`; the default `dma-remap=off` leaves devices in passthrough.

Limits: bus-0 probe only, up to 32 tracked endpoints, 4 KiB leaves, one 2 MiB IOVA
region per device, no interrupt remapping; verified only against QEMU TCG's
IOMMU models (`intel-iommu`/`amd-iommu`), not real silicon. No ARM SMMUv3 driver.
The hypervisor contains no USB/NIC/storage stacks, and devices are assigned by the
platform/QEMU while Dom1 is the reporting/policy-verdict domain. (Former user-mode
"DMA mediation/quarantine simulators" are archived; they were policy mock-ups, not
enforcement.)

## AI

The hypervisor core has no ML libraries (TCB rule). The Dom1 watchdog payload
runs a freestanding integer neural scorer (`watchdog/ai/watchdog_ai.c` +
`watchdog_weights.h`, **2,723 parameters**, 10 features):

- Branch A "Hardware Trap Expert": 4 inputs (`npf_read_faults, npf_write_faults,
  lstar_msr_writes, dma_faults`) → 28 (Q20) → ReLU → 18 (Q12) → ReLU (662 params).
- Branch B "OS & Microsoft Telemetry Expert": 6 inputs (`device_class_mismatch,
  alert_burst_rate_us, tamper_flag_count, entity_anomaly_score,
  mitre_tactic_flags, severity_grade_score`) → 40 (Q20) → ReLU → 20 (Q12) → ReLU
  (1,100 params).
- Fusion: concat(38) → 24 (Q12) → ReLU → 1 logit (Q12) (961 params).

Q20 first layers fold train-split normalization; Q12 deeper layers use round-half
rounding + int64 accumulators, 257-entry Q12 sigmoid LUT, `-mno-sse`, zero libc,
0 vector/FP registers and 0 undefined symbols in the freestanding object.

**Data (100,000 balanced rows, 50k/50k; `watchdog/ai/data/telemetry.npz`, 382,357 B,
sha256 `22188b68…4271`):** 64,132 real Microsoft GUIDE rows (26,632 TP / 37,500
BP+FP; pinned preprocessed shard `malakfaour/SOC-Intelligence@9fd1cda…`, 6 files
49,099,791 B, 99,475 rows; incident-grouped split; deterministic Branch B adapters
fit on the GUIDE train split only), 10,868 rows from a pinned tiny public Microsoft
BIG 2015 / PE telemetry shard (`shreyansh26/Malware-Classification-Project@ae467d3…`,
3 files 8,463,891 B ≤ 10 MB; all malicious, classes 1–9; no benign rows; MITRE and
severity are deterministic proxies; the 500 GB raw archive is never downloaded), and
25,000 Ring -1 trap-window rows bootstrapped from ONE 36-record QEMU TCG capture
(`data/qemu_ring_trace.txt`, sha256 `2a5e4af3…c00b`; 61 distinct malicious / 83
distinct benign windows). Splits: train 70,965 (35,640/35,325), val 14,772
(7,253/7,519), test 14,263 (7,107/7,156); GUIDE 45,925/9,316/8,891, BIG
7,540/1,706/1,622, traps 17,500/3,750/3,750. Full-trace parity matches the live
USB Dom1 vector `[2,3,1,4,4,16384,5,1000,255,840]`.

**Training / results:** `train_fast.py` on a Quadro P600 (float32, AdamW + cosine,
80 epochs, batch 2048, lr 3e-3, wd 1e-4, gamma 2.0, bce_mix 0.5, class-balanced
focal/BCE) took **18.709 s** (< 45 s). Calibrated threshold `threshold_q12=6031`
(logit 1.472412, score 813), maximizing combined val accuracy subject to FPR <0.5%
on all benign rows and on real GUIDE benign rows. Quantized test: combined accuracy
0.898899 / FPR 0.001956 (TP 5679 / TN 7142 / FP 14 / FN 1428); **real Microsoft
GUIDE test accuracy 0.837814 / FPR 0.002651 / recall 0.604432 / F1 0.751636**
(TP 2182 / TN 5267 / FP 14 / FN 1428); BIG 2015 1622/1622 (all malicious, no
benign rows); QEMU trap windows 3750/3750 (by construction). Float@0.5 test
combined 0.942018 / FPR 0.042901; GUIDE 0.906985 / FPR 0.058133. The **≥95%
accuracy target is explicitly unmet** (`overall_met=false`, `promoted=false`).
Combined metrics mix 64.1% GUIDE / 10.9% BIG / 25% bootstrapped traps and are not
a real-world accuracy estimate.

**Integer inference:** `test_watchdog_ai.c` verifies **343/343 vectors bit-exact**
against the Python reference, 19/19 burst-bucket cases, `finalize_features` for
both live vectors, and **1.998 µs** logit / **1.996 µs** score per call (budget
< 5 µs). Live Dom1: USB features `[2,3,1,4,4,16384,5,1000,255,840]` → logit
`494346 = 0x78b0a`, threshold `0x178f`, score 1000/1000; PVH features
`[2,3,1,0,2,0,5,1000,0xd7,480]` → logit `338730 = 0x52f2a`; both match Python
exactly. The AI only emits an advisory `ai_score`/logit — it never blocks, grants,
or rewrites permissions; deterministic Dom1 device policy and VT-d/AMD-Vi/SPTM
enforcement remain authoritative. Details, metrics and honest limits are in
`hypervisor/README-x86.md` (Part 3).

## USB image

`make -C x86_64 usb-image` builds `dist/sentinel-amd-usb.img` (35 MiB,
36,700,160 B): GPT + FAT32 ESP with standalone GRUB2 `BOOTX64.EFI`, CTRR-linked
`kernel_svm.elf`, and `grub-usb.cfg` (serial + console, `gfxpayload=1024x768x32`).
The console is mirrored to the GOP/VGA framebuffer and COM1. Verified in QEMU TCG
(OVMF 4M + USB storage + AMD-Vi + `edu`): **62 PASS / 0 FAIL**, 36 ring records.
Flashing, BIOS/UEFI settings (UEFI only, SVM on, AMD-Vi/IOMMU on, Secure Boot off,
Hyper-V/VBS/HVCI off), capture steps and real-hardware checklist are in
`hypervisor/README-HARDWARE.md`. Real-silicon AMD-V/AMD-Vi validation has not been
performed in this session.

## Prior art

Intel VT-x/EPT, AMD-V/NPT and ARM VMSAv8 (stage-2) architecture references; Linux
KVM's nested-VMX feature-control handling and stage-2 pgtable definitions (used as
encodings references during bring-up); AMD I/O Virtualization Technology (AMD-Vi)
and Intel VT-d specifications plus QEMU `amd_iommu.{c,h}` / `intel_iommu*.c` (used
to cross-check register/DTE/command/event layouts); Apple SPTM concept (EL2
page-table ownership) adapted here as HV-owned stage-2/EPT ownership for a
Windows-class guest; Xen/KVM device-assignment DMA isolation literature.
