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
| L0 hypervisor (HV) | VMX root operation (x86) / EL2 (ARM) | **Built**: x86_64 Intel VMX code-complete (unverified here); AMD SVM path verified in QEMU TCG (M1–M3 + SPTM v2 + strict VT-d + Dom1 AI); ARM64 verified in QEMU TCG (M3 Dom1 + M4) |
| Dom1 watchdog | Second guest domain, own EPT/stage-2, raw ring buffer, advisory integer AI | **Built**: ARM verified; x86 SVM verified in QEMU TCG |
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
evidence). The Intel VMX M1–M3 PASS lines are expected on a bare-metal KVM host
and are **not claimed** until that run exists. The AMD SVM path (`svm.c`,
`-cpu EPYC,+svm`) **is verified in QEMU TCG** for M1–M3, SPTM v2 (4K guest
page tables, composed validator, live GUEST_PT write trap via the paging-off
probe guest, 17-record ring), strict per-device VT-d and the Dom1 AI
(transcript in `hypervisor/README-x86.md`).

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
  unmapped in Dom0's NPT/EPT.
- **Validator**: `sptm_validate_guest_pt()` walks the guest 4-level table and
  composes each 4 KiB leaf with NPT/EPT, enforcing owner classes, no PS huge
  pages, guest leaf `0x63`, table pages owned `GUEST_PT`, and per-owner R/W/X
  invariants. Four negative self-tests run before guest launch, followed by
  live Dom0 (`leaves=0xf00 mapped=0x7a2 dead=0x75e violations=0`) and Dom1
  (`leaves=0xf00 mapped=0x5e dead=0xea2 violations=0`) validation.
- **Trap policy**: NPF/EPT violations are classified by owner (`GUEST_CODE`
  write `0x800000`, `AI_PRIVATE` read `0x870000`, `HV_PRIVATE` read `0x100000`,
  `GUEST_PT` write `0x832000`) and the PT-write path re-validates the tables
  post-trap. An NPF trap-loop guard aborts after >8 identical faults.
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
  `RAX=0x51A7`. Its trap is ring record seq `0x11` (17 records total, pushed
  untimed so the Dom0 burst window is unchanged); the VMMCALL exit is not
  pushed. On real silicon/KVM the R-only mapping is never relaxed and Dom0's
  own PT-write store traps as well.
- **Intel VMX**: same builders/validator/trap handling compiled into
  `kernel.elf` (including the `.code32` probe symbol), but VMX cannot execute
  on the dev PC (Hyper-V nested feature-control lock); no Intel SPTM v2
  execution claim. **ARM64**: ownership marks renamed to the shared states
  with the ring frame carved as `AI_PRIVATE`; the 4K guest-PT validator is
  x86_64-only so far.
- **Verified in QEMU TCG only** (OVMF + AMD SVM + strict VT-d + Dom1 AI):
  all four validator negative self-tests, live Dom0/Dom1 table validation,
  `[PASS] SPTM v2 live PT-write trap verified`, 17-record telemetry flow
  (`TRACE_END count=0x11`), Dom1 features `[2,2,1,1,3,256,4,1000]` → logit
  `0x2ed84` (matches Python; advisory), IOMMU gatekeeper/expiry and M1–M3 all
  PASS. Real-silicon AMD-V/AMD-Vi/Intel VT-d remains unverified here; the
  saved 15-record AI trace/`telemetry.npz`/`training-report.json` predate SPTM
  v2 and the model was not retrained. No AMD-Vi/SMMUv3/DART/SPTM hardware
  claim, no VBS/HVCI-protected Windows guest compatibility claim (Hyper-V owns
  Ring -1 there), no EDR drop-in claim. Full transcript: `hypervisor/README-x86.md`.

## IOMMU / DMA fences

Policy in the HV: guest mappings are the fence — device DMA from a guest domain
can only reach pages its stage-2/EPT maps, and HV RAM / locked code are unmapped
or read-only there, so DMA to them faults in hardware. On x86 the hypervisor
includes an Intel VT-d driver (`x86_64/vtd.c`): PCI bus-0 probe, one empty
staging second-level domain per device (unique DID, default-deny), real FRCD
fault decode → revoke + PCI block + ring record, explicit 4 KiB per-device
grants after Dom1's deterministic verdict, and 2 s grant TTL expiry. Verified
in QEMU TCG with `-device intel-iommu,intremap=on` (a verification model of
VT-d, not silicon). AMD-Vi and ARM SMMUv3 drivers are not implemented yet; the
hypervisor contains no USB/NIC/storage stacks, and devices are assigned by the
platform/QEMU while Dom1 is the reporting/policy-verdict domain. (Former
user-mode "DMA mediation/quarantine simulators" are archived; they were policy
mock-ups, not enforcement.)

## AI

The hypervisor core has no ML libraries (TCB rule). The Dom1 watchdog payload
runs a freestanding integer neural scorer (`watchdog/ai/watchdog_ai.c` +
`watchdog_weights.h`, 1,465 parameters: Branch A hardware-trap expert 4→20→14,
Branch B OS/Microsoft telemetry expert 4→24→14, fusion 28→20→1; Q20 first
layers, Q12 deeper layers, 257-entry sigmoid LUT, int64 accumulators, `-mno-sse`,
zero libc). It is trained on 50,000 rows from a pinned preprocessed Microsoft
GUIDE shard blended with 25,000 Ring -1 trap windows bootstrapped from one
**pre-SPTM-v2** 15-record QEMU TCG capture (the saved trace, `telemetry.npz`
and `training-report.json` predate SPTM v2 and were not retrained; the live
SPTM v2 run carries 17 records and scores `[2,2,1,1,3,256,4,1000]` → logit
`0x2ed84`, still 1000/1000 advisory). It only emits an advisory `ai_score`/logit — it
never blocks, grants, or rewrites permissions; deterministic Dom1 device policy
and VT-d/SPTM enforcement remain authoritative. Verified in QEMU TCG with
228/228 bit-exact C/Python parity and ~0.97–1.1 µs/call host latency (last run:
1.031 µs logit / 1.108 µs score over 1,000,000 calls); real GUIDE
held-out test accuracy is 79.27% at 0.278% FPR, so the ≥98.5% accuracy target
is explicitly **unmet** and the model is **not promoted** (`promoted: false`).
Details, metrics and honest limits are in `hypervisor/README-x86.md` Part 3.

## Prior art

Intel VT-x/EPT and ARM VMSAv8 (stage-2) architecture references; Linux KVM's
nested-VMX feature-control handling and stage-2 pgtable definitions (used as
encodings references during bring-up); Apple SPTM concept (EL2 page-table
ownership) adapted here as HV-owned stage-2/EPT ownership for a Windows-class
guest; Xen/KVM device-assignment DMA isolation literature.
