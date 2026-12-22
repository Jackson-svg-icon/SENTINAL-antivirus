# x86_64 bring-up notes — Intel VMX nested-block on the dev PC; AMD SVM + SPTM v2 + strict per-device VT-d gatekeeper + Dom1 spliced AI verified in QEMU TCG

The Intel VMX path (`main.c`) is complete C/asm and boots Multiboot2 → Long Mode →
self-protection checks pass on serial, but stops at VMXON on this particular PC.
The AMD SVM path (`svm.c`, same hypervisor, vendor-dispatched in `kmain`) is
verified end-to-end in QEMU TCG — see "AMD SVM path", "Part 2 — strict
per-device IOMMU gatekeeper", "Part 3 — Dom1 Watchdog AI" and "SPTM v2 — page
ownership + 4K guest page tables" below.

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
  SVM + VT-d + Dom1 AI transcript is the verified path; an AMD host (e.g. the
  AMD + RTX 5060 machine) or a bare-metal Linux/KVM host is still required for
  real-hardware hypervisor validation.
- Real-hardware checks that *were* possible on this PC and passed: the P600 CUDA
  training run (13.895 s) and the native host C/Python parity + latency test
  (228/228 exact, 1.031 µs logit / 1.108 µs score per call on the real i5-7500T).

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
QEMU TCG, as is ARM64 EL2 M3/M4 (see `README.md`).

## AMD SVM path — verified in QEMU TCG (`-cpu EPYC,+svm`)

QEMU TCG implements AMD-V (SVM), so the same x86_64 M1–M3 milestones are verified
there on the AMD path (`svm.c`, `svm_launch.S`, `guest_svm.S`, `guest2_svm.S`;
`kmain` dispatches on CPUID vendor: AuthenticAMD → `svm_main`, GenuineIntel → VMX).
Run: `make run-svm-tcg` (q35, `-accel tcg -cpu EPYC,+svm`, `-device intel-iommu`).
(Early PVH bring-up transcript, before the EFER/CR0/CR4 traps, VT-d v2 and
SPTM v2; state name `DOM0_KERNEL_RX` was renamed `GUEST_CODE` in SPTM v2. The
final binary's full OVMF transcript with 17 ring records, SPTM v2, strict VT-d
and the trained Dom1 AI is in Part 2 below.)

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
- **Tamper traps (Part 3)**: VMCB `intercepts[0]` bits 16/20 are the CR0/CR4 write
  intercepts (verified against Linux `asm/svm.h`; TCG exits with codes 0x10/0x14).
  The handler decodes the CR number from ModRM.reg of the faulting `0F 22 /r`,
  suppresses the write, records `RING_TYPE_CR_TRAP` (type 7: `reason` = exit code,
  `gpa` = CR number), and advances RIP. EFER (`0xC0000080`) write bit in MSRPM byte
  `0x820` bit 1 is set alongside LSTAR. `decode_insn_len` handles `0F 20..23` (MOV
  CRn/DRn) as `i + 2 + modrm_len` (it previously over-advanced by one byte) and the
  fixed 2-byte `0F 30/32/31/05/07` instructions. Every ring record carries the
  ACPI-PM-timer timestamp used for the burst feature and the `[HV] TRACE` dump.

Still not verified on this dev PC: the Intel VMX path end-to-end (blocked by
Hyper-V's nested `IA32_FEATURE_CONTROL` as described above), including its copy
of the Part 2 probe/verdict flow (compiled, not executed).

## Part 2 — strict per-device IOMMU gatekeeper (verified in QEMU TCG, OVMF firmware)

All inside the hypervisor + Dom1, no guest drivers, no JSON/FS. QEMU's
`-device intel-iommu` is a verification vehicle only; the tables programmed are
the real Intel VT-d hardware format.

1. **Probe + staging** (`x86_64/pci.c`, `hv_probe_pci_devices()` in `main.c`):
   after the second-level tables are built and before Dom0 launches, scan PCI
   bus 0 via ports 0xCF8/0xCFC, push one `RING_TYPE_DEVICE_PROBE` (type 4)
   record per device (`gpa` = BDF, `reason` = vendor:device, `aux` =
   class-code dword), and call `vtd_stage_device()` for each. Every device gets
   its own **empty staging domain**: unique hypervisor-assigned DID (`0x100 +
   slot`), its own 4-level second-level table (PML4/PDPT/PD/PT, all entries
   non-present = default-deny) and a present legacy context entry pointing at
   that table. There is no shared identity domain and no pass-through.
2. **Real DMA fault** (`vtd_selftest_fault()`, `vtd_poll_faults()`): QEMU's
   `edu` device (`1234:11e8`, bus 0 devfn 0x18, BAR0 0x81000000) is programmed
   to DMA-read IOVA `0x0dead000` while still in its empty staging domain. VT-d
   records the translation fault in FRCD (`0x220`/`0x228`); `vtd_poll_faults()`
   decodes SID, reason and faulting IOVA, clears F (W1C), revokes any grants,
   clears the device's PCI command register (I/O + memory + bus-master) and
   pushes `RING_TYPE_DMA_FAULT` (type 5: `gpa` = faulting IOVA, `reason` =
   FRCD reason, `aux` = SID | read<<16). Serial: `[VTD] DMA fault: sid=0x18
   reason=0x6 iova=0xdead000 read` → `[PASS] VT-d real DMA fault caught
   (staging default-deny, ring notified)`.
3. **Dom1 policy** (`guest2_svm.S` / `guest2.S`): drains the ring until
   `head == tail`, applies the deterministic device-class policy (allow base
   class 0x06 bridge, 0x03 display, 0x01 mass storage; quarantine everything
   else) and writes `{bdf, action, did, class_code}` verdicts into the shared
   page at `0xC00` (`struct verdict_area`). The Dom1 `did` field is advisory
   only; the hypervisor assigns DIDs itself. Dom1 also accumulates all eight
   Part 3 features from the ring records (NPF read/write, LSTAR/EFER writes, DMA
   faults, device-class mismatches, PM-timer burst, CR/MSR tamper count, entity
   score) and runs the compiled integer AI scorer — advisory only, never
   changes a verdict (see Part 3).
4. **Enforce** (`vtd.c`, `vtd_apply_verdicts()`): on Dom1's `VMMCALL(0xDEAD)`:
   - ALLOW → one explicit 4 KiB grant (`vtd_grant_page`) into that device's own
     second-level table: `sptm_dma_allow(pa, 4096)` (DOM0_DATA → DMA_ALLOWED),
     PT entry `R|W|pa`, device-selective CCMD invalidation + global IOTLB
     flush. Grant IOVA is `0x4000000 + slot*2 MiB` → PA `0x810000 + slot*4096`;
     every other entry stays non-present. Context entry, S2 root, the single PT
     entry, SPTM state and PCI command state are read back before `[PASS]`.
   - QUARANTINE → keep the empty staging domain, revoke any grant, clear the
     PCI command register (I/O + memory + bus-master = 0) so the device cannot
     initiate DMA; the context entry stays present pointing at the empty S2
     table.
5. **Grant expiry**: every grant carries a TTL (2 s on the ACPI PM timer =
   7,159,090 ticks). `vtd_tick()` runs in the exit dispatch; an expired grant
   is revoked (PT entry cleared + SPTM restored to DOM0_DATA + flush), the
   device is PCI-blocked and `RING_TYPE_DMA_GRANT_EXPIRED` (type 6) is pushed.
   `vtd_refresh_grant(bdf)` extends a grant. `vtd_verify_expiry()` waits for
   the TTL after the verdicts are applied and checks every allowed device:
   `[PASS] VT-d grant expiry verified: allowed=0x4 expired=0x4 revoked=0x4
   blocked=0x4 sptm_restored=0x4`.

Run: `make -C x86_64 run-svm-efi` (q35, OVMF pflash, GRUB-EFI ISO, `-accel tcg
-cpu EPYC,+svm -device intel-iommu,intremap=on -device edu`, 512 MiB).

Verified serial transcript (real run, 2026-12-22, SPTM v2 binary with
trained weights; OVMF/GRUB lines before the hypervisor banner omitted):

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
hsave_pa=0x27a000
[PASS] HSAVE configured
[PASS] NPT built (HV RAM unmapped, payload R+X, PT pages R-only NX)
[PASS] SPTM validator rejects retargeted data->code leaf (0x810000->0x800000) err_gva=0x810000 err_code=0x8
[PASS] SPTM validator rejects NX-marked code leaf (0x800000) err_gva=0x800000 err_code=0x8
[PASS] SPTM validator rejects PS huge page in guest PD[4] err_gva=0x800000 err_code=0x3
[PASS] SPTM validator rejects non-writable guest PT leaf (0x830000) err_gva=0x830000 err_code=0x4
[PASS] SPTM validator Dom0 tables leaves=0xf00 mapped=0x7a2 dead=0x75e violations=0
[PASS] SPTM validator Dom1 tables leaves=0xf00 mapped=0x5e dead=0xea2 violations=0
[INFO] QEMU TCG detected: Dom0/Dom1 PT pages mapped RW NX in NPT for paged guests
       (TCG page walker probes PTEs with write access; R-only NPT PT trap
        is verified live by the paging-off probe guest after Dom0)
[VTD] stage bdf=0x0 did=0x100 s2=0x157000 (own empty domain, default-deny)
[HV] PCI device bdf=0x0 id=0x808629c0 class=0x6000000
[VTD] stage bdf=0x8 did=0x101 s2=0x15b000 (own empty domain, default-deny)
[HV] PCI device bdf=0x8 id=0x12341111 class=0x3000002
[VTD] stage bdf=0x10 did=0x102 s2=0x15f000 (own empty domain, default-deny)
[HV] PCI device bdf=0x10 id=0x808610d3 class=0x2000000
[VTD] stage bdf=0x18 did=0x103 s2=0x163000 (own empty domain, default-deny)
[HV] PCI device bdf=0x18 id=0x123411e8 class=0xff0010
[VTD] stage bdf=0xf8 did=0x104 s2=0x167000 (own empty domain, default-deny)
[HV] PCI device bdf=0xf8 id=0x80862918 class=0x6010002
[VTD] stage bdf=0xfa did=0x105 s2=0x16b000 (own empty domain, default-deny)
[HV] PCI device bdf=0xfa id=0x80862922 class=0x1060102
[VTD] stage bdf=0xfb did=0x106 s2=0x16f000 (own empty domain, default-deny)
[HV] PCI device bdf=0xfb id=0x80862930 class=0xc050002
[HV] device probes queued=0x7
[VTD] edu bdf=0x18 bar0=0x81000000
[VTD] DMA fault: sid=0x18 reason=0x6 iova=0xdead000 read
[PASS] VT-d fault handled: revoked+blocked bdf=0x18 pci_cmd=0x0
[PASS] VT-d real DMA fault caught (staging default-deny, ring notified)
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
[PASS] SPTM v2 post-trap validator: Dom0 tables unchanged (leaves=0xf00 mapped=0x7a2 dead=0x75e violations=0)
[PASS] PT-probe guest VMMCALL exit
[PASS] SPTM v2 live PT-write trap verified (GUEST_PT page R-only in NPT, tables unchanged)
[HV] telemetry trap_count=0x9 burst_rate_us=0x1a8 pm_port=0x608
[HV] TRACE seq=0x1 type=0x4 reason=0x808629c0 gpa=0x0 aux=0x6000000 dt_ticks=0x0
[HV] TRACE seq=0x2 type=0x4 reason=0x12341111 gpa=0x8 aux=0x3000002 dt_ticks=0x0
[HV] TRACE seq=0x3 type=0x4 reason=0x808610d3 gpa=0x10 aux=0x2000000 dt_ticks=0x0
[HV] TRACE seq=0x4 type=0x4 reason=0x123411e8 gpa=0x18 aux=0xff0010 dt_ticks=0x0
[HV] TRACE seq=0x5 type=0x4 reason=0x80862918 gpa=0xf8 aux=0x6010002 dt_ticks=0x0
[HV] TRACE seq=0x6 type=0x4 reason=0x80862922 gpa=0xfa aux=0x1060102 dt_ticks=0x0
[HV] TRACE seq=0x7 type=0x4 reason=0x80862930 gpa=0xfb aux=0xc050002 dt_ticks=0x0
[HV] TRACE seq=0x8 type=0x5 reason=0x6 gpa=0xdead000 aux=0x10018 dt_ticks=0x0
[HV] TRACE seq=0x9 type=0x3 reason=0x81 gpa=0x0 aux=0x1 dt_ticks=0x107a
[HV] TRACE seq=0xa type=0x2 reason=0x7c gpa=0xc0000082 aux=0x1 dt_ticks=0x432
[HV] TRACE seq=0xb type=0x2 reason=0x7c gpa=0xc0000080 aux=0x1 dt_ticks=0x26f
[HV] TRACE seq=0xc type=0x7 reason=0x10 gpa=0x0 aux=0x0 dt_ticks=0x56f
[HV] TRACE seq=0xd type=0x7 reason=0x14 gpa=0x4 aux=0x0 dt_ticks=0x420
[HV] TRACE seq=0xe type=0x1 reason=0x400 gpa=0x800000 aux=0x100000007 dt_ticks=0x3d7
[HV] TRACE seq=0xf type=0x1 reason=0x400 gpa=0x870000 aux=0x100000004 dt_ticks=0x6cc
[HV] TRACE seq=0x10 type=0x1 reason=0x400 gpa=0x100000 aux=0x100000004 dt_ticks=0x42e
[HV] TRACE seq=0x11 type=0x1 reason=0x400 gpa=0x832000 aux=0x100000007 dt_ticks=0x0
[HV] TRACE_END count=0x11
[SENTINEL] launching Dom1 watchdog (SVM)...
[DOM1] trap type=0x0000000000000004 reason=0x00000000808629c0 gpa=0x0000000000000000 seq=0x0000000000000001
[DOM1] verdict bdf=0x0000000000000000 class=0x0000000006000000 -> allow
[DOM1] trap type=0x0000000000000004 reason=0x0000000012341111 gpa=0x0000000000000008 seq=0x0000000000000002
[DOM1] verdict bdf=0x0000000000000008 class=0x0000000003000002 -> allow
[DOM1] trap type=0x0000000000000004 reason=0x00000000808610d3 gpa=0x0000000000000010 seq=0x0000000000000003
[DOM1] verdict bdf=0x0000000000000010 class=0x0000000002000000 -> quarantine
[DOM1] trap type=0x0000000000000004 reason=0x00000000123411e8 gpa=0x0000000000000018 seq=0x0000000000000004
[DOM1] verdict bdf=0x0000000000000018 class=0x0000000000ff0010 -> quarantine
[DOM1] trap type=0x0000000000000004 reason=0x0000000080862918 gpa=0x00000000000000f8 seq=0x0000000000000005
[DOM1] verdict bdf=0x00000000000000f8 class=0x0000000006010002 -> allow
[DOM1] trap type=0x0000000000000004 reason=0x0000000080862922 gpa=0x00000000000000fa seq=0x0000000000000006
[DOM1] verdict bdf=0x00000000000000fa class=0x0000000001060102 -> allow
[DOM1] trap type=0x0000000000000004 reason=0x0000000080862930 gpa=0x00000000000000fb seq=0x0000000000000007
[DOM1] verdict bdf=0x00000000000000fb class=0x000000000c050002 -> quarantine
[DOM1] trap type=0x0000000000000005 reason=0x0000000000000006 gpa=0x000000000dead000 seq=0x0000000000000008
[DOM1] trap type=0x0000000000000003 reason=0x0000000000000081 gpa=0x0000000000000000 seq=0x0000000000000009
[DOM1] trap type=0x0000000000000002 reason=0x000000000000007c gpa=0x00000000c0000082 seq=0x000000000000000a
[DOM1] trap type=0x0000000000000002 reason=0x000000000000007c gpa=0x00000000c0000080 seq=0x000000000000000b
[DOM1] trap type=0x0000000000000007 reason=0x0000000000000010 gpa=0x0000000000000000 seq=0x000000000000000c
[DOM1] trap type=0x0000000000000007 reason=0x0000000000000014 gpa=0x0000000000000004 seq=0x000000000000000d
[DOM1] trap type=0x0000000000000001 reason=0x0000000000000400 gpa=0x0000000000800000 seq=0x000000000000000e
[DOM1] trap type=0x0000000000000001 reason=0x0000000000000400 gpa=0x0000000000870000 seq=0x000000000000000f
[DOM1] trap type=0x0000000000000001 reason=0x0000000000000400 gpa=0x0000000000100000 seq=0x0000000000000010
[DOM1] trap type=0x0000000000000001 reason=0x0000000000000400 gpa=0x0000000000832000 seq=0x0000000000000011
[DOM1] watchdog consumed all traps, signalling host
[DOM1] AI features npf_read=0x0000000000000002 npf_write=0x0000000000000002 lstar_wr=0x0000000000000001 dma_f=0x0000000000000001 class_mm=0x0000000000000003 burst_us=0x0000000000000100 tamper=0x0000000000000004 entity=0x00000000000003e8
[DOM1] AI anomaly score=1000/1000 logit_q12=0x000000000002ed84 threshold_q12=0x0000000000002e8f anomalous=1 (advisory; deterministic policy + SPTM/VT-d authoritative)
[PASS] VMMCALL trap from guest
[GUEST] payload signalled end
[IOMMU] applying strict per-device verdicts count=0x7 done=1
[PASS] IOMMU allow bdf=0x0 class=0x6000000 did=0x100 s2_root=0x157000 iova=0x4000000 pa=0x810000 ctx_lo=0x157001 ctx_hi=0x10002 sptm=0x5 pt_entries=1
[PASS] IOMMU allow bdf=0x8 class=0x3000002 did=0x101 s2_root=0x15b000 iova=0x4200000 pa=0x811000 ctx_lo=0x15b001 ctx_hi=0x10102 sptm=0x5 pt_entries=1
[PASS] IOMMU quarantine bdf=0x10 class=0x2000000 did=0x102 staging_s2=0x15f000 ctx_lo=0x15f001 ctx_hi=0x10202 pci_cmd=0x0 grants=0 blocked
[PASS] IOMMU quarantine bdf=0x18 class=0xff0010 did=0x103 staging_s2=0x163000 ctx_lo=0x163001 ctx_hi=0x10302 pci_cmd=0x0 grants=0 blocked
[PASS] IOMMU allow bdf=0xf8 class=0x6010002 did=0x104 s2_root=0x167000 iova=0x4800000 pa=0x814000 ctx_lo=0x167001 ctx_hi=0x10402 sptm=0x5 pt_entries=1
[PASS] IOMMU allow bdf=0xfa class=0x1060102 did=0x105 s2_root=0x16b000 iova=0x4a00000 pa=0x815000 ctx_lo=0x16b001 ctx_hi=0x10502 sptm=0x5 pt_entries=1
[PASS] IOMMU quarantine bdf=0xfb class=0xc050002 did=0x106 staging_s2=0x16f000 ctx_lo=0x16f001 ctx_hi=0x10602 pci_cmd=0x0 grants=0 blocked
[PASS] IOMMU GATEKEEPER COMPLETE (strict): allowed=0x4 quarantined=0x3 distinct_s2=0x7 shared_s2=0x0
[IOMMU] verdicts applied=0x7
[PASS] VT-d grant expired bdf=0x0 did=0x100 elapsed_ticks=0x6ff972 pci_cmd=0x0 sptm=0x1 (revoked+blocked)
[PASS] VT-d grant expired bdf=0x8 did=0x101 elapsed_ticks=0x6ffdf3 pci_cmd=0x0 sptm=0x1 (revoked+blocked)
[PASS] VT-d grant expired bdf=0xf8 did=0x104 elapsed_ticks=0x6fe74e pci_cmd=0x0 sptm=0x1 (revoked+blocked)
[PASS] VT-d grant expired bdf=0xfa did=0x105 elapsed_ticks=0x6fe1f9 pci_cmd=0x0 sptm=0x1 (revoked+blocked)
[PASS] VT-d grant expiry verified: allowed=0x4 expired=0x4 revoked=0x4 blocked=0x4 sptm_restored=0x4
[PASS] MILESTONE3 COMPLETE (SVM Dom1)
```

Devices seen on this q35/OVMF/TCG machine (7): 00:00.0 host bridge 8086:29c0
(0600) allow, 00:01.0 stdvga 1234:1111 (0300) allow, 00:02.0 e1000 NIC
8086:10d3 (0200) quarantine, 00:03.0 edu 1234:11e8 (ff00) quarantine (it first
faults in staging and is blocked by the fault handler), 00:1f.0 ISA bridge
8086:2918 (0601) allow, 00:1f.2 SATA AHCI 8086:2922 (0106) allow, 00:1f.3
SMBus 8086:2930 (0c05) quarantine. Each allowed device's context entry points
at its own S2 root (`ctx_lo = s2_root | 1`, e.g. `0x157001`), `ctx_hi = AW(2) |
DID<<8` (`0x10002` for DID 0x100); the PT has exactly one present entry
(`pa | R|W`) at the device's own IOVA, and SPTM reports `0x5` (DMA_ALLOWED).
Quarantined devices keep a present context entry pointing at their empty
staging table and read back `pci_cmd=0x0` (I/O, memory and bus-master
disabled).

Scope / honesty notes / limits:
- Verified in QEMU TCG (`-device intel-iommu`), which is a verification model
  of VT-d, not real silicon. Real-hardware enforcement still has to be
  re-verified on an Intel VT-d or AMD-Vi host; there is no AMD-Vi driver yet
  (AMD-Vi and ARM SMMUv3 are the next IOMMU targets). The AMD + RTX 5060 PC is
  not reachable from this session; on the available Intel i5-7500T PC (Windows +
  Hyper-V) the real-silicon WSL2-KVM and WHPX runs reach VMXON and are denied by
  Hyper-V's feature-control lock (see "Real-hardware attempt" above).
- Current limits: PCI bus 0..3 context tables (the probe scans bus 0), up to 32
  tracked devices, 4 KiB second-level pages, one 2 MiB IOVA region per device
  with one explicitly granted 4 KiB page per allowed device, a single root
  table, legacy mode (no scalable-mode PASID, no nested translation), and no
  interrupt remapping (`FECTL.IM` masks fault interrupts; faults are polled).
- The `edu` DMA fault is a real VT-d translation fault on the emulated IOMMU
  (FRCD reason 6 = non-present second-level entry) and travels the same
  FRCD → ring → Dom1 path a hardware fault would. It is fault injection via a
  verification device, not a guest driver doing DMA; no real NIC/SATA data
  path is exercised.
- The `[DOM1] AI anomaly score=...` line is advisory only; see Part 3 for the
  spliced model, its real GUIDE + QEMU-trap dataset, honest metrics and limits
  (the 98.5% accuracy target is **unmet** on real GUIDE data; the model is
  explicitly `promoted: false`). Deterministic Dom1 policy and VT-d/SPTM
  enforcement remain authoritative.
- The Intel VMX copy of the flow is compiled but not executed here (same
  nested-VMX block as above).
- `make run-svm-tcg` (PVH `-kernel`, no firmware) has no patched RSDP in RAM:
  `vtd_init()` prints `[VTD] no RSDP found (ACPI scan)`, `vtd_apply_verdicts()`
  returns 0, and the M1–M3 transcript still passes.

## Part 3 — Dom1 Watchdog AI: spliced two-branch integer model (verified in QEMU TCG)

The Dom1 payload runs a freestanding integer neural scorer (`watchdog/ai/watchdog_ai.c`
+ `watchdog_weights.h`). It only writes `ai_score` / logit into the Dom1 telemetry
output for humans/ring consumers; it never blocks, grants, or changes a verdict.

### Architecture — 1,465 parameters (exact, not padded to "~1,537")

| Block | Inputs | Layers | Params |
|---|---|---|---|
| Branch A "Hardware Trap Expert" | `npf_read_faults, npf_write_faults, lstar_msr_writes, dma_faults` | 4→20 (Q20, folded train mean/std) → ReLU → 20→14 (Q12) → ReLU | 394 |
| Branch B "OS & Microsoft Telemetry Expert" | `device_class_mismatch, alert_burst_rate_us, tamper_flag_count, entity_anomaly_score` | 4→24 (Q20, folded train mean/std) → ReLU → 24→14 (Q12) → ReLU | 470 |
| Fusion head | concat(A, B) = 28 | 28→20 (Q12) → ReLU → 20→1 (Q12 logit) | 601 |

`394 + 470 + 601 = 1,465` parameters; `train_fast.py` asserts the layer shapes sum
to exactly 1,465. The user's brief estimated "~1,537"; nothing was added to inflate
the count.

### Data — 75,000 balanced rows (`watchdog/ai/data/telemetry.npz`, sha256 `97b9b6f5…359e`)

- **50,000 Microsoft GUIDE rows (25,000 confirmed TruePositive / 25,000 BP+FP benign).**
  Source: public, unauthenticated preprocessed GUIDE shard `malakfaour/SOC-Intelligence`
  pinned at commit `9fd1cdac17152fe0048fcc68c1d9c53d5c7b892a`,
  `data/processed/v1/X_{train,val,test}.csv` + `y_{train,val,test}.csv` (99,475 rows
  total, 44 columns, ~50 MB; SHA-256s, byte sizes and URLs in
  `watchdog/ai/data/dataset-meta.json`). Not the multi-GB raw GUIDE archive.
  Labels per upstream doc: `TP→2` (malicious/incident), `BP→1`, `FP→0` (benign).
  Rows are pooled and sampled without replacement (seed 2026). Split is
  incident-grouped (`hash = (IncidentId * 2654435761) mod 2^32`, `bucket = hash mod 100`:
  train <70, val 70..84, test ≥85) so one incident never crosses splits.
- **Branch B GUIDE adapter** (fit on the sampled GUIDE train split only):
  - `alert_burst_rate_us` = power-of-two bucket of `1_000_000 // alerts_in_incident`
    (`alerts_in_incident` = rows sharing that IncidentId across the full 99,475-row shard).
  - `tamper_flag_count` = count of zero/missing values among 8 critical telemetry fields
    (`OrgId, IncidentId, IpAddress, State, City, CountryCode, AlertTitle, DetectorId`).
  - `device_class_mismatch` = count of zero values among 10 device-context fields
    (`DeviceId, DeviceName, OSFamily, OSVersion, RegistryKey, RegistryValueName,
    RegistryValueData, ApplicationId, ApplicationName, NetworkMessageId`).
  - `entity_anomaly_score` = 0..1000 rounded sigmoid of a smoothed categorical
    Naive-Bayes logit over 35 curated alert/entity fields (alpha=5, no prior term;
    incident-grouped 5-fold OOF within the train split, full-train fit applied to
    val/test). For GUIDE rows this is a deterministic projection, not a live OS sensor.
  - Branch A inputs are **zero** for all GUIDE rows (no hypervisor traps exist there).
- **25,000 Ring -1 trap-window rows**, bootstrapped deterministically (seed 2043) from
  **one** real 15-record QEMU TCG capture (`watchdog/ai/data/qemu_ring_trace.txt`,
  sha256 `bc4baf5f…e873`): 12,500 malicious windows (cyclic length 1–4 anchored on a
  violation: NPF, DMA fault, CR0/CR4 trap, or LSTAR/EFER write) + 12,500 benign windows
  (uniform over the 23 distinct contiguous non-violation windows length 1–4).
  **This capture predates SPTM v2**: it has 15 records (one NPF write, one NPF read).
  The saved `telemetry.npz`, `qemu_ring_trace.txt` and `training-report.json` are
  unchanged and were **not** regenerated or retrained after SPTM v2; the live SPTM v2
  run now carries 17 records (two extra NPF traps: Dom0 AI-private read and the
  paging-off GUEST_PT write probe). All model metrics below therefore describe the
  pre-SPTM-v2 15-record capture and are reported separately from the live SPTM v2
  inference result.
  Window features follow Dom1 accumulation; `alert_burst_rate_us` buckets the mean
  ACPI-PM-timer delta (3,579,545 Hz) over timed non-probe records; `entity_anomaly_score`
  uses the same `watchdog_ai_finalize_features()` rule as live Dom1.
  **Only 37 distinct malicious and 23 distinct benign windows exist (32 unique feature
  vectors: 28 malicious, 4 benign)** — these are NOT 25,000 independent hardware events.
- Combined splits: train 53,276 (26,891 mal / 26,385 ben), val 10,979 (5,337 / 5,642),
  test 10,745 (5,272 / 5,473). GUIDE: 35,776 / 7,229 / 6,995. Trap: 17,500 / 3,750 / 3,750.

### Training (real run, 2026-12-21; `watchdog/ai/training-report.json`)

- `watchdog/ai/train_fast.py`: float32 on **Quadro P600** (CUDA, torch 2.9.1+cu126),
  `batch_size=2048`, AdamW + cosine annealing LR (lr 3e-3, weight_decay 1e-4, 100 epochs,
  seed 2026), BCEWithLogitsLoss → **13.895 s** (< 30 s budget).
- **Threshold calibration:** maximize accuracy on the combined held-out validation split
  subject to FPR < 0.5% evaluated on the real Microsoft GUIDE benign validation rows
  (trap benign rows have zero FPs and would otherwise dilute the denominator):
  **`threshold_q12 = 11919` (logit 2.9099, score 948)**, val GUIDE FPR 16/3767 = 0.425%.
  - GUIDE-only diagnostic calibration picks the same `11919`.
  - Combined-only calibration picks `10605` (score 930) but its GUIDE test FPR is 0.639%
    (> 0.5%), so it is **not** deployed; both diagnostics are kept in the report.
- Quantized held-out metrics at threshold 11919:

| Split | Combined acc / FPR | Microsoft GUIDE acc / FPR / recall | QEMU trap windows acc / FPR |
|---|---|---|---|
| val | 86.91% / 0.28% | 80.12% / 0.425% / 58.95% | 100% / 0% |
| test | 86.51% / 0.18% | **79.27% / 0.278% / 57.61%** | 100% / 0% |

  Test confusion: combined TP 3832 / TN 5463 / FP 10 / FN 1440; GUIDE TP 1957 / TN 3588 /
  FP 10 / FN 1440; trap TP 1875 / TN 1875. Float32 at 0.5 (uncalibrated): test combined
  93.05% (FPR 5.70%), GUIDE 89.32% (FPR 8.67%, recall 87.19%), trap 100%.
- **Target honesty:** the ≥98.5% accuracy + <0.5% FPR target is **UNMET on real data**.
  The <0.5% FPR target is met on real GUIDE test (0.278%), but accuracy is 79.27%
  (float@0.5 reaches 89.32% only at 8.67% FPR). The 100% figure appears only on the
  bootstrapped QEMU trap windows, which are near-perfect by construction.
  `target_assessment.overall_met=false`, `promoted=false`.
- Quantization error (test): |Q12 − float·4096| mean 814.15 (0.199 logit), p50 171.18,
  p99 3522.47, max 5578.09; score |diff| mean 20.3, p99 147, max 255; test prediction
  agreement at threshold 98.91%.

### Integer inference, parity, latency, footprint

- `watchdog_ai.c`/`watchdog_weights.h`: `-mno-sse -mno-mmx -mno-avx`, `-ffreestanding
  -nostdlib`, int64 accumulators, zero libc. Q20 first layers fold train-split
  normalization (`ha1 = relu((sum(w·x) + 128) >> 8)`); Q12 deeper layers use
  `ai_rshift_round(sum, 12) + bias` (round half away from zero) then ReLU; 257-entry
  Q12 sigmoid LUT over logit [-8, 8] in 1/16 steps; calibrated threshold in `.guest2.ro`.
- Object check: `watchdog_ai.o` contains no XMM/YMM/ZMM/x87 instructions and has
  **0 undefined symbols** (only local calls to its own helpers).
- Host test (`test_watchdog_ai.c`): **228/228 vectors bit-exact** (Q12 logit, 0..1000
  score, anomalous flag) against the Python integer reference; `bucket_burst_us` 18/18;
  `finalize_features` live raw vector `[1,1,1,1,3,0x244,4,0] → [1,1,1,1,3,512,4,1000]`,
  idempotent and clamped; **latency ~0.97–1.1 µs/call** across host runs (last run:
  `watchdog_ai_logit_q12` 1.031 µs, `watchdog_ai_score` 1.108 µs over 1,000,000 calls,
  gcc -O2 on the real i5-7500T; budget < 5 µs/call).
- Footprint: weights 1,465 × 4 = **5,860 B** (5.72 KiB); sigmoid LUT 1,028 B; threshold
  4 B; `.guest2.ro` = **6,892 B** (6.73 KiB, so > 6 KiB once the LUT/threshold are
  included — reported exactly, not rounded down); entire Dom1 payload **9,664 B**
  (`__dom1_start=0x880000`, `__dom1_end=0x8825c0`), threshold at `0x880ab0`.
  Weights SHA-256 `f9e889e05a1a634f0751b0c1671968b9a3d97bf169ca073798a216d03e0f13e3`;
  rodata SHA-256 `cdfed46d3db8f6c8e3eddc4f45f3bddec536df14c9d128fcf3c3639149408794`.

### Live Dom1 verification (in the SPTM v2 transcript above)

- The 17 ring records are: 7 device probes, the edu DMA fault (type 5), VMMCALL (type 3),
  LSTAR WRMSR (type 2, `gpa=0xc0000082`), EFER WRMSR (type 2, `gpa=0xc0000080`),
  CR0 (type 7, `reason=0x10 gpa=0`), CR4 (type 7, `reason=0x14 gpa=4`), and four NPF
  traps (type 1): code write `0x800000` (GUEST_CODE), AI-private read `0x870000`
  (AI_PRIVATE), HV-RAM read `0x100000` (HV_PRIVATE), and the paging-off probe guest's
  GUEST_PT write `0x832000` (seq 0x11, pushed untimed: `dt_ticks=0`, included in
  feature counts but not in the Dom0 burst-timing window). `hv_telemetry_finalize()`
  dumps the same 17 records as `[HV] TRACE …` for offline dataset parity.
- Live Dom1 features: `npf_read=2 npf_write=2 lstar_wr=1 dma_f=1 class_mm=3
  burst_us=0x100 (256) tamper=4 entity=0x3e8 (1000)` — raw `burst_rate_us=0x1a8`
  (424 µs, `trap_count=0x9`: DMA fault + 8 timed Dom0 traps) buckets down to 256.
  (TCG PM-timer deltas vary slightly per run.)
- Python integer reference for the live vector `[2,2,1,1,3,256,4,1000]` is logit
  `191876 = 0x2ed84` (score 1000/1000, anomalous=1). Dom1 printed:
  `[DOM1] AI anomaly score=1000/1000 logit_q12=0x000000000002ed84
  threshold_q12=0x0000000000002e8f anomalous=1 (advisory; deterministic policy +
  SPTM/VT-d authoritative)` — exact match. All gatekeeper and grant-expiry PASS
  lines are unchanged: the AI does not influence enforcement.
- The saved 15-record pre-SPTM-v2 run scored `[1,1,1,1,3,256,4,1000]` →
  `logit_q12=0x1b17d` (score 1000/1000); that result and all dataset/training metrics
  in this section predate SPTM v2 and are kept separate from the live SPTM v2 result.

### Honest limits (Part 3)

- Verified in **QEMU TCG only**; no real-silicon SVM/VT-d/AI timing run yet.
- Trap-window metrics are near-perfect by construction: 25,000 rows bootstrapped from
  ONE 15-record QEMU capture (37 malicious / 23 benign distinct windows, 32 unique
  feature vectors). They are not evidence of real-world detection.
- GUIDE rows are a third-party preprocessed shard (frequency-encoded categoricals,
  label-encoded IDs), not raw GUIDE; the 4-input adapter projection caps real accuracy
  around 90% at ~9% FPR and ~80% at <0.5% FPR. The ≥98.5% accuracy target is unmet and
  the model is explicitly **not promoted** (`promoted: false`); `train_real.py`'s
  ≥30 real-good + ≥30 real-bad per-kind promotion gate has not been passed.
- Combined metrics mix 66.7% real GUIDE rows with 33.3% bootstrapped trap rows and are
  not a real-world accuracy estimate.
- No AMD-Vi, ARM SMMUv3, DART or SPTM hardware claim; no EDR drop-in claim. No
  VBS/HVCI-protected Windows guest compatibility claim (Hyper-V owns Ring -1
  under VBS/HVCI; a third-party L0 cannot simply coexist with it). The AI is
  advisory only and deterministic VT-d/SPTM/Dom1 policy remains authoritative.
- The model, saved 15-record trace, `telemetry.npz` and `training-report.json`
  all predate SPTM v2 and were not retrained/regenerated; the live SPTM v2
  transcript scores 17 records (`[2,2,1,1,3,256,4,1000]` → `0x2ed84`) with the
  same frozen weights.

## SPTM v2 — page ownership + 4K guest page tables (verified in QEMU TCG)

SPTM v2 replaces the earlier 2 MiB guest identity map with real 4 KiB guest
page tables and a composed ownership validator (`common/sptm.{c,h}`,
`x86_64/guestmem.h`, `x86_64/main.c`, `x86_64/svm.c`).

### Ownership states

`common/sptm.h` defines seven states for every 4 KiB frame in `[0, 2 GiB)`:
`FREE=0`, `GUEST_DATA=1`, `GUEST_CODE=2`, `GUEST_PT=3`, `AI_PRIVATE=4`,
`DMA_ALLOWED=5`, `HV_PRIVATE=6`. Locked states (`HV_PRIVATE`, `AI_PRIVATE`,
`GUEST_CODE`, `GUEST_PT`) cannot be reassigned by `sptm_set_range`;
`DMA_ALLOWED` can only be entered from `FREE`/`GUEST_DATA` and can only revert
to `GUEST_DATA`. `guestmem_mark_sptm()` marks HV RAM `[1 MiB, 8 MiB)` as
`HV_PRIVATE` with the trap-ring frame carved out as `AI_PRIVATE`; Dom0 code
(`0x800000..0x810000`) is `GUEST_CODE`, Dom0 data `GUEST_DATA`, and Dom0's 11
guest-PT pages (`0x830000..0x83B000`) are `GUEST_PT`. Dom1's ring GPA window
(`0x870000`), code (`0x880000..0x890000`), GDT/IDT (`0x8A0000..0x8A2000`) and
64-page stack (`0x8F0000..0x930000`) are `AI_PRIVATE`; Dom1's 11 guest-PT
pages (`0x8C0000..0x8CB000`) are `GUEST_PT`.

### 4 KiB guest page tables

`build_guest_tables()` builds two 4-level 4K tables in the same format:
- Dom0: PML4 `0x830000`, PDPT `0x831000`, PD `0x832000`, 8 PTs
  `0x833000..0x83B000` (11 `GUEST_PT` pages).
- Dom1: PML4 `0x8C0000`, PDPT `0x8C1000`, PD `0x8C2000`, 8 PTs
  `0x8C3000..0x8CB000` (11 `GUEST_PT` pages).

They identity-map `[0x100000, 0x1000000)` with 4 KiB leaves; the low 1 MiB is
non-present. Leaves are `P|RW|A|D` (`0x63`), `NX=0` only for code
(`0x800000..0x810000` in Dom0, `0x880000..0x890000` in Dom1), `NX=1` for data
and PT pages. A/D are pre-set and non-leaf entries are `P|RW|A|D` with `PS=0`
(QEMU TCG's walker writes the D bit on every level for a store; real hardware
ignores D on non-leaf entries). Guest `RW=1` is kept even on code and PT pages
so guest tamper writes reach NPT/EPT and trap instead of being stopped by the
guest's own page tables.

### Second-level permissions and validation

- NPT/EPT map guest code `R+X` (W=0), guest data `RW NX`, and every guest-PT
  page **R-only NX with A|D pre-set** (`npt_pt_ro()` / EPT `0x1|NX`), so any
  guest write to a page table traps. Dom1-private GPA ranges are unmapped in
  Dom0's NPT/EPT (`Present=0`), including the ring window at `0x870000`.
- `sptm_validate_guest_pt(guest_root, l2_root, domain, is_ept, &check)` walks
  the guest 4-level table, requires every table page to be owned `GUEST_PT`,
  rejects PS huge pages at any level, requires leaf `P|RW|A|D` (`0x63`) with no
  reserved bits, composes each leaf with the 4-level NPT/EPT (4 KiB leaves
  only; NPT needs U/S and A|D, EPT needs user and A|D), and enforces per-owner
  permissions: `GUEST_CODE` guest-X / l2 R+X / no write; `GUEST_DATA` and
  `DMA_ALLOWED` guest-NX / l2 RW NX; `GUEST_PT` guest-NX / l2 R-only NX; Dom1
  `AI_PRIVATE` code vs data; no foreign owners. It reports
  `leaves/mapped/dead/violations` and the first `err_gva`/`err_code`.
- Four negative self-tests run before any guest: retarget a data leaf to the
  code frame (`err_gva=0x810000 err_code=0x8`), NX-mark the code leaf
  (`err_gva=0x800000 err_code=0x8`), set PS on Dom0 PD[4] (`err_gva=0x800000
  err_code=0x3`), clear RW on the guest PT leaf (`err_gva=0x830000
  err_code=0x4`). Live tables then validate clean: Dom0 `leaves=0xf00
  mapped=0x7a2 dead=0x75e violations=0`; Dom1 `leaves=0xf00 mapped=0x5e
  dead=0xea2 violations=0`.
- Trap handling (SVM and Intel VMX copies) classifies NPF/EPT violations via
  `sptm_check_access()` and prints the owner state: guest code write
  (`0x800000`, `GUEST_CODE`), AI-private read (`0x870000`, `AI_PRIVATE`),
  HV-RAM read (`0x100000`, `HV_PRIVATE`), guest-PT write (`0x832000`,
  `GUEST_PT`). The PT-write path re-runs the validator after the trap and
  requires the Dom0 tables to be unchanged (`leaves=0xf00 mapped=0x7a2
  dead=0x75e violations=0`). An NPF trap-loop guard aborts (`[FAIL] NPF trap
  loop detected`) if the same `gpa`/`err`/`rip` repeats more than 8 times.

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
  to the ring as record seq `0x11` via `hv_ring_push_untimed()` (it is a
  hypervisor self-test, so it counts in the ring/Dom1 features but not in the
  Dom0 burst-timing window; its VMMCALL `RAX=0x51A7` test exit is not pushed).
- On real hardware (or KVM) the probe guest still runs on the strict R-only
  mapping and Dom0's own store also traps; none of the TCG relaxation applies.

SPTM v2 excerpt from the verified OVMF + AMD SVM + strict VT-d run above
(full 143-line transcript in Part 2):

```
[PASS] NPT built (HV RAM unmapped, payload R+X, PT pages R-only NX)
[PASS] SPTM validator rejects retargeted data->code leaf (0x810000->0x800000) err_gva=0x810000 err_code=0x8
[PASS] SPTM validator rejects NX-marked code leaf (0x800000) err_gva=0x800000 err_code=0x8
[PASS] SPTM validator rejects PS huge page in guest PD[4] err_gva=0x800000 err_code=0x3
[PASS] SPTM validator rejects non-writable guest PT leaf (0x830000) err_gva=0x830000 err_code=0x4
[PASS] SPTM validator Dom0 tables leaves=0xf00 mapped=0x7a2 dead=0x75e violations=0
[PASS] SPTM validator Dom1 tables leaves=0xf00 mapped=0x5e dead=0xea2 violations=0
[INFO] QEMU TCG detected: Dom0/Dom1 PT pages mapped RW NX in NPT for paged guests
       (TCG page walker probes PTEs with write access; R-only NPT PT trap
        is verified live by the paging-off probe guest after Dom0)
...
  sptm_state=0x2 (GUEST_CODE)
[PASS] NPF write violation trapped (R+X code locked)
  gpa=0x800000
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
[PASS] SPTM v2 post-trap validator: Dom0 tables unchanged (leaves=0xf00 mapped=0x7a2 dead=0x75e violations=0)
[PASS] PT-probe guest VMMCALL exit
[PASS] SPTM v2 live PT-write trap verified (GUEST_PT page R-only in NPT, tables unchanged)
[HV] telemetry trap_count=0x9 burst_rate_us=0x1a8 pm_port=0x608
...
[HV] TRACE seq=0x11 type=0x1 reason=0x400 gpa=0x832000 aux=0x100000007 dt_ticks=0x0
[HV] TRACE_END count=0x11
[SENTINEL] launching Dom1 watchdog (SVM)...
...
[DOM1] AI features npf_read=0x0000000000000002 npf_write=0x0000000000000002 lstar_wr=0x0000000000000001 dma_f=0x0000000000000001 class_mm=0x0000000000000003 burst_us=0x0000000000000100 tamper=0x0000000000000004 entity=0x00000000000003e8
[DOM1] AI anomaly score=1000/1000 logit_q12=0x000000000002ed84 threshold_q12=0x0000000000002e8f anomalous=1 (advisory; deterministic policy + SPTM/VT-d authoritative)
```

### Honest limits (SPTM v2)

- Verified in **QEMU TCG only** (`-cpu EPYC,+svm`, `-device intel-iommu`,
  OVMF). Real-silicon AMD-V/AMD-Vi and Intel VMX/VT-d validation is still
  outstanding; the Intel VMX copy of SPTM v2 compiles and runs the same
  validator self-tests in code but cannot execute VMXON on the dev PC
  (Hyper-V nested `IA32_FEATURE_CONTROL` lock, above).
- The R-only NPT guest-PT enforcement cannot be exercised on a *paged* guest
  under QEMU TCG by construction (`ptw_translate` above). It is verified live
  by the paging-off probe guest on the strict NPT mapping, and the same
  builders program EPT R-only NX on the Intel path (compiled, not executed).
- ARM64's SPTM marks were renamed to the shared v2 states and the trap-ring
  frame is carved out as `AI_PRIVATE`, but the ARM64 port still uses its
  existing stage-2 layout (no 4K guest-PT validator run yet); no ARM SPTM v2
  claim is made.
- No AMD-Vi, ARM SMMUv3, Apple DART or Apple SPTM hardware claim; this is an
  SPTM-inspired ownership model, not Apple's SPTM. No VBS/HVCI-protected
  Windows guest compatibility claim (Hyper-V owns Ring -1 there; a third-party
  L0 cannot simply coexist with VBS/HVCI), and no EDR drop-in claim.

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
`run-svm-tcg`) or OVMF+GRUB-EFI ISO (`run-svm-efi`).
