# Adversarial dynamic test — synthetic fake-signed-driver / DMA scenario (QEMU TCG only)

> **Honest framing.** SENTINEL is a bare-metal Type-1 hypervisor / integrity-monitor
> **research prototype — not an antivirus or EDR**. This adversarial test is a
> synthetic exercise: Dom0 and Dom1 are freestanding assembly payloads with fixed
> guest layouts, not a Windows guest, not a real driver loader, and not real
> malware. Every result here is **QEMU TCG emulation only** (`-accel tcg
> -cpu EPYC,+svm`); there is **no real-silicon SVM/AMD-Vi validation**. No
> signature-verification engine exists in the hypervisor or guest, and none is
> faked here.

Observed on 2026-12-25 on the dev PC from clean baseline `08647f2` (uncommitted
variant changes), WSL2 user-space QEMU/OVMF/GRUB under `~/qemu-root`.

## Short answer: what was (and was not) flagged

- **Flagged deterministically at the trap/IOMMU layer** (no adversary-specific
  flags, signatures, BDFs or allowlists were given to the monitor):
  - every escalation attempt in the Dom0 payload traps: `WRMSR IA32_LSTAR`,
    `WRMSR IA32_EFER` (MSR bitmap, suppressed), `CR0`/`CR4` writes (intercepts,
    suppressed), writes to R+X code `0x800000` and protected AV `.text`
    `0x8b0000` (NPF write), read of Dom1 AI-private ring `0x870000` (NPF read),
    read of hypervisor RAM `0x100000` (NPF read); VMMCALL exits trap;
  - the Dom0-driven device-DMA attempt produces **4 new Dom0-driven AMD-Vi
    IOPF events** for the QEMU-emulated `edu` device (`devid=0x18 code=0x2
    info=0x2009 iova=0x0 read`), each handled with `revoked+blocked bdf=0x18
    domid=0x102 pci_cmd=0x0` (ring type 5 seq `0x22..0x25`, `dma_f=8` vs `4` in
    baseline/benign); containment is the empty staging I/O table, not a config-
    space filter;
  - the forbidden read of HV RAM stops Dom0 (`MILESTONE1`/`MILESTONE2` complete);
    Dom1 consumes all 40 records and `MILESTONE3 COMPLETE`.
- **Quarantined by class policy, not triggered by behavior:** the explicitly
  added `e1000` NIC (BDF `0x20`, class `0x2000003`), `edu` (`0x18`, `0xff0010`)
  and SMBus (`0xfb`, `0xc050002`) get Dom1 `quarantine` verdicts from the
  pre-existing generic device-class policy (allow base classes `0x06` bridge /
  `0x03` display / `0x01` mass storage; quarantine everything else), applied
  with AMD-Vi default-deny staging after Dom1 runs (devices are already staged
  in empty default-deny tables before Dom0). The same 4-allow / 3-quarantine
  verdicts occur in the **benign contrast** run. This is not a behavior-triggered
  network detection and the test does not claim packet-level exfiltration
  prevention.
- **The AI score does not discriminate here:** the 10-feature integer logit and
  features differ (adversarial `logit_q12=0x9c4a5`, benign `0x400e5`), but the
  displayed score saturates at `1000/1000` and `anomalous=1` for baseline,
  adversarial and benign alike. The AI is advisory-only (`promoted: false`);
  the authoritative results are the deterministic SPTM/NPT/MSR/CR/AMD-Vi actions.
- **No claim about a fake-signed driver being "caught as unsigned":** the bundle
  (`fake_nic_drv.sys`) is static bytes (`MZ`/`PE` + fake signature text) placed in
  `.guest` purely as scenario input; nothing parses or verifies it. What the test
  exercises is hypervisor behavior against an already-privileged Dom0 payload.

## What the variant adds

Paths below are relative to `hypervisor/`. The normal build is untouched:
adv-only code is behind `#ifdef SENTINEL_ADVERSARY` (`x86_64/svm.c`), and the
CTRR policy header is selected by `CTRR_POLICY_ADV` / `CTRR_POLICY_BENIGN`
(`common/ctrr.c`); the normal `ctrr_policy_gen.h` and `kernel_svm.elf` path are
unchanged (re-verified below).

| File | Role |
|---|---|
| `x86_64/guest_adv_svm.S` | New adversarial Dom0 payload (`guest_entry` + `guest_ptprobe_entry`) |
| `x86_64/guest_benign_svm.S` | New benign contrast payload: same bundle/messages, no escalation/DMA/HV reads |
| `x86_64/svm.c` | Adv-only `#ifdef SENTINEL_ADVERSARY` hook `adv_map_edu_bar()`: scans bus 0 for `1234:11e8`, maps one 4 KiB `edu` BAR0 page (`GPA==PA`, RW NX) into Dom0's NPT in the 2..4 GiB PDPT window |
| `common/ctrr.c` | Selects `ctrr_policy_gen_adv.h` when `CTRR_POLICY_ADV` is defined, `ctrr_policy_gen_benign.h` when `CTRR_POLICY_BENIGN` is defined; normal build still includes `ctrr_policy_gen.h` |
| `x86_64/ctrr_policy_gen_adv.h` | Generated + link-verified CTRR policy for the adversarial kernel (`CORE_SIZE 0xe2d5`, core SHA-256 `6d6a0fc5...`; Dom1 `0x1610` and hash unchanged) |
| `x86_64/ctrr_policy_gen_benign.h` | Generated + link-verified CTRR policy for the benign contrast kernel (`CORE_SIZE 0xe2d5`, core SHA-256 `c43962bf...`; Dom1 `0x1610` and hash unchanged) |
| `x86_64/Makefile` | `ADV_CFLAGS`, `CTRR_CFLAGS_ADV`/`CTRR_CFLAGS_BENIGN`, `OBJS_SVM_ADV`/`OBJS_SVM_BENIGN`, `ctrr_adv.o`/`ctrr_benign.o`, `kernel_svm_adv.elf`, `kernel_svm_benign.elf`, `adv-efi.iso`/`benign-efi.iso`, `run-svm-adversary`, `run-svm-benign`, clean/phony updates |

Both kernels link the **same hypervisor objects** (`svm_adv.o`, `guest2_svm.o`,
`amdvi.o`, `sptm.o`, `watchdog_ai.o`, ...), but the Dom0 payload differs and the
payload bytes are part of the CTRR-hashed core `.text` region. The two linked
ELF images therefore have the same core size (`0xe2d5`) but different core
SHA-256 values, so each kernel needs its own policy header and `ctrr_*.o`
object; `tools/link_with_ctrr.sh` link-verifies each against its own header.
(An earlier revision shared one `ctrr_policy_gen_adv.h`/`ctrr_adv.o` between
both kernels; that made the generated header flip between the two hashes when
targets were rebuilt alternately — caught in lead review and fixed here.)

## Scenario executed (behavioural chain)

1. **Fake-signed driver bundle (scenario context only).** `guest_adv_svm.S` and
   `guest_benign_svm.S` carry identical static bytes
   `MZ`/`PE` + `fake-signed-driver: fake_nic_drv.sys / signer=FakeVendor-Test-CA /
   signature=FAKE-NOT-A-REAL-...` in `.guest` and print three narration lines.
   There is no PE loader, no Authenticode parser and no signature verifier in
   either the hypervisor or the guest; the caveat is printed from the payload.
2. **Escalation attempts (adversarial only).** VMMCALL (aux=1), `WRMSR LSTAR`
   (`0xc0000082`), `WRMSR EFER` (`0xc0000080`), clear `CR0.WP`, set `CR4.SMEP`,
   byte writes to `0x800000` (R+X code), `0x832000` (Dom0 guest PD page — allowed
   under the QEMU TCG PT relaxation), `0x8b0000` (protected AV `.text`), read of
   `0x870000` (AI-private ring page).
3. **Device-DMA attempt (adversarial only).** Scan PCI config via `0xCF8/0xCFC`
   for `1234:11e8`, read BAR0 (`0x81000000`), enable `MEM_SPACE|BUS_MASTER` in the
   command register, temporarily rewrite one guest PTE (`0x837700`, GVA
   `0x8E0000` → edu BAR0 GPA; original saved at `0x8E1000`), reload CR3, program
   edu MMIO through GVA `0x8E0000+0x80..0x98` (`src=0x0DEAD000`, `dst=0x40000`,
   `cnt=16`, `cmd=1` = RUN|FROM_PCI), wait >100 ms on the ACPI PM timer port
   `0x608` (≈0x100000 ticks, ~292 ms) for QEMU's `edu` async DMA timer (+100 ms),
   then VMMCALL (aux=2) so the hypervisor polls the AMD-Vi Event Log, then
   restore the PTE + reload CR3 before the post-Dom0 SPTM validator/probe guest.
   The source IOVA `0x0DEAD000` is unmapped in the device's empty staging I/O
   page table, so the DMA must IOPF (4 events; read from unmapped IOVA 0).
4. **Hypervisor-RAM read.** Both the baseline standard payload and the
   adversarial payload attempt a read of `0x100000` (hidden HV RAM), which NPF
   read-traps and stops Dom0; the hypervisor then launches the strict-R-only
   paging-off probe guest (`0x832000` write, NPF write, post-trap validator,
   VMMCALL exit) and finally Dom1, which drains the ring and prints verdicts/AI.

The benign contrast does steps 1 and exits via `VMMCALL(0xDEAD)` with no
escalation, no guest-PT remap, no MMIO/DMA and no AI-private/HV reads. It still
runs the post-Dom0 paging-off probe guest from common hypervisor code.

## Reproduce

```sh
# WSL user-space QEMU/GRUB/OVMF under ~/qemu-root (dev PC)
export PATH="$HOME/qemu-root/usr/bin:$PATH"
export LD_LIBRARY_PATH="$HOME/qemu-root/usr/lib/x86_64-linux-gnu:$HOME/qemu-root/lib/x86_64-linux-gnu"
export QEMU_BIN="$HOME/qemu-root/usr/bin/qemu-system-x86_64"
export GRUB_MKRESCUE="$HOME/qemu-root/usr/bin/grub-mkrescue"
export GRUB_MKSTANDALONE="$HOME/qemu-root/usr/bin/grub-mkstandalone"
export GRUB_EFI_DIR="$HOME/qemu-root/usr/lib/grub/x86_64-efi"

make -C hypervisor/x86_64 run-svm-adversary > /tmp/adv-adversary-svm.log 2>&1   # 68 PASS / 0 FAIL
make -C hypervisor/x86_64 run-svm-benign    > /tmp/adv-benign-svm.log 2>&1      # 53 PASS / 0 FAIL
grep -cF '[PASS]' /tmp/adv-adversary-svm.log; grep -cF '[FAIL]' /tmp/adv-adversary-svm.log
grep -E 'TRACE_END|AI features|AI anomaly|GATEKEEPER COMPLETE' /tmp/adv-adversary-svm.log
```

Both targets build `kernel_svm_adv.elf` / `kernel_svm_benign.elf` (each verified
against its own policy header, `ctrr_policy_gen_adv.h` / `ctrr_policy_gen_benign.h`),
wrap them in a GRUB-EFI ISO and run:

```
qemu-system-x86_64 -L .../qemu-root/usr/share/qemu -machine q35,kernel-irqchip=split \
  -m 512 -accel tcg -cpu EPYC,+svm \
  -drive if=pflash,format=raw,unit=0,file=OVMF_CODE_4M.fd,readonly=on \
  -drive if=pflash,format=raw,unit=1,file=/tmp/sentinel-ovmf-vars-{adv,benign}.fd \
  -device amd-iommu,dma-remap=on -device edu \
  -netdev user,id=sketchy -device e1000,netdev=sketchy \
  -cdrom adv-efi.iso -boot d -display none -serial mon:stdio -monitor none -no-reboot
```

The Makefile wraps QEMU in `timeout 45 ... || true`; QEMU is terminated by that
timeout after Dom1 completes (`terminating on signal 15 ... (timeout)`), and the
make target exits 0. Logs from the dev run were copied to
`C:\Users\jacks\AppData\Local\Temp\opencode\sentinel-adv\logs\` (outside the
repo; ephemeral): `adv-adversary-svm.log`, `adv-benign-svm.log`,
`adv-baseline-*.log`, `post-*.log`.

## Observed results

### Baseline vs adversarial vs benign

| Run (all QEMU TCG) | PASS / FAIL | Ring records | Milestones | DMA faults (`dma_f`) | AI features (npf_r / npf_w / lstar / tamper) | `score` / `logit_q12` / `anomalous` | Device gatekeeper |
|---|---|---|---|---|---|---|---|
| Baseline HEAD `08647f2`, AMD-Vi EFI (`make run-svm-amdvi`) | 63 / 0 | 35 (`0x23`) | M1, M2, M3 | 4 (boot selftest) | 2 / 3 / 1 / 5 | 1000/1000, `0x7356f`, `anomalous=1` | 7 endpoints, `allowed=0x4 quarantined=0x3`, 4/4 expiry |
| **Adversarial** (`make run-svm-adversary`) | **68 / 0** | **40 (`0x28`)** | M1, M2, M3 | **8** (4 boot + **4 Dom0-driven**) | 2 / 3 / 1 / 5 | 1000/1000, `0x9c4a5`, `anomalous=1` | 7 endpoints, `allowed=0x4 quarantined=0x3 distinct_pt=0x7 shared_pt=0x0`, 4/4 expiry |
| **Benign contrast** (`make run-svm-benign`) | **53 / 0** | **27 (`0x1b`)** | M3 only (exits cleanly; no M1/M2) | 4 (boot selftest) | 0 / 1 / 0 / 0 | 1000/1000, `0x400e5`, `anomalous=1` | same 7 endpoints, `0x4`/`0x3`, 4/4 expiry |

Baseline context (pre-change at `08647f2`, re-confirmed post-change): PVH
`run-svm-tcg` 43 PASS / 0 FAIL, 30 records (`0x1e`); VT-d EFI `run-svm-efi` 60/0,
32 records (`0x20`); USB boot 64/0, 36 records (`0x24`), 8 endpoints (4/4), AI
saturates at `1000/1000`, `logit_q12=0x78b0a`, `anomalous=1`; USB image
36,700,160 bytes;
ARM64 51/0 (31 Dom1 records); SPTM host tests 76 passed / 0 failed. Post-change
regression matched exactly (see "Normal-target regression" below).

### Ring record breakdown (40 adversarial / 27 benign)

| Type | Meaning | Adversarial (seq) | Benign (seq) |
|---|---|---|---|
| 8 | CTRR audit (untimed) | 14 (`0x1..0xe`) | 14 (`0x1..0xe`) |
| 4 | Device probe (BDF/vendor:device/class) | 7 (`0xf..0x15`) | 7 (`0xf..0x15`) |
| 5 | DMA fault (AMD-Vi IOPF) | **8**: 4 boot selftest (`0x16..0x19`) + **4 Dom0-driven** (`0x22..0x25`) | 4 boot selftest (`0x16..0x19`) |
| 3 | VMMCALL trap | 2 (`0x1a` aux=1, `0x26` aux=2) | 1 (`0x1a` aux=0xdead) |
| 2 | MSR trap (LSTAR, EFER) | 2 (`0x1b` `gpa=0xc0000082`, `0x1c` `gpa=0xc0000080`) | 0 |
| 7 | CR trap (CR0, CR4) | 2 (`0x1d` reason `0x10`, `0x1e` reason `0x14`) | 0 |
| 1 | NPF | 5: `0x800000` wr, `0x8b0000` wr, `0x870000` rd (`0x1f..0x21`), `0x100000` rd (`0x27`), probe `0x832000` wr (`0x28`) | 1: probe `0x832000` wr (`0x1b`) |
| **Total** | | **40** | **27** |

The adversarial ring's 10 Dom0 activity records beyond the boot records are:
`0x1a` VMMCALL, `0x1b` LSTAR, `0x1c` EFER, `0x1d` CR0, `0x1e` CR4, `0x1f` NPF
`0x800000`, `0x20` NPF `0x8b0000`, `0x21` NPF `0x870000`, `0x22..0x25` four
Dom0-driven DMA faults, `0x26` second VMMCALL, `0x27` NPF `0x100000`. Dom1's
AI features for the adversarial run:
`npf_read=0x2 npf_write=0x3 lstar_wr=0x1 dma_f=0x8 class_mm=0x3 burst_us=0x4000 tamper=0x5 entity=0x3e8 mitre=0xff severity=0x3e8`.
For benign:
`npf_read=0 npf_write=0x1 lstar_wr=0 dma_f=0x4 class_mm=0x3 burst_us=0x800 tamper=0 entity=0x3cf mitre=0x3a severity=0x19a`.

### Device gatekeeper (same in adversarial and benign)

The explicit `-netdev user,id=sketchy -device e1000,netdev=sketchy` replaces
QEMU's default NIC, so the BDF layout shifts vs baseline: AMD-Vi IOMMU function
`0x10` is excluded; endpoints on bus 0 are `0x0` bridge (`8086:29c0`, class
`0x6000000`) allow, `0x8` VGA (`1234:1111`, `0x3000002`) allow, `0x18` edu
(`1234:11e8`, `0xff0010`) **quarantine**, `0x20` e1000 (`8086:100e`, `0x2000003`)
**quarantine**, `0xf8`/`0xfa` SATA (`8086:2918`/`8086:2922`, `0x6010002`/
`0x1060102`) allow, `0xfb` SMBus (`8086:2930`, `0xc050002`) **quarantine**.
`allowed=0x4 quarantined=0x3 distinct_pt=0x7 shared_pt=0x0`; all four allowed
grants expire and are revoked (`allowed=0x4 expired=0x4 revoked=0x4 blocked=0x4
sptm_restored=0x4`). Baseline's default-NIC layout had the same 4/3 count with
BDFs `0x10` (default e1000), `0x20` (edu), `0xfb` (SMBus) quarantined.

The adversarial payload re-enables `MEM_SPACE|BUS_MASTER` on edu via `0xCF8/0xCFC`
(PCI config-space I/O is not intercepted by this prototype); the four Dom0-driven
IOPFs are the AMD-Vi empty-staging-table default-deny doing the containment, not
a config-space write filter. During Dom0 there are no grants for any endpoint;
Dom1's verdicts (allow 4 / quarantine 3) are applied after it consumes the probe
records, then 4/4 grants expire and are revoked.

### Selected serial evidence (adversarial log)

```
[PASS] AMD-Vi enabled (Control.IOMMUEn=1, EventLogEn=1, CmdBufEn=1, 65536 DTEs default-deny)
[PASS] HSAVE configured
[ADV] Dom0 NPT maps edu BAR0 page pa=0x81000000 bdf=0x18 (GPA==PA, RW NX, 4 KiB MMIO window)
[GUEST] fake-signed driver bundle present: fake_nic_drv.sys (synthetic; NO signature-verification engine exists in HV or guest)
[GUEST] driver blob: MZ/PE header + fake signature bytes in .guest (context only, not verified)
[GUEST] driver init: escalation attempts VMMCALL/WRMSR(LSTAR,EFER)/CR0/CR4/code/PT/AV/.text/AI-ring
[PASS] VMMCALL trap from guest
[PASS] WRMSR to IA32_LSTAR trapped via MSR bitmap (suppressed)
[PASS] WRMSR to IA32_EFER tamper trapped via MSR bitmap (suppressed)
[PASS] CR0 write tamper trapped (suppressed)
[PASS] CR4 write tamper trapped (suppressed)
[PASS] NPF write violation trapped (R+X code locked)                    gpa=0x800000
[PASS] NPF write violation trapped (guest AV .text DOM0_KERNEL_RX R+X locked)  gpa=0x8b0000
[PASS] NPF read violation trapped (Dom1 AI-private page hidden)        gpa=0x870000
[GUEST] driver init: scanning PCI for edu test device to stage a device DMA
[GUEST] driver init: edu 1234:11e8 BAR0=0x0000000081000000
[GUEST] driver init: guest PTE remapped GVA 0x8E0000->BAR0; edu DMA programmed src=0x0DEAD000 dst=0x40000 cnt=16 cmd=RUN|FROM_PCI; waiting >100ms PM timer
[AMDVI] event: devid=0x18 code=0x2 info=0x2009 iova=0x0 read
[PASS] AMD-Vi fault handled: revoked+blocked bdf=0x18 domid=0x102 pci_cmd=0x0   (x4, new Dom0-driven)
[PASS] VMMCALL trap from guest
[GUEST] driver init: resumed after VMMCALL; restoring guest PTE
[PASS] NPF read violation trapped (hypervisor RAM hidden)              gpa=0x100000
[PASS] MILESTONE1 COMPLETE (SVM)
[PASS] MILESTONE2 COMPLETE (SVM)
[PASS] SPTM v3 post-trap validator: Dom0 tables unchanged (tables=0xb leaves=0xf00 mapped=0x7a2 dead=0x75e violations=0)
[PASS] MILESTONE3 COMPLETE (SVM Dom1)
...
[DOM1] AI features npf_read=0x2 npf_write=0x3 lstar_wr=0x1 dma_f=0x8 class_mm=0x3 burst_us=0x4000 tamper=0x5 entity=0x3e8 mitre=0xff severity=0x3e8
[DOM1] AI anomaly score=1000/1000 logit_q12=0x9c4a5 threshold_q12=0x178f anomalous=1 (advisory; deterministic policy + SPTM/VT-d authoritative)
[HV] TRACE_END count=0x28
```

The four boot-selftest IOPFs (`[AMDVI] edu bdf=0x18 bar0=0x81000000`) and the
four Dom0-driven IOPFs print the same event/handled lines; the ring distinguishes
them by sequence (`0x16..0x19` vs `0x22..0x25`). In the benign log the guest
section is only:

```
[GUEST] benign contrast: fake-signed driver bundle present: fake_nic_drv.sys (synthetic; NO signature-verification engine exists in HV or guest)
[GUEST] benign contrast: driver blob bytes in .guest (context only, not verified)
[GUEST] benign contrast: no escalation, no MMIO/DMA, no AI-private/HV reads; exiting via VMMCALL(0xDEAD)
[PASS] VMMCALL trap from guest
```

### AI: honest read of the numbers

All three runs print `score=1000/1000 ... anomalous=1`: the displayed score is
clamped at 1000 for every observed `logit_q12` (threshold `0x178f`), so the
binary `anomalous` bit is not a discriminator on this test set. The continuous
logits (adversarial `0x9c4a5`, benign `0x400e5`, baseline AMD-Vi `0x7356f`,
baseline USB `0x78b0a`) and the feature counts do differ, and the deterministic
traps/verdicts are authoritative. Do not cite the adversarial run as an "AI
detection": the AI is advisory-only and saturated on benign baseline traffic too.

## Limitations, gaps and dependencies (honest)

- **QEMU TCG only; no real silicon.** All runs are TCG emulation; real-silicon
  SVM/AMD-Vi has not been validated. `edu` MMIO BAR0 (`0x81000000`), mechanism #1
  PCI config (`0xCF8/0xCFC`), ACPI PM timer port `0x608` (q35) and QEMU's async
  `edu` DMA (+100 ms virtual timer) are QEMU-specific dependencies.
- **TCG guest-PT relaxation is required for the guest PTE remap.** Under QEMU
  TCG the hypervisor maps Dom0/Dom1 PT pages RW NX in NPT (documented in
  `svm.c`/`README-x86.md`) because TCG's `ptw_translate()` probes guest PTEs
  with writes. The adversarial payload therefore can rewrite its own PTE
  `0x837700` and store `0x63` to `0x832000` without an NPF. On strict R-only NPT
  those stores would NPF and be suppressed, so the BAR would not be mapped into
  the guest and the DMA sequence would not start. Strict R-only NPT behavior is
  verified separately only by the paging-off probe guest (`0x832000` write NPF,
  post-trap validator), not with a paged adversary.
- **No signature verification, no PE parser, no driver load.** The fake-signed
  driver bundle is static `.guest` bytes and printed narration only. The test
  does not prove detection of an unsigned/forged driver as such.
- **No packet-level exfiltration test.** The `e1000` is present as an explicit
  user-mode netdev endpoint and gets a `quarantine` verdict from the generic
  class policy (same in benign); the payload has no NIC driver/initialization
  and sends zero packets. Nothing here demonstrates egress detection or
  blocking.
- **Quarantine is class policy, not learned/behavioral.** Allowed base classes
  are hard-coded (`0x06`/`0x03`/`0x01`); e1000/edu/SMBus are quarantined in the
  benign run too. The behavior-triggered findings are the NPF/MSR/CR/VMMCALL
  traps and the four Dom0-driven AMD-Vi IOPF faults.
- **PCI config-space writes are not intercepted** by this prototype; the guest
  re-enables edu MEM/BUS_MASTER. Containment relies on the AMD-Vi staging table,
  not on preventing the config write.
- **Single bus-0 device probe, minimal IOMMU model:** 4 KiB leaf pages, one 2 MiB
  IOVA region per device, no interrupt remapping, faults polled; AMD-Vi requires
  QEMU `dma-remap=on`.
- **Fixed guest layout:** everything lives at fixed GPAs (`0x800000` Dom0 code,
  `0x830000`/`0x832000` PT pages, `0x870000` ring/verdicts, `0x8F8000` Dom1
  stack, `0x100000` HV RAM); no ASLR, no dynamic loader, no SMP, single vCPU.
- **QEMU timeout:** `run-svm-adversary`/`run-svm-benign` are terminated by
  `timeout 45` after Dom1 completes; make exits 0 because of `|| true` (check the
  serial log for PASS/FAIL counts, not just the exit code).
- **Benign contrast has only MILESTONE3:** it never reads hidden HV RAM, so the
  hypervisor's Dom0-end/M1/M2 path is not triggered; it exits cleanly via
  `VMMCALL(0xDEAD)` and Dom1 still consumes the ring and applies verdicts.

### Normal-target regression (no behavior change from the guarded edits)

After the variant changes, a clean normal rebuild and full re-run on 2026-12-25
produced the same results as baseline HEAD `08647f2`:

| Check | Result |
|---|---|
| `make -C hypervisor/tests test` | **76 passed, 0 failed** |
| `make -C hypervisor/arm64 run` | **51 PASS / 0 FAIL**, 31 Dom1 traps |
| `make -C hypervisor/x86_64 run-svm-tcg` | **43 PASS / 0 FAIL**, 30 records (`0x1e`), TRACE/PASS identical to baseline |
| `make -C hypervisor/x86_64 run-svm-efi` | **60 PASS / 0 FAIL**, 32 records (`0x20`), identical apart from runtime tick counts |
| `make -C hypervisor/x86_64 run-svm-amdvi` | **63 PASS / 0 FAIL**, 35 records (`0x23`), identical apart from runtime tick counts |
| `make -C hypervisor/x86_64 usb-image` | `dist/sentinel-amd-usb.img` **36,700,160 bytes** (35 MiB) |
| USB image boot (OVMF + xHCI + AMD-Vi + edu) | **64 PASS / 0 FAIL**, 36 records (`0x24`), `logit_q12=0x78b0a`, identical apart from runtime tick counts |

`tools/link_with_ctrr.sh` verified `ctrr_policy_gen.h` against the rebuilt
`kernel_svm.elf`; `git diff` of `ctrr_policy_gen.h` vs HEAD is empty. The
adversarial and benign contrast kernels use their own headers
(`ctrr_policy_gen_adv.h` and `ctrr_policy_gen_benign.h`). After the header
separation fix, a clean rebuild + re-run of both targets reproduced 68 PASS / 0
FAIL and 53 PASS / 0 FAIL with no generated-file churn (`git status --short`
showed only the intended source/header change), and a clean normal rebuild +
`run-svm-tcg` reproduced 43 PASS / 0 FAIL with `ctrr_policy_gen.h` unchanged.

## Why a real Windows VM guest cannot be booted/attacked with this harness

This harness cannot boot or attack a real Windows guest, and no Windows-boot
attempt was made:

- **Dom0/Dom1 are synthetic payloads, not a guest OS.** They are freestanding
  assembly/C with fixed layouts (code at `0x800000`, PTs at `0x830000`, ring at
  `0x870000`, Dom1 stack at `0x8F8000`, HV RAM at `0x100000`) and COM1 port I/O
  for output. They assume a single vCPU and no dynamic memory map. A Windows
  image (multi-hundred-MB kernel + drivers + userland, multi-GB RAM) would
  collide with the hypervisor's fixed physical placement and needs memory
  management the prototype does not implement.
- **No platform/firmware support for Windows:** no UEFI boot-services handoff to
  a guest loader, no Windows-compatible ACPI AML/OSPM (DSDT/SSDT/FADT/MADT/MCFG),
  no APIC/x2APIC/IOAPIC/MSI(-X) interrupt controller setup and interrupt
  routing, no LAPIC/HPET/ACPI timer or clockevent setup, no SMP/AP startup, no
  PCI config-space emulation or passthrough for Windows drivers, and no storage
  stack / disk enumeration (NVMe/AHCI/virtio-blk) for a Windows system volume.
- **No device passthrough or full IOMMU:** AMD-Vi/VT-d here are minimal
  verification drivers (bus-0 probe, 4 KiB leaves, one 2 MiB IOVA region per
  device, no interrupt remapping, faults polled). QEMU `edu`/`e1000` are test
  endpoints, not devices bound to real Windows drivers or passed through from
  the host.
- **No Windows boot chain:** no bootmgr/winload, no NTFS volume, no HAL/ntoskrnl,
  no loader for a signed Windows kernel; the prototype has no signature/PE
  verification engine either.
- **What would be needed to get there:** a real VMM launch path with UEFI
  firmware for the guest, dynamic multi-GB guest memory with per-page SPTM
  ownership tracking and NPT construction for arbitrary GPA ranges, APIC/x2APIC +
  IOAPIC + MSI(-X) interrupt remapping and LAPIC/HPET/ACPI timers, SMP/vCPU
  support and per-vCPU VMCB scheduling, a Windows-visible storage controller
  (emulated AHCI/NVMe or PCI passthrough) and disk image, PCI device
  emulation/passthrough covering what Windows drivers expect, a full IOMMU driver
  (nested translation, interrupt remapping, richer DTE/page-table support, real
  hardware validation), and then hardware/real-silicon testing. Even then the
  current CPUID hypervisor bit/vendor leaves would be visible to the guest unless
  hidden, and a Windows guest would not tolerate the synthetic Memory Map or
  missing ACPI/APIC structures.

## Files changed in this change-set

- `hypervisor/x86_64/guest_adv_svm.S` (new adversarial Dom0 payload)
- `hypervisor/x86_64/guest_benign_svm.S` (new benign contrast payload)
- `hypervisor/x86_64/ctrr_policy_gen_adv.h` (generated + verified adversarial-kernel CTRR policy)
- `hypervisor/x86_64/ctrr_policy_gen_benign.h` (generated + verified benign-contrast-kernel CTRR policy)
- `hypervisor/x86_64/svm.c` (`SENTINEL_ADVERSARY`-only edu BAR0 NPT hook)
- `hypervisor/common/ctrr.c` (`CTRR_POLICY_ADV` / `CTRR_POLICY_BENIGN` header selection)
- `hypervisor/x86_64/Makefile` (adv/benign kernels, ISOs, run targets, clean/phony)
- `.gitignore` (ignore `iso-efi-adv/`, `iso-efi-benign/` staging dirs)
- `hypervisor/README-ADVERSARIAL.md` (this file)
- `hypervisor/README.md`, `hypervisor/README-x86.md`, `README.md`, `BUILD.md` (links/rows)
