# Build + run guide — SENTINEL hypervisor research prototype

SENTINEL is a bare-metal Type-1 hypervisor & guest integrity monitor research
prototype (**not an antivirus**). The active code is under `hypervisor/`; the
earlier .NET host prototype is archived under `archive/host-sim/`. The legacy
root `scripts/` helpers reference pre-archive paths and are not part of the
current hypervisor build.

All results below were verified in **WSL2 (Linux user space) under QEMU TCG
only** on 2026-12-25. There is no real-silicon AMD-V/AMD-Vi or ARM64 hardware
claim yet.

## Requirements

- WSL2/Linux with `gcc`, `ld`, `make`, `python3`
- `aarch64-linux-gnu-gcc`, `aarch64-linux-gnu-ld`, `aarch64-linux-gnu-objcopy`
  for the ARM64 build
- QEMU `qemu-system-x86_64` and `qemu-system-aarch64` (TCG)
- OVMF 4M firmware (`OVMF_CODE_4M.fd`, `OVMF_VARS_4M.fd`)
- GRUB tools `grub-mkrescue`, `grub-mkstandalone` and the `x86_64-efi` module
  directory
- `mtools` (`mformat`/`mmd`/`mcopy`) for the bootable USB image

On the dev PC these live under `~/qemu-root`. The Makefiles accept environment
overrides: `QEMU_BIN`, `QEMU_LDIR`, `GRUB_MKRESCUE`, `GRUB_MKSTANDALONE`,
`GRUB_EFI_DIR`, `OVMF_CODE`, `OVMF_VARS`, `TIMEOUT`, `TIMEOUT_EFI`.

Example environment for WSL (the user-space GRUB/QEMU binaries need their own
libraries on `LD_LIBRARY_PATH`):

```sh
export PATH="$HOME/qemu-root/usr/bin:$PATH"
export LD_LIBRARY_PATH="$HOME/qemu-root/usr/lib/x86_64-linux-gnu:$HOME/qemu-root/lib/x86_64-linux-gnu"
export QEMU_BIN="$HOME/qemu-root/usr/bin/qemu-system-x86_64"
export GRUB_MKRESCUE="$HOME/qemu-root/usr/bin/grub-mkrescue"
export GRUB_MKSTANDALONE="$HOME/qemu-root/usr/bin/grub-mkstandalone"
export GRUB_EFI_DIR="$HOME/qemu-root/usr/lib/grub/x86_64-efi"
```

## Verify (observed 2026-12-25, QEMU TCG)

| Check | Command | Observed |
|---|---|---|
| SPTM host unit tests | `make -C hypervisor/tests clean && make -C hypervisor/tests test` | **76 passed, 0 failed** (76 total) |
| ARM64 EL2 (CTRR + SPTM v3 Stage-2 guard + HVC #1 monitor) | `make -C hypervisor/arm64 clean && make -C hypervisor/arm64 run QEMU_BIN=$HOME/qemu-root/usr/bin/qemu-system-aarch64` | **51 PASS / 0 FAIL**, 31 Dom1 records |
| x86_64 AMD SVM, PVH `-kernel` | `make -C hypervisor/x86_64 run-svm-tcg QEMU_BIN=$HOME/qemu-root/usr/bin/qemu-system-x86_64` | **43 PASS / 0 FAIL**, 30 ring records (`TRACE_END count=0x1e`) |
| x86_64 SVM + Intel VT-d, OVMF EFI ISO | `make -C hypervisor/x86_64 run-svm-efi QEMU_BIN=... GRUB_MKRESCUE=...` | **60 PASS / 0 FAIL**, 32 ring records (`count=0x20`) |
| x86_64 SVM + AMD-Vi, OVMF EFI ISO | `make -C hypervisor/x86_64 run-svm-amdvi QEMU_BIN=... GRUB_MKRESCUE=...` | **63 PASS / 0 FAIL**, 35 ring records (`count=0x23`) |
| Bootable UEFI USB image build | `make -C hypervisor/x86_64 usb-image` (with `GRUB_MKSTANDALONE`, `GRUB_EFI_DIR`, `PATH`, `LD_LIBRARY_PATH`) | `dist/sentinel-amd-usb.img`, **35 MiB (36,700,160 bytes)** |
| USB image boot (OVMF 4M + xHCI + `amd-iommu,dma-remap=on` + `edu`) | QEMU command in `hypervisor/README-HARDWARE.md` §6; inspect `/tmp/serial-usb.log` | **64 PASS / 0 FAIL**, 36 ring records (`TRACE_END count=0x24`) |
| Adversarial dynamic test (synthetic fake-signed-driver/DMA Dom0, OVMF + AMD-Vi + `edu` + explicit `e1000`) | `make -C hypervisor/x86_64 run-svm-adversary` (environment above) | **68 PASS / 0 FAIL**, 40 ring records (`TRACE_END count=0x28`), 4 Dom0-driven AMD-Vi IOPF faults (`dma_f=8`), 4/4 grant expiry; AI saturates `anomalous=1` (`logit_q12=0x9c4a5`) |
| Benign contrast (same hypervisor objects, non-escalating Dom0) | `make -C hypervisor/x86_64 run-svm-benign` (environment above) | **53 PASS / 0 FAIL**, 27 ring records (`TRACE_END count=0x1b`), MILESTONE3 only (`dma_f=4`); AI saturates `anomalous=1` (`logit_q12=0x400e5`) |

Command notes:

- Set the environment block above before `run-svm-efi`, `run-svm-amdvi` and
  `usb-image` (they invoke OVMF, `grub-mkrescue`/`grub-mkstandalone`).
- `run` (Intel VMX under KVM) is not usable on this dev PC (Hyper-V nested
  `IA32_FEATURE_CONTROL` lock). The AMD SVM path is the verified one.
- Count checks: `grep -cF '[PASS]' /tmp/serial-usb.log` → `64`,
  `grep -cF '[FAIL]' /tmp/serial-usb.log` → `0`,
  `grep 'TRACE_END' /tmp/serial-usb.log` → `[HV] TRACE_END count=0x24`.
- `run-svm-adversary` / `run-svm-benign` need the same environment block (OVMF,
  GRUB, `LD_LIBRARY_PATH`). Their Makefile recipes wrap QEMU in `timeout 45 ...
  || true`, so QEMU is killed by the timeout after Dom1 completes and the make
  target exits 0; capture the serial log and check `grep -cF '[PASS]'` (68 / 53),
  `grep -cF '[FAIL]'` (0), and `grep 'TRACE_END'` (`count=0x28` / `count=0x1b`).
  Scenario, evidence, TCG PT-relaxation dependency, honest gaps (no signature
  engine; e1000/edu/SMBus class quarantine also in benign; AI `anomalous=1`
  saturated for all runs) and why a real Windows VM guest cannot run on this
  harness: [`hypervisor/README-ADVERSARIAL.md`](hypervisor/README-ADVERSARIAL.md).

## Build-only / clean commands

```sh
make -C hypervisor/tests test
make -C hypervisor/tests clean
make -C hypervisor/arm64 all
make -C hypervisor/arm64 clean
make -C hypervisor/x86_64 kernel_svm.elf
make -C hypervisor/x86_64 usb-image
make -C hypervisor/x86_64 clean
```

## Honest limits

- **QEMU TCG only** (`-accel tcg -cpu EPYC,+svm` or `-cpu cortex-a76`); no
  real AMD-V/AMD-Vi/ARM64 silicon has been validated. Remaining next step:
  capture a boot log on a physical AMD machine per
  `hypervisor/README-HARDWARE.md` §7.
- The Intel VMX path builds but cannot execute VMXON on the dev PC; VT-d runs
  before VMXON/VMRUN and was re-verified under QEMU TCG (`run-svm-efi`).
- No SMMUv3/IOMMU driver on ARM64; ARM64 is not part of the x86_64 USB image.
- The adversarial dynamic test is synthetic and QEMU TCG only: no real driver
  is loaded or signature-verified, no NIC driver or packet exfiltration is
  exercised, the e1000/edu/SMBus quarantine is the pre-existing device-class
  policy (it also happens in the benign contrast), and the guest PTE rewrite
  relies on the documented TCG PT relaxation. A real Windows guest cannot boot
  under this harness (fixed-layout synthetic Dom0/Dom1 payloads; no guest
  UEFI/ACPI/APIC/timer/storage/device-passthrough support). See
  [`hypervisor/README-ADVERSARIAL.md`](hypervisor/README-ADVERSARIAL.md).
- The archived .NET host simulator lives under `archive/host-sim/`; see the
  root `README.md` and `docs/ARCHITECTURE.md` for the repository layout and
  architecture.
