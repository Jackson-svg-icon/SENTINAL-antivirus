# SENTINEL Core — bootable UEFI USB image, flashing and real-hardware capture

This document describes `dist/sentinel-amd-usb.img`: a bootable GPT/FAT32 UEFI USB
image containing the SENTINEL AMD SVM hypervisor (`kernel_svm.elf`), a standalone
GRUB2 `BOOTX64.EFI`, and the expected serial/framebuffer output. It is written for
someone with a physical AMD test machine and a USB stick. Read the honest limits at
the end before treating any run as real-silicon validation.

**Status (re-verified 2026-12-25):** the image was built and booted end-to-end in
**QEMU TCG only** (OVMF 4M + USB storage + AMD-Vi + `edu`): **64 PASS / 0 FAIL**,
36 ring records (`TRACE_END count=0x24`). No real-silicon AMD-V/AMD-Vi boot has
been performed in this session.

## 1. Build the image

From the repository root (WSL/Linux with `gcc`, `ld`, `python3`, `mtools`
(`mformat`/`mmd`/`mcopy`), `grub-mkstandalone`, GRUB's `x86_64-efi` modules and
`qemu-system-x86_64` for the local check):

```sh
make -C hypervisor/x86_64 usb-image
```

The target depends on `kernel_svm.elf`, `grub-usb.cfg` and `tools/mkusbimg.py`.
It performs the CTRR fixed-point link (the generated policy header
`ctrr_policy_gen.h` is checked against the linked `.text` SHA-256), builds a
standalone GRUB EFI binary with the modules

```
part_gpt part_msdos fat normal boot configfile echo test search search_fs_file
search_label all_video efi_gop video_bochs video_cirrus serial multiboot2
```

writes a 33 MiB FAT32 ESP (`mformat`/`mmd`/`mcopy`), and wraps it in a 35 MiB GPT
disk image with `tools/mkusbimg.py`.

Expected output: `dist/sentinel-amd-usb.img` — **35 MiB (36,700,160 bytes)**.

### Image layout

| Path in ESP | Content |
|---|---|
| `/EFI/BOOT/BOOTX64.EFI` | standalone GRUB2 x86_64-efi with embedded `grub-usb.cfg` |
| `/boot/kernel_svm.elf` | SENTINEL x86_64 AMD SVM hypervisor (Multiboot2 ELF, CTRR-policy-linked) |
| `/boot/grub/grub.cfg` | same `grub-usb.cfg` (fallback/reference) |

GPT: 512-byte sectors, first usable LBA 2048, one EFI System Partition (type GUID
`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`), protective MBR + primary/backup GPT
headers and CRCs written by `mkusbimg.py`.

`grub-usb.cfg` sets `timeout=0`, enables COM1 (`serial --unit=0 --speed=115200`,
`terminal_input console serial`, `terminal_output console serial`), requests
`gfxpayload=1024x768x32` with `efi_gop`/`all_video`, finds the ESP by
`/boot/kernel_svm.elf`, and boots it with `multiboot2`.

### Boot flow

1. UEFI firmware loads `/EFI/BOOT/BOOTX64.EFI` from the GPT ESP.
2. GRUB2 (no menu, timeout 0) loads `kernel_svm.elf` via Multiboot2 and hands over
   the Multiboot2 information pointer (including the type-8 framebuffer tag).
3. `boot.S` preserves `EAX`/`EBX`, builds identity page tables covering 0..4 GiB
   (so the GOP framebuffer MMIO BAR is reachable), enters Long Mode, and `kmain`
   parses the framebuffer tag: all console output is mirrored to the GOP/VGA
   framebuffer **and** COM1 (`[FB] GOP framebuffer addr=... (mirrored with COM1)`).
   Without a tag it falls back to the 80×25 VGA text buffer at `0xB8000`.
4. Hypervisor self-protection checks → ACPI RSDP/IVRS discovery → AMD-Vi init
   (if IVRS present) → AMD SVM setup → SPTM v3 NPT + validator self-tests →
   CTRR policy check + boot self-test → PCI bus-0 probe/staging → Dom0 test
   payload → paging-off GUEST_PT probe → Dom1 watchdog (36 ring records, 10
   features, 2,723-param integer AI) → AMD-Vi allow/quarantine verdicts → grant
   expiry check → `[PASS] MILESTONE3 COMPLETE (SVM Dom1)`.

## 2. Flash the USB stick

> **Warning:** writing the image erases the entire target USB device. Double-check
> the device path; do not write to a system disk.

The image is a complete disk image (GPT + ESP); flash it byte-for-byte, not as a
file copy.

- **Linux / WSL (with raw device access):**
  ```sh
  lsblk                      # identify the USB stick, e.g. /dev/sdX
  sudo dd if=dist/sentinel-amd-usb.img of=/dev/sdX bs=4M status=progress conv=fsync
  sync
  ```
- **balenaEtcher:** "Flash from file" → select `sentinel-amd-usb.img` → select the
  USB target → Flash.
- **Rufus (Windows):** select the image, choose **DD mode** when prompted, start.
- **Win32DiskImager (Windows):** select the image and the USB drive letter, Write.

After flashing, the USB should show one FAT32 partition containing `EFI/BOOT/BOOTX64.EFI`
and `boot/kernel_svm.elf` (35 MiB image; the partition is 33 MiB).

## 3. BIOS / UEFI settings on the AMD test machine

The image is the **AMD SVM** hypervisor. It requires an AMD CPU with SVM and,
for the IOMMU gatekeeper, AMD-Vi (IOMMU) exposed by firmware. Exact menu names
vary by vendor (ASUS/Gigabyte/MSI/ASRock/Lenovo); look for:

| Setting | Required value | Why |
|---|---|---|
| Boot mode | **UEFI only**, CSM/Legacy off | image boots via `BOOTX64.EFI` from GPT |
| AMD SVM / SVM Mode / Virtualization | **Enabled** | `CPUID.80000001:ECX.SVM` must be set |
| AMD-Vi / IOMMU / IOMMU Controller | **Enabled** (not "Disabled"/"Passthrough") | ACPI IVRS must be published; otherwise AMD-Vi init prints `[AMDVI] no RSDP found`/`no IVRS table` and is skipped |
| Secure Boot | **Disabled** | image is unsigned (standalone GRUB and kernel are not signed) |
| Hyper-V / VBS / Memory Integrity / Core Isolation | **Disabled** (on Windows hosts) | Hyper-V/VBS owns Ring -1; a third-party L0 cannot own VMX/SVM while it is active |
| USB boot | Enabled; boot the USB in UEFI mode | boot source |
| TPM / fTPM | Not required | not used by SENTINEL |
| Above 4G decoding | Optional; if the GOP framebuffer is placed above 4 GiB the early identity map cannot reach it | the framebuffer mirror requires a BAR below 4 GiB; serial remains available |

Recommended RAM: 4 GiB or more. The QEMU verification used 512 MiB; the hypervisor
hides its own RAM `[1 MiB, 8 MiB)`, uses guest memory in `[8 MiB, 16 MiB)` and
identity-maps 0..4 GiB in host page tables.

If AMD-Vi is disabled in firmware the hypervisor still boots the SVM/SPTM/CTRR/Dom1
path (like the PVH run) but no AMD-Vi enforcement or DMA-fault verification occurs.

## 4. Capture serial and framebuffer output

### Serial (COM1, 115200 8N1)

The kernel mirrors every character to COM1 (`0x3F8`, 115200 8N1). On real hardware:

- connect a USB-TTL serial adapter to the board's COM1 header (TX/RX/GND) or use a
  PCIe serial card, and open the port at **115200 8N1** with `screen /dev/ttyUSB0
  115200`, `minicom`, PuTTY, or `tio`;
- save the entire raw log from power-on to the final `[PASS] MILESTONE3 COMPLETE
  (SVM Dom1)` line; the GRUB lines and all `[PASS]`/`[FAIL]`/`[HV] TRACE`/`[DOM1]`
  lines appear there.

### Framebuffer (GOP/VGA)

The same text is written to the framebuffer selected from the Multiboot2 tag
(`[FB] GOP framebuffer addr=... w=... h=... bpp=... pitch=... cols=80 rows=48
(mirrored with COM1)`), or to VGA text at `0xB8000` when no tag is present.
Capture with a monitor photo/screenshot or a KVM/IPMI remote console. In QEMU use
the monitor socket and `screendump`:

```sh
socat - UNIX-CONNECT:/tmp/usb-mon.sock
# at the (qemu) prompt:
screendump /tmp/sentinel-usb.ppm
```

(The framebuffer is a console mirror, not a graphics stack; there is no USB/NIC/FS
driver in the hypervisor.)

## 5. Expected output (verified QEMU TCG USB run, 64 PASS / 0 FAIL)

The full verified transcript had 64 `[PASS]`, 0 `[FAIL]`, 36 ring records
(`[HV] TRACE_END count=0x24`) and ended with:

```
[PASS] AMD SVM available (CPUID.80000001:ECX.SVM)
[PASS] self-protection: CR0.WP=1, EFER.NXE=1, hypervisor text pages RO in host tables
[PASS] AMD-Vi enabled (Control.IOMMUEn=1, EventLogEn=1, CmdBufEn=1, 65536 DTEs default-deny)
[PASS] AMD-Vi DMA fence armed (default-deny)
[PASS] EFER.SVME enabled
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
[PASS] AMD-Vi fault handled: revoked+blocked bdf=0x28 domid=0x104 pci_cmd=0x0
[PASS] AMD-Vi real DMA fault caught (staging default-deny, ring notified)
[PASS] VMRUN launching Dom0 guest (NPT isolation active)
[PASS] VMMCALL trap from guest
[PASS] WRMSR to IA32_LSTAR trapped via MSR bitmap (suppressed)
[PASS] WRMSR to IA32_EFER tamper trapped via MSR bitmap (suppressed)
[PASS] CR0 write tamper trapped (suppressed)
[PASS] CR4 write tamper trapped (suppressed)
[PASS] NPF write violation trapped (R+X code locked)
[PASS] NPF write violation trapped (guest AV .text DOM0_KERNEL_RX R+X locked)
[PASS] NPF read violation trapped (Dom1 AI-private page hidden)
[PASS] NPF read violation trapped (hypervisor RAM hidden)
[PASS] MILESTONE1 COMPLETE (SVM)
[PASS] MILESTONE2 COMPLETE (SVM)
[PASS] VMRUN launching 32-bit paging-off PT-write probe guest (strict R-only NPT PT)
[PASS] NPF write violation trapped (guest page table R-only in NPT)
[PASS] SPTM v3 post-trap validator: Dom0 tables unchanged (tables=0xb leaves=0xf00 mapped=0x7a2 dead=0x75e violations=0)
[PASS] PT-probe guest VMMCALL exit
[PASS] SPTM v3 live PT-write trap verified (GUEST_PT page R-only in NPT, tables unchanged)
[PASS] AMD-Vi allow bdf=0x0 class=0x6000000 domid=0x100 ...
[PASS] AMD-Vi allow bdf=0x8 class=0x3000002 domid=0x101 ...
[PASS] AMD-Vi quarantine bdf=0x10 class=0x2000000 ...
[PASS] AMD-Vi quarantine bdf=0x18 class=0xc033001 ...
[PASS] AMD-Vi quarantine bdf=0x28 class=0xff0010 ...
[PASS] AMD-Vi allow bdf=0xf8 class=0x6010002 domid=0x105 ...
[PASS] AMD-Vi allow bdf=0xfa class=0x1060102 domid=0x106 ...
[PASS] AMD-Vi quarantine bdf=0xfb class=0xc050002 ...
[PASS] AMD-Vi GATEKEEPER COMPLETE (strict): allowed=0x4 quarantined=0x4 distinct_pt=0x8 shared_pt=0x0
[PASS] AMD-Vi grant expired bdf=0x0 ... (revoked+blocked)
[PASS] AMD-Vi grant expired bdf=0x8 ... (revoked+blocked)
[PASS] AMD-Vi grant expired bdf=0xf8 ... (revoked+blocked)
[PASS] AMD-Vi grant expired bdf=0xfa ... (revoked+blocked)
[PASS] AMD-Vi grant expiry verified: allowed=0x4 expired=0x4 revoked=0x4 blocked=0x4 sptm_restored=0x4
[PASS] MILESTONE3 COMPLETE (SVM Dom1)
```

Other expected lines on the verified QEMU USB run:

```
[FB] GOP framebuffer addr=0x80000000 w=0x400 h=0x300 bpp=0x20 pitch=0x1000 cols=0x80 rows=0x30 (mirrored with COM1)
[AMDVI] IVHD type=0x10 devid=0x20 base=0xfed80000 len=0x44
[AMDVI] IVHD type=0x11 devid=0x20 base=0xfed80000 len=0x54
[AMDVI] event: devid=0x28 code=0x2 info=0x2009 iova=0x0 read
[HV] telemetry trap_count=0xd burst_rate_us=0x55e7 pm_port=0x608
[HV] TRACE_END count=0x24
[DOM1] AI features npf_read=0x2 npf_write=0x3 lstar_wr=0x1 dma_f=0x4 class_mm=0x4 burst_us=0x4000 tamper=0x5 entity=0x3e8 mitre=0xff severity=0x348
[DOM1] AI anomaly score=1000/1000 logit_q12=0x78b0a threshold_q12=0x178f anomalous=1 (advisory; deterministic policy + SPTM/VT-d authoritative)
```

Notes:

- The QEMU `edu` device (`1234:11e8`, BDF 0x28) is used only for the real AMD-Vi
  IOPF fault self-test. On real hardware without that device the line
  `[AMDVI] DMA fault injection skipped (no edu device)` is expected, and the
  device list/BDFs/verdict counts depend on the board's PCIe topology.
- The exact number of probed devices and quarantined/allow verdicts depends on
  which PCI functions firmware exposes on bus 0.
- TCG timing values (`burst_rate_us`, `dt_ticks`, `elapsed_ticks`) vary per run.
- Without a valid ACPI RSDP/IVRS (for example, PVH direct boot) AMD-Vi prints
  `[AMDVI] no RSDP found (ACPI scan)` / `[AMDVI] no IVRS table` and the AMD-Vi
  lines are absent; the PVH run verifies 43 PASS / 0 FAIL with 30 ring records.

## 6. Reproduce the verified QEMU USB run

On the dev PC the QEMU/OVMF/GRUB tools live in the WSL user-space tree
`~/qemu-root` (see `hypervisor/README.md`). The verified command was:

```sh
cd hypervisor/x86_64
export PATH="$HOME/qemu-root/usr/bin:$PATH"
export LD_LIBRARY_PATH="$HOME/qemu-root/usr/lib/x86_64-linux-gnu:$HOME/qemu-root/lib/x86_64-linux-gnu"
cp "$HOME/qemu-root/usr/share/OVMF/OVMF_VARS_4M.fd" /tmp/sentinel-ovmf-vars-usb.fd
timeout 90 qemu-system-x86_64 \
  -L "$HOME/qemu-root/usr/share/qemu" \
  -machine q35,kernel-irqchip=split -m 512 -accel tcg -cpu EPYC,+svm \
  -drive if=pflash,format=raw,unit=0,file="$HOME/qemu-root/usr/share/OVMF/OVMF_CODE_4M.fd",readonly=on \
  -drive if=pflash,format=raw,unit=1,file=/tmp/sentinel-ovmf-vars-usb.fd \
  -device qemu-xhci \
  -drive if=none,id=usbstick,format=raw,file=../../dist/sentinel-amd-usb.img \
  -device usb-storage,drive=usbstick \
  -device amd-iommu,dma-remap=on \
  -device edu \
  -display none -vga std \
  -serial file:/tmp/serial-usb.log \
  -monitor unix:/tmp/usb-mon.sock,server,nowait \
  -no-reboot
```

Then inspect `/tmp/serial-usb.log`:

```sh
grep -c '\[PASS\]' /tmp/serial-usb.log    # 64
grep -c '\[FAIL\]' /tmp/serial-usb.log    # 0
grep 'TRACE_END' /tmp/serial-usb.log      # [HV] TRACE_END count=0x24
```

QEMU's `amd-iommu` model applies page-table translation only with
`dma-remap=on` (the default `dma-remap=off` leaves every device in passthrough).
QEMU's `-device intel-iommu,intremap=on` is the VT-d verification vehicle; the
current image targets AMD-Vi.

## 7. Real-hardware capture checklist

1. Build `dist/sentinel-amd-usb.img` and record its SHA-256.
2. Flash the USB stick (DD/image mode) and verify the FAT32 ESP contents.
3. Apply the BIOS/UEFI settings in section 3; disable Hyper-V/VBS/HVCI and Secure
   Boot; enable SVM and AMD-Vi/IOMMU.
4. Connect COM1 serial (115200 8N1) and start logging before power-on.
5. Boot the USB stick in UEFI mode; capture the full serial log and a framebuffer
   photo/screenshot.
6. Record: CPU model, board, BIOS version, RAM, GPU (and whether its GOP
   framebuffer was used), which PCI devices were probed, the AMD-Vi IVHD lines,
   every `[PASS]`/`[FAIL]` line, `[HV] TRACE_END count=...`, and the `[DOM1] AI`
   lines. Preserve the raw log unmodified.
7. Expected differences from QEMU: device list/BDFs/classes and verdict counts;
   no `edu` fault-injection lines; real-hardware `dt_ticks`/`burst_rate_us`;
   possibly no AMD-Vi if firmware hides IVRS; CTRR/Dom1/AI values still follow the
   same formulas (see `README-x86.md`).

## 8. Honest limits (read before claiming hardware validation)

- **QEMU TCG only.** Every verified result in this repository comes from QEMU
  (`-accel tcg -cpu EPYC,+svm` + QEMU `amd-iommu`/`intel-iommu` models). Real
  AMD-V/AMD-Vi silicon has not been exercised here. Real hardware can differ in
  ACPI IVRS layout, IVHD entry types/flags, PCIe topology, firmware memory map,
  framebuffer placement and TCG-only quirks.
- **CTRR requires SENTINEL at Layer 0** (bare-metal Ring -1 on x86_64 / EL2 on
  ARM64). It never live-self-modifies the active `.text`; updates stage in
  `HV_PRIVATE`, commit only to the inactive A/B slot, and activate only at cold
  boot with fallback to the last known-good Slot A. In this milestone the
  verification is a **boot self-test** that exercises the API and simulates cold
  boot via `ctrr_boot_select()`, then resets clean Slot A state. The hypervisor has
  no storage or network stack, so there is no persistent update service, no
  cross-reboot slot storage, and no production key provisioning.
- **`TEST_KEY_ONLY`.** QEMU CTRR fixtures are signed with a test Ed25519 key derived
  from `sha256("SENTINEL-CTRR-TEST-KEY-ONLY-v1")`. Do not treat this as production
  signing; a production system needs an HSM/offline root key and real manifests.
- **VBS/HVCI/Hyper-V caveat.** A third-party L0 cannot own Ring -1 while Hyper-V,
  VBS or HVCI owns it. The USB image is for a machine where SENTINEL is the
  bare-metal hypervisor; it is not a drop-in for a VBS/HVCI-protected Windows
  guest.
- **Not an antivirus / not an EDR replacement.** The Dom0 region serial-labeled
  "guest AV `.text`" (`0x8B0000..0x8C0000`) is a synthetic protected guest-code
  test region; no Windows AV engine is loaded, and there is no
  USB/NIC/storage stack in the hypervisor. SENTINEL is a bare-metal Type-1
  hypervisor and guest integrity monitor research prototype.
- **AMD-Vi scope.** Bus-0 probe only, up to 32 tracked endpoints, 4 KiB leaf
  pages, one 2 MiB IOVA region per device, no interrupt remapping; verified only
  against QEMU's `amd-iommu` model (`dma-remap=on`). No real-silicon AMD-Vi or
  Intel VT-d validation is claimed here.
- **AI is advisory and not promoted.** The Dom1 integer model (2,723 parameters,
  10 features) never changes a verdict. Its ≥95% real held-out accuracy target is
  **UNMET**: real Microsoft GUIDE held-out test accuracy is 83.78% at 0.265% FPR
  (`promoted: false`); see `README-x86.md` Part 4.
- **Unsigned image.** Secure Boot must be off (or the image must be signed and
  enrolled by your own process, which is out of scope here).
- **ARM64 is separate.** `hypervisor/arm64/kernel.elf` is a QEMU `virt` EL2 image
  (51 PASS / 0 FAIL, SPTM v3 Stage-2 guard + HVC #1 request monitor), not part
  of this x86_64 USB image.
