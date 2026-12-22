# Windows Dom0 readiness (prep — not yet boot-verified)

Goal: boot a real Windows x64 image as Dom0 (the main guest domain) under the
SENTINEL hypervisor, with EPT + VT-d protection active from the first instruction.

## What exists now
- `bootx64.c` — freestanding UEFI stub (self-defined UEFI types, no gnu-efi).
  Prints via ConOut and marks the three integration points. Syntax-checked with
  host gcc (`-fshort-wchar -fsyntax-only`); build the `.efi` with mingw-w64
  (command in the file header) on a machine that has it.
- Hypervisor side already provides what Dom0 needs from L0: EPT hiding HV RAM,
  RX-locked guest kernel pages (M2), MSR-bitmap trap on `IA32_LSTAR`, VT-d
  default-deny DMA with quarantine-by-context-zeroing, Dom1 trap ring.

## Remaining Dom0 work (in order)
1. **UEFI handoff**: locate `winload.efi` on the ESP (SimpleFileSystem), load it,
   build the EFI memory map with HV RAM + Dom1 pages marked reserved, call
   `ExitBootServices`, and jump to winload's entry with the standard Windows
   UEFI boot parameters (osloader parameter block). This is the delicate part:
   winload expects firmware-provided structures a bare-metal loader must synthesize.
2. **Interrupt virtualization**: pass LAPIC/IOAPIC through the VMCS without
   trapping everything — pin-based controls: external-interrupt exiting OFF,
   virtual NMIs as needed, exit-controls ACK-interrupt-on-exit ON when pin
   exiting is used; IOAPIC MMIO (0xFEC00000) mapped in Dom0 EPT as device memory.
   (For the QEMU test payloads, interrupts stay off — polling only.)
3. **CPUID enlightenments**: Dom0 guest CPUID comes from the L1 hypervisor
   (QEMU/KVM on the dev PC; on bare metal, SENTINEL itself must synthesize the
   hypervisor leaf 0x40000000 for Windows enlightenments — not needed for boot,
   only for paravirtual optimizations; absence is safe).
4. **Device assignment**: pass through only allowlisted devices behind VT-d
   contexts programmed by `vtd_allow_device()` with SPTM `DMA_ALLOWED` frames;
   everything else stays default-deny (DMA faults → Dom1 quarantine).

Until (1) is implemented and boot-tested with a Windows image in QEMU, Dom0
Windows boot is **prep work, not a claim** — the verified guests today are the
bare-metal payloads in `x86_64/guest.S` and `arm64/guest.S`.
