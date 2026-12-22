# SENTINEL Core x86_64 - freestanding build (gcc/ld, no libc, no OS).
# QEMU/GRUB tools are located via env on the dev PC (WSL user-space QEMU):
#   QEMU_BIN=: ~/qemu-root/usr/bin/qemu-system-x86_64   (with LD_LIBRARY_PATH set)
#   GRUB_MKRESCUE=: ~/qemu-root/usr/bin/grub-mkrescue
CC      ?= gcc
LD      := ld
CFLAGS  := -ffreestanding -nostdlib -nostartfiles -m64 -mno-red-zone -mno-sse -mno-mmx -mno-avx \
           -fno-builtin -fno-stack-protector -fno-pie -fno-asynchronous-unwind-tables \
           -fno-unwind-tables -fno-jump-tables -Wall -Wextra -O2 -I../common
LDFLAGS := -T linker.ld -nostdlib -static --no-relax
AI_OBJ  := ../watchdog/ai/watchdog_ai.o
OBJS    := boot.o main.o serial.o vmx.o guest.o guest2.o vtd.o acpi.o pci.o sptm.o pvh.o svm.o svm_launch.o $(AI_OBJ)
OBJS_SVM := boot.o main.o serial.o vmx.o guest_svm.o guest2_svm.o vtd.o acpi.o pci.o sptm.o pvh.o svm.o svm_launch.o $(AI_OBJ)
VPATH   := ../common
QEMU_BIN ?= qemu-system-x86_64
QEMU_LDIR ?= $(HOME)/qemu-root/usr/share/qemu
GRUB_MKRESCUE ?= grub-mkrescue
TIMEOUT ?= 8

all: kernel.elf sentinel.iso

kernel.elf: $(OBJS)
	$(LD) $(LDFLAGS) -o $@ $(OBJS)

# AMD SVM variant (guest payloads use VMMCALL): boots via PVH on q35 under TCG.
kernel_svm.elf: $(OBJS_SVM)
	$(LD) $(LDFLAGS) -o $@ $(OBJS_SVM)



%.o: %.S
	$(CC) $(CFLAGS) -c $< -o $@

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

sentinel.iso: kernel.elf grub.cfg
	mkdir -p iso/boot/grub
	cp kernel.elf iso/boot/kernel.elf
	cp grub.cfg iso/boot/grub/grub.cfg
	$(GRUB_MKRESCUE) -o sentinel.iso iso

# Primary path: GRUB ISO boot in QEMU under KVM (nested VMX).
# NOTE: TCG cannot execute guest VMX; bare-metal KVM hosts work as-is.
# The dev PC nests KVM under Hyper-V (WSL2), which presents IA32_FEATURE_CONTROL
# locked with VMX-outside-SMX disabled, so VMXON is denied by the L0 hypervisor
# there regardless of code (see README-x86.md). The LD_PRELOAD shim only fixes
# KVM's own copy; it cannot override the hardware lock.
run: kernel.elf
	LD_LIBRARY_PATH=$(HOME)/qemu-root/usr/lib/x86_64-linux-gnu:$(HOME)/qemu-root/lib/x86_64-linux-gnu \
	timeout $(TIMEOUT) $(QEMU_BIN) -L $(QEMU_LDIR) -machine q35,kernel-irqchip=split -m 128 -accel kvm -cpu host \
	  -device intel-iommu,intremap=on \
	  -kernel kernel.elf -display none -serial mon:stdio -monitor none -no-reboot || true

# AMD SVM under QEMU TCG (TCG implements AMD-V; it does not implement Intel VMX).
# NOTE: PVH direct boot has no firmware, so no patched RSDP exists in RAM and
# VT-d stays disabled (see README-x86.md). Use run-svm-efi for VT-d/gatekeeper.
run-svm-tcg: kernel_svm.elf
	LD_LIBRARY_PATH=$(HOME)/qemu-root/usr/lib/x86_64-linux-gnu:$(HOME)/qemu-root/lib/x86_64-linux-gnu \
	timeout $(TIMEOUT) $(QEMU_BIN) -L $(QEMU_LDIR) -machine q35,kernel-irqchip=split -m 512 -accel tcg -cpu EPYC,+svm \
	  -device intel-iommu,intremap=on \
	  -kernel kernel_svm.elf -display none -serial mon:stdio -monitor none -no-reboot || true

# AMD SVM + VT-d / IOMMU gatekeeper under OVMF firmware (GRUB-EFI ISO, TCG).
# Firmware patches the ACPI tables (incl. RSDP/DMAR) in RAM, so vtd_init()
# finds the DMAR unit and the full Part 2 transcript runs.
OVMF_CODE     ?= $(HOME)/qemu-root/usr/share/OVMF/OVMF_CODE_4M.fd
OVMF_VARS     ?= $(HOME)/qemu-root/usr/share/OVMF/OVMF_VARS_4M.fd
GRUB_EFI_DIR  ?= $(HOME)/qemu-root/usr/lib/grub/x86_64-efi
TIMEOUT_EFI   ?= 45

svm-efi.iso: kernel_svm.elf grub.cfg
	mkdir -p iso-efi/boot/grub
	cp kernel_svm.elf iso-efi/boot/kernel.elf
	cp grub.cfg iso-efi/boot/grub/grub.cfg
	$(GRUB_MKRESCUE) -d $(GRUB_EFI_DIR) -o $@ iso-efi

run-svm-efi: svm-efi.iso
	cp $(OVMF_VARS) /tmp/sentinel-ovmf-vars.fd
	LD_LIBRARY_PATH=$(HOME)/qemu-root/usr/lib/x86_64-linux-gnu:$(HOME)/qemu-root/lib/x86_64-linux-gnu \
	timeout $(TIMEOUT_EFI) $(QEMU_BIN) -L $(QEMU_LDIR) -machine q35,kernel-irqchip=split -m 512 -accel tcg -cpu EPYC,+svm \
	  -drive if=pflash,format=raw,unit=0,file=$(OVMF_CODE),readonly=on \
	  -drive if=pflash,format=raw,unit=1,file=/tmp/sentinel-ovmf-vars.fd \
	  -device intel-iommu,intremap=on \
	  -device edu \
	  -cdrom svm-efi.iso -boot d -display none -serial mon:stdio -monitor none -no-reboot || true

clean:
	rm -rf iso iso-efi *.o kernel.elf kernel_svm.elf sentinel.iso sentinel-efi.iso svm-efi.iso $(AI_OBJ)

.PHONY: all run run-svm-tcg run-svm-efi clean
