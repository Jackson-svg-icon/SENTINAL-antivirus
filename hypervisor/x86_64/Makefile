# SENTINEL Core x86_64 - freestanding build (gcc/ld, no libc, no OS).
# QEMU/GRUB tools are located via env on the dev PC (WSL user-space QEMU):
#   QEMU_BIN=: ~/qemu-root/usr/bin/qemu-system-x86_64   (with LD_LIBRARY_PATH set)
#   GRUB_MKRESCUE=: ~/qemu-root/usr/bin/grub-mkrescue
CC      ?= gcc
LD      := ld
CFLAGS  := -ffreestanding -nostdlib -nostartfiles -m64 -mno-red-zone -mno-sse -mno-mmx -mno-avx \
           -fno-builtin -fno-stack-protector -fno-pie -fno-asynchronous-unwind-tables \
           -fno-unwind-tables -fno-jump-tables -Wall -Wextra -O2 -I. -I../common
LDFLAGS := -T linker.ld -nostdlib -static --no-relax
AI_OBJ  := ../watchdog/ai/watchdog_ai.o
OBJS    := boot.o main.o serial.o fb.o vmx.o guest.o guest2.o vtd.o amdvi.o acpi.o pci.o sptm.o pvh.o svm.o svm_launch.o ctrr_crypto.o ctrr.o $(AI_OBJ)
OBJS_SVM := boot.o main.o serial.o fb.o vmx.o guest_svm.o guest2_svm.o vtd.o amdvi.o acpi.o pci.o sptm.o pvh.o svm.o svm_launch.o ctrr_crypto.o ctrr.o $(AI_OBJ)

# Adversarial test variant (-DSENTINEL_ADVERSARY): same hypervisor sources
# plus the adv-only NPT edu-BAR hook in svm.c and its own CTRR policy header
# (the linked .text differs from the normal kernel). The benign contrast
# kernel links the identical hypervisor objects with a non-escalating Dom0
# payload, but its linked .text bytes still differ from the adversarial
# kernel, so it gets its own policy header/object too (any later Dom0 payload
# change must regenerate the matching header; do not share one header between
# two kernels with different .text bytes).
ADV_CFLAGS := $(CFLAGS) -DSENTINEL_ADVERSARY
CTRR_CFLAGS_ADV := $(ADV_CFLAGS) -DCTRR_POLICY_ADV
CTRR_CFLAGS_BENIGN := $(ADV_CFLAGS) -DCTRR_POLICY_BENIGN
OBJS_SVM_ADV := boot.o main.o serial.o fb.o vmx.o guest_adv_svm.o guest2_svm.o vtd.o amdvi.o acpi.o pci.o sptm.o pvh.o svm_adv.o svm_launch.o ctrr_crypto.o ctrr_adv.o $(AI_OBJ)
OBJS_SVM_BENIGN := boot.o main.o serial.o fb.o vmx.o guest_benign_svm.o guest2_svm.o vtd.o amdvi.o acpi.o pci.o sptm.o pvh.o svm_adv.o svm_launch.o ctrr_crypto.o ctrr_benign.o $(AI_OBJ)
VPATH   := ../common
QEMU_BIN ?= qemu-system-x86_64
QEMU_LDIR ?= $(HOME)/qemu-root/usr/share/qemu
GRUB_MKRESCUE ?= grub-mkrescue
TIMEOUT ?= 8

all: kernel.elf sentinel.iso

CTRR_LINK = sh tools/link_with_ctrr.sh "$(CC)" "$(CFLAGS)" "$(LD)" "$(LDFLAGS)" $@ ../common/ctrr.c ctrr.o ctrr_policy_gen.h tools/gen_ctrr_policy.py
CTRR_LINK_ADV = sh tools/link_with_ctrr.sh "$(CC)" "$(CTRR_CFLAGS_ADV)" "$(LD)" "$(LDFLAGS)" $@ ../common/ctrr.c ctrr_adv.o ctrr_policy_gen_adv.h tools/gen_ctrr_policy.py
CTRR_LINK_BENIGN = sh tools/link_with_ctrr.sh "$(CC)" "$(CTRR_CFLAGS_BENIGN)" "$(LD)" "$(LDFLAGS)" $@ ../common/ctrr.c ctrr_benign.o ctrr_policy_gen_benign.h tools/gen_ctrr_policy.py

kernel.elf: $(OBJS) ctrr_policy_gen.h tools/gen_ctrr_policy.py tools/link_with_ctrr.sh
	$(CTRR_LINK) $(OBJS)

# AMD SVM variant (guest payloads use VMMCALL): boots via PVH on q35 under TCG.
kernel_svm.elf: $(OBJS_SVM) ctrr_policy_gen.h tools/gen_ctrr_policy.py tools/link_with_ctrr.sh
	$(CTRR_LINK) $(OBJS_SVM)

# Adversarial dynamic-test kernels (QEMU TCG only; never used by normal targets).
kernel_svm_adv.elf: $(OBJS_SVM_ADV) ctrr_policy_gen_adv.h tools/gen_ctrr_policy.py tools/link_with_ctrr.sh
	$(CTRR_LINK_ADV) $(OBJS_SVM_ADV)

kernel_svm_benign.elf: $(OBJS_SVM_BENIGN) ctrr_policy_gen_benign.h tools/gen_ctrr_policy.py tools/link_with_ctrr.sh
	$(CTRR_LINK_BENIGN) $(OBJS_SVM_BENIGN)

ctrr.o: ../common/ctrr.c ../common/ctrr.h ../common/ctrr_fixtures.h ../common/ctrr_crypto.h ../common/sptm.h ctrr_policy_gen.h
	$(CC) $(CFLAGS) -c $< -o $@

ctrr_adv.o: ../common/ctrr.c ../common/ctrr.h ../common/ctrr_fixtures.h ../common/ctrr_crypto.h ../common/sptm.h ctrr_policy_gen_adv.h
	$(CC) $(CTRR_CFLAGS_ADV) -c $< -o $@

ctrr_benign.o: ../common/ctrr.c ../common/ctrr.h ../common/ctrr_fixtures.h ../common/ctrr_crypto.h ../common/sptm.h ctrr_policy_gen_benign.h
	$(CC) $(CTRR_CFLAGS_BENIGN) -c $< -o $@

svm_adv.o: svm.c svm.h serial.h vmx.h vtd.h amdvi.h pci.h guestmem.h ../common/sptm.h ../common/ringbuf.h ../common/ctrr.h
	$(CC) $(ADV_CFLAGS) -c $< -o $@

$(AI_OBJ): ../watchdog/ai/watchdog_ai.c ../watchdog/ai/watchdog_ai.h ../watchdog/ai/watchdog_weights.h
	$(CC) $(CFLAGS) -c $< -o $@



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

# AMD SVM + AMD-Vi / IOMMU gatekeeper under OVMF firmware (GRUB-EFI ISO, TCG).
# QEMU's amd-iommu model only applies page-table translation when dma-remap=on
# (default dma-remap=off leaves every device in passthrough).
run-svm-amdvi: svm-efi.iso
	cp $(OVMF_VARS) /tmp/sentinel-ovmf-vars.fd
	LD_LIBRARY_PATH=$(HOME)/qemu-root/usr/lib/x86_64-linux-gnu:$(HOME)/qemu-root/lib/x86_64-linux-gnu \
	timeout $(TIMEOUT_EFI) $(QEMU_BIN) -L $(QEMU_LDIR) -machine q35,kernel-irqchip=split -m 512 -accel tcg -cpu EPYC,+svm \
	  -drive if=pflash,format=raw,unit=0,file=$(OVMF_CODE),readonly=on \
	  -drive if=pflash,format=raw,unit=1,file=/tmp/sentinel-ovmf-vars.fd \
	  -device amd-iommu,dma-remap=on \
	  -device edu \
	  -cdrom svm-efi.iso -boot d -display none -serial mon:stdio -monitor none -no-reboot || true

# Adversarial dynamic test (QEMU TCG only): OVMF + AMD-Vi + edu + an explicit
# user-mode netdev/e1000 endpoint ("sketchy" link) with the adversarial Dom0
# payload (kernel_svm_adv.elf). The benign contrast target runs the same
# hypervisor/QEMU flags with the non-escalating payload (kernel_svm_benign.elf).
adv-efi.iso: kernel_svm_adv.elf grub.cfg
	mkdir -p iso-efi-adv/boot/grub
	cp kernel_svm_adv.elf iso-efi-adv/boot/kernel.elf
	cp grub.cfg iso-efi-adv/boot/grub/grub.cfg
	$(GRUB_MKRESCUE) -d $(GRUB_EFI_DIR) -o $@ iso-efi-adv

benign-efi.iso: kernel_svm_benign.elf grub.cfg
	mkdir -p iso-efi-benign/boot/grub
	cp kernel_svm_benign.elf iso-efi-benign/boot/kernel.elf
	cp grub.cfg iso-efi-benign/boot/grub/grub.cfg
	$(GRUB_MKRESCUE) -d $(GRUB_EFI_DIR) -o $@ iso-efi-benign

run-svm-adversary: adv-efi.iso
	cp $(OVMF_VARS) /tmp/sentinel-ovmf-vars-adv.fd
	LD_LIBRARY_PATH=$(HOME)/qemu-root/usr/lib/x86_64-linux-gnu:$(HOME)/qemu-root/lib/x86_64-linux-gnu \
	timeout $(TIMEOUT_EFI) $(QEMU_BIN) -L $(QEMU_LDIR) -machine q35,kernel-irqchip=split -m 512 -accel tcg -cpu EPYC,+svm \
	  -drive if=pflash,format=raw,unit=0,file=$(OVMF_CODE),readonly=on \
	  -drive if=pflash,format=raw,unit=1,file=/tmp/sentinel-ovmf-vars-adv.fd \
	  -device amd-iommu,dma-remap=on \
	  -device edu \
	  -netdev user,id=sketchy \
	  -device e1000,netdev=sketchy \
	  -cdrom adv-efi.iso -boot d -display none -serial mon:stdio -monitor none -no-reboot || true

run-svm-benign: benign-efi.iso
	cp $(OVMF_VARS) /tmp/sentinel-ovmf-vars-benign.fd
	LD_LIBRARY_PATH=$(HOME)/qemu-root/usr/lib/x86_64-linux-gnu:$(HOME)/qemu-root/lib/x86_64-linux-gnu \
	timeout $(TIMEOUT_EFI) $(QEMU_BIN) -L $(QEMU_LDIR) -machine q35,kernel-irqchip=split -m 512 -accel tcg -cpu EPYC,+svm \
	  -drive if=pflash,format=raw,unit=0,file=$(OVMF_CODE),readonly=on \
	  -drive if=pflash,format=raw,unit=1,file=/tmp/sentinel-ovmf-vars-benign.fd \
	  -device amd-iommu,dma-remap=on \
	  -device edu \
	  -netdev user,id=sketchy \
	  -device e1000,netdev=sketchy \
	  -cdrom benign-efi.iso -boot d -display none -serial mon:stdio -monitor none -no-reboot || true

GRUB_MKSTANDALONE ?= grub-mkstandalone
GRUB_USB_MODULES := part_gpt part_msdos fat normal boot configfile echo test search search_fs_file search_label all_video efi_gop video_bochs video_cirrus serial multiboot2
USB_BUILD := build-usb
USB_ESP   := $(USB_BUILD)/esp.img
USB_IMG   := ../../dist/sentinel-amd-usb.img

# Bootable real-hardware UEFI USB image: GPT + FAT32 ESP containing GRUB2
# BOOTX64.EFI (standalone, embedded grub-usb.cfg) + kernel_svm.elf. The kernel
# mirrors all console output to the GOP/VGA framebuffer and COM1.
usb-image: kernel_svm.elf grub-usb.cfg tools/mkusbimg.py
	rm -rf $(USB_BUILD)
	mkdir -p $(USB_BUILD)/root/EFI/BOOT $(USB_BUILD)/root/boot/grub
	LD_LIBRARY_PATH=$(HOME)/qemu-root/usr/lib/x86_64-linux-gnu:$(HOME)/qemu-root/lib/x86_64-linux-gnu \
	$(GRUB_MKSTANDALONE) -d $(GRUB_EFI_DIR) -O x86_64-efi \
	  --modules="$(GRUB_USB_MODULES)" --locales="" --themes="" --fonts="" \
	  -o $(USB_BUILD)/root/EFI/BOOT/BOOTX64.EFI "boot/grub/grub.cfg=grub-usb.cfg"
	cp kernel_svm.elf $(USB_BUILD)/root/boot/kernel_svm.elf
	cp grub-usb.cfg $(USB_BUILD)/root/boot/grub/grub.cfg
	dd if=/dev/zero of=$(USB_ESP) bs=1M count=33 status=none
	mformat -i $(USB_ESP) -F -v SENTINEL ::
	mmd -i $(USB_ESP) ::/EFI ::/EFI/BOOT ::/boot ::/boot/grub
	mcopy -i $(USB_ESP) $(USB_BUILD)/root/EFI/BOOT/BOOTX64.EFI ::/EFI/BOOT/BOOTX64.EFI
	mcopy -i $(USB_ESP) $(USB_BUILD)/root/boot/kernel_svm.elf ::/boot/kernel_svm.elf
	mcopy -i $(USB_ESP) $(USB_BUILD)/root/boot/grub/grub.cfg ::/boot/grub/grub.cfg
	mkdir -p ../../dist
	python3 tools/mkusbimg.py $(USB_ESP) $(USB_IMG) 35
	@ls -l $(USB_IMG)

clean:
	rm -rf iso iso-efi iso-efi-adv iso-efi-benign $(USB_BUILD) *.o kernel.elf kernel_svm.elf kernel_svm_adv.elf kernel_svm_benign.elf sentinel.iso sentinel-efi.iso svm-efi.iso adv-efi.iso benign-efi.iso ../../dist/sentinel-amd-usb.img $(AI_OBJ)

.PHONY: all run run-svm-tcg run-svm-efi run-svm-amdvi run-svm-adversary run-svm-benign usb-image clean
