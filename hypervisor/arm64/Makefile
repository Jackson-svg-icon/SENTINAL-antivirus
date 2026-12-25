# SENTINEL Core ARM64 (EL2) - freestanding build + QEMU TCG verification.
# Run: make run   (uses qemu-system-aarch64 from PATH or QEMU_BIN)
CC      := aarch64-linux-gnu-gcc
LD      := aarch64-linux-gnu-ld
OBJCOPY := aarch64-linux-gnu-objcopy
CFLAGS  := -ffreestanding -nostdlib -nostartfiles -march=armv8.2-a -mgeneral-regs-only \
           -fno-builtin -fno-stack-protector -fno-pie -Wall -Wextra -O2 -I. -I../common
LDFLAGS := -T linker.ld -nostdlib -static --no-relax
OBJS    := boot.o main.o uart.o s2_guard.o guest.o dom1.o sptm.o ctrr_crypto.o ctrr.o
VPATH   := ../common
QEMU_BIN ?= qemu-system-aarch64
TIMEOUT ?= 10

all: kernel.elf

kernel.elf: $(OBJS) ctrr_policy_gen.h ../x86_64/tools/gen_ctrr_policy.py ../x86_64/tools/link_with_ctrr.sh
	sh ../x86_64/tools/link_with_ctrr.sh "$(CC)" "$(CFLAGS)" "$(LD)" "$(LDFLAGS)" $@ ../common/ctrr.c ctrr.o ctrr_policy_gen.h ../x86_64/tools/gen_ctrr_policy.py $(OBJS)

ctrr.o: ../common/ctrr.c ../common/ctrr.h ../common/ctrr_fixtures.h ../common/ctrr_crypto.h ../common/sptm.h ctrr_policy_gen.h
	$(CC) $(CFLAGS) -c $< -o $@

%.o: %.S
	$(CC) $(CFLAGS) -c $< -o $@

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

run: kernel.elf
	LD_LIBRARY_PATH=$(HOME)/qemu-root/usr/lib/x86_64-linux-gnu:$(HOME)/qemu-root/lib/x86_64-linux-gnu \
	timeout $(TIMEOUT) $(QEMU_BIN) -L $(HOME)/qemu-root/usr/share/qemu \
	  -machine virt,virtualization=on -cpu cortex-a76 -m 256 \
	  -kernel kernel.elf -nographic -serial mon:stdio -monitor none -no-reboot || true

clean:
	rm -f *.o kernel.elf

.PHONY: all run clean
