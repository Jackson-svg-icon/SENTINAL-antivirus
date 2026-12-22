# SENTINEL Core ARM64 (EL2) - freestanding build + QEMU TCG verification.
# Run: make run   (uses qemu-system-aarch64 from PATH or QEMU_BIN)
CC      := aarch64-linux-gnu-gcc
LD      := aarch64-linux-gnu-ld
OBJCOPY := aarch64-linux-gnu-objcopy
CFLAGS  := -ffreestanding -nostdlib -nostartfiles -march=armv8.2-a -mgeneral-regs-only \
           -fno-builtin -fno-stack-protector -fno-pie -Wall -Wextra -O2
LDFLAGS := -T linker.ld -nostdlib -static --no-relax
OBJS    := boot.o main.o uart.o guest.o dom1.o sptm.o
VPATH   := ../common
QEMU_BIN ?= qemu-system-aarch64
TIMEOUT ?= 10

all: kernel.elf

kernel.elf: $(OBJS)
	$(LD) $(LDFLAGS) -o $@ $(OBJS)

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
