/* Minimal direct-KVM harness (dev tool, NOT part of the hypervisor image).
 * Boots the flat SENTINEL kernel binary at guest phys 0x100000 in 32-bit
 * protected mode (same state GRUB Multiboot2 hands over), with:
 *  - guest RAM: 128 MiB anonymous mapping, kernel flat image loaded at 1 MiB
 *  - CPUID: host-supported list with VMX bit forced on
 *  - MSRs: host list, except IA32_FEATURE_CONTROL set to LOCK|VMX-outside-SMX
 *    in KVM's virtual copy AFTER CPUID (host-initiated; QEMU-under-Hyper-V
 *    instead propagates Hyper-V's locked/outside-clear value and blocks VMXON)
 *  - serial COM1 (0x3F8/0x3FD) and debugcon (0x402) IO exits -> stdout
 * Usage: kvm_harness <kernel.flat> [seconds]
 * Exit: 0 = guest reached shutdown/halt end, 124 = timeout, 1 = harness error.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define RAM_SIZE (128u * 1024 * 1024)
#define KERNEL_PHYS 0x100000u
#define MSR_IA32_FEATURE_CONTROL 0x3A

static void die(const char *what) { perror(what); exit(1); }

static uint64_t get_rip(int vcifd)
{
    struct kvm_regs r;
    if (ioctl(vcifd, KVM_GET_REGS, &r) < 0) return 0;
    return r.rip;
}

int main(int argc, char **argv)
{
    if (argc < 2) { fprintf(stderr, "usage: %s <kernel.flat> [seconds]\n", argv[0]); return 1; }
    int run_secs = argc > 2 ? atoi(argv[2]) : 10;

    int kvmfd = open("/dev/kvm", O_RDWR);
    if (kvmfd < 0) die("open /dev/kvm");
    int api = ioctl(kvmfd, KVM_GET_API_VERSION, NULL);
    if (api < 12) { fprintf(stderr, "KVM API too old: %d\n", api); return 1; }

    int vmfd = ioctl(kvmfd, KVM_CREATE_VM, 0);
    if (vmfd < 0) die("KVM_CREATE_VM");

    void *ram = mmap(NULL, RAM_SIZE, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (ram == MAP_FAILED) die("mmap ram");
    struct kvm_userspace_memory_region mem = {
        .slot = 0, .guest_phys_addr = 0, .memory_size = RAM_SIZE,
        .userspace_addr = (uint64_t)(uintptr_t)ram,
    };
    if (ioctl(vmfd, KVM_SET_USER_MEMORY_REGION, &mem) < 0) die("SET_USER_MEMORY_REGION");

    /* Load flat kernel at 1 MiB. */
    FILE *f = fopen(argv[1], "rb");
    if (!f) die("fopen kernel");
    size_t ksz = fread((char *)ram + KERNEL_PHYS, 1, RAM_SIZE - KERNEL_PHYS, f);
    fclose(f);
    fprintf(stderr, "[harness] loaded %zu bytes at 0x%x\n", ksz, KERNEL_PHYS);

    int vcifd = ioctl(vmfd, KVM_CREATE_VCPU, 0);
    if (vcifd < 0) die("KVM_CREATE_VCPU");
    size_t run_size = ioctl(kvmfd, KVM_GET_VCPU_MMAP_SIZE, NULL);
    struct kvm_run *run = mmap(NULL, run_size, PROT_READ | PROT_WRITE, MAP_SHARED, vcifd, 0);
    if (run == MAP_FAILED) die("mmap kvm_run");

    /* CPUID: host list + VMX bit. */
    struct kvm_cpuid2 *cpuid = calloc(1, sizeof(*cpuid) + 256 * sizeof(struct kvm_cpuid_entry2));
    cpuid->nent = 256;
    if (ioctl(kvmfd, KVM_GET_SUPPORTED_CPUID, cpuid) < 0) die("GET_SUPPORTED_CPUID");
    for (uint32_t i = 0; i < cpuid->nent; i++) {
        struct kvm_cpuid_entry2 *e = &cpuid->entries[i];
        if (e->function == 1 && e->index == 0) e->ecx |= (1u << 5); /* VMX */
        if (e->function == 7 && e->index == 0) e->ebx |= (1u << 16); /* EPT (informational) */
    }
    if (!getenv("SKIP_CPUID") && ioctl(vcifd, KVM_SET_CPUID2, cpuid) < 0) die("KVM_SET_CPUID2");

    /* MSRs: leave KVM defaults (PAT etc. must stay sane for VM-entry); set only
       feature-control in KVM's virtual copy: LOCK|OUTSIDE, host-initiated. */
    {
        struct kvm_msrs *msrs = calloc(1, sizeof(*msrs) + sizeof(struct kvm_msr_entry));
        msrs->nmsrs = 1;
        msrs->entries[0].index = MSR_IA32_FEATURE_CONTROL;
        msrs->entries[0].data = 0x3ULL;
        const char *env = getenv("FEATCTL");
        if (env) msrs->entries[0].data = strtoull(env, NULL, 0);
        if (ioctl(vcifd, KVM_SET_MSRS, msrs) < 0)
            fprintf(stderr, "[harness] WARN KVM_SET_MSRS(featctl) failed: %s\n", strerror(errno));
        else
            fprintf(stderr, "[harness] IA32_FEATURE_CONTROL virtual copy = 0x%llx\n",
                    (unsigned long long)msrs->entries[0].data);
        free(msrs);
    }

    /* Flat segments + entry state (protected mode, paging off — GRUB-equivalent).
       Start from KVM's reset defaults (sane apic_base etc.), then overlay. */
    struct kvm_sregs sregs;
    memset(&sregs, 0, sizeof(sregs));
    if (ioctl(vcifd, KVM_GET_SREGS, &sregs) < 0) die("KVM_GET_SREGS");
    struct kvm_segment seg = {
        .base = 0, .limit = 0xFFFFFFFFu, .type = 0, .present = 1,
        .dpl = 0, .db = 1, .s = 1, .l = 0, .g = 1,
    };
    struct kvm_segment code32 = seg; code32.type = 0xB; code32.selector = 0x08; /* code, exec/read */
    struct kvm_segment data = seg;   data.type = 0x3;   data.selector = 0x10;   /* data, read/write */
    sregs.cs = code32; sregs.ds = data; sregs.es = data; sregs.fs = data;
    sregs.gs = data; sregs.ss = data; /* tr/ldtr stay zeroed (null) */
    /* Real GDT/IDT in guest RAM (GRUB-equivalent handoff state). */
    uint64_t *gdt = (uint64_t *)((char *)ram + 0x7C00);
    gdt[0] = 0;
    gdt[1] = 0x00CF9B000000FFFFULL; /* code32 */
    gdt[2] = 0x00CF93000000FFFFULL; /* data32 */
    sregs.gdt.base = 0x7C00; sregs.gdt.limit = 23;
    sregs.idt.base = 0x7E00; sregs.idt.limit = 4095;
    sregs.cr0 = 0x2B; /* PE | MP | ET | NE (bits 0,1,3,5) */
    sregs.cr4 = (1u << 13); /* VMXE */
    if (getenv("CR4VAL")) sregs.cr4 = (uint32_t)strtoul(getenv("CR4VAL"), NULL, 0);
    sregs.efer = 0;
    if (ioctl(vcifd, KVM_SET_SREGS, &sregs) < 0) die("KVM_SET_SREGS");

    struct kvm_regs regs;
    memset(&regs, 0, sizeof(regs));
    regs.rip = KERNEL_PHYS;
    regs.rsp = 0x90000;
    regs.rflags = 0x2;
    if (ioctl(vcifd, KVM_SET_REGS, &regs) < 0) die("KVM_SET_REGS");

    struct timespec t0; clock_gettime(CLOCK_MONOTONIC, &t0);
    int exit_code = 124;
    for (;;) {
        if (ioctl(vcifd, KVM_RUN, NULL) < 0) {
            if (errno == EINTR) continue;
            perror("[harness] KVM_RUN");
            exit_code = 1;
            break;
        }
        switch (run->exit_reason) {
        case KVM_EXIT_IO: {
            if (run->io.direction == KVM_EXIT_IO_OUT) {
                uint8_t *base = (uint8_t *)run + run->io.data_offset;
                for (uint32_t i = 0; i < run->io.count; i++) {
                    uint8_t byte = base[i * run->io.size];
                    uint16_t port = run->io.port + i * run->io.size;
                    if (port == 0x3F8) { putchar(byte); fflush(stdout); }
                    else if (port == 0x402) { /* debugcon: drop */ }
                }
            } else { /* IN */
                uint8_t *base = (uint8_t *)run + run->io.data_offset;
                for (uint32_t i = 0; i < run->io.count; i++) {
                    uint16_t port = run->io.port + i * run->io.size;
                    uint8_t v = 0xFF;
                    if (port == 0x3FD) v = 0x20; /* LSR: THR empty */
                    if (port == 0x92) v = 0x02;  /* A20 enabled */
                    if (run->io.size == 1) base[i] = v;
                }
            }
            break;
        }
        case KVM_EXIT_HLT:
            fprintf(stderr, "\n[harness] guest HLT at rip=0x%llx\n", (unsigned long long)get_rip(vcifd));
            exit_code = 0;
            goto done;
        case KVM_EXIT_SHUTDOWN:
            fprintf(stderr, "\n[harness] guest SHUTDOWN (triple fault?)\n");
            exit_code = 1;
            goto done;
        case KVM_EXIT_SYSTEM_EVENT:
            if (run->system_event.type == KVM_SYSTEM_EVENT_SHUTDOWN) {
                fprintf(stderr, "\n[harness] system shutdown event\n");
                exit_code = 1;
                goto done;
            }
            break;
        case KVM_EXIT_FAIL_ENTRY:
            fprintf(stderr, "\n[harness] FAIL_ENTRY hardware_entry_failure_reason=0x%llx\n",
                    (unsigned long long)run->fail_entry.hardware_entry_failure_reason);
            exit_code = 1;
            goto done;
        case KVM_EXIT_INTERNAL_ERROR:
            fprintf(stderr, "\n[harness] INTERNAL_ERROR suberror=%u\n", run->internal.suberror);
            exit_code = 1;
            goto done;
        default:
            break;
        }
        struct timespec now; clock_gettime(CLOCK_MONOTONIC, &now);
        double elapsed = (now.tv_sec - t0.tv_sec) + (now.tv_nsec - t0.tv_nsec) / 1e9;
        if (elapsed > run_secs) {
            fprintf(stderr, "\n[harness] timeout after %ds (rip=0x%llx)\n", run_secs,
                    (unsigned long long)get_rip(vcifd));
            exit_code = 124;
            goto done;
        }
    }
done:
    return exit_code;
}
