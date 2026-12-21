/* Dev-harness shim (LD_PRELOAD into QEMU, WSL/KVM only): rewrites the
 * IA32_FEATURE_CONTROL (0x3A) entry in KVM_SET_MSRS/KVM_SET_ONE_MSRS ioctls
 * to LOCK|VMX-outside-SMX (0x3).
 *
 * Why: QEMU copies the host feature-control MSR into the vCPU at reset. Under
 * WSL2/Hyper-V that host value is locked with VMX-outside-SMX disabled
 * (0x100005): guest WRMSR then faults (locked) and KVM's nested VMXON
 * permission check (which reads its virtual copy) rejects VMXON. Guest RDMSR
 * of 0x3A passes through to hardware under nesting and still shows the host
 * value, which is misleading but harmless: KVM's VMXON check uses its copy,
 * and this shim (host-initiated, so KVM's valid-bits check passes) sets that
 * copy to LOCK|OUTSIDE. The hypervisor under test then VMXONs without needing
 * a guest WRMSR. On bare-metal KVM hosts this shim is unnecessary; don't use it.
 *
 * QEMU references ioctl@@GLIBC_2.2.5, so the override is versioned via
 * .symver + the version script in kvm_featctl_shim.ver (built together).
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/ioctl.h>

struct kvm_msr_entry { uint32_t index; uint32_t reserved; uint64_t data; };
struct kvm_msrs { uint32_t nmsrs; uint32_t pad; struct kvm_msr_entry entries[0]; };

#define KVMIO 0xAE
#define KVM_SET_MSRS      _IOW(KVMIO, 0x89, struct kvm_msrs)
#define KVM_SET_ONE_MSRS  _IOW(KVMIO, 0x8B, struct kvm_msr_entry)
#define MSR_IA32_FEATURE_CONTROL 0x3A

typedef int (*ioctl_fn_t)(int, unsigned long, ...);
static ioctl_fn_t real_ioctl;

int __ioctl_shim(int fd, unsigned long request, ...)
{
    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);

    if (request == KVM_SET_MSRS && arg) {
        struct kvm_msrs *m = (struct kvm_msrs *)arg;
        for (uint32_t i = 0; i < m->nmsrs; i++)
            if (m->entries[i].index == MSR_IA32_FEATURE_CONTROL) {
                char b[80];
                int n = snprintf(b, sizeof(b), "[shim] SET featctl 0x%lx -> 0x3 (entry %u/%u)\n",
                                 (unsigned long)m->entries[i].data, i, m->nmsrs);
                (void)!write(2, b, n);
#ifndef SHIM_LOGONLY
                m->entries[i].data = 0x3ULL; /* LOCK | VMX_ENABLED_OUTSIDE_SMX */
#endif
            }
    } else if (request == KVM_SET_ONE_MSRS && arg) {
        struct kvm_msr_entry *e = (struct kvm_msr_entry *)arg;
#ifndef SHIM_LOGONLY
        if (e->index == MSR_IA32_FEATURE_CONTROL)
            e->data = 0x3ULL; /* LOCK | VMX_ENABLED_OUTSIDE_SMX */
#endif
    }
    return real_ioctl(fd, request, arg);
}

__asm__(".symver __ioctl_shim,ioctl@@GLIBC_2.2.5");

__attribute__((constructor)) static void shim_banner(void)
{
    /* Resolve before main() so vCPU threads never race a lazy init. */
    real_ioctl = (ioctl_fn_t)dlsym(RTLD_NEXT, "ioctl");
    (void)!write(2, "[kvm_featctl_shim] active\n", 27);
}
