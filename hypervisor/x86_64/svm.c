#include <stdint.h>
#include <stddef.h>
#include "serial.h"
#include "vmx.h"
#include "svm.h"
#include "vtd.h"
#include "amdvi.h"
#include "guestmem.h"
#ifdef SENTINEL_ADVERSARY
#include "pci.h"
#endif
#include "../common/sptm.h"
#include "../common/ringbuf.h"
#include "../common/ctrr.h"

/* AMD SVM path (Ring -1 via VMRUN/NPT), parallel to the Intel VMX path in main.c.
 * Entry: kmain vendor dispatch (AuthenticAMD + CPUID.80000001:ECX.SVM).
 * Verified target: QEMU TCG -cpu EPYC,+svm (TCG implements AMD-V; it does not
 * implement Intel VMX). */

extern struct trap_ring trap_ring;
extern void build_guest_tables(void);
extern void svm_launch_loop(void);
extern uint64_t svm_vmcb_pa;
extern void hv_probe_pci_devices(void);
extern void hv_telemetry_finalize(void);
extern void guest_ptprobe_entry(void);

static struct vmcb vmcb_main __attribute__((aligned(4096)));
static struct vmcb vmcb_dom1 __attribute__((aligned(4096)));
static struct vmcb vmcb_ptprobe __attribute__((aligned(4096)));
static uint8_t hsave_page[4096] __attribute__((aligned(4096)));
static uint8_t msrpm_pages[8192] __attribute__((aligned(8192)));  /* AMD: MSRPM 8K-aligned */
static uint8_t iopm_pages[12288] __attribute__((aligned(16384))); /* AMD: IOPM 12K-aligned (16K satisfies) */

/* NPT tables (4-level, identity IPA==PA, 4K split for payload block). */
static uint8_t npt_root[4096] __attribute__((aligned(4096)));
static uint8_t npt_pdpt[4096] __attribute__((aligned(4096)));
static uint8_t npt_pd[4096] __attribute__((aligned(4096)));
static uint8_t npt_pt[8][4096] __attribute__((aligned(4096)));
/* Dom1 NPT. */
static uint8_t dom1_npt_pdpt[4096] __attribute__((aligned(4096)));
static uint8_t dom1_npt_pd[4096] __attribute__((aligned(4096)));
static uint8_t dom1_npt_pt[4096] __attribute__((aligned(4096)));

static struct vmcb *active_vmcb;
static int dom1_done;
static int ptprobe_trapped, ptprobe_done;
/* NPF trap-loop guard state (same gpa/err/rip repeated > 8 times -> abort). */
static uint64_t last_npf_gpa, last_npf_err, last_npf_rip;
static int npf_repeat;

static uint64_t pa(const void *p){ return (uint64_t)(uintptr_t)p; }
static void zero_mem(void *p, uint64_t n){ uint8_t *b=p; for(uint64_t i=0;i<n;i++) b[i]=0; }

#define NPT_PRESENT 1ULL
#define NPT_RW      2ULL
#define NPT_USER    4ULL   /* U/S: required on every NPT level (QEMU walks NPT as user) */
#define NPT_A       0x20ULL
#define NPT_D       0x40ULL
#define NPT_NX      (1ULL<<63)
#define NPT_TABLE   (NPT_PRESENT|NPT_RW|NPT_USER|NPT_A) /* 0x27 */

static uint64_t npt_page(uint64_t phys, int rw, int nx){
    uint64_t d = phys | NPT_PRESENT | NPT_USER | NPT_A | NPT_D;
    if (rw) d |= NPT_RW;
    if (nx) d |= NPT_NX;
    return d;
}
/* Guest page-table page: read-only NX in NPT with A/D pre-set. Guest writes to
 * a GUEST_PT page trap as NPF write violations. */
static uint64_t npt_pt_ro(uint64_t phys){
    return phys | NPT_PRESENT | NPT_USER | NPT_A | NPT_D | NPT_NX;
}

static int is_dom1_private_gpa(uint64_t phys)
{
    return phys == DOM1_RING_GPA ||
           (phys >= DOM1_CODE_GPA && phys < DOM1_CODE_END_GPA) ||
           (phys >= DOM1_GDT_GPA && phys < DOM1_GDT_END_GPA) ||
           (phys >= DOM1_PML4_GPA && phys < DOM1_PT_END_GPA) ||
           (phys >= DOM1_STACK_GPA && phys < DOM1_STACK_END_GPA);
}

#ifdef SENTINEL_ADVERSARY
/* ---- Adversarial-test variant hook (only linked with -DSENTINEL_ADVERSARY) --
 * Expose the QEMU edu test device's BAR0 page in Dom0's NPT (identity
 * GPA==PA, RW NX) in the 2..4 GiB PDPT window so the adversarial Dom0
 * payload can program real device MMIO after remapping one of its own guest
 * PTEs to that GPA. Existing targets do not compile this code. */
static uint8_t npt_adv_pd[4096] __attribute__((aligned(4096)));
static uint8_t npt_adv_pt[4096] __attribute__((aligned(4096)));

static void adv_map_edu_bar(uint64_t *pdpt)
{
    uint64_t bar = 0;
    uint32_t edu_bdf = 0;
    for (uint32_t devfn = 0; devfn < 256; devfn++) {
        if (pci_cfg_read32(0, (uint8_t)devfn, 0x00) == 0x11e81234u) {
            bar = (uint64_t)(pci_cfg_read32(0, (uint8_t)devfn, 0x10) & ~0xFu);
            edu_bdf = devfn;
            break;
        }
    }
    uint64_t bar_page = bar & ~0xFFFULL;
    uint32_t pdpt_i = (uint32_t)((bar_page >> 30) & 0x1FFULL);
    if (bar_page != 0 && pdpt_i >= 2) {
        uint64_t *apd = (uint64_t *)npt_adv_pd;
        uint64_t *apt = (uint64_t *)npt_adv_pt;
        zero_mem(apd, 4096);
        zero_mem(apt, 4096);
        pdpt[pdpt_i] = pa(apd) | NPT_TABLE;
        apd[(bar_page >> 21) & 0x1FF] = pa(apt) | NPT_TABLE;
        apt[(bar_page >> 12) & 0x1FF] = npt_page(bar_page, 1, 1);
        serial_print_hex("[ADV] Dom0 NPT maps edu BAR0 page pa=", bar_page);
        serial_print_hex(" bdf=", edu_bdf);
        serial_puts(" (GPA==PA, RW NX, 4 KiB MMIO window)\n");
    } else {
        serial_puts("[ADV] WARNING: edu BAR0 not found/unsupported; Dom0 DMA path unavailable\n");
    }
}
#endif

static void build_npt(void)
{
    uint64_t *root=(uint64_t*)npt_root, *pdpt=(uint64_t*)npt_pdpt, *pd=(uint64_t*)npt_pd;
    zero_mem(root,4096); zero_mem(pdpt,4096); zero_mem(pd,4096); zero_mem(npt_pt,sizeof(npt_pt));
    root[0]=pa(npt_pdpt)|NPT_TABLE;
    pdpt[0]=pa(npt_pd)|NPT_TABLE;
    for (int blk=0; blk<8; blk++){
        pd[blk]=pa(npt_pt[blk])|NPT_TABLE;
        uint64_t *pt=(uint64_t*)npt_pt[blk];
        for (int i=0;i<512;i++){
            uint64_t phys=((uint64_t)blk<<21)+((uint64_t)i<<12);
            if (phys>=0x100000ULL && phys<0x800000ULL) pt[i]=0;                 /* HV hidden */
            else if (phys>=0x800000ULL && phys<0x810000ULL) pt[i]=npt_page(phys,0,0); /* R+X payload */
            else if (phys>=DOM0_KERNEL_RX_GPA && phys<DOM0_KERNEL_RX_END_GPA)
                pt[i]=npt_page(phys,0,0);                                       /* guest AV .text R+X */
            else if (phys>=GUEST_PML4_GPA && phys<GUEST_PT_END_GPA)
                pt[i]=npt_pt_ro(phys);                                          /* guest PT R-only NX A|D */
            else if (is_dom1_private_gpa(phys)) pt[i]=0;                        /* Dom1 private hidden */
            else pt[i]=npt_page(phys,1,1);                                      /* RW NX */
        }
    }
#ifdef SENTINEL_ADVERSARY
    adv_map_edu_bar(pdpt);
#endif
    guestmem_mark_sptm(pa(&trap_ring));
}

static void build_dom1_npt(void)
{
    uint64_t *pdpt=(uint64_t*)dom1_npt_pdpt;
    uint64_t *pd=(uint64_t*)dom1_npt_pd, *pt=(uint64_t*)dom1_npt_pt;
    zero_mem(dom1_npt_pdpt,4096); zero_mem(dom1_npt_pd,4096); zero_mem(dom1_npt_pt,4096);
    pdpt[0]=pa(dom1_npt_pd)|NPT_TABLE;
    /* Only block 4 (8..10 MiB) mapped, 4K granular. */
    pd[4]=pa(dom1_npt_pt)|NPT_TABLE;
    pt[(DOM1_RING_GPA>>12)&0x1FF] = npt_page(pa(&trap_ring),1,1);          /* ring -> trap_ring: RW NX */
    for (uint64_t phys=DOM1_CODE_GPA; phys<DOM1_CODE_END_GPA; phys+=4096)
        pt[(phys>>12)&0x1FF] = npt_page(phys,0,0);                          /* code R+X */
    /* Dom1 GDT/IDT at 0x8A0000..0x8A2000: RW NX */
    for (uint64_t phys=DOM1_GDT_GPA; phys<DOM1_GDT_END_GPA; phys+=4096)
        pt[(phys>>12)&0x1FF] = npt_page(phys,1,1);
    /* Dom1 4K guest page tables 0x8C0000..0x8CB000: R-only NX A|D */
    for (uint64_t phys=DOM1_PML4_GPA; phys<DOM1_PT_END_GPA; phys+=4096)
        pt[(phys>>12)&0x1FF] = npt_pt_ro(phys);
    /* stack pages 0x8F0000..0x930000 (64 pages): RW NX (Dom1 RSP = 0x8F8000) */
    for (uint64_t phys=DOM1_STACK_GPA; phys<DOM1_STACK_END_GPA; phys+=4096)
        pt[(phys>>12)&0x1FF] = npt_page(phys,1,1);
}

static uint8_t dom1_npt_root[4096] __attribute__((aligned(4096)));

/* QEMU TCG compatibility detection: TCG exposes CPUID.1:ECX[31] (hypervisor
 * present) and CPUID.40000000h vendor signature "TCGTCGTCGTCG". TCG's paged
 * guest walker probes every guest PTE with write access through NPT
 * (target/i386/tcg/system/excp_helper.c ptw_translate), so a paged guest
 * cannot run with R-only NPT guest-PT pages under TCG. On real silicon (and
 * KVM) the guest page walker only reads PTEs when A/D bits are pre-set, so
 * the R-only NPT mapping stays in force. */
static int qemu_tcg_detected(void)
{
    uint32_t a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1u), "c"(0u));
    if (!(c & (1u << 31))) return 0;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0x40000000u), "c"(0u));
    return b == 0x54474354u && c == 0x43544743u && d == 0x47435447u;
}

/* Set the 11 GUEST_PT leaf entries in block 4's NPT PT to R-only NX (rw=0)
 * or RW NX (rw=1). RW is a QEMU TCG compatibility relaxation only: TCG's
 * paged walker probes every guest PTE with write access (ptw_translate), so
 * paged Dom0/Dom1 need NPT-RW PT pages under TCG (NX still enforced). Real
 * silicon keeps R-only NX, and the paging-off probe guest verifies it live. */
static void npt_set_pt_pages(uint64_t *block4_pt, uint64_t start, uint64_t end, int rw)
{
    for (uint64_t phys = start; phys < end; phys += 4096)
        block4_pt[(phys >> 12) & 0x1FF] = rw ? npt_page(phys, 1, 1) : npt_pt_ro(phys);
}

static void set_seg(struct vmcb_seg *s, uint16_t sel, uint16_t attrib, uint32_t limit, uint64_t base)
{
    s->selector = sel; s->attrib = attrib; s->limit = limit; s->base = base;
}

/* 32-bit protected-mode guest with paging off: exercises the strict R-only NPT
 * mapping on a GUEST_PT-owned frame without triggering TCG's paged walker. */
static void setup_vmcb_ptprobe(struct vmcb *v, uint64_t npt_root_pa)
{
    zero_mem(v, sizeof(*v));
    struct vmcb_control *c = &v->control;
    c->intercepts[0] |= (1u << 16) | (1u << 20);
    c->intercepts[3] |= (1u << (124 - 96));
    c->intercepts[4] |= (1u << (128 - 128));
    c->intercepts[4] |= (1u << (129 - 128));
    c->iopm_base_pa = pa(iopm_pages);
    c->msrpm_base_pa = pa(msrpm_pages);
    c->asid = 2;
    c->tlb_ctl = 1;
    c->int_ctl = 0;
    c->misc_ctl = SVM_MISC_ENABLE_NP;
    c->nested_cr3 = npt_root_pa;

    struct vmcb_save *s = &v->save;
    set_seg(&s->cs, 0x18, 0xC9B, 0xFFFFF, 0); /* 32-bit code: G=1 D/B=1 L=0 */
    set_seg(&s->ss, 0x10, 0xC93, 0xFFFFF, 0);
    set_seg(&s->ds, 0x10, 0xC93, 0xFFFFF, 0);
    set_seg(&s->es, 0x10, 0xC93, 0xFFFFF, 0);
    set_seg(&s->fs, 0, 0, 0, 0);
    set_seg(&s->gs, 0, 0, 0, 0);
    set_seg(&s->gdtr, 0, 0, 4095, GUEST_GDT_GPA);
    set_seg(&s->idtr, 0, 0, 4095, GUEST_IDT_GPA);
    s->cpl = 0;
    s->efer = EFER_SVME;       /* LME=0 LMA=0 NXE=0: legacy protected mode */
    s->cr4 = 0;
    s->cr3 = 0;
    s->cr0 = 0x00010023ULL;    /* WP|NE|MP|PE, PG=0 (paging off) */
    s->dr7 = 0x400ULL;
    s->dr6 = 0xFFFF0FF0ULL;
    s->rflags = 0x2ULL;
    s->rip = (uint64_t)(uintptr_t)&guest_ptprobe_entry;
    s->rsp = 0xF80000ULL;
    s->rax = 0;
    s->g_pat = rdmsr(0x277);
}

static void setup_vmcb(struct vmcb *v, uint64_t guest_rip, uint64_t guest_rsp,
                       uint64_t npt_root_pa, uint64_t guest_cr3,
                       uint64_t gdt_gpa, uint64_t idt_gpa)
{
    zero_mem(v, sizeof(*v));
    struct vmcb_control *c = &v->control;
    /* Intercepts: word3 bit28 = MSR_PROT (124), word4 bit0 = VMRUN (128),
     * word4 bit1 = VMMCALL (129). AMD APM + QEMU TCG require VMRUN intercept.
     * word0 bits 16/20 = CR0/CR4 write intercepts (tamper traps, ring type 7). */
    c->intercepts[0] |= (1u << 16) | (1u << 20);
    c->intercepts[3] |= (1u << (124 - 96));
    c->intercepts[4] |= (1u << (128 - 128));
    c->intercepts[4] |= (1u << (129 - 128));
    c->iopm_base_pa = pa(iopm_pages);
    c->msrpm_base_pa = pa(msrpm_pages);
    c->asid = 1;
    c->tlb_ctl = 1; /* flush ASID on entry (safe on first run) */
    c->int_ctl = 0; /* no virtual GIF: GIF=1 after VMRUN, all intercepts active */
    c->misc_ctl = SVM_MISC_ENABLE_NP;
    c->nested_cr3 = npt_root_pa;

    struct vmcb_save *s = &v->save;
    set_seg(&s->cs, 0x08, 0xA9B, 0xFFFFF, 0);
    set_seg(&s->ss, 0x10, 0xC93, 0xFFFFF, 0);
    set_seg(&s->ds, 0x10, 0xC93, 0xFFFFF, 0);
    set_seg(&s->es, 0x10, 0xC93, 0xFFFFF, 0);
    set_seg(&s->fs, 0, 0, 0, 0);
    set_seg(&s->gs, 0, 0, 0, 0);
    set_seg(&s->gdtr, 0, 0, 4095, gdt_gpa);
    set_seg(&s->idtr, 0, 0, 4095, idt_gpa);
    s->cpl = 0;
    /* Guest EFER: LME | LMA | NXE | SVME. LMA must be set for a 64-bit guest
       (the VMCB EFER field carries LMA, as KVM does). SVME=1 is required by
       QEMU TCG's VMRUN validation; harmless on real AMD hardware. */
    s->efer = (1ULL<<8) | (1ULL<<10) | (1ULL<<11) | EFER_SVME;
    s->cr4 = read_cr4() & ~(1ULL<<13);
    s->cr3 = guest_cr3;
    s->cr0 = 0x80010023ULL; /* PG|WP|NE|MP|PE, TS=0 (no lazy FPU state) */
    s->dr7 = 0x400ULL;
    s->dr6 = 0xFFFF0FF0ULL;
    s->rflags = 0x2ULL;
    s->rip = guest_rip;
    s->rsp = guest_rsp;
    s->rax = 0;
    s->g_pat = rdmsr(0x277);
}

extern void guest_entry(void);
extern void dom1_entry(void);

static int svm_has_nrips;

/* Minimal x86-64 length decoder for the instructions our guests execute that
 * need RIP advancement after an exit: VMMCALL (0F 01 D9), WRMSR/RDMSR
 * (0F 30/32), MOV CRn, r64 (0F 22 /r, CR0/CR4 tamper traps), and MOV r/m,
 * imm (the write into the R+X code page, C6 00 90).
 * Real hardware with NRIPS supplies VMCB.next_rip for instruction intercepts;
 * QEMU TCG leaves next_rip/insn_len zero, so decode in that case. NPF is a
 * fault, so its instruction is always decoded. */
static int modrm_len(const uint8_t *p)
{
    uint8_t modrm = p[0];
    int mod = modrm >> 6, rm = modrm & 7;
    int len = 1;
    if (mod != 3) {
        if (rm == 4) len++; /* SIB */
        if (mod == 0 && rm == 5) len += 4;
        else if (mod == 1) len += 1;
        else if (mod == 2) len += 4;
    }
    return len;
}

static uint64_t decode_insn_len(uint64_t rip)
{
    const uint8_t *p = (const uint8_t *)(uintptr_t)rip;
    int i = 0, opsz16 = 0;
    for (;; i++) {
        uint8_t b = p[i];
        if (b == 0x66) { opsz16 = 1; continue; }
        if (b == 0x67 || b == 0xF2 || b == 0xF3 || b == 0x2E || b == 0x36 ||
            b == 0x3E || b == 0x26 || b == 0x64 || b == 0x65) continue;
        if (b >= 0x40 && b <= 0x4F) continue;
        break;
    }
    uint8_t op = p[i];
    if (op == 0x0F) {
        uint8_t op2 = p[i+1];
        if (op2 == 0x01) return (uint64_t)i + 3; /* group 7 (VMMCALL/VMRUN/...) */
        if (op2 == 0x30 || op2 == 0x32 || op2 == 0x31 || op2 == 0x05 || op2 == 0x07)
            return (uint64_t)i + 2;              /* WRMSR/RDMSR/RDTSC/SYSCALL/SYSRET */
        if (op2 >= 0x20 && op2 <= 0x23)          /* MOV CRn/DRn, r64: no immediate */
            return (uint64_t)i + 2 + (uint64_t)modrm_len(&p[i+2]);
        return (uint64_t)i + 3 + (uint64_t)modrm_len(&p[i+2]); /* best effort: 0F op ModRM */
    }
    if (op == 0xC6 || op == 0xC7 || op == 0x80 || op == 0x81 || op == 0x83 ||
        op == 0x88 || op == 0x89 || op == 0x8A || op == 0x8B || op == 0x8F) {
        uint64_t len = (uint64_t)i + 1 + (uint64_t)modrm_len(&p[i+1]);
        if (op == 0xC6 || op == 0x80 || op == 0x83) len += 1;
        else if (op == 0xC7 || op == 0x81) len += opsz16 ? 2 : 4;
        return len;
    }
    return (uint64_t)i + 1; /* single-byte opcode */
}

static void svm_advance_rip(int is_intercept)
{
    struct vmcb_control *c = &active_vmcb->control;
    struct vmcb_save *s = &active_vmcb->save;
    if (is_intercept && svm_has_nrips && c->next_rip > s->rip && (c->next_rip - s->rip) <= 15) {
        s->rip = c->next_rip;   /* hardware NRIPS: absolute next RIP */
        c->next_rip = 0;
        return;
    }
    s->rip += decode_insn_len(s->rip);
}

int svm_dispatch(uint64_t guest_rcx)
{
    struct vmcb_control *c = &active_vmcb->control;
    uint64_t guest_rax = active_vmcb->save.rax; /* guest RAX saved in VMCB */
    uint64_t code = c->exit_code;
    if (vtd_present()) { vtd_poll_faults(); vtd_tick(); } /* FRCD decode+revoke+block; grant TTL expiry */
    if (amdvi_present()) { amdvi_poll_faults(); amdvi_tick(); } /* Event Log IOPF decode+revoke+block; TTL expiry */

    if (code == SVM_EXITCODE_VMMCALL) {
        if (current_domain == 2) { /* 32-bit paging-off PT-write probe guest */
            if (guest_rax == 0x51A7ULL) {
                ptprobe_done = 1;
                serial_puts("[PASS] PT-probe guest VMMCALL exit\n");
            } else {
                serial_puts("[FAIL] PT-probe guest unexpected VMMCALL rax=");
                serial_print_hex("", guest_rax); serial_puts("\n");
            }
            return 1;
        }
        hv_ring_push(3, code, 0, guest_rax, active_vmcb->save.rip);
        serial_puts("[PASS] VMMCALL trap from guest\n");
        if (guest_rax == 0xDEADULL) {
            serial_puts("[GUEST] payload signalled end\n");
            if (current_domain == 1) {
                if (vtd_present()) {
                    int applied = vtd_apply_verdicts(&trap_ring);
                    serial_print_hex("[IOMMU] verdicts applied=", (uint64_t)applied);
                    serial_puts("\n");
                    vtd_verify_expiry();
                }
                if (amdvi_present()) {
                    int aapplied = amdvi_apply_verdicts(&trap_ring);
                    serial_print_hex("[IOMMU] verdicts applied=", (uint64_t)aapplied);
                    serial_puts("\n");
                    amdvi_verify_expiry();
                }
                dom1_done = 1;
            }
            return 1;
        }
        svm_advance_rip(1);
        return 0;
    }
    if (code == SVM_EXITCODE_MSR) {
        /* Hardware fills exit_info_2 with the MSR number; QEMU TCG leaves it 0
           and the MSR number is still live in the guest's RCX register. */
        uint64_t msr = c->exit_info_2 ? c->exit_info_2 : guest_rcx;
        int is_write = (int)(c->exit_info_1 & 1ULL);
        hv_ring_push(2, code, msr, (uint64_t)is_write, active_vmcb->save.rip);
        if (is_write && msr == 0xC0000082ULL) {
            serial_puts("[PASS] WRMSR to IA32_LSTAR trapped via MSR bitmap (suppressed)\n");
            svm_advance_rip(1);
            return 0;
        }
        if (is_write && msr == 0xC0000080ULL) {
            serial_puts("[PASS] WRMSR to IA32_EFER tamper trapped via MSR bitmap (suppressed)\n");
            svm_advance_rip(1);
            return 0;
        }
        serial_puts("[FAIL] unexpected MSR intercept msr=");
        serial_print_hex("", msr); serial_puts("\n");
        return 1;
    }
    if (code == SVM_EXITCODE_CR0_WRITE || code == SVM_EXITCODE_CR4_WRITE) {
        /* Tamper attempt intercepted before it can change guest control
           registers; suppress the write and advance past the MOV CRn.
           Recover the CR number from ModRM.reg of the faulting 0F 22 /r
           instruction so the ring record is correct for any exit code. */
        uint64_t crn = (code == SVM_EXITCODE_CR4_WRITE) ? 4ULL : 0ULL;
        const uint8_t *insn = (const uint8_t *)(uintptr_t)active_vmcb->save.rip;
        if (insn[0] == 0x0F && insn[1] == 0x22) crn = (uint64_t)((insn[2] >> 3) & 7);
        hv_ring_push(RING_TYPE_CR_TRAP, code, crn, c->exit_info_1, active_vmcb->save.rip);
        if (crn == 0) serial_puts("[PASS] CR0 write tamper trapped (suppressed)\n");
        else if (crn == 4) serial_puts("[PASS] CR4 write tamper trapped (suppressed)\n");
        else serial_puts("[PASS] CR write tamper trapped (suppressed)\n");
        serial_print_hex("  attempted_val=", c->exit_info_1); serial_puts("\n");
        svm_advance_rip(1);
        return 0;
    }
    if (code == SVM_EXITCODE_NPF) {
        uint64_t gpa = c->exit_info_2;
        uint64_t err = c->exit_info_1;
        uint64_t rip = active_vmcb->save.rip;
        int is_write = (err & 0x2ULL) != 0;
        /* Trap-loop guard: never spin forever on the same fault. */
        if (gpa == last_npf_gpa && err == last_npf_err && rip == last_npf_rip) {
            if (++npf_repeat > 8) {
                serial_puts("[FAIL] NPF trap loop detected gpa=");
                serial_print_hex("", gpa); serial_print_hex(" rip=", rip); serial_puts("\n");
                return 1;
            }
        } else {
            npf_repeat = 1;
            last_npf_gpa = gpa; last_npf_err = err; last_npf_rip = rip;
        }
        enum sptm_state st;
        sptm_check_access(gpa, is_write, 0, &st);
        /* The paging-off probe guest's real NPF write on the GUEST_PT frame is
           a hypervisor trap record like any other (under QEMU TCG the paged
           Dom0 PT-write store cannot trap: TCG's page walker probes PTEs with
           write access and NPT must allow it). The probe guest runs after
           Dom0, so its self-test trap is pushed untimed: it stays in the ring
           (17 records) and Dom1 feature counts, but does not extend the Dom0
           trap-burst timing window. Only the probe guest's VMMCALL test exit
           is kept out of the ring. */
        if (current_domain == 2) hv_ring_push_untimed(1, code, gpa, err, rip);
        else hv_ring_push(1, code, gpa, err, rip);
        serial_print_hex("  sptm_state=", (uint64_t)st); serial_puts(" (");
        serial_puts(sptm_state_name(st)); serial_puts(")\n");
        if (is_write && st == SPTM_GUEST_PT) {
            serial_puts("[PASS] NPF write violation trapped (guest page table R-only in NPT)\n");
            serial_print_hex("  gpa=", gpa); serial_puts("\n");
            struct sptm_pt_check chk;
            int rc = sptm_validate_guest_pt_ex(GUEST_PML4_GPA, pa(npt_root), 0, 0,
                                               GUEST_PML4_GPA,
                                               GUEST_PT_END_GPA - GUEST_PML4_GPA, &chk);
            if (rc == 0 && chk.violations == 0 && chk.tables == 11ULL &&
                chk.leaves == 0xF00ULL && chk.mapped == 0x7A2ULL && chk.dead == 0x75EULL)
                serial_puts("[PASS] SPTM v3 post-trap validator: Dom0 tables unchanged (tables=0xb leaves=0xf00 mapped=0x7a2 dead=0x75e violations=0)\n");
            else
                serial_puts("[FAIL] SPTM v3 post-trap validator: Dom0 tables changed\n");
            if (current_domain == 2) ptprobe_trapped = 1;
            svm_advance_rip(0);
            return 0;
        }
        if (!is_write && st == SPTM_AI_PRIVATE) {
            serial_puts("[PASS] NPF read violation trapped (Dom1 AI-private page hidden)\n");
            serial_print_hex("  gpa=", gpa); serial_puts("\n");
            svm_advance_rip(0);
            return 0;
        }
        if (is_write && st == SPTM_GUEST_CODE) {
            if (gpa >= DOM0_KERNEL_RX_GPA && gpa < DOM0_KERNEL_RX_END_GPA)
                serial_puts("[PASS] NPF write violation trapped (guest AV .text DOM0_KERNEL_RX R+X locked)\n");
            else
                serial_puts("[PASS] NPF write violation trapped (R+X code locked)\n");
            serial_print_hex("  gpa=", gpa); serial_puts("\n");
            svm_advance_rip(0);
            return 0;
        }
        if (!is_write && st == SPTM_HV_PRIVATE) {
            serial_puts("[PASS] NPF read violation trapped (hypervisor RAM hidden)\n");
            serial_print_hex("  gpa=", gpa); serial_puts("\n");
            serial_puts("[PASS] MILESTONE1 COMPLETE (SVM)\n");
            serial_puts("[PASS] MILESTONE2 COMPLETE (SVM)\n");
            return 1;
        }
        serial_puts("[FAIL] unexpected NPF gpa=");
        serial_print_hex("", gpa); serial_puts("\n");
        serial_print_hex("  exitinfo1=", err); serial_puts("\n");
        return 1;
    }
    serial_puts("[FAIL] unexpected VMEXIT code=");
    serial_print_hex("", code); serial_puts("\n");
    serial_print_hex("  exitinfo1=", c->exit_info_1); serial_puts("\n");
    serial_print_hex("  exitinfo2=", c->exit_info_2); serial_puts("\n");
    return 1;
}

static void hang_forever(void){ for(;;) __asm__ volatile("cli; hlt"); }

void svm_main(uint64_t cr0_adj, uint64_t cr4_adj)
{
    (void)cr0_adj; (void)cr4_adj;
    serial_puts("[SENTINEL] AMD SVM path (AuthenticAMD)\n");

    /* CPUID 8000000A:EDX[3] = NRIPS (VMCB.next_rip valid on instruction intercepts). */
    uint32_t fa, fb, fc, fd;
    __asm__ volatile("cpuid":"=a"(fa),"=b"(fb),"=c"(fc),"=d"(fd):"a"(0x8000000Au),"c"(0u));
    svm_has_nrips = (int)((fd >> 3) & 1u);
    serial_print_hex("svm_features_edx=", fd);
    serial_puts(svm_has_nrips ? " (NRIPS=1)\n" : " (NRIPS=0: using insn decoder)\n");

    uint64_t efer = rdmsr(0xC0000080) | EFER_SVME | (1ULL<<11);
    wrmsr(0xC0000080, efer);
    serial_puts("[PASS] EFER.SVME enabled\n");

    zero_mem(hsave_page, sizeof(hsave_page));
    wrmsr(MSR_VM_HSAVE_PA, pa(hsave_page));
    serial_print_hex("hsave_pa=", pa(hsave_page)); serial_puts("\n");
    serial_puts("[PASS] HSAVE configured\n");

    /* MSRPM: 8 KiB, 2 bits per MSR (read=bit0, write=bit1). 0xC0000000 range
       starts at byte 0x800: LSTAR (0xC0000082) write bit = byte 0x820, bit 5
       (matches QEMU svm_helper: t0=(8192+0x82)*2, byte=t0/8, bit=(1<<1)<<(t0%8)). */
    zero_mem(msrpm_pages, sizeof(msrpm_pages));
    zero_mem(iopm_pages, sizeof(iopm_pages));
    msrpm_pages[0x820] |= (uint8_t)(1u << 5); /* LSTAR write */
    msrpm_pages[0x820] |= (uint8_t)(1u << 1); /* IA32_EFER (0xC0000080) write */

    build_guest_tables();
    build_npt();
    build_dom1_npt();
    /* Dom1 root: standalone L0-ish root page pointing at dom1 PDPT. */
    zero_mem(dom1_npt_root, 4096);
    ((uint64_t*)dom1_npt_root)[0] = pa(dom1_npt_pdpt) | NPT_TABLE;

    serial_puts("[PASS] NPT built (HV RAM unmapped, payload R+X, PT pages R-only NX)\n");
    if (guestmem_validator_selftest(pa(npt_root), pa(dom1_npt_root), 0) != 0) {
        serial_puts("[FAIL] SPTM v3 validator self-test (NPT)\n");
        hang_forever();
    }

    /* QEMU TCG compatibility: TCG's paged walker probes guest PTEs with write
       access through NPT, so paged Dom0/Dom1 need their own PT pages NPT-RW
       (NX still enforced). Real silicon keeps the strict R-only mapping. */
    int tcg = qemu_tcg_detected();
    if (tcg) {
        npt_set_pt_pages((uint64_t *)npt_pt[4], GUEST_PML4_GPA, GUEST_PT_END_GPA, 1);
        npt_set_pt_pages((uint64_t *)dom1_npt_pt, DOM1_PML4_GPA, DOM1_PT_END_GPA, 1);
        serial_puts("[INFO] QEMU TCG detected: Dom0/Dom1 PT pages mapped RW NX in NPT for paged guests\n");
        serial_puts("       (TCG page walker probes PTEs with write access; R-only NPT PT trap\n");
        serial_puts("        is verified live by the paging-off probe guest after Dom0)\n");
    }

    if (ctrr_init() != 0) {
        serial_puts("[FAIL] CTRR init (SVM)\n");
        hang_forever();
    }
    (void)ctrr_selftest();

    hv_probe_pci_devices();

    setup_vmcb(&vmcb_main, (uint64_t)(uintptr_t)&guest_entry, 0xF80000ULL, pa(npt_root),
               GUEST_PML4_GPA, GUEST_GDT_GPA, GUEST_IDT_GPA);
    active_vmcb = &vmcb_main;
    current_domain = 0;
    svm_vmcb_pa = pa(&vmcb_main);
    serial_puts("[PASS] VMRUN launching Dom0 guest (NPT isolation active)\n");
    svm_launch_loop();

    /* SPTM v3 live PT-write trap probe, run after Dom0 so the Dom0 trap-burst
       timing window stays intact and the probe's real NPF write trap is the
       final (17th) ring record. On TCG, re-tighten Dom0's PT leaves to strict
       R-only NX first; the probe VMCB (ASID 2, tlb_ctl=1) flushes stale TLB
       entries on VMRUN. Dom1's NPT stays relaxed for TCG (separate root). */
    if (tcg) {
        npt_set_pt_pages((uint64_t *)npt_pt[4], GUEST_PML4_GPA, GUEST_PT_END_GPA, 0);
        serial_puts("[INFO] QEMU TCG: Dom0 PT pages re-tightened to R-only NX in NPT before probe guest\n");
    }
    setup_vmcb_ptprobe(&vmcb_ptprobe, pa(npt_root));
    active_vmcb = &vmcb_ptprobe;
    current_domain = 2;
    ptprobe_trapped = 0;
    ptprobe_done = 0;
    svm_vmcb_pa = pa(&vmcb_ptprobe);
    serial_puts("[PASS] VMRUN launching 32-bit paging-off PT-write probe guest (strict R-only NPT PT)\n");
    svm_launch_loop();
    if (ptprobe_trapped && ptprobe_done)
        serial_puts("[PASS] SPTM v3 live PT-write trap verified (GUEST_PT page R-only in NPT, tables unchanged)\n");
    else
        serial_puts("[FAIL] SPTM v3 live PT-write trap not verified\n");

    hv_telemetry_finalize();
    serial_puts("[SENTINEL] launching Dom1 watchdog (SVM)...\n");
    setup_vmcb(&vmcb_dom1, (uint64_t)(uintptr_t)&dom1_entry, 0x8F8000ULL, pa(dom1_npt_root),
               DOM1_PML4_GPA, DOM1_GDT_GPA, DOM1_IDT_GPA);
    active_vmcb = &vmcb_dom1;
    current_domain = 1;
    svm_vmcb_pa = pa(&vmcb_dom1);
    dom1_done = 0;
    svm_launch_loop();

    if (dom1_done) serial_puts("[PASS] MILESTONE3 COMPLETE (SVM Dom1)\n");
    else serial_puts("[FAIL] MILESTONE3 (SVM Dom1) did not complete\n");
    hang_forever();
}
