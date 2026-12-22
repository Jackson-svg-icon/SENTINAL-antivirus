#include <stdint.h>
#include <stddef.h>
#include "serial.h"
#include "vmx.h"
#include "svm.h"
#include "vtd.h"
#include "guestmem.h"
#include "../common/sptm.h"
#include "../common/ringbuf.h"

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

static struct vmcb vmcb_main __attribute__((aligned(4096)));
static struct vmcb vmcb_dom1 __attribute__((aligned(4096)));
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

static uint64_t pa(const void *p){ return (uint64_t)(uintptr_t)p; }
static void zero_mem(void *p, uint64_t n){ uint8_t *b=p; for(uint64_t i=0;i<n;i++) b[i]=0; }

#define NPT_PRESENT 1ULL
#define NPT_RW      2ULL
#define NPT_USER    4ULL   /* U/S: required on every NPT level (QEMU walks NPT as user) */
#define NPT_ACC     0x20ULL
#define NPT_NX      (1ULL<<63)
#define NPT_TABLE   (NPT_PRESENT|NPT_RW|NPT_USER|NPT_ACC)

static uint64_t npt_page(uint64_t phys, int rw, int nx){
    uint64_t d = phys | NPT_PRESENT | NPT_USER | NPT_ACC;
    if (rw) d |= NPT_RW;
    if (nx) d |= NPT_NX;
    return d;
}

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
            else if (phys>=0x800000ULL && phys<0x810000ULL) pt[i]=npt_page(phys,0,0); /* RX payload */
            else pt[i]=npt_page(phys,1,1);                                      /* RW NX */
        }
    }
    sptm_set_range(0x100000ULL, 0x700000ULL, SPTM_HV_PRIVATE);
    sptm_set_range(0x800000ULL, 0x10000ULL, SPTM_DOM0_KERNEL_RX);
    sptm_set_range(0x810000ULL, 0x7F0000ULL, SPTM_DOM0_DATA);
    sptm_set_range(GUEST_PML4_GPA, 0x3000ULL, SPTM_DOM0_PT);
    sptm_set_range(DOM1_GDT_GPA, 0x2000ULL, SPTM_DOM1_BOT_PRIVATE);
    sptm_set_range(0x8F0000ULL, 0x10000ULL, SPTM_DOM1_BOT_PRIVATE);  /* Dom1 stack */
    sptm_set_range((uint64_t)(uintptr_t)&trap_ring, 4096, SPTM_DOM1_BOT_PRIVATE);
}

static void build_dom1_npt(void)
{
    uint64_t *pdpt=(uint64_t*)dom1_npt_pdpt;
    uint64_t *pd=(uint64_t*)dom1_npt_pd, *pt=(uint64_t*)dom1_npt_pt;
    zero_mem(dom1_npt_pdpt,4096); zero_mem(dom1_npt_pd,4096); zero_mem(dom1_npt_pt,4096);
    /* Dom1 uses its own PDPT: reuse npt_root[0] repointed at launch time is messy;
       instead Dom1 gets its own root page allocated from npt_root area end. */
    pdpt[0]=pa(dom1_npt_pd)|NPT_TABLE;
    /* Only block 4 (8..10 MiB) mapped, 4K granular. */
    pd[4]=pa(dom1_npt_pt)|NPT_TABLE;
    pt[(0x870000ULL>>12)&0x1FF] = npt_page(pa(&trap_ring),1,1);        /* ring: RW */
    for (int i=0;i<16;i++){
        uint64_t phys=0x880000ULL+((uint64_t)i<<12);
        pt[(phys>>12)&0x1FF] = npt_page(phys,0,0);                    /* code RX */
    }
    /* stack pages 0x8F0000..0x900000 (64 KiB): RW NX (Dom1 RSP = 0x8F8000) */
    for (int i=0;i<64;i++){
        uint64_t phys=0x8F0000ULL+((uint64_t)i<<12);
        pt[(phys>>12)&0x1FF] = npt_page(phys,1,1);
    }
    /* shared guest page tables (CR3): must be writable in NPT because the
       CPU's guest page walker performs A/D-bit updates through stage 2 */
    for (int i=0;i<3;i++){
        uint64_t phys=GUEST_PML4_GPA+((uint64_t)i<<12);
        pt[(phys>>12)&0x1FF] = npt_page(phys,1,1);                    /* RW NX */
    }
    /* Dom1 GDT/IDT: RW NX */
    for (int i=0;i<2;i++){
        uint64_t phys=DOM1_GDT_GPA+((uint64_t)i<<12);
        pt[(phys>>12)&0x1FF] = npt_page(phys,1,1);
    }
}

static uint8_t dom1_npt_root[4096] __attribute__((aligned(4096)));

static void set_seg(struct vmcb_seg *s, uint16_t sel, uint16_t attrib, uint32_t limit, uint64_t base)
{
    s->selector = sel; s->attrib = attrib; s->limit = limit; s->base = base;
}

static void setup_vmcb(struct vmcb *v, uint64_t guest_rip, uint64_t guest_rsp,
                       uint64_t npt_root_pa, uint64_t gdt_gpa, uint64_t idt_gpa)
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
    s->cr3 = GUEST_PML4_GPA;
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

    if (code == SVM_EXITCODE_VMMCALL) {
        hv_ring_push(3, code, 0, guest_rax, active_vmcb->save.rip);
        serial_puts("[PASS] VMMCALL trap from guest\n");
        if (guest_rax == 0xDEADULL) {
            serial_puts("[GUEST] payload signalled end\n");
            if (current_domain == 1) {
                int applied = vtd_apply_verdicts(&trap_ring);
                serial_print_hex("[IOMMU] verdicts applied=", (uint64_t)applied);
                serial_puts("\n");
                vtd_verify_expiry();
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
        int is_write = (err & 0x2ULL) != 0;
        enum sptm_state st;
        sptm_check_access(gpa, is_write, 0, &st);
        hv_ring_push(1, code, gpa, err, active_vmcb->save.rip);
        serial_print_hex("  sptm_state=", (uint64_t)st); serial_puts(" (");
        serial_puts(sptm_state_name(st)); serial_puts(")\n");
        if (is_write && gpa >= 0x800000ULL && gpa < 0x810000ULL) {
            serial_puts("[PASS] NPF write violation trapped (R+X code locked)\n");
            serial_print_hex("  gpa=", gpa); serial_puts("\n");
            svm_advance_rip(0);
            return 0;
        }
        if (!is_write && gpa >= 0x100000ULL && gpa < 0x800000ULL) {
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

    serial_puts("[PASS] NPT built (HV RAM unmapped, payload R+X)\n");

    hv_probe_pci_devices();

    setup_vmcb(&vmcb_main, (uint64_t)(uintptr_t)&guest_entry, 0xF80000ULL, pa(npt_root),
               GUEST_GDT_GPA, GUEST_IDT_GPA);
    active_vmcb = &vmcb_main;
    current_domain = 0;
    svm_vmcb_pa = pa(&vmcb_main);
    serial_puts("[PASS] VMRUN launching Dom0 guest (NPT isolation active)\n");
    svm_launch_loop();

    hv_telemetry_finalize();
    serial_puts("[SENTINEL] launching Dom1 watchdog (SVM)...\n");
    setup_vmcb(&vmcb_dom1, (uint64_t)(uintptr_t)&dom1_entry, 0x8F8000ULL, pa(dom1_npt_root),
               DOM1_GDT_GPA, DOM1_IDT_GPA);
    active_vmcb = &vmcb_dom1;
    current_domain = 1;
    svm_vmcb_pa = pa(&vmcb_dom1);
    dom1_done = 0;
    svm_launch_loop();

    if (dom1_done) serial_puts("[PASS] MILESTONE3 COMPLETE (SVM Dom1)\n");
    else serial_puts("[FAIL] MILESTONE3 (SVM Dom1) did not complete\n");
    hang_forever();
}
