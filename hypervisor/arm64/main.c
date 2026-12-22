#include <stdint.h>
#include <stddef.h>
#include "uart.h"
#include "../common/ringbuf.h"
#include "../common/sptm.h"

/* SENTINEL Core ARM64 - Milestone 4: EL2 hypervisor in QEMU (virt,virtualization=on).
 * EL2 stage-1 identity tables (kernel RO+X, SCTLR_EL2.WXN=1) + stage-2 tables hiding
 * hypervisor RAM [0x40000000,0x42000000) from the EL1 guest. Guest: HVC trap (PASS),
 * then read of hypervisor RAM -> stage-2 fault trap (PASS). */

extern char __hv_start, __hv_rodata_end, __hv_end, __guest_start;
extern void guest_entry(void);
extern void dom1_entry(void);

/* Shared trap ring (Milestone 3): EL2 producer -> Dom1 watchdog consumer.
 * Lives in hypervisor RAM; Dom1 stage-2 maps exactly this page at IPA 0x43000000. */
static struct trap_ring trap_ring __attribute__((aligned(4096)));
static uint64_t trap_seq;
static int current_domain; /* 0 = main guest, 1 = Dom1 watchdog */

static void ring_push(uint32_t type, uint64_t reason, uint64_t gpa, uint64_t aux)
{
    struct trap_record rec = { .type = type, .reason = (uint32_t)reason, .gpa = gpa,
                               .guest_rip = 0, .aux = aux, .seq = ++trap_seq };
    ring_try_push(&trap_ring, &rec);
}

void *memset(void *d, int v, uint64_t n){ uint8_t *p=d; for(uint64_t i=0;i<n;i++) p[i]=(uint8_t)v; return d; }
void *memcpy(void *d, const void *s, uint64_t n){ uint8_t *p=d; const uint8_t *q=s; for(uint64_t i=0;i<n;i++) p[i]=q[i]; return d; }

#define MRS_CURR_EL() ({ uint64_t _v; __asm__ volatile("mrs %0, CurrentEL":"=r"(_v)); _v; })
#define MRS_ESR() ({ uint64_t _v; __asm__ volatile("mrs %0, ESR_EL2":"=r"(_v)); _v; })
#define MSR_ELR_EL2(v) __asm__ volatile("msr ELR_EL2, %0"::"r"(v))
#define MSR_SP_EL1(v)  __asm__ volatile("msr SP_EL1, %0"::"r"(v))
#define MSR_SPSR_EL2(v) __asm__ volatile("msr SPSR_EL2, %0"::"r"(v))

#define PAGE 4096ULL
#define RAM_BASE 0x40000000ULL
#define HV_END   0x42000000ULL
#define UART_PA  0x09000000ULL

/* EL2 stage-1 tables. */
static uint8_t el2_root[4096] __attribute__((aligned(4096)));
static uint8_t el2_l1a[4096] __attribute__((aligned(4096))); /* 0..1 GiB */
static uint8_t el2_l1b[4096] __attribute__((aligned(4096))); /* 1..2 GiB */
static uint8_t el2_l2a[4096] __attribute__((aligned(4096)));
static uint8_t el2_l2b[4096] __attribute__((aligned(4096)));
static uint8_t el2_l3[4096] __attribute__((aligned(4096))); /* splits first 2 MiB block: text RO+X, stack/data RW */

/* Stage-2 tables. */
static uint8_t s2_root[4096] __attribute__((aligned(4096)));
/* L1 table is VTTBR base with SL0=1: hardware/QEMU masks base to 8K (concatenated
 * first-level pair), so this table MUST be 8 KiB aligned. */
static uint8_t s2_l1a[4096] __attribute__((aligned(8192)));
static uint8_t s2_l1b[4096] __attribute__((aligned(4096)));
static uint8_t s2_l2a[4096] __attribute__((aligned(4096)));
static uint8_t s2_l2b[4096] __attribute__((aligned(4096)));

static uint64_t pa(const void *p){ return (uint64_t)(uintptr_t)p; }

/* Stage-1 (EL2) block descriptor (2 MiB): valid|block, AttrIndx[4:2], RDONLY?, SH, AF, PXN, UXN */
static uint64_t s1_block(uint64_t base, int attridx, int readonly, int pxn){
    uint64_t d = base | 1ULL /*valid*/ | (1ULL<<1) /*block? bit1=0 for block; set below*/;
    d &= ~(1ULL<<1);
    d |= ((uint64_t)attridx << 2);
    if (readonly) d |= (1ULL<<7);
    d |= (3ULL<<8);       /* inner shareable */
    d |= (1ULL<<10);      /* AF */
    if (pxn) d |= (1ULL<<53); /* PXN */
    d |= (1ULL<<54);      /* UXN always */
    return d;
}
static uint64_t s1_table(uint64_t base){ return base | 0x3ULL; } /* valid|type table */
/* Stage-1 4K page descriptor: valid|type page(3), AttrIndx, RDONLY, SH, AF, PXN, UXN. */
static uint64_t s1_page(uint64_t base, int attridx, int readonly, int pxn){
    uint64_t d = base | 3ULL;
    d |= ((uint64_t)attridx << 2);
    if (readonly) d |= (1ULL<<7);
    d |= (3ULL<<8); d |= (1ULL<<10);
    if (pxn) d |= (1ULL<<53);
    if (!readonly) d |= (1ULL<<54); /* UXN only on writable pages; RO+X kernel pages stay executable */
    return d;
}

/* Stage-2 block descriptor: valid, MEMATTR[5:2], S2AP_R/W, SH, AF, XN[54:53] */
static uint64_t s2_block(uint64_t base, uint64_t memattr4, int r, int w, int xn){
    uint64_t d = base | 1ULL; /* valid, type block (bit1=0) */
    d |= (memattr4 << 2);
    if (r) d |= (1ULL<<6);
    if (w) d |= (1ULL<<7);
    d |= (3ULL<<8);       /* inner shareable */
    d |= (1ULL<<10);      /* AF */
    if (xn) d |= (3ULL<<53);
    return d;
}
static uint64_t s2_table(uint64_t base){ return base | 0x3ULL; }
/* Stage-2 4K page descriptor: valid|type page, MEMATTR, S2AP R/W, SH, AF, XN. */
static uint64_t s2_page(uint64_t base, uint64_t memattr4, int r, int w, int xn){
    uint64_t d = base | 0x3ULL;
    d |= (memattr4 << 2);
    if (r) d |= (1ULL<<6);
    if (w) d |= (1ULL<<7);
    d |= (3ULL<<8); d |= (1ULL<<10);
    if (xn) d |= (3ULL<<53);
    return d;
}

/* Dom1 watchdog domain tables (separate stage-2: VTTBR = dom1_l1, 8K aligned for SL0=1). */
static uint8_t dom1_l1[4096] __attribute__((aligned(8192)));
static uint8_t dom1_l2a[4096] __attribute__((aligned(4096)));
static uint8_t dom1_l2b[4096] __attribute__((aligned(4096)));
static uint8_t dom1_l3[4096] __attribute__((aligned(4096)));

static void build_dom1_tables(void){
    memset(dom1_l1,0,4096); memset(dom1_l2a,0,4096); memset(dom1_l2b,0,4096); memset(dom1_l3,0,4096);
    uint64_t *l1=(uint64_t*)dom1_l1, *l2a=(uint64_t*)dom1_l2a, *l2b=(uint64_t*)dom1_l2b, *l3=(uint64_t*)dom1_l3;
    const uint64_t MEM_NORMAL_WB = 0xFULL, MEM_DEVICE = 0x0ULL;
    l1[0]=s2_table(pa(dom1_l2a));           /* IPA 0..1GiB */
    l1[1]=s2_table(pa(dom1_l2b));           /* IPA 1..2GiB */
    l2a[72]=s2_block(UART_PA,MEM_DEVICE,1,1,1); /* UART */
    /* Ring page: IPA 0x43000000 -> PA of trap_ring (single 4K page via L3). */
    l2b[24]=s2_table(pa(dom1_l3));
    l3[0]=s2_page(pa(&trap_ring),MEM_NORMAL_WB,1,1,1);
    l2b[32]=s2_block(0x44000000ULL,MEM_NORMAL_WB,1,0,0); /* Dom1 code RX */
    l2b[40]=s2_block(0x45000000ULL,MEM_NORMAL_WB,1,1,1); /* Dom1 stack RW */
}

static void build_tables(void){
    uint64_t ro_end = ((uint64_t)(uintptr_t)&__hv_rodata_end + 0xFFF) & ~0xFFFULL; /* 4K granularity via L3 */

    /* --- EL2 stage-1: identity VA==PA, 0..2 GiB --- */
    memset(el2_root,0,4096); memset(el2_l1a,0,4096); memset(el2_l1b,0,4096);
    memset(el2_l2a,0,4096); memset(el2_l2b,0,4096); memset(el2_l3,0,4096);
    uint64_t *er=(uint64_t*)el2_root, *e1a=(uint64_t*)el2_l1a, *e1b=(uint64_t*)el2_l1b;
    uint64_t *e2a=(uint64_t*)el2_l2a, *e2b=(uint64_t*)el2_l2b;
    /* VA layout: L0[0] covers 0..512GiB; L1[0]=0..1GiB, L1[1]=1..2GiB. */
    er[0]=s1_table(pa(el2_l1a));
    e1a[0]=s1_table(pa(el2_l2a)); e1a[1]=s1_table(pa(el2_l2b));
    (void)e1b;
    for (int i=0;i<512;i++){
        uint64_t base_a=(uint64_t)i<<21;
        if (base_a==UART_PA) e2a[i]=s1_block(base_a,1,0,1); /* AttrIndx1 = device */
        else e2a[i]=s1_block(base_a,0,0,1);
        uint64_t base_b=0x40000000ULL+((uint64_t)i<<21);
        e2b[i]=s1_block(base_b,0,0,1);
    }
    /* Split first 2 MiB block (kernel) into 4K pages: text/rodata RO+X, rest RW+XN
       (stack lives in the RW part; SCTLR_EL2.WXN makes RW pages XN). */
    e2b[0]=s1_table(pa(el2_l3));
    uint64_t *e3=(uint64_t*)el2_l3;
    for (int i=0;i<512;i++){
        uint64_t phys=RAM_BASE+((uint64_t)i<<12);
        if (phys<ro_end) e3[i]=s1_page(phys,0,1,0); /* RO+X */
        else e3[i]=s1_page(phys,0,0,1);             /* RW+XN */
    }

    /* --- Stage-2: IPA==PA, 0..2 GiB; hypervisor [RAM_BASE,HV_END) unmapped --- */
    memset(s2_root,0,4096); memset(s2_l1a,0,4096); memset(s2_l1b,0,4096);
    memset(s2_l2a,0,4096); memset(s2_l2b,0,4096);
    uint64_t *sr=(uint64_t*)s2_root, *s1a=(uint64_t*)s2_l1a, *s1b=(uint64_t*)s2_l1b;
    uint64_t *s2a=(uint64_t*)s2_l2a, *s2b=(uint64_t*)s2_l2b;
    sr[0]=s2_table(pa(s2_l1a));
    s1a[0]=s2_table(pa(s2_l2a)); s1a[1]=s2_table(pa(s2_l2b));
    (void)s1b;
    const uint64_t MEM_NORMAL_WB = 0xFULL, MEM_DEVICE = 0x0ULL;
    for (int i=0;i<512;i++){
        uint64_t base_a=(uint64_t)i<<21;
        if (base_a==UART_PA) s2a[i]=s2_block(base_a,MEM_DEVICE,1,1,1);
        else s2a[i]=s2_block(base_a,MEM_NORMAL_WB,1,1,1);
        uint64_t base_b=RAM_BASE+((uint64_t)i<<21);
        if (base_b>=RAM_BASE && base_b<HV_END) s2b[i]=0; /* HIDDEN: hypervisor RAM */
        else if (base_b>=0x42000000ULL && base_b<0x42200000ULL) {
            s2b[i]=s2_block(base_b,MEM_NORMAL_WB,1,0,0); /* guest payload: R+X */
        } else {
            s2b[i]=s2_block(base_b,MEM_NORMAL_WB,1,1,1); /* RAM: RW, XN */
        }
    }

    /* SPTM ownership marks mirroring the stage-2 built above. HV RAM is
       HV_PRIVATE with the trap-ring frame carved out as AI_PRIVATE. */
    {
        uint64_t ring_pa = (uint64_t)(uintptr_t)&trap_ring & ~0xFFFULL;
        if (ring_pa > RAM_BASE)
            sptm_set_range(RAM_BASE, ring_pa - RAM_BASE, SPTM_HV_PRIVATE);
        sptm_set_range(ring_pa, 4096, SPTM_AI_PRIVATE);
        if (ring_pa + 4096 < HV_END)
            sptm_set_range(ring_pa + 4096, HV_END - (ring_pa + 4096), SPTM_HV_PRIVATE);
    }
    sptm_set_range(0x42000000ULL, 0x200000ULL, SPTM_GUEST_CODE);
    sptm_set_range(0x43000000ULL, 0x100000ULL, SPTM_GUEST_DATA);
}

static void hang(void);

/* EL2 sync handler (from lower EL). Signature by asm stub: x0=ESR, x1=FAR, x2=ELR. */
void el2_sync_from_lower(uint64_t esr, uint64_t far, uint64_t elr)
{
    uint64_t ec = esr >> 26;
    if (ec == 0x16) { /* HVC AArch64 */
        ring_push(3, ec, far, elr);
        if (current_domain == 1) {
            uart_puts("[PASS] MILESTONE3 (ARM Dom1 watchdog) COMPLETE\n");
            hang();
        }
        uart_puts("[PASS] HVC trap from EL1 guest\n");
        MSR_ELR_EL2(elr + 4);
        return;
    }
    if (ec == 0x20) { /* Instruction abort from lower EL: guest fetch outside stage-2 maps */
        uart_puts("[FAIL] guest instruction abort (stage-2 fetch fault)\n");
        uart_print_hex("  far_el2=", far); uart_puts("\n");
        uart_print_hex("  esr_el2=", esr); uart_puts("\n");
        hang();
    }
    if (ec == 0x24) { /* Data abort from lower EL */
        ring_push(1, ec, far, esr);
        { enum sptm_state st; sptm_check_access(far, 1, 0, &st);
          uart_puts("  sptm_state="); uart_puts(sptm_state_name(st)); uart_puts("\n"); }
        uart_puts("[PASS] Stage-2 fault trapped (guest access outside owned RAM)\n");
        uart_print_hex("  far_el2=", far); uart_puts("\n");
        uart_print_hex("  esr_el2=", esr); uart_puts("\n");
        uart_puts("[PASS] MILESTONE4 COMPLETE\n");
        /* Hand off to Dom1 watchdog domain (separate stage-2 via VTTBR switch);
           stub eret with modified ELR_EL2/SP_EL1 enters Dom1 at EL1. */
        current_domain = 1;
        __asm__ volatile("msr VTTBR_EL2, %0"::"r"(pa(dom1_l1)));
        MSR_SP_EL1(0x45800000ULL);
        MSR_SPSR_EL2(0x3C5ULL);
        MSR_ELR_EL2((uint64_t)(uintptr_t)&dom1_entry);
        __asm__ volatile("dsb sy; isb");
        return;
    }
    uart_puts("[FAIL] unexpected EL2 trap ec=");
    uart_print_hex("", ec); uart_puts("\n");
    uart_print_hex("  far=", far); uart_puts("\n");
    for (;;) __asm__ volatile("wfi");
}

static void hang(void){ for(;;) __asm__ volatile("wfi"); }

/* EL2-current sync exceptions (should not happen in M4 happy path). */
void el2_sync_current(uint64_t esr, uint64_t far, uint64_t elr)
{
    uart_puts("[FAIL] exception at EL2 itself\n");
    uart_print_hex("  esr_el2=", esr); uart_puts("\n");
    uart_print_hex("  far_el2=", far); uart_puts("\n");
    uart_print_hex("  elr_el2=", elr); uart_puts("\n");
    uart_print_hex("  ec=", esr >> 26); uart_puts("\n");
    hang();
}

void kmain(void)
{
    uart_puts("[SENTINEL] ARM64 EL2 hypervisor starting (QEMU virt)\n");
    uint64_t cur = (MRS_CURR_EL() >> 2) & 3;
    if (cur != 2) { uart_puts("[FAIL] not at EL2\n"); hang(); }
    uart_puts("[PASS] running at EL2\n");
    sptm_init();
    uart_print_hex("hv=", (uint64_t)(uintptr_t)&__hv_start); uart_puts("\n");
    uart_print_hex("guest=", (uint64_t)(uintptr_t)&__guest_start); uart_puts("\n");

    build_tables();
    build_dom1_tables();
    uart_puts("[PASS] EL2 stage-1 + stage-2 tables built (HV RAM hidden from guest)\n");

    /* EL2 MMU on: MAIR attr0=Normal WB, attr1=Device-nGnRnE(0x00 done by reset 0). */
    __asm__ volatile("msr MAIR_EL2, %0"::"r"(0xFFULL));
    /* TCR_EL2: T0SZ=24 (40b VA; QEMU cortex-a76 PARange=40b), IRGN0/ORGN0=WBWA, SH0=inner, TG0=4K, IPS=40b */
    __asm__ volatile("msr TCR_EL2, %0"::"r"(0x0000000200003518ULL));
    __asm__ volatile("msr TTBR0_EL2, %0"::"r"(pa(el2_root)));
    __asm__ volatile("dsb sy; isb");
    /* SCTLR_EL2: M|C|I|WXN */
    uint64_t sctlr;
    __asm__ volatile("mrs %0, SCTLR_EL2":"=r"(sctlr));
    sctlr |= (1ULL<<0)|(1ULL<<2)|(1ULL<<12)|(1ULL<<19);
    __asm__ volatile("msr SCTLR_EL2, %0"::"r"(sctlr));
    __asm__ volatile("isb");
    uint64_t sctlr2; __asm__ volatile("mrs %0, SCTLR_EL2":"=r"(sctlr2));
    if ((sctlr2 & (1ULL<<19)) && (sctlr2 & 1ULL))
        uart_puts("[PASS] self-protection: SCTLR_EL2.WXN=1, EL2 MMU on (kernel pages RO+X)\n");
    else
        uart_puts("[FAIL] SCTLR_EL2.WXN/M readback\n");

    /* Stage-2 + HCR: VM on, RW=1 (AArch64 EL1 guest). VTCR: 40b IPA, 4K, SL0=1
       (start L1; SL0=2/L0 requires 44b PA per ARM S2InvalidSL — QEMU enforces it).
       VTTBR therefore points at the L1 table (s2_l1a) directly. */
    __asm__ volatile("msr VTCR_EL2, %0"::"r"(0x223558ULL));
    __asm__ volatile("msr VTTBR_EL2, %0"::"r"(pa(s2_l1a)));
    __asm__ volatile("msr HCR_EL2, %0"::"r"(0x80000001ULL)); /* RW | VM */
    __asm__ volatile("msr CPTR_EL2, %0"::"r"(0ULL));
    __asm__ volatile("isb");

    /* Guest entry state: EL1h, SP_EL1 = guest stack, ELR = payload. */
    MSR_SP_EL1(0x43000000ULL);
    MSR_SPSR_EL2(0x3C5ULL); /* EL1h + DAIF masked */
    MSR_ELR_EL2((uint64_t)(uintptr_t)&guest_entry);
    __asm__ volatile("dsb sy; isb");

    uart_puts("[SENTINEL] launching EL1 guest via ERET...\n");
    __asm__ volatile("dsb sy; isb; eret");
    hang();
}
