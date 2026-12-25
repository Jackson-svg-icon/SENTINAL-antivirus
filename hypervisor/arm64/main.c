#include <stdint.h>
#include <stddef.h>
#include "uart.h"
#include "s2_guard.h"
#include "../common/ringbuf.h"
#include "../common/sptm.h"
#include "../common/ctrr.h"

/* SENTINEL Core ARM64 - Milestone 4 + SPTM v3 guarded Stage-2 domains.
 * EL2 stage-1 identity tables (kernel RO+X, SCTLR_EL2.WXN=1); Stage-2 guard
 * tables (s2_guard.c) map only declared guest/AI pages and UART, default-deny
 * everything else including hypervisor RAM [0x40000000,0x42000000).
 * Guest HVC #0 (trap PASS), HVC #1 restricted memory-protection requests,
 * live Stage-2 W^X/AI-read traps, then terminal HV read -> Dom1 handoff. */

extern char __hv_start, __hv_rodata_end, __hv_end;
extern char __guest_start, __guest_end, __dom1_start, __dom1_end;
extern void guest_entry(void);
extern void dom1_entry(void);

/* Shared trap ring: EL2 producer -> Dom1 watchdog consumer. Lives in
 * HV_PRIVATE RAM carved out as AI_PRIVATE for the Dom1 ring alias mapping. */
struct trap_ring trap_ring __attribute__((aligned(4096)));
static uint64_t trap_seq;
static int current_domain; /* 0 = main guest, 1 = Dom1 watchdog/AI */

static void ring_push(uint32_t type, uint64_t reason, uint64_t gpa, uint64_t aux)
{
    struct trap_record rec = { .type = type, .reason = (uint32_t)reason, .gpa = gpa,
                               .guest_rip = 0, .aux = aux, .seq = ++trap_seq };
    ring_try_push(&trap_ring, &rec);
}

void *memset(void *d, int v, uint64_t n){ uint8_t *p=d; for(uint64_t i=0;i<n;i++) p[i]=(uint8_t)v; return d; }
void *memcpy(void *d, const void *s, uint64_t n){ uint8_t *p=d; const uint8_t *q=s; for(uint64_t i=0;i<n;i++) p[i]=q[i]; return d; }

#define MRS_CURR_EL() ({ uint64_t _v; __asm__ volatile("mrs %0, CurrentEL":"=r"(_v)); _v; })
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
static uint8_t el2_l3[4096] __attribute__((aligned(4096))); /* 0x40000000..0x40200000: text RO+X, bss RW */
static uint8_t el2_l3_bss[4096] __attribute__((aligned(4096))); /* 0x40200000..0x40400000: RW NX */
static uint8_t el2_dom1_l3[4096] __attribute__((aligned(4096))); /* 0x44000000..0x44200000: Dom1 code RO+X */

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

static uint64_t align_up_page(uint64_t v){ return (v + 0xFFFULL) & ~0xFFFULL; }

/* Provision SPTM frame ownership from static platform layout. */
static int mark_ownership(void)
{
    uint64_t ring = pa(&trap_ring);
    if ((ring & 0xFFFULL) || ring < RAM_BASE || ring >= HV_END) return -1;
    if (ring > RAM_BASE) {
        if (sptm_set_range(RAM_BASE, ring - RAM_BASE, SPTM_HV_PRIVATE) != 0) return -1;
    }
    if (sptm_set_range(ring, PAGE, SPTM_AI_PRIVATE) != 0) return -1;
    if (ring + PAGE < HV_END) {
        if (sptm_set_range(ring + PAGE, HV_END - (ring + PAGE), SPTM_HV_PRIVATE) != 0)
            return -1;
    }

    uint64_t guest_end = align_up_page(pa(&__guest_end));
    if (pa(&__guest_start) != S2_GUEST_CODE_BASE || guest_end <= S2_GUEST_CODE_BASE ||
        guest_end > S2_GUEST_CODE_BASE + 0x200000ULL) return -1;
    if (sptm_set_range(S2_GUEST_CODE_BASE, guest_end - S2_GUEST_CODE_BASE,
                       SPTM_GUEST_CODE) != 0) return -1;
    if (sptm_set_range(S2_GUEST_DATA_BASE, S2_GUEST_DATA_LEN, SPTM_GUEST_DATA) != 0)
        return -1;

    uint64_t dom1_end = align_up_page(pa(&__dom1_end));
    if (pa(&__dom1_start) != S2_DOM1_CODE_BASE || dom1_end <= S2_DOM1_CODE_BASE ||
        dom1_end > S2_DOM1_CODE_BASE + 0x200000ULL) return -1;
    if (sptm_set_range(S2_DOM1_CODE_BASE, dom1_end - S2_DOM1_CODE_BASE,
                       SPTM_AI_PRIVATE) != 0) return -1;
    if (sptm_set_range(S2_DOM1_STACK_BASE, S2_DOM1_STACK_LEN, SPTM_AI_PRIVATE) != 0)
        return -1;
    return 0;
}

static void build_tables(void){
    uint64_t ro_end = ((uint64_t)(uintptr_t)&__hv_rodata_end + 0xFFF) & ~0xFFFULL; /* 4K granularity via L3 */

    /* --- EL2 stage-1: identity VA==PA, 0..2 GiB --- */
    memset(el2_root,0,4096); memset(el2_l1a,0,4096); memset(el2_l1b,0,4096);
    memset(el2_l2a,0,4096); memset(el2_l2b,0,4096); memset(el2_l3,0,4096);
    memset(el2_l3_bss,0,4096); memset(el2_dom1_l3,0,4096);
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
    /* Split RAM 0x40000000..0x40400000 into 4K pages so CTRR can flip Slot B
       and staging pages between R+X and RW+NX (never W+X). Text/rodata is
       RO+X; data/bss is RW+XN (SCTLR_EL2.WXN). */
    e2b[0]=s1_table(pa(el2_l3));
    e2b[1]=s1_table(pa(el2_l3_bss));
    uint64_t *e3=(uint64_t*)el2_l3;
    uint64_t *e3b=(uint64_t*)el2_l3_bss;
    for (int i=0;i<512;i++){
        uint64_t phys=RAM_BASE+((uint64_t)i<<12);
        if (phys<ro_end) e3[i]=s1_page(phys,0,1,0); /* RO+X */
        else e3[i]=s1_page(phys,0,0,1);             /* RW+XN */
        uint64_t phys2=RAM_BASE+0x200000ULL+((uint64_t)i<<12);
        if (phys2<ro_end) e3b[i]=s1_page(phys2,0,1,0);
        else e3b[i]=s1_page(phys2,0,0,1);
    }
    /* Dom1 code block 0x44000000..0x44200000: 4K RO+X pages for CTRR Dom1
       policy hash/read-only checks and active-.text write-fault probes. */
    e2b[32]=s1_table(pa(el2_dom1_l3));
    uint64_t *e3d=(uint64_t*)el2_dom1_l3;
    for (int i=0;i<512;i++){
        uint64_t phys=0x44000000ULL+((uint64_t)i<<12);
        e3d[i]=s1_page(phys,0,1,0); /* RO+X */
    }
}

static void hang(void)
{
    for (;;) __asm__ volatile("wfi");
}

/* ---- CTRR architecture hooks (EL2 stage-1 4K tables) ----
 * EL2 identity tables map 0x40000000..0x40400000 and 0x44000000..0x44200000
 * with 4 KiB pages. CTRR flips only inactive Slot B / staging pages between
 * R+X and RW+NX (never W+X), checks active .text mappings are read-only,
 * flushes the TLB immediately with TLBI VAE2IS + TTBR0_EL2 reload, drives the
 * update-window timeout from CNTPCT_EL0, and probes active .text with a real
 * EL2 store whose permission fault is recovered by el2_sync_current. */
static volatile uint8_t ctrr_probe_hit;
static volatile uint64_t ctrr_probe_addr;
static volatile uint32_t ctrr_probe_armed;

static uint64_t *ctrr_pte_ptr(uint64_t addr)
{
    if (addr >= 0x40000000ULL && addr < 0x40200000ULL)
        return &((uint64_t *)el2_l3)[(addr - 0x40000000ULL) >> 12];
    if (addr >= 0x40200000ULL && addr < 0x40400000ULL)
        return &((uint64_t *)el2_l3_bss)[(addr - 0x40200000ULL) >> 12];
    if (addr >= 0x44000000ULL && addr < 0x44200000ULL)
        return &((uint64_t *)el2_dom1_l3)[(addr - 0x44000000ULL) >> 12];
    return 0;
}

int ctrr_arch_set_perm(uint64_t base, uint64_t len, int writable, int executable)
{
    if ((writable && executable) || (base & 0xFFFULL) || len == 0) return -1;
    uint64_t pages = (len + 0xFFFULL) >> 12;
    for (uint64_t i = 0; i < pages; i++) {
        uint64_t *pte = ctrr_pte_ptr(base + (i << 12));
        if (!pte || (*pte & 3ULL) != 3ULL) return -1;
        uint64_t d = *pte & 0x0000FFFFFFFFF000ULL; /* output address, identity VA==PA */
        d |= 3ULL;               /* valid page descriptor */
        d |= (3ULL << 8);        /* inner shareable */
        d |= (1ULL << 10);       /* AF */
        if (!writable) d |= (1ULL << 7);                    /* AP[2]: read-only */
        if (!executable) d |= (1ULL << 53) | (1ULL << 54);  /* PXN | UXN */
        *pte = d;
    }
    return 0;
}

int ctrr_arch_check_readonly(uint64_t base, uint64_t len)
{
    if ((base & 0xFFFULL) || len == 0) return 0;
    uint64_t pages = (len + 0xFFFULL) >> 12;
    for (uint64_t i = 0; i < pages; i++) {
        uint64_t *pte = ctrr_pte_ptr(base + (i << 12));
        if (!pte || (*pte & 3ULL) != 3ULL || !(*pte & (1ULL << 7))) return 0;
    }
    return 1;
}

int ctrr_arch_wx_ok(uint64_t base, uint64_t len)
{
    if ((base & 0xFFFULL) || len == 0) return 0;
    uint64_t pages = (len + 0xFFFULL) >> 12;
    for (uint64_t i = 0; i < pages; i++) {
        uint64_t *pte = ctrr_pte_ptr(base + (i << 12));
        if (!pte || (*pte & 3ULL) != 3ULL) return 0;
        int w = (*pte & (1ULL << 7)) == 0;   /* AP[2]==0 -> writable */
        int x = (*pte & (1ULL << 53)) == 0;  /* PXN==0 -> executable at EL2 */
        if (w && x) return 0;
    }
    return 1;
}

void ctrr_arch_tlb_flush(uint64_t base, uint64_t len)
{
    uint64_t pages = (len + 0xFFFULL) >> 12;
    for (uint64_t i = 0; i < pages; i++) {
        uint64_t va = (base + (i << 12)) >> 12;
        __asm__ volatile("tlbi vae2is, %0" :: "r"(va) : "memory");
    }
    __asm__ volatile("dsb ish; isb" ::: "memory");
    uint64_t ttbr;
    __asm__ volatile("mrs %0, TTBR0_EL2" : "=r"(ttbr));
    __asm__ volatile("msr TTBR0_EL2, %0" :: "r"(ttbr) : "memory");
    __asm__ volatile("isb" ::: "memory");
}

uint64_t ctrr_arch_ticks(void)
{
    uint64_t v;
    __asm__ volatile("mrs %0, CNTPCT_EL0" : "=r"(v));
    return v;
}

__attribute__((noinline))
static void ctrr_probe_store(uint64_t addr, uint8_t val)
{
    __asm__ volatile("strb %w1, [%0]" :: "r"(addr), "r"((uint32_t)val) : "memory");
}

int ctrr_arch_probe_write_active(uint64_t addr)
{
    uint8_t orig = *(volatile uint8_t *)(uintptr_t)addr;
    ctrr_probe_hit = 0;
    ctrr_probe_addr = addr;
    ctrr_probe_armed = 1;
    __asm__ volatile("" ::: "memory");
    ctrr_probe_store(addr, orig);
    __asm__ volatile("" ::: "memory");
    ctrr_probe_armed = 0;
    return ctrr_probe_hit ? 1 : 0;
}

void ctrr_arch_audit(uint32_t comp, uint32_t op, uint32_t arg)
{
    ring_push(RING_TYPE_CTRR_AUDIT, op, comp, arg);
}

void ctrr_arch_log(const char *s) { uart_puts(s); }

/* EL2 sync handler (from lower EL). Signature by asm stub:
 * x0=ESR, x1=FAR, x2=ELR, x3=saved-register frame (x0..x30). HVC #1 reply is
 * written into saved x0..x2 and reloaded by boot.S before ERET. */
void el2_sync_from_lower(uint64_t esr, uint64_t far, uint64_t elr, uint64_t *saved)
{
    uint64_t ec = esr >> 26;
    if (ec == 0x16) { /* HVC AArch64 */
        uint64_t imm = esr & 0xFFFFULL;
        if (imm == 1) {
            uint64_t op = saved[0], ipa = saved[1], expected_gen = saved[2];
            uint64_t gen = 0, st = 0;
            long rc = s2_guard_request(current_domain, op, ipa, expected_gen,
                                       &gen, &st);
            if (rc == 0) {
                ring_push(RING_TYPE_MPU_REQUEST, op, ipa, gen);
                if (op != (uint64_t)SPTM_REQ_QUERY) {
                    uart_puts("[EL2] guard request op=");
                    uart_print_hex("", op);
                    uart_print_hex(" ipa=", ipa);
                    uart_print_hex(" gen=", gen);
                    uart_puts(" state=");
                    uart_puts(sptm_state_name((enum sptm_state)st));
                    uart_puts("\n");
                }
            } else {
                uint32_t code = (uint32_t)(-rc);
                ring_push(RING_TYPE_MPU_DENIED, code, ipa,
                          (op << 32) | (expected_gen & 0xFFFFFFFFULL));
                uart_puts("[EL2] guard denied status=-");
                uart_print_hex("", code);
                uart_print_hex(" op=", op);
                uart_print_hex(" ipa=", ipa);
                uart_puts("\n");
                if (current_domain == S2_DOM_AI)
                    uart_puts("[PASS] AI-domain HVC #1 denied (no ownership authority)\n");
            }
            saved[0] = (uint64_t)rc;
            saved[1] = gen;
            saved[2] = st;
            MSR_ELR_EL2(elr); /* HVC ELR already points at the next instruction */
            return;
        }
        if (imm != 0) {
            uart_puts("[FAIL] unknown HVC immediate\n");
            uart_print_hex("  imm=", imm); uart_puts("\n");
            hang();
        }
        ring_push(RING_TYPE_VMCALL, ec, far, elr);
        if (current_domain == 1) {
            uart_puts("[PASS] MILESTONE3 (ARM Dom1 watchdog) COMPLETE\n");
            hang();
        }
        uart_puts("[PASS] HVC trap from EL1 guest\n");
        MSR_ELR_EL2(elr); /* HVC ELR already points at the next instruction */
        return;
    }
    if (ec == 0x20) { /* Instruction abort from lower EL: guest fetch outside stage-2 maps */
        uart_puts("[FAIL] guest instruction abort (stage-2 fetch fault)\n");
        uart_print_hex("  far_el2=", far); uart_puts("\n");
        uart_print_hex("  esr_el2=", esr); uart_puts("\n");
        hang();
    }
    if (ec == 0x24) { /* Data abort from lower EL */
        uint64_t far_page = far & ~0xFFFULL;
        int is_write = (esr & (1ULL << 6)) != 0;
        ring_push(RING_TYPE_EPT_VIOLATION, ec, far, esr);
        enum sptm_state st = sptm_state_of(far_page);
        uart_puts("  sptm_state="); uart_puts(sptm_state_name(st)); uart_puts("\n");

        if (current_domain == S2_DOM_GUEST && is_write && st == SPTM_GUEST_CODE) {
            uart_puts("[PASS] Stage-2 write violation trapped (W^X)\n");
            uart_print_hex("  far_el2=", far); uart_puts("\n");
            uart_print_hex("  esr_el2=", esr); uart_puts("\n");
            MSR_ELR_EL2(elr + 4);
            return;
        }
        if (current_domain == S2_DOM_GUEST && !is_write && st == SPTM_AI_PRIVATE &&
            far_page >= S2_DOM1_CODE_BASE &&
            far_page < S2_DOM1_CODE_BASE + 0x200000ULL) {
            uart_puts("[PASS] Dom0 read of AI-private page trapped\n");
            uart_print_hex("  far_el2=", far); uart_puts("\n");
            uart_print_hex("  esr_el2=", esr); uart_puts("\n");
            MSR_ELR_EL2(elr + 4);
            return;
        }
        if (current_domain == S2_DOM_GUEST && st == SPTM_HV_PRIVATE &&
            far_page >= RAM_BASE && far_page < HV_END) {
            uart_puts("[PASS] Stage-2 fault trapped (guest access outside owned RAM)\n");
            uart_print_hex("  far_el2=", far); uart_puts("\n");
            uart_print_hex("  esr_el2=", esr); uart_puts("\n");
            uart_puts("[PASS] MILESTONE4 COMPLETE\n");
            /* Hand off to Dom1 AI domain (separate Stage-2 VMID/tables). */
            current_domain = S2_DOM_AI;
            __asm__ volatile("msr VTTBR_EL2, %0"::"r"(s2_guard_vttbr(S2_DOM_AI)));
            __asm__ volatile("dsb ish; isb" ::: "memory");
            MSR_SP_EL1(S2_DOM1_STACK_BASE + S2_DOM1_STACK_LEN);
            MSR_SPSR_EL2(0x3C5ULL);
            MSR_ELR_EL2((uint64_t)(uintptr_t)&dom1_entry);
            __asm__ volatile("dsb sy; isb" ::: "memory");
            return;
        }
        uart_puts("[FAIL] unhandled lower-EL data abort\n");
        uart_print_hex("  far_el2=", far); uart_puts("\n");
        uart_print_hex("  esr_el2=", esr); uart_puts("\n");
        hang();
    }
    uart_puts("[FAIL] unexpected EL2 trap ec=");
    uart_print_hex("", ec); uart_puts("\n");
    uart_print_hex("  far=", far); uart_puts("\n");
    hang();
}

/* EL2-current sync exceptions: recover the armed CTRR active-.text write
 * probe (permission fault on EL2 stage-1 RO+X page); anything else is fatal. */
void el2_sync_current(uint64_t esr, uint64_t far, uint64_t elr)
{
    uint64_t ec = esr >> 26;
    if (ctrr_probe_armed && far == ctrr_probe_addr &&
        (ec == 0x25 || ec == 0x24) && (esr & (1ULL << 6))) {
        ctrr_probe_hit = 1;
        ctrr_probe_armed = 0;
        MSR_ELR_EL2(elr + 4);
        return;
    }
    uart_puts("[FAIL] exception at EL2 itself\n");
    uart_print_hex("  esr_el2=", esr); uart_puts("\n");
    uart_print_hex("  far_el2=", far); uart_puts("\n");
    uart_print_hex("  elr_el2=", elr); uart_puts("\n");
    uart_print_hex("  ec=", ec); uart_puts("\n");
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

    if (mark_ownership() != 0) {
        uart_puts("[FAIL] SPTM ownership provisioning\n");
        hang();
    }
    uart_puts("[PASS] SPTM v3 ownership provisioned (HV_PRIVATE/guest/AI/DMA-free windows)\n");
    build_tables();
    if (s2_guard_build() != 0) {
        uart_puts("[FAIL] Stage-2 guard build from SPTM ownership\n");
        hang();
    }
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

    /* Stage-2 configuration: 40b IPA, 4K, SL0=1 (8K-aligned concatenated L1),
       distinct VMID per domain; guest domain active before guard selftest. */
    __asm__ volatile("msr VTCR_EL2, %0"::"r"(0x223558ULL));
    __asm__ volatile("msr VTTBR_EL2, %0"::"r"(s2_guard_vttbr(S2_DOM_GUEST)));
    __asm__ volatile("isb" ::: "memory");
    if (s2_guard_selftest() != 0) {
        uart_puts("[FAIL] Stage-2 guard selftest\n");
        hang();
    }

    /* CTRR: verify active Core + Dom1 .text hashes/RO mappings, run the
       A/B slot commit / cold-boot fallback / anti-rollback / timeout self-test
       with real EL2 permission-fault probes, then launch the EL1 guest. */
    if (ctrr_init() != 0) {
        uart_puts("[FAIL] CTRR init (ARM64 EL2)\n");
        hang();
    }
    (void)ctrr_selftest();

    __asm__ volatile("msr VTCR_EL2, %0"::"r"(0x223558ULL));
    __asm__ volatile("msr VTTBR_EL2, %0"::"r"(s2_guard_vttbr(S2_DOM_GUEST)));
    __asm__ volatile("msr HCR_EL2, %0"::"r"(0x80000001ULL)); /* RW | VM */
    __asm__ volatile("msr CPTR_EL2, %0"::"r"(0ULL));
    __asm__ volatile("isb");

    /* Guest entry state: EL1h, SP_EL1 = guest stack top, ELR = payload. */
    MSR_SP_EL1(S2_GUEST_STACK_TOP);
    MSR_SPSR_EL2(0x3C5ULL); /* EL1h + DAIF masked */
    MSR_ELR_EL2((uint64_t)(uintptr_t)&guest_entry);
    __asm__ volatile("dsb sy; isb");

    uart_puts("[SENTINEL] launching EL1 guest via ERET...\n");
    __asm__ volatile("dsb sy; isb; eret");
    hang();
}
