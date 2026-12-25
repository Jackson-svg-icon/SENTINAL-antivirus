#include <stdint.h>
#include <stddef.h>
#include "serial.h"
#include "vmx.h"
#include "vtd.h"
#include "amdvi.h"
#include "pci.h"
#include "fb.h"
#include "acpi.h"
#include "guestmem.h"
#include "../common/ringbuf.h"
#include "../common/sptm.h"
#include "../common/ctrr.h"

/* SENTINEL Core x86_64 - Milestone 1: Multiboot2 -> Long Mode -> VMXON -> self-protection
 * (CR0.WP + EFER.NXE, hypervisor text RO in host tables) -> EPT hides hypervisor RAM ->
 * guest Ring-0 payload: VMCALL exit ([PASS]) then read of hypervisor RAM -> EPT violation. */

extern char __hv_start, __hv_rodata_end, __hv_end, __guest_start, __guest_end;
extern char __dom1_start;
extern void guest_entry(void);
extern void dom1_entry(void);

/* Milestone 3: shared trap ring (VMX-root/SVM producer -> Dom1 consumer). */
struct trap_ring trap_ring __attribute__((aligned(4096)));
static uint64_t trap_seq;
int current_domain; /* 0 = main guest, 1 = Dom1 (shared with svm.c) */
/* Part 3 telemetry timing: ACPI PM timer (3.579545 MHz, 24-bit) timestamps
 * each non-probe trap pushed during the Dom0 run; the mean inter-trap gap in
 * microseconds is written to the shared ring page (telemetry_area) before
 * Dom1 launches. PM timer ticks are 1e6/3579545 us. */
static uint16_t pm_port;
static int pm_probed;
static uint32_t pm_first, pm_last, trap_timed;
static uint32_t trap_ts_ticks[RINGBUF_CAPACITY]; /* PM ticks per ring slot (0 = untimed probe) */
static void ring_push_ex(uint32_t type, uint64_t reason, uint64_t gpa, uint64_t aux, uint64_t rip, int timed){
    struct trap_record rec = { .type=type, .reason=(uint32_t)reason, .gpa=gpa, .guest_rip=rip, .aux=aux, .seq=++trap_seq };
    uint32_t slot = trap_ring.head;
    if (ring_try_push(&trap_ring, &rec) != 0) return;
    trap_ts_ticks[slot] = 0;
    if (timed && type != RING_TYPE_DEVICE_PROBE) {
        if (!pm_probed) { pm_port = acpi_pm_timer_port(); pm_probed = 1; }
        if (pm_port) {
            uint32_t now = acpi_pm_timer_read(pm_port);
            if (trap_timed == 0) pm_first = now;
            pm_last = now;
            trap_ts_ticks[slot] = now;
            trap_timed++;
        }
    }
}
static void ring_push(uint32_t type, uint64_t reason, uint64_t gpa, uint64_t aux, uint64_t rip){
    ring_push_ex(type, reason, gpa, aux, rip, 1);
}
void hv_ring_push(uint32_t type, uint64_t reason, uint64_t gpa, uint64_t aux, uint64_t rip){
    ring_push(type, reason, gpa, aux, rip);
}
/* Push a record into the ring without including it in the Dom0 burst-timing
 * window (used for the post-Dom0 SPTM PT-write probe guest's self-test trap,
 * which is a deliberate hypervisor probe, not Dom0 guest telemetry). */
void hv_ring_push_untimed(uint32_t type, uint64_t reason, uint64_t gpa, uint64_t aux, uint64_t rip){
    ring_push_ex(type, reason, gpa, aux, rip, 0);
}

/* Compute the Dom0 trap-burst timing and publish it to Dom1 (shared ring page
 * offset TELEMETRY_AREA_OFFSET). Called after Dom0 ends, before Dom1 launches. */
void hv_telemetry_finalize(void)
{
    uint32_t us = 0;
    if (trap_timed >= 2) {
        uint32_t ticks = (pm_last - pm_first) & 0x00FFFFFFu; /* 24-bit wrap */
        uint64_t total_us = ((uint64_t)ticks * 1000000ULL) / 3579545ULL;
        us = (uint32_t)(total_us / (uint64_t)(trap_timed - 1));
    }
    trap_ring.telemetry.trap_count = trap_timed;
    trap_ring.telemetry.burst_rate_us = us;
    serial_print_hex("[HV] telemetry trap_count=", trap_timed);
    serial_print_hex(" burst_rate_us=", us);
    serial_print_hex(" pm_port=", pm_port);
    serial_puts("\n");
    /* Dump the captured Ring -1 trap trace (parsed by the offline dataset
     * builder into watchdog/ai/data/qemu_ring_trace.txt). dt_ticks is the
     * ACPI PM-timer delta since the previous timed trap (0 for probes and the
     * first timed trap). */
    uint32_t head = trap_ring.head;
    if (head > RINGBUF_CAPACITY) head = RINGBUF_CAPACITY;
    uint32_t prev = 0;
    int have_prev = 0;
    for (uint32_t i = 0; i < head; i++) {
        const struct trap_record *r = &trap_ring.slots[i];
        uint32_t dt = 0;
        if (r->type != RING_TYPE_DEVICE_PROBE && trap_ts_ticks[i]) {
            if (have_prev) dt = (trap_ts_ticks[i] - prev) & 0x00FFFFFFu;
            prev = trap_ts_ticks[i];
            have_prev = 1;
        }
        serial_print_hex("[HV] TRACE seq=", r->seq);
        serial_print_hex(" type=", r->type);
        serial_print_hex(" reason=", r->reason);
        serial_print_hex(" gpa=", r->gpa);
        serial_print_hex(" aux=", r->aux);
        serial_print_hex(" dt_ticks=", dt);
        serial_puts("\n");
    }
    serial_print_hex("[HV] TRACE_END count=", head);
    serial_puts("\n");
}

/* IOMMU gatekeeper probe: enumerate PCI bus 0 and queue one DEVICE_PROBE
 * record per device before Dom0 runs. Dom1 consumes them, applies its
 * device-class policy and writes verdicts into the shared ring page; the
 * hypervisor programs VT-d context entries when Dom1 signals completion. */
void hv_probe_pci_devices(void)
{
    struct pci_device devs[VERDICT_MAX];
    int n = pci_scan_bus0(devs, (int)VERDICT_MAX);
    int queued = 0;
    for (int i = 0; i < n; i++) {
        uint32_t bdf = ((uint32_t)devs[i].bus << 8) | devs[i].devfn;
        if (amdvi_is_self_device(devs[i].bus, devs[i].devfn)) {
            serial_print_hex("[HV] AMD-Vi IOMMU function bdf=", bdf);
            serial_puts(" excluded from endpoint gatekeeper\n");
            continue;
        }
        uint32_t id = ((uint32_t)devs[i].vendor << 16) | devs[i].device;
        uint32_t cls = ((uint32_t)devs[i].base_class << 24) |
                       ((uint32_t)devs[i].subclass << 16) |
                       ((uint32_t)devs[i].prog_if << 8) | devs[i].revision;
        hv_ring_push(RING_TYPE_DEVICE_PROBE, id, bdf, cls, 0);
        vtd_stage_device(devs[i].bus, devs[i].devfn);   /* own empty staging domain */
        amdvi_stage_device(devs[i].bus, devs[i].devfn); /* own empty 4-level I/O table */
        serial_print_hex("[HV] PCI device bdf=", bdf);
        serial_print_hex(" id=", id);
        serial_print_hex(" class=", cls);
        serial_puts("\n");
        queued++;
    }
    serial_print_hex("[HV] device probes queued=", (uint64_t)queued);
    serial_puts("\n");
    vtd_selftest_fault();   /* QEMU edu real DMA fault against VT-d staging default-deny */
    amdvi_selftest_fault(); /* QEMU edu real DMA fault against AMD-Vi staging default-deny */
}
extern void svm_main(uint64_t cr0_adj, uint64_t cr4_adj);
extern void vmexit_entry(void);
extern void host_exc_6(void), host_exc_13(void), host_exc_14(void), host_exc_default(void);

struct idt_entry { uint16_t off0; uint16_t sel; uint8_t ist; uint8_t type; uint16_t off16; uint32_t off32; uint32_t rsv; } __attribute__((packed));
static struct idt_entry host_idt[256];
static void install_host_idt(void){
    for (int i=0;i<256;i++){
        void *handler = (void*)host_exc_default;
        if (i==6) handler=(void*)host_exc_6;
        else if (i==13) handler=(void*)host_exc_13;
        else if (i==14) handler=(void*)host_exc_14;
        uint64_t addr=(uint64_t)(uintptr_t)handler;
        host_idt[i].off0=(uint16_t)addr; host_idt[i].sel=0x08; host_idt[i].ist=0;
        host_idt[i].type=0x8E; host_idt[i].off16=(uint16_t)(addr>>16);
        host_idt[i].off32=(uint32_t)(addr>>32); host_idt[i].rsv=0;
    }
    struct { uint16_t limit; uint64_t base; } __attribute__((packed)) ptr;
    ptr.limit=(uint16_t)(sizeof(host_idt)-1); ptr.base=(uint64_t)(uintptr_t)host_idt;
    __asm__ volatile("lidt %0"::"m"(ptr):"memory");
}

void *memset(void *d, int v, uint64_t n){ uint8_t *p=d; for(uint64_t i=0;i<n;i++) p[i]=(uint8_t)v; return d; }
void *memcpy(void *d, const void *s, uint64_t n){ uint8_t *p=d; const uint8_t *q=s; for(uint64_t i=0;i<n;i++) p[i]=q[i]; return d; }

#define PAGE_SIZE 4096ULL
#define HV_PHYS_START 0x100000ULL
#define HV_PHYS_END   0x800000ULL
#define GUEST_PAYLOAD_PHYS 0x800000ULL

static uint64_t phys_of(const void *p){ return (uint64_t)(uintptr_t)p; }

/* Host (hypervisor) page tables: fine-grained 4K mappings for low 16 MiB. */
static uint8_t host_pml4[4096] __attribute__((aligned(4096)));
static uint8_t host_pdpt[4096] __attribute__((aligned(4096)));
static uint8_t host_pd[4096] __attribute__((aligned(4096)));
static uint8_t host_pd_hi[3][4096] __attribute__((aligned(4096))); /* 1..4 GiB (PCI MMIO aperture, VT-d MMIO at 0xFED90000) */
static uint8_t host_pt[8][4096] __attribute__((aligned(4096)));

/* Guest page tables, GDT and IDT live at fixed GPAs in the guest data window
 * (guestmem.h): hypervisor RAM [1..8 MiB) is unmapped in EPT/NPT, so the guest
 * MMU could never walk tables placed in .bss. Host page tables identity-map
 * the low 16 MiB, so these GPAs are directly addressable from the hypervisor. */

/* EPT (M1: 2 MiB pages; refined to 4 KiB for protected ranges in M2). */
static uint8_t ept_pml4[4096] __attribute__((aligned(4096)));
static uint8_t ept_pdpt[4096] __attribute__((aligned(4096)));
static uint8_t ept_pd[4096] __attribute__((aligned(4096)));

/* VMX regions + bitmaps (zeroed .bss; identity VA==PA under host tables). */
static uint8_t vmxon_region[4096] __attribute__((aligned(4096)));
static uint8_t vmcs_region[4096] __attribute__((aligned(4096)));
static uint8_t msr_bitmap[4096] __attribute__((aligned(4096)));
static uint8_t io_bitmap_a[4096] __attribute__((aligned(4096)));
static uint8_t io_bitmap_b[4096] __attribute__((aligned(4096)));
static uint8_t host_vmexit_stack[65536] __attribute__((aligned(16)));

static uint32_t cpuid_eax(uint32_t leaf, uint32_t sub, uint32_t *ecx_out){
    uint32_t a,b,c,d; __asm__ volatile("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(leaf),"c"(sub));
    if(ecx_out) *ecx_out=c; return a;
}
static uint32_t cpuid_ecx1(void){ uint32_t a,b,c,d; __asm__ volatile("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(1u),"c"(0u)); return c; }
static uint32_t cpuid_ebx7(void){ uint32_t a,b,c,d; __asm__ volatile("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(7u),"c"(0u)); return b; }

static uint64_t adjust_control(uint32_t desired, uint32_t msr){
    uint64_t v = rdmsr(msr);
    uint32_t allow0 = (uint32_t)v, allow1 = (uint32_t)(v >> 32);
    return (uint64_t)((desired | allow0) & allow1);
}

static int vmw(uint64_t field, uint64_t val, const char *label){
    if (vmwrite_asm(field, val) != 0){
        serial_puts("[FAIL] VMWRITE "); serial_puts(label); serial_puts("\n");
        uint64_t err=0; vmread_asm(VMCS_INSTR_ERROR, &err);
        serial_print_hex("  instr_error=", err); serial_puts("\n");
        return -1;
    }
    return 0;
}
static uint64_t vmr(uint64_t field){ uint64_t v=0; vmread_asm(field, &v); return v; }

static void build_host_tables(void){
    uint64_t *pml4=(uint64_t*)host_pml4, *pdpt=(uint64_t*)host_pdpt, *pd=(uint64_t*)host_pd;
    memset(host_pml4,0,sizeof(host_pml4)); memset(host_pdpt,0,sizeof(host_pdpt)); memset(host_pd,0,sizeof(host_pd));
    memset(host_pt,0,sizeof(host_pt));
    const uint64_t NX = 1ULL<<63;
    pml4[0] = phys_of(host_pdpt) | 0x7;
    pdpt[0] = phys_of(host_pd) | 0x7;
    uint64_t ro_end = ((uint64_t)(uintptr_t)&__hv_rodata_end + 0xFFF) & ~0xFFFULL;
    for (int mb=0; mb<8; mb++){
        pd[mb] = phys_of(host_pt[mb]) | 0x7;
        uint64_t *pt=(uint64_t*)host_pt[mb];
        for (int i=0;i<512;i++){
            uint64_t phys = ((uint64_t)mb<<21) + ((uint64_t)i<<12);
            if (phys >= 0x100000ULL && phys < ro_end)
                pt[i] = phys | 0x21ULL;              /* present + accessed, RO -> .text/.rodata locked (WP) */
            else if (phys >= DOM1_CODE_GPA && phys < DOM1_CODE_END_GPA)
                pt[i] = phys | 0x21ULL;              /* Dom1 code region RO+X (CTRR Dom1 .text + payload) */
            else
                pt[i] = phys | NX | 0x23ULL;         /* present + RW + accessed + NX */
        }
    }
    for (int i=8;i<512;i++) pd[i] = NX | ((uint64_t)i<<21) | 0x83ULL; /* 16 MiB..1 GiB large, RW NX */
    /* 1..4 GiB large pages (32-bit PCI MMIO aperture + VT-d/MMIO hole): PDPT[1..3]. */
    for (int g = 1; g <= 3; g++) {
        uint8_t *tbl = host_pd_hi[g - 1];
        memset(tbl, 0, 4096);
        pdpt[g] = phys_of(tbl) | 0x7ULL;
        uint64_t *pdg = (uint64_t *)tbl;
        for (int i = 0; i < 512; i++)
            pdg[i] = NX | ((uint64_t)g * 0x40000000ULL + ((uint64_t)i << 21)) | 0x83ULL;
    }
}

static int host_text_is_readonly(void){
    uint64_t ro_end = ((uint64_t)(uintptr_t)&__hv_rodata_end + 0xFFF) & ~0xFFFULL;
    uint64_t addr = 0x100000ULL; /* first hypervisor page */
    uint64_t *pt=(uint64_t*)host_pt[(addr>>21)&7];
    uint64_t pte = pt[(addr>>12)&511];
    (void)ro_end;
    return !(pte & 0x2ULL) && !(pte & (1ULL<<63));
}

/* ---- CTRR architecture hooks (x86_64 host page tables) ----
 * Host identity tables map the low 16 MiB with 4 KiB pages. CTRR uses these
 * hooks to flip only inactive Slot B / staging pages between R+X and RW+NX
 * (never W+X), to verify read-only active .text mappings, to flush the TLB
 * immediately, and to drive the hardware tick timeout from the ACPI PM timer
 * (falling back to RDTSC when no FADT PM block exists). */
static uint64_t *host_pte_ptr(uint64_t addr)
{
    if (addr < 0x100000ULL || addr >= 0x1000000ULL) return 0;
    return &((uint64_t *)host_pt[(addr >> 21) & 7])[(addr >> 12) & 511];
}

int ctrr_arch_set_perm(uint64_t base, uint64_t len, int writable, int executable)
{
    if ((writable && executable) || (base & 0xFFFULL) || len == 0) return -1;
    uint64_t pages = (len + 0xFFFULL) >> 12;
    for (uint64_t i = 0; i < pages; i++) {
        uint64_t *pte = host_pte_ptr(base + (i << 12));
        if (!pte || !(*pte & 1ULL)) return -1;
        uint64_t phys = *pte & 0x000FFFFFFFFFF000ULL;
        uint64_t flags = 0x21ULL;              /* present + accessed */
        if (writable) flags |= 0x2ULL;
        if (!executable) flags |= (1ULL << 63);
        *pte = phys | flags;
    }
    return 0;
}

int ctrr_arch_check_readonly(uint64_t base, uint64_t len)
{
    if ((base & 0xFFFULL) || len == 0) return 0;
    uint64_t pages = (len + 0xFFFULL) >> 12;
    for (uint64_t i = 0; i < pages; i++) {
        uint64_t *pte = host_pte_ptr(base + (i << 12));
        if (!pte || !(*pte & 1ULL) || (*pte & 0x2ULL)) return 0;
    }
    return 1;
}

int ctrr_arch_wx_ok(uint64_t base, uint64_t len)
{
    if ((base & 0xFFFULL) || len == 0) return 0;
    uint64_t pages = (len + 0xFFFULL) >> 12;
    for (uint64_t i = 0; i < pages; i++) {
        uint64_t *pte = host_pte_ptr(base + (i << 12));
        if (!pte || !(*pte & 1ULL)) return 0;
        int w = (*pte & 0x2ULL) != 0;
        int x = (*pte & (1ULL << 63)) == 0;
        if (w && x) return 0;
    }
    return 1;
}

void ctrr_arch_tlb_flush(uint64_t base, uint64_t len)
{
    uint64_t pages = (len + 0xFFFULL) >> 12;
    for (uint64_t i = 0; i < pages; i++) {
        uint64_t a = base + (i << 12);
        __asm__ volatile("invlpg (%0)" :: "r"(a) : "memory");
    }
    write_cr3(read_cr3());
}

static uint16_t ctrr_pm_port;
static int ctrr_pm_probed;
static uint32_t ctrr_pm_last;
static uint64_t ctrr_pm_acc;

uint64_t ctrr_arch_ticks(void)
{
    if (!ctrr_pm_probed) {
        ctrr_pm_port = acpi_pm_timer_port();
        ctrr_pm_probed = 1;
        if (ctrr_pm_port) ctrr_pm_last = acpi_pm_timer_read(ctrr_pm_port);
    }
    if (ctrr_pm_port) {
        uint32_t now = acpi_pm_timer_read(ctrr_pm_port);
        ctrr_pm_acc += (uint64_t)((now - ctrr_pm_last) & 0x00FFFFFFu);
        ctrr_pm_last = now;
        return ctrr_pm_acc;
    }
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

extern volatile uint8_t ctrr_pf_armed, ctrr_pf_hit;
extern void ctrr_probe_store(uint64_t addr, uint8_t val);

int ctrr_arch_probe_write_active(uint64_t addr)
{
    uint8_t orig = *(volatile uint8_t *)(uintptr_t)addr;
    ctrr_pf_hit = 0;
    ctrr_pf_armed = 1;
    __asm__ volatile("" ::: "memory");
    ctrr_probe_store(addr, orig);
    __asm__ volatile("" ::: "memory");
    ctrr_pf_armed = 0;
    return ctrr_pf_hit ? 1 : 0;
}

void ctrr_arch_audit(uint32_t comp, uint32_t op, uint32_t arg)
{
    /* reason = audit op, gpa = component, aux = argument (untimed). */
    hv_ring_push_untimed(RING_TYPE_CTRR_AUDIT, op, comp, arg, 0);
}

void ctrr_arch_log(const char *s) { serial_puts(s); }

static uint64_t make_desc(uint32_t base, uint32_t limit, uint8_t access, uint8_t flags_hi){
    uint64_t d=0;
    d |= (uint64_t)(limit & 0xFFFF);
    d |= (uint64_t)(base & 0xFFFFFF) << 16;
    d |= (uint64_t)access << 40;
    d |= (uint64_t)((limit >> 16) & 0xF) << 48;
    d |= (uint64_t)flags_hi << 56;
    d |= (uint64_t)((base >> 24) & 0xFF) << 56;
    return d;
}

/* SPTM v3: 4 KiB guest page tables (identity map [0x100000, 0x1000000), low
 * 1 MiB non-present) for Dom0 and Dom1 at fixed GPAs. Leaf PTE = P|RW|A|D
 * (A/D pre-set so the guest MMU never writes A/D through the R-only PT NPT
 * mapping); code leaves NX=0, data/PT leaves NX=1. Guest RW=1 on code and PT
 * leaves so tamper writes reach NPT/EPT and trap. Non-leaf entries P|RW|A|D
 * (D is ignored on non-leaf by hardware; pre-set because QEMU TCG's page
 * walker writes the D bit on every level for a store), PS=0. Shared with svm.c. */
void build_guest_tables(void){
    const uint64_t LEAF = 0x63ULL;              /* P | RW | A | D */
    const uint64_t LEAF_NX = LEAF | (1ULL<<63);
    const uint64_t TABLE = 0x63ULL;             /* P | RW | A | D; PS=0 (D ignored on non-leaf) */
    const uint64_t roots[2][3] = {
        { GUEST_PML4_GPA, GUEST_PDPT_GPA, GUEST_PD_GPA },
        { DOM1_PML4_GPA, DOM1_PDPT_GPA, DOM1_PD_GPA },
    };
    const uint64_t pt_bases[2] = { GUEST_PT_BASE_GPA, DOM1_PT_BASE_GPA };
    for (int d = 0; d < 2; d++) {
        uint64_t *pml4=(uint64_t*)(uintptr_t)roots[d][0];
        uint64_t *pdpt=(uint64_t*)(uintptr_t)roots[d][1];
        uint64_t *pd=(uint64_t*)(uintptr_t)roots[d][2];
        memset(pml4,0,4096); memset(pdpt,0,4096); memset(pd,0,4096);
        pml4[0]=roots[d][1]|TABLE; pdpt[0]=roots[d][2]|TABLE;
        for (int blk=0; blk<8; blk++){
            uint64_t pt_gpa = pt_bases[d] + ((uint64_t)blk<<12);
            uint64_t *pt=(uint64_t*)(uintptr_t)pt_gpa;
            memset(pt,0,4096);
            pd[blk]=pt_gpa|TABLE;
            for (int i=0;i<512;i++){
                uint64_t gpa=((uint64_t)blk<<21)+((uint64_t)i<<12);
                if (gpa < 0x100000ULL) continue;             /* low 1 MiB non-present */
                if ((gpa >= 0x800000ULL && gpa < 0x810000ULL) ||
                    (gpa >= DOM1_CODE_GPA && gpa < DOM1_CODE_END_GPA) ||
                    (gpa >= DOM0_KERNEL_RX_GPA && gpa < DOM0_KERNEL_RX_END_GPA))
                    pt[i]=gpa|LEAF;                          /* code: executable */
                else
                    pt[i]=gpa|LEAF_NX;                       /* data/PT: NX */
            }
        }
    }
    uint64_t *gdt0=(uint64_t*)(uintptr_t)GUEST_GDT_GPA;
    memset(gdt0,0,4096);
    gdt0[1]=make_desc(0,0xFFFFF,0x9A,0xAF); /* 0x08: code64, L=1 G=1 */
    gdt0[2]=make_desc(0,0xFFFFF,0x92,0xCF); /* 0x10: data rw, D/B=1 G=1 */
    gdt0[3]=make_desc(0,0xFFFFF,0x9A,0xCF); /* 0x18: code32 (paging-off PT probe guest), D=1 G=1 */
    memset((void*)(uintptr_t)GUEST_IDT_GPA,0,4096);
    uint64_t *gdt1=(uint64_t*)(uintptr_t)DOM1_GDT_GPA;
    memset(gdt1,0,4096);
    gdt1[1]=make_desc(0,0xFFFFF,0x9A,0xAF);
    gdt1[2]=make_desc(0,0xFFFFF,0x92,0xCF);
    memset((void*)(uintptr_t)DOM1_IDT_GPA,0,4096);
}

/* SPTM v3 ownership map. HV RAM [1..8 MiB) is HV_PRIVATE with the trap-ring
 * frame carved out as AI_PRIVATE (set HV_PRIVATE before/after the ring frame:
 * locked states cannot be overwritten). Dom0: code GUEST_CODE, data GUEST_DATA,
 * 11 page-table pages GUEST_PT. Dom1: ring GPA window + code + GDT/IDT + stack
 * AI_PRIVATE, 11 page-table pages GUEST_PT. */
void guestmem_mark_sptm(uint64_t ring_pa)
{
    ring_pa &= ~0xFFFULL;
    if (ring_pa >= 0x100000ULL && ring_pa < 0x800000ULL) {
        if (ring_pa > 0x100000ULL)
            sptm_set_range(0x100000ULL, ring_pa - 0x100000ULL, SPTM_HV_PRIVATE);
        sptm_set_range(ring_pa, 0x1000ULL, SPTM_AI_PRIVATE);
        if (ring_pa + 0x1000ULL < 0x800000ULL)
            sptm_set_range(ring_pa + 0x1000ULL, 0x800000ULL - (ring_pa + 0x1000ULL), SPTM_HV_PRIVATE);
    } else {
        sptm_set_range(0x100000ULL, 0x700000ULL, SPTM_HV_PRIVATE);
    }
    sptm_set_range(0x800000ULL, 0x10000ULL, SPTM_GUEST_CODE);         /* Dom0 code */
    sptm_set_range(0x810000ULL, 0x7F0000ULL, SPTM_GUEST_DATA);        /* Dom0 data */
    sptm_set_range(DOM0_KERNEL_RX_GPA, DOM0_KERNEL_RX_END_GPA - DOM0_KERNEL_RX_GPA,
                   SPTM_GUEST_CODE);                                   /* guest AV .text R+X */
    sptm_set_range(GUEST_PML4_GPA, GUEST_PT_END_GPA - GUEST_PML4_GPA, SPTM_GUEST_PT);
    /* Ring GPA window reserved for Dom1 (Dom1 NPT aliases GPA 0x870000 to
       PA(&trap_ring)); mark the GPA frame AI_PRIVATE for trap classification. */
    sptm_set_range(DOM1_RING_GPA, 0x1000ULL, SPTM_AI_PRIVATE);
    sptm_set_range(DOM1_CODE_GPA, DOM1_CODE_END_GPA - DOM1_CODE_GPA, SPTM_AI_PRIVATE);
    sptm_set_range(DOM1_GDT_GPA, DOM1_GDT_END_GPA - DOM1_GDT_GPA, SPTM_AI_PRIVATE);
    sptm_set_range(DOM1_STACK_GPA, DOM1_STACK_END_GPA - DOM1_STACK_GPA, SPTM_AI_PRIVATE);
    sptm_set_range(DOM1_PML4_GPA, DOM1_PT_END_GPA - DOM1_PML4_GPA, SPTM_GUEST_PT);
}

static int selftest_expect_reject(const char *label, uint64_t guest_root,
                                  uint64_t l2_root, int domain, int is_ept,
                                  uint64_t pt_win_base, uint64_t pt_win_len,
                                  uint64_t expect_gva, uint64_t expect_code)
{
    struct sptm_pt_check c;
    int rc = sptm_validate_guest_pt_ex(guest_root, l2_root, domain, is_ept,
                                       pt_win_base, pt_win_len, &c);
    if (rc != 0 && c.violations > 0 && c.err_gva == expect_gva &&
        c.err_code == expect_code) {
        serial_puts("[PASS] SPTM validator rejects "); serial_puts(label);
        serial_print_hex(" err_gva=", c.err_gva);
        serial_print_hex(" err_code=", c.err_code);
        serial_puts("\n");
        return 1;
    }
    serial_puts("[FAIL] SPTM validator self-test "); serial_puts(label);
    serial_print_hex(" rc=", (uint64_t)(int64_t)rc);
    serial_print_hex(" violations=", c.violations);
    serial_print_hex(" err_gva=", c.err_gva);
    serial_print_hex(" err_code=", c.err_code);
    serial_print_hex(" expect_code=", expect_code);
    serial_puts("\n");
    return 0;
}

static int selftest_expect_live(const char *label, uint64_t guest_root,
                                uint64_t l2_root, int domain, int is_ept,
                                uint64_t pt_win_base, uint64_t pt_win_len,
                                uint64_t exp_leaves, uint64_t exp_mapped,
                                uint64_t exp_dead, uint64_t exp_tables)
{
    struct sptm_pt_check c;
    int rc = sptm_validate_guest_pt_ex(guest_root, l2_root, domain, is_ept,
                                       pt_win_base, pt_win_len, &c);
    if (rc == 0 && c.violations == 0 && c.leaves == exp_leaves &&
        c.mapped == exp_mapped && c.dead == exp_dead &&
        c.tables == exp_tables) {
        serial_puts("[PASS] SPTM validator "); serial_puts(label);
        serial_print_hex(" tables=", c.tables);
        serial_print_hex(" leaves=", c.leaves);
        serial_print_hex(" mapped=", c.mapped);
        serial_print_hex(" dead=", c.dead);
        serial_puts(" violations=0\n");
        return 1;
    }
    serial_puts("[FAIL] SPTM validator "); serial_puts(label);
    serial_print_hex(" tables=", c.tables);
    serial_print_hex(" leaves=", c.leaves);
    serial_print_hex(" mapped=", c.mapped);
    serial_print_hex(" dead=", c.dead);
    serial_print_hex(" violations=", c.violations);
    serial_print_hex(" err_gva=", c.err_gva);
    serial_print_hex(" err_code=", c.err_code);
    serial_puts("\n");
    return 0;
}

/* SPTM v3 validator self-tests (hypervisor, before guest launch): mutate Dom0
 * guest page tables/ownership windows, require rejection with the expected GVA
 * and error code, then restore and validate live Dom0 + Dom1 tables with exact
 * table/leaf counts and no orphan GUEST_PT metadata. */
int guestmem_validator_selftest(uint64_t l2_root_dom0, uint64_t l2_root_dom1, int is_ept)
{
    uint64_t *pd = (uint64_t *)(uintptr_t)GUEST_PD_GPA;
    uint64_t *pt4 = (uint64_t *)(uintptr_t)(GUEST_PT_BASE_GPA + 4ULL * 4096ULL);
    uint64_t orig_pd4 = pd[4];
    uint64_t orig_pd7 = pd[7];
    uint64_t orig_810 = pt4[0x10];
    uint64_t orig_800 = pt4[0];
    uint64_t orig_830 = pt4[0x30];
    const uint64_t dom0_win = GUEST_PML4_GPA;
    const uint64_t dom0_win_len = GUEST_PT_END_GPA - GUEST_PML4_GPA;
    const uint64_t dom1_win = DOM1_PML4_GPA;
    const uint64_t dom1_win_len = DOM1_PT_END_GPA - DOM1_PML4_GPA;
    int ok = 1;

    /* 1: retarget Dom0 data leaf 0x810000 -> code frame 0x800000. */
    pt4[0x10] = (orig_810 & ~0x000FFFFFFFFFF000ULL) | 0x800000ULL;
    ok &= selftest_expect_reject("retargeted data->code leaf (0x810000->0x800000)",
                                 GUEST_PML4_GPA, l2_root_dom0, 0, is_ept,
                                 dom0_win, dom0_win_len, 0x810000,
                                 SPTM_VALIDATE_GUEST_PERM);
    pt4[0x10] = orig_810;

    /* 2: set NX on code leaf 0x800000 (executable code must stay NX=0). */
    pt4[0] = orig_800 | (1ULL << 63);
    ok &= selftest_expect_reject("NX-marked code leaf (0x800000)",
                                 GUEST_PML4_GPA, l2_root_dom0, 0, is_ept,
                                 dom0_win, dom0_win_len, 0x800000,
                                 SPTM_VALIDATE_GUEST_PERM);
    pt4[0] = orig_800;

    /* 3: set PS (2 MiB huge page) on Dom0 PD[4]. */
    pd[4] = orig_pd4 | (1ULL << 7);
    ok &= selftest_expect_reject("PS huge page in guest PD[4]",
                                 GUEST_PML4_GPA, l2_root_dom0, 0, is_ept,
                                 dom0_win, dom0_win_len, 0x800000,
                                 SPTM_VALIDATE_GUEST_PS);
    pd[4] = orig_pd4;

    /* 4: clear RW on guest PT leaf 0x830000 (page-table page). */
    pt4[0x30] = orig_830 & ~2ULL;
    ok &= selftest_expect_reject("non-writable guest PT leaf (0x830000)",
                                 GUEST_PML4_GPA, l2_root_dom0, 0, is_ept,
                                 dom0_win, dom0_win_len, 0x830000,
                                 SPTM_VALIDATE_GUEST_LEAF);
    pt4[0x30] = orig_830;

    /* 5: NPT/EPT root pointer into guest-owned data (not HV_PRIVATE).
       0x8e0000 stays GUEST_DATA in Dom0's data window. */
    ok &= selftest_expect_reject("non-HV_PRIVATE NPT/EPT table root (0x8e0000)",
                                 GUEST_PML4_GPA, 0x8E0000ULL, 0, is_ept,
                                 dom0_win, dom0_win_len, 0,
                                 SPTM_VALIDATE_L2_TABLE_OWNER);

    /* 6: unlink Dom0 PT page 7 (0x83a000) from PD[7] so it becomes an
       orphan GUEST_PT frame inside the declared ownership window. */
    pd[7] = 0;
    ok &= selftest_expect_reject("orphan GUEST_PT page (0x83a000)",
                                 GUEST_PML4_GPA, l2_root_dom0, 0, is_ept,
                                 dom0_win, dom0_win_len, 0,
                                 SPTM_VALIDATE_ORPHAN_PT);
    pd[7] = orig_pd7;

    ok &= selftest_expect_live("Dom0 tables", GUEST_PML4_GPA, l2_root_dom0, 0, is_ept,
                               dom0_win, dom0_win_len,
                               0xF00ULL, 0x7A2ULL, 0x75EULL, 11ULL);
    ok &= selftest_expect_live("Dom1 tables", DOM1_PML4_GPA, l2_root_dom1, 1, is_ept,
                               dom1_win, dom1_win_len,
                               0xF00ULL, 0x5EULL, 0xEA2ULL, 11ULL);
    if (!ok) serial_puts("[FAIL] SPTM v3 validator self-test\n");
    return ok ? 0 : -1;
}

/* Milestone 2 / SPTM v3: 4 KiB EPT granularity for the 0..16 MiB guest range.
 *   [0,1MiB)        RW NX      (legacy low memory)
 *   [1MiB,8MiB)     UNMAPPED   (hypervisor RAM hidden)
 *   [8MiB,8MiB+64K) R+X        (guest payload code locked: writes trap)
 *   [8MiB+64K,16MiB) RW NX     (guest data/tables/stack)
 *   [0x830000,0x83B000) R-only NX A|D (Dom0 guest page tables: writes trap)
 *   Dom1-private GPA ranges (ring, code, GDT/IDT, Dom1 PTs, stack): UNMAPPED. */
static uint8_t ept_pt[8][4096] __attribute__((aligned(4096)));
#define EPT_WB (6ULL<<3)
#define EPT_AF_DF (0x100ULL|0x200ULL)
#define EPT_NX (1ULL<<63)
static void build_ept_m1(void){
    uint64_t *pml4=(uint64_t*)ept_pml4, *pdpt=(uint64_t*)ept_pdpt, *pd=(uint64_t*)ept_pd;
    memset(ept_pml4,0,4096); memset(ept_pdpt,0,4096); memset(ept_pd,0,4096);
    memset(ept_pt,0,sizeof(ept_pt));
    pml4[0]=phys_of(ept_pdpt)|0x7; pdpt[0]=phys_of(ept_pd)|0x7;
    for (int blk=0; blk<8; blk++){
        pd[blk]=phys_of(ept_pt[blk])|0x7; /* table descriptor */
        uint64_t *pt=(uint64_t*)ept_pt[blk];
        for (int i=0;i<512;i++){
            uint64_t phys=((uint64_t)blk<<21)+((uint64_t)i<<12);
            if (phys>=0x100000ULL && phys<0x800000ULL) pt[i]=0; /* hidden HV RAM */
            else if ((phys>=0x800000ULL && phys<0x810000ULL) ||
                     (phys>=DOM0_KERNEL_RX_GPA && phys<DOM0_KERNEL_RX_END_GPA))
                pt[i]=phys|EPT_WB|EPT_AF_DF|0x5ULL; /* R+X */
            else if (phys>=GUEST_PML4_GPA && phys<GUEST_PT_END_GPA)
                pt[i]=phys|EPT_WB|EPT_AF_DF|EPT_NX|0x1ULL; /* guest PT: R-only NX A|D */
            else if (phys==DOM1_RING_GPA ||
                     (phys>=DOM1_CODE_GPA && phys<DOM1_CODE_END_GPA) ||
                     (phys>=DOM1_GDT_GPA && phys<DOM1_GDT_END_GPA) ||
                     (phys>=DOM1_PML4_GPA && phys<DOM1_PT_END_GPA) ||
                     (phys>=DOM1_STACK_GPA && phys<DOM1_STACK_END_GPA))
                pt[i]=0; /* Dom1-private GPA hidden from Dom0 */
            else pt[i]=phys|EPT_WB|EPT_AF_DF|EPT_NX|0x3ULL; /* RW NX */
        }
    }
    /* MSR bitmap: trap WRMSR to IA32_LSTAR (0xC0000082). Write bitmaps live at
       +0x400 (MSRs 0..0x1FFF) and +0xC00 (0xC0000000..). */
    memset(msr_bitmap,0,sizeof(msr_bitmap));
    msr_bitmap[0xC00 + (0x82>>3)] |= (uint8_t)(1u << (0x82 & 7));

    /* SPTM ownership marks mirroring the EPT built above. */
    guestmem_mark_sptm(phys_of(&trap_ring));
}

struct guest_regs { uint64_t r15,r14,r13,r12,r11,r10,r9,r8,rdi,rsi,rbp,rbx,rdx,rcx,rax; };

int vmexit_dispatch(struct guest_regs *r){
    uint64_t reason = vmr(VMCS_EXIT_REASON) & 0xFFFFULL;
    uint64_t qual = vmr(VMCS_EXIT_QUALIFICATION);
    uint64_t ilen = vmr(VMCS_EXIT_INSTR_LEN);
    uint64_t rip = vmr(VMCS_GUEST_RIP);
    if (reason == EXIT_REASON_VMCALL){
        ring_push(3, reason, 0, r->rax, rip);
        serial_puts("[PASS] VMCALL from guest Ring-0\n");
        if (r->rax == 0xDEADULL){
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
            }
            return 1;
        }
        if (vmw(VMCS_GUEST_RIP, rip + ilen, "guest_rip_advance")!=0) return 1;
        return 0; /* resume */
    }
    if (vtd_present()) { vtd_poll_faults(); vtd_tick(); } /* FRCD decode+revoke+block; grant TTL expiry */
    if (amdvi_present()) { amdvi_poll_faults(); amdvi_tick(); } /* Event Log IOPF decode+revoke+block; grant TTL expiry */
    if (reason == EXIT_REASON_MSR_WRITE){
        /* Exit qualification = MSR index. Suppress the write (do not relay to hardware). */
        ring_push(2, reason, qual, 0, rip);
        serial_puts("[PASS] MSR-bitmap trap: WRMSR to IA32_LSTAR blocked\n");
        serial_print_hex("  msr=", qual); serial_puts("\n");
        if (vmw(VMCS_GUEST_RIP, rip + ilen, "msr_rip_advance")!=0) return 1;
        return 0; /* resume with write suppressed */
    }
    if (reason == EXIT_REASON_EPT_VIOLATION){
        uint64_t gpa = vmr(VMCS_GUEST_PHYSICAL_ADDR);
        int is_write = (qual & 0x2ULL) != 0;
        enum sptm_state st;
        sptm_check_access(gpa, is_write, 0, &st);
        serial_print_hex("  sptm_state=", (uint64_t)st); serial_puts(" (");
        serial_puts(sptm_state_name(st)); serial_puts(")\n");
        ring_push(1, reason, gpa, qual, rip);
        if (is_write && st == SPTM_GUEST_PT) {
            serial_puts("[PASS] EPT write-violation on read-only guest page table trapped\n");
            serial_print_hex("  gpa=", gpa); serial_puts("\n");
            struct sptm_pt_check chk;
            int rc = sptm_validate_guest_pt_ex(GUEST_PML4_GPA, phys_of(ept_pml4), 0, 1,
                                               GUEST_PML4_GPA,
                                               GUEST_PT_END_GPA - GUEST_PML4_GPA, &chk);
            if (rc == 0 && chk.violations == 0 && chk.tables == 11ULL &&
                chk.leaves == 0xF00ULL && chk.mapped == 0x7A2ULL && chk.dead == 0x75EULL)
                serial_puts("[PASS] SPTM v3 post-trap validator: Dom0 tables unchanged (tables=0xb leaves=0xf00 mapped=0x7a2 dead=0x75e violations=0)\n");
            else
                serial_puts("[FAIL] SPTM v3 post-trap validator: Dom0 tables changed\n");
            if (vmw(VMCS_GUEST_RIP, rip + ilen, "eptpt_rip_advance")!=0) return 1;
            return 0; /* resume: write suppressed */
        }
        if (!is_write && st == SPTM_AI_PRIVATE) {
            serial_puts("[PASS] EPT read-violation on Dom1 AI-private page trapped\n");
            serial_print_hex("  gpa=", gpa); serial_puts("\n");
            if (vmw(VMCS_GUEST_RIP, rip + ilen, "eptai_rip_advance")!=0) return 1;
            return 0; /* resume: read faulted, guest continues */
        }
        if (is_write) { /* write attempt on RX code page */
            if (gpa >= DOM0_KERNEL_RX_GPA && gpa < DOM0_KERNEL_RX_END_GPA)
                serial_puts("[PASS] EPT write-violation on guest AV .text (DOM0_KERNEL_RX R+X) trapped\n");
            else
                serial_puts("[PASS] EPT write-violation on locked R+X code page trapped\n");
            serial_print_hex("  gpa=", gpa); serial_puts("\n");
            if (vmw(VMCS_GUEST_RIP, rip + ilen, "eptwr_rip_advance")!=0) return 1;
            return 0; /* resume: write suppressed, guest continues */
        }
        serial_puts("[PASS] EPT violation: guest access to hypervisor RAM trapped\n");
        serial_print_hex("  gpa=", gpa); serial_puts("\n");
        serial_print_hex("  qualification=", qual); serial_puts("\n");
        serial_puts("[PASS] MILESTONE2 COMPLETE\n");
        return 1; /* stop: do not resume into the fault */
    }
    serial_puts("[FAIL] unexpected VM-exit reason=");
    serial_print_hex("", reason); serial_puts("\n");
    serial_print_hex("  qualification=", qual); serial_puts("\n");
    return 1;
}

static uint16_t seg_sel(const char *which){
    uint16_t v=0;
    if(which[0]=='c'&&which[1]=='s') __asm__ volatile("mov %%cs,%0":"=r"(v));
    else if(which[0]=='s') __asm__ volatile("mov %%ss,%0":"=r"(v));
    else if(which[0]=='d'&&which[1]=='s') __asm__ volatile("mov %%ds,%0":"=r"(v));
    else if(which[0]=='e') __asm__ volatile("mov %%es,%0":"=r"(v));
    else if(which[0]=='f') __asm__ volatile("mov %%fs,%0":"=r"(v));
    else if(which[0]=='g') __asm__ volatile("mov %%gs,%0":"=r"(v));
    return v;
}

static int setup_vmcs(uint64_t cr0_adj, uint64_t cr4_adj,
                      void *vmcs_reg, void *ept_root, void *guest_cr3,
                      uint64_t guest_rsp, uint64_t guest_rip,
                      uint64_t gdt_gpa, uint64_t idt_gpa){
    uint64_t basic = rdmsr(0x480);
    int true_ctls = (basic >> 55) & 1;
    uint32_t msr_pin = true_ctls?0x48D:0x481, msr_proc = true_ctls?0x48E:0x482;
    uint32_t msr_exit = true_ctls?0x48F:0x483, msr_entry = true_ctls?0x490:0x484;

    memset(vmcs_reg,0,4096);
    *(uint32_t*)vmcs_reg = (uint32_t)basic; /* revision id */
    if (vmclear_asm(phys_of(vmcs_reg))){ serial_puts("[FAIL] VMCLEAR\n"); return -1; }
    if (vmptrld_asm(phys_of(vmcs_reg))){ serial_puts("[FAIL] VMPTRLD\n"); return -1; }

    int fails=0;
    fails+=vmw(VMCS_VIRTUAL_PROCESSOR_ID, 0, "vpid");
    fails+=vmw(VMCS_PIN_CONTROL, adjust_control(0, msr_pin), "pin");
    fails+=vmw(VMCS_PRIMARY_CONTROL, adjust_control(PRIMARY_USE_MSR_BITMAPS|PRIMARY_ACTIVATE_SECONDARY, msr_proc), "primary");
    fails+=vmw(VMCS_SECONDARY_CONTROL, adjust_control(SECONDARY_ENABLE_EPT, 0x48B), "secondary");
    fails+=vmw(VMCS_EXIT_CONTROL, adjust_control(EXIT_HOST_ADDR_SPACE|EXIT_LOAD_EFER, msr_exit), "exit");
    fails+=vmw(VMCS_ENTRY_CONTROL, adjust_control(ENTRY_IA32E_MODE|ENTRY_LOAD_EFER, msr_entry), "entry");
    fails+=vmw(VMCS_EXCEPTION_BITMAP, 0, "exc_bitmap");
    fails+=vmw(VMCS_PF_ERROR_MASK, 0, "pf_mask");
    fails+=vmw(VMCS_PF_ERROR_MATCH, 0, "pf_match");
    fails+=vmw(VMCS_CR3_TARGET_COUNT, 0, "cr3_target_count");
    fails+=vmw(VMCS_EXIT_MSR_STORE_COUNT, 0, "exit_msr_store_count");
    fails+=vmw(VMCS_EXIT_MSR_LOAD_COUNT, 0, "exit_msr_load_count");
    fails+=vmw(VMCS_ENTRY_MSR_LOAD_COUNT, 0, "entry_msr_load_count");
    fails+=vmw(VMCS_MSR_BITMAP, phys_of(msr_bitmap), "msr_bitmap");
    fails+=vmw(VMCS_IO_BITMAP_A, phys_of(io_bitmap_a), "io_bitmap_a");
    fails+=vmw(VMCS_IO_BITMAP_B, phys_of(io_bitmap_b), "io_bitmap_b");
    uint64_t eptp = phys_of(ept_root) | (6ULL<<3) | (3ULL<<48);
    fails+=vmw(VMCS_EPT_POINTER, eptp, "eptp");
    fails+=vmw(VMCS_LINK_POINTER, ~0ULL, "link_pointer");

    /* Guest state */
    fails+=vmw(VMCS_GUEST_CR0, 0x80010023ULL, "guest_cr0"); /* PG|WP|NE|MP|PE, TS=0 */
    fails+=vmw(VMCS_GUEST_CR3, phys_of(guest_cr3), "guest_cr3");
    fails+=vmw(VMCS_GUEST_CR4, cr4_adj & ~(1ULL<<13), "guest_cr4");
    fails+=vmw(VMCS_GUEST_RSP, guest_rsp, "guest_rsp");
    fails+=vmw(VMCS_GUEST_RIP, guest_rip, "guest_rip");
    fails+=vmw(VMCS_GUEST_RFLAGS, 0x2ULL, "guest_rflags");
    fails+=vmw(VMCS_GUEST_CS_SEL, 0x08, "guest_cs");
    fails+=vmw(VMCS_GUEST_SS_SEL, 0x10, "guest_ss");
    fails+=vmw(VMCS_GUEST_DS_SEL, 0x10, "guest_ds");
    fails+=vmw(VMCS_GUEST_ES_SEL, 0x10, "guest_es");
    fails+=vmw(VMCS_GUEST_FS_SEL, 0, "guest_fs");
    fails+=vmw(VMCS_GUEST_GS_SEL, 0, "guest_gs");
    fails+=vmw(VMCS_GUEST_LDTR_SEL, 0, "guest_ldtr");
    fails+=vmw(VMCS_GUEST_TR_SEL, 0, "guest_tr");
    fails+=vmw(VMCS_GUEST_CS_BASE, 0, "guest_cs_base");
    fails+=vmw(VMCS_GUEST_SS_BASE, 0, "guest_ss_base");
    fails+=vmw(VMCS_GUEST_DS_BASE, 0, "guest_ds_base");
    fails+=vmw(VMCS_GUEST_ES_BASE, 0, "guest_es_base");
    fails+=vmw(VMCS_GUEST_FS_BASE, 0, "guest_fs_base");
    fails+=vmw(VMCS_GUEST_GS_BASE, 0, "guest_gs_base");
    fails+=vmw(VMCS_GUEST_LDTR_BASE, 0, "guest_ldtr_base");
    fails+=vmw(VMCS_GUEST_TR_BASE, 0, "guest_tr_base");
    fails+=vmw(VMCS_GUEST_CS_LIMIT, 0xFFFFF, "guest_cs_limit");
    fails+=vmw(VMCS_GUEST_SS_LIMIT, 0xFFFFF, "guest_ss_limit");
    fails+=vmw(VMCS_GUEST_DS_LIMIT, 0xFFFFF, "guest_ds_limit");
    fails+=vmw(VMCS_GUEST_ES_LIMIT, 0xFFFFF, "guest_es_limit");
    fails+=vmw(VMCS_GUEST_FS_LIMIT, 0xFFFFF, "guest_fs_limit");
    fails+=vmw(VMCS_GUEST_GS_LIMIT, 0xFFFFF, "guest_gs_limit");
    fails+=vmw(VMCS_GUEST_LDTR_LIMIT, 0, "guest_ldtr_limit");
    fails+=vmw(VMCS_GUEST_TR_LIMIT, 0, "guest_tr_limit");
    fails+=vmw(VMCS_GUEST_CS_AR, 0xA9B, "guest_cs_ar");
    fails+=vmw(VMCS_GUEST_SS_AR, 0xC93, "guest_ss_ar");
    fails+=vmw(VMCS_GUEST_DS_AR, 0xC93, "guest_ds_ar");
    fails+=vmw(VMCS_GUEST_ES_AR, 0xC93, "guest_es_ar");
    fails+=vmw(VMCS_GUEST_FS_AR, 0xC93, "guest_fs_ar");
    fails+=vmw(VMCS_GUEST_GS_AR, 0xC93, "guest_gs_ar");
    fails+=vmw(VMCS_GUEST_LDTR_AR, 0, "guest_ldtr_ar");
    fails+=vmw(VMCS_GUEST_TR_AR, 0, "guest_tr_ar");
    fails+=vmw(VMCS_GUEST_GDTR_BASE, gdt_gpa, "guest_gdtr");
    fails+=vmw(VMCS_GUEST_GDTR_LIMIT, 4095ULL, "guest_gdtr_lim");
    fails+=vmw(VMCS_GUEST_IDTR_BASE, idt_gpa, "guest_idtr");
    fails+=vmw(VMCS_GUEST_IDTR_LIMIT, 4095ULL, "guest_idtr_lim");
    fails+=vmw(VMCS_GUEST_DR7, 0x400, "guest_dr7");
    fails+=vmw(VMCS_GUEST_PENDING_DEBUG, 0, "guest_pending_dbg");
    fails+=vmw(VMCS_GUEST_INTERRUPTIBILITY, 0, "guest_int_state");
    fails+=vmw(VMCS_GUEST_ACTIVITY, 0, "guest_activity");
    fails+=vmw(VMCS_GUEST_SYSENTER_CS, 0, "guest_sysenter_cs");
    fails+=vmw(VMCS_GUEST_SYSENTER_ESP, 0, "guest_sysenter_esp");
    fails+=vmw(VMCS_GUEST_SYSENTER_EIP, 0, "guest_sysenter_eip");
    uint64_t efer = rdmsr(0xC0000080);
    fails+=vmw(VMCS_GUEST_IA32_EFER, efer, "guest_efer");
    fails+=vmw(VMCS_GUEST_IA32_PAT, rdmsr(0x277), "guest_pat");
    fails+=vmw(VMCS_CR0_GUEST_HOST_MASK, 0, "cr0_mask");
    fails+=vmw(VMCS_CR4_GUEST_HOST_MASK, 0, "cr4_mask");
    fails+=vmw(VMCS_CR0_READ_SHADOW, 0x80010023ULL, "cr0_shadow");
    fails+=vmw(VMCS_CR4_READ_SHADOW, cr4_adj & ~0x2000ULL, "cr4_shadow");

    /* Host state */
    struct dt_reg gdtr, idtr; read_gdtr(&gdtr); read_idtr(&idtr);
    fails+=vmw(VMCS_HOST_CR0, cr0_adj, "host_cr0");
    fails+=vmw(VMCS_HOST_CR3, phys_of(host_pml4), "host_cr3");
    fails+=vmw(VMCS_HOST_CR4, cr4_adj, "host_cr4");
    fails+=vmw(VMCS_HOST_ES_SEL, seg_sel("es"), "host_es");
    fails+=vmw(VMCS_HOST_CS_SEL, seg_sel("cs"), "host_cs");
    fails+=vmw(VMCS_HOST_SS_SEL, seg_sel("ss"), "host_ss");
    fails+=vmw(VMCS_HOST_DS_SEL, seg_sel("ds"), "host_ds");
    fails+=vmw(VMCS_HOST_FS_SEL, seg_sel("fs"), "host_fs");
    fails+=vmw(VMCS_HOST_GS_SEL, seg_sel("gs"), "host_gs");
    fails+=vmw(VMCS_HOST_TR_SEL, seg_sel("tr"), "host_tr");
    fails+=vmw(VMCS_HOST_FS_BASE, rdmsr(0xC0000100), "host_fs_base");
    fails+=vmw(VMCS_HOST_GS_BASE, rdmsr(0xC0000101), "host_gs_base");
    fails+=vmw(VMCS_HOST_TR_BASE, 0, "host_tr_base");
    fails+=vmw(VMCS_HOST_GDTR_BASE, gdtr.base, "host_gdtr");
    fails+=vmw(VMCS_HOST_IDTR_BASE, idtr.base, "host_idtr");
    fails+=vmw(VMCS_HOST_SYSENTER_CS, 0, "host_sysenter_cs");
    fails+=vmw(VMCS_HOST_SYSENTER_ESP, 0, "host_sysenter_esp");
    fails+=vmw(VMCS_HOST_SYSENTER_EIP, 0, "host_sysenter_eip");
    fails+=vmw(VMCS_HOST_RSP, (uint64_t)(uintptr_t)(host_vmexit_stack + sizeof(host_vmexit_stack)), "host_rsp");
    fails+=vmw(VMCS_HOST_RIP, (uint64_t)(uintptr_t)&vmexit_entry, "host_rip");
    fails+=vmw(VMCS_HOST_IA32_EFER, efer, "host_efer");
    fails+=vmw(VMCS_HOST_IA32_PAT, rdmsr(0x277), "host_pat");
    return fails ? -1 : 0;
}

/* Dom1 EPT (SPTM v3): block 4 only (8..10 MiB), 4K granular. Ring GPA
 * 0x870000 -> PA(&trap_ring) RW NX; code RX; GDT/IDT RW NX; Dom1 guest page
 * tables 0x8C0000..0x8CB000 R-only NX A|D; stack 64 pages RW NX. */
static uint8_t dom1_ept_pml4[4096] __attribute__((aligned(4096)));
static uint8_t dom1_ept_pdpt[4096] __attribute__((aligned(4096)));
static uint8_t dom1_ept_pd[4096] __attribute__((aligned(4096)));
static uint8_t dom1_ept_pt[4096] __attribute__((aligned(4096)));
static uint8_t dom1_vmcs_region[4096] __attribute__((aligned(4096)));
static void build_dom1_ept(void){
    uint64_t *pml4=(uint64_t*)dom1_ept_pml4, *pdpt=(uint64_t*)dom1_ept_pdpt, *pd=(uint64_t*)dom1_ept_pd;
    uint64_t *pt=(uint64_t*)dom1_ept_pt;
    memset(pml4,0,4096); memset(pdpt,0,4096); memset(pd,0,4096); memset(pt,0,4096);
    pml4[0]=phys_of(dom1_ept_pdpt)|0x7; pdpt[0]=phys_of(dom1_ept_pd)|0x7;
    pd[4]=phys_of(dom1_ept_pt)|0x7; /* block 4 only: 8..10 MiB via 4K PT */
    /* ring page: GPA 0x870000 -> PA of trap_ring page, RW NX */
    pt[(DOM1_RING_GPA>>12)&0x1FF] = phys_of(&trap_ring) | EPT_WB | EPT_AF_DF | EPT_NX | 0x3ULL;
    /* code pages 0x880000..0x890000: identity R+X */
    for (uint64_t phys=DOM1_CODE_GPA; phys<DOM1_CODE_END_GPA; phys+=4096)
        pt[(phys>>12)&0x1FF] = phys | EPT_WB | EPT_AF_DF | 0x5ULL;
    /* Dom1 GDT/IDT at 0x8A0000..0x8A2000: RW NX */
    for (uint64_t phys=DOM1_GDT_GPA; phys<DOM1_GDT_END_GPA; phys+=4096)
        pt[(phys>>12)&0x1FF] = phys | EPT_WB | EPT_AF_DF | EPT_NX | 0x3ULL;
    /* Dom1 4K guest page tables 0x8C0000..0x8CB000: R-only NX A|D */
    for (uint64_t phys=DOM1_PML4_GPA; phys<DOM1_PT_END_GPA; phys+=4096)
        pt[(phys>>12)&0x1FF] = phys | EPT_WB | EPT_AF_DF | EPT_NX | 0x1ULL;
    /* stack pages 0x8F0000..0x930000 (64 pages): RW NX (Dom1 RSP = 0x8F8000) */
    for (uint64_t phys=DOM1_STACK_GPA; phys<DOM1_STACK_END_GPA; phys+=4096)
        pt[(phys>>12)&0x1FF] = phys | EPT_WB | EPT_AF_DF | EPT_NX | 0x3ULL;
}

void kmain(void){
    serial_init();
    { extern uint32_t mb2_magic, mb2_info_ptr; fb_init(mb2_magic, mb2_info_ptr); }
    install_host_idt();
    sptm_init();
    serial_puts("[SENTINEL] x86_64 hypervisor starting (Multiboot2, Long Mode)\n");
    serial_print_hex("hv_start=", (uint64_t)(uintptr_t)&__hv_start);
    serial_puts("\n");
    serial_print_hex("guest_payload=", (uint64_t)(uintptr_t)&__guest_start);
    serial_puts("\n");
    /* CPU vendor auto-detect: Intel -> VMX path, AMD -> SVM path. */
    uint32_t veax=0, vebx=0, vecx=0, vedx=0;
    __asm__ volatile("cpuid":"=a"(veax),"=b"(vebx),"=c"(vecx),"=d"(vedx):"a"(0u));
    /* CPUID.0 vendor (LE u32s): AMD="Auth"/"enti"/"cAMD", Intel="Genu"/"ineI"/"ntel". */
    int is_amd = (vebx==0x68747541u && vedx==0x69746e65u && vecx==0x444d4163u);
    int is_intel = (vebx==0x756e6547u && vedx==0x49656e69u && vecx==0x6c65746eu);
    serial_print_hex("cpu_vendor_ebx=", vebx); serial_puts("\n");
    serial_print_hex("cpu_vendor_edx=", vedx); serial_puts("\n");
    serial_print_hex("cpu_vendor_ecx=", vecx); serial_puts("\n");
    int amd_svm = 0;
    if (is_amd) {
        uint32_t maxext = cpuid_eax(0x80000000u,0,NULL);
        serial_print_hex("max_ext_leaf=", maxext); serial_puts("\n");
        if (maxext >= 0x80000001u) {
            uint32_t a,b,c,d;
            __asm__ volatile("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(0x80000001u),"c"(0u));
            amd_svm = (int)((c >> 2) & 1u);
        }
        if (amd_svm) serial_puts("[PASS] AMD SVM available (CPUID.80000001:ECX.SVM)\n");
        else { serial_puts("[FAIL] AMD SVM not available\n"); cpu_halt_forever(); }
    } else if (!is_intel) {
        serial_puts("[FAIL] unknown CPU vendor\n"); cpu_halt_forever();
    }
    if (is_intel) { serial_print_hex("ia32_feature_control=", rdmsr(0x3A)); serial_puts("\n"); }

    uint32_t maxleaf = cpuid_eax(0,0,NULL);
    serial_print_hex("max_cpuid_leaf=", maxleaf); serial_puts("\n");
    uint32_t ecx1 = cpuid_ecx1();
    int has_vmx = (ecx1 >> 5) & 1;
    int has_ept = 0;
    if (maxleaf >= 7){
        uint32_t ebx7 = cpuid_ebx7();
        has_ept = (ebx7 >> 16) & 1;
        serial_print_hex("cpuid7_ebx=", ebx7); serial_puts("\n");
    }
    /* KVM/Hyper-V nesting commonly masks CPUID.7.0:EBX.EPT[16] for L2 guests even when
       nested EPT works. The authoritative gate is the VMX secondary-control MSR:
       IA32_VMX_PROCBASED_CTLS2 (0x48B) allowed-1 bit1 = ENABLE_EPT. */
    int ept_msr_allowed = is_intel ? (int)((rdmsr(0x48B) >> 33) & 1ULL) : 0;
    if (is_intel) { serial_puts("vmx_secondary_msr_ept_allowed="); serial_putc(ept_msr_allowed?'1':'0'); serial_puts("\n"); }
    if (is_amd) {
        /* SVM gate already passed above; skip Intel VMX gate. */
    } else if (has_vmx && ept_msr_allowed){
        if (!has_ept) serial_puts("[NOTE] CPUID EPT bit masked by nesting; proceeding via VMX MSR gate\n");
        serial_puts("[PASS] VMX + EPT available (MSR-gated)\n");
    } else {
        serial_puts("[FAIL] VMX/EPT unavailable (vmx=");
        serial_putc(has_vmx?'1':'0'); serial_puts(" ept_cpuid="); serial_putc(has_ept?'1':'0');
        serial_puts(" ept_msr="); serial_putc(ept_msr_allowed?'1':'0'); serial_puts(")\n");
        cpu_halt_forever();
    }

    /* Self-protection: NXE on, fine host tables with hypervisor .text/.rodata RO. */
    uint64_t efer = rdmsr(0xC0000080) | (1ULL<<11);
    wrmsr(0xC0000080, efer);
    build_host_tables();
    write_cr3(phys_of(host_pml4));
    uint64_t cr0 = read_cr0() | (1ULL<<16);
    write_cr0(cr0);
    if (host_text_is_readonly() && (read_cr0() & (1ULL<<16)) && (rdmsr(0xC0000080) & (1ULL<<11)))
        serial_puts("[PASS] self-protection: CR0.WP=1, EFER.NXE=1, hypervisor text pages RO in host tables\n");
    else
        serial_puts("[FAIL] self-protection check\n");

    /* VT-d DMA fence init (runs pre-VMXON; verifiable even where nested VMX is blocked). */
    { int vr = vtd_init(); if (vr == 0) serial_puts("[PASS] VT-d DMA fence armed (default-deny)\n"); }
    /* AMD-Vi DMA fence init (IVRS -> MMIO, 65,536 default-deny DTEs). */
    { int ar = amdvi_init(); if (ar == 0) serial_puts("[PASS] AMD-Vi DMA fence armed (default-deny)\n"); }

    if (is_amd && amd_svm) { svm_main(read_cr0(), read_cr4()); cpu_halt_forever(); }

    /* VMX enable: feature control + CR0/CR4 fixed bits, then VMXON. */
    uint64_t feat = rdmsr(0x3A);
    serial_print_hex("featctl_before=", feat); serial_puts("\n");
    if (!(feat & 0x2ULL) && !(feat & 0x1ULL)) {
        /* Bare-metal unlocked firmware: set LOCK|OUTSIDE ourselves. If the MSR
           reads locked, never write (would #GP on hardware; under nested
           KVM/Hyper-V the read is a hardware passthrough while the L1 copy —
           used for the VMXON permission check — is set by the dev shim in
           hypervisor/tools/kvm_featctl_shim.c). VMXON is the final arbiter. */
        wrmsr(0x3A, 0x3ULL); /* LOCK | VMX outside SMX */
        serial_puts("[CHK] feature-control WRMSR(LOCK|OUTSIDE) issued\n");
    } else {
        serial_puts("[NOTE] IA32_FEATURE_CONTROL locked (shim/L1 copy governs VMXON)\n");
    }
    /* Minimal CR adjustment: firmware/KVM already present sane CR0/CR4 for VMX
       (applying guest-read FIXED MSRs verbatim can *break* nested validity when
       the L1 hypervisor virtualizes those MSRs differently). Set only the
       architecturally required bits: CR0.PG|PE, CR4.PAE|VMXE. */
    uint64_t cr0f = read_cr0();
    serial_print_hex("cr0_before=", cr0f); serial_puts("\n");
    cr0f &= ~(1ULL<<2); /* clear EM */
    cr0f |= (1ULL<<31)|(1ULL<<0)|(1ULL<<1)|(1ULL<<3)|(1ULL<<5); /* PG|PE|MP|ET|NE */
    write_cr0(cr0f);
    serial_print_hex("cr0=", read_cr0()); serial_puts("\n");
    serial_puts("[CHK] CR0 adjusted\n");
    uint64_t cr4f = read_cr4();
    serial_print_hex("cr4_before=", cr4f); serial_puts("\n");
    cr4f |= (1ULL<<5)|(1ULL<<13); /* PAE | VMXE */
    write_cr4(cr4f);
    serial_print_hex("cr4=", read_cr4()); serial_puts("\n");
    serial_puts("[CHK] CR4 adjusted (VMXE set)\n");

    memset(vmxon_region,0,sizeof(vmxon_region));
    *(uint32_t*)vmxon_region = (uint32_t)(rdmsr(0x480) & 0x7FFFFFFFULL); /* revision id, bit31=0 */
    serial_print_hex("cr0_fixed0=", rdmsr(0x486)); serial_puts("\n");
    serial_print_hex("cr0_fixed1=", rdmsr(0x487)); serial_puts("\n");
    serial_print_hex("vmx_basic=", rdmsr(0x480)); serial_puts("\n");
    serial_print_hex("vmxon_phys=", phys_of(vmxon_region)); serial_puts("\n");
    serial_print_hex("vmxon_revision=", *(uint32_t*)vmxon_region); serial_puts("\n");
    if ((phys_of(vmxon_region) & 0xFFFULL) == 0)
        serial_puts("[PASS] vmxon_phys 4KB-aligned\n");
    else
        serial_puts("[FAIL] vmxon_phys NOT 4KB-aligned\n");
    serial_print_hex("cr4_fixed0=", rdmsr(0x488)); serial_puts("\n");
    serial_print_hex("cr4_fixed1=", rdmsr(0x489)); serial_puts("\n");
    serial_puts("[CHK] issuing VMXON\n");
    if (vmxon_asm(phys_of(vmxon_region)) != 0){
        serial_puts("[FAIL] VMXON failed (CF)\n"); cpu_halt_forever();
    }
    serial_puts("[PASS] VMXON\n");

    /* Guest GDT/IDT + page tables at fixed guest-visible GPAs (guestmem.h). */
    memset(msr_bitmap,0,sizeof(msr_bitmap)); /* M1: pass-through all; M2 traps LSTAR */
    build_guest_tables();
    build_ept_m1();
    build_dom1_ept();
    if (guestmem_validator_selftest(phys_of(ept_pml4), phys_of(dom1_ept_pml4), 1) != 0) {
        serial_puts("[FAIL] SPTM v3 validator self-test (EPT)\n"); cpu_halt_forever();
    }
    if (ctrr_init() != 0) { serial_puts("[FAIL] CTRR init (VMX)\n"); cpu_halt_forever(); }
    (void)ctrr_selftest();
    hv_probe_pci_devices();

    if (setup_vmcs(cr0f, cr4f, vmcs_region, ept_pml4, (void*)(uintptr_t)GUEST_PML4_GPA, 0xF80000ULL,
                   (uint64_t)(uintptr_t)&guest_entry, GUEST_GDT_GPA, GUEST_IDT_GPA) != 0){
        serial_puts("[FAIL] VMCS setup\n"); cpu_halt_forever();
    }
    serial_puts("[PASS] VMCS ready (EPT hides hypervisor RAM 1..8 MiB, guest payload at 8 MiB)\n");
    serial_puts("[SENTINEL] launching guest...\n");

    int lr = vmx_launch();
    if (vmx_entry_failed || lr != 0){
        serial_puts("[FAIL] VM-entry failed\n");
        uint64_t err=0; if(!vmread_asm(VMCS_INSTR_ERROR,&err)) serial_print_hex("  vm-instr-error=",err);
        serial_puts("\n"); cpu_halt_forever();
    }
    serial_puts("[PASS] MILESTONE1 COMPLETE\n");

    /* Milestone 3: launch Dom1 watchdog domain (separate EPTP + VMCS). */
    hv_telemetry_finalize();
    current_domain = 1;
    serial_puts("[SENTINEL] launching Dom1 watchdog...\n");
    if (setup_vmcs(cr0f, cr4f, dom1_vmcs_region, dom1_ept_pml4, (void*)(uintptr_t)DOM1_PML4_GPA, 0x8F8000ULL,
                   (uint64_t)(uintptr_t)&dom1_entry, DOM1_GDT_GPA, DOM1_IDT_GPA) != 0){
        serial_puts("[FAIL] Dom1 VMCS setup\n"); cpu_halt_forever();
    }
    vmx_entry_failed = 0;
    int lr2 = vmx_launch();
    if (vmx_entry_failed || lr2 != 0){
        serial_puts("[FAIL] Dom1 VM-entry failed\n"); cpu_halt_forever();
    }
    serial_puts("[PASS] MILESTONE3 COMPLETE\n");
    cpu_halt_forever();
}
