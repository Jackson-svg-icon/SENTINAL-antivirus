#include <stdint.h>
#include <stddef.h>
#include "serial.h"
#include "vtd.h"
#include "acpi.h"
#include "pci.h"
#include "../common/sptm.h"
#include "../common/ringbuf.h"

extern void hv_ring_push(uint32_t type, uint64_t reason, uint64_t gpa,
                         uint64_t aux, uint64_t rip);

/* Register offsets (Intel VT-d spec; QEMU intel_iommu_internal.h agrees). */
#define VTD_CAP      0x08
#define VTD_ECAP     0x10
#define VTD_GCMD     0x18
#define VTD_GSTS     0x1C
#define VTD_RTADR    0x20
#define VTD_CCMD     0x28
#define VTD_FSTS     0x34
#define VTD_FECTL    0x38
#define VTD_IOTLB    0xF8
#define VTD_FRCD_LO  0x220  /* fault recording register 0, low 64 bits */
#define VTD_FRCD_HI  0x228  /* fault recording register 0, high 64 bits */

#define GCMD_TE      (1u << 31)
#define GCMD_SRTP    (1u << 30)
#define GSTS_TES     (1u << 31)
#define GSTS_RTPS    (1u << 30)
#define FSTS_PFO     (1u << 0)
#define FSTS_PPF     (1u << 1)
#define FSTS_IQE     (1u << 4)
#define FECTL_IM     (1u << 31)
#define FRCD_F       (1ULL << 63) /* fault pending (W1C) */
#define FRCD_T       (1ULL << 62) /* 1 = read fault, 0 = write fault */

/* Strict per-device policy limits. */
#define VTD_MAX_DEVICES   32
#define VTD_DID_BASE      0x100u
#define VTD_IOVA_BASE     0x4000000ULL  /* 64 MiB, below 1 GiB (PDPT[0]) */
#define VTD_IOVA_STRIDE   0x200000ULL   /* one 2 MiB region per device slot */
#define VTD_GRANT_PA_BASE 0x810000ULL   /* GUEST_DATA pages handed to allowed devices */
#define VTD_PAGE_SIZE     4096ULL
#define VTD_PM_HZ         3579545ULL
#define VTD_GRANT_TTL_TICKS (2u * 3579545u) /* 2 seconds on the ACPI PM timer */

enum vtd_dev_state {
    VTD_DEV_UNUSED = 0,
    VTD_DEV_STAGING,   /* own empty second-level table, context present */
    VTD_DEV_ALLOWED,   /* own table with explicit page grant(s) */
    VTD_DEV_BLOCKED,   /* quarantined or faulted: empty + PCI command cleared */
    VTD_DEV_EXPIRED,   /* grant TTL elapsed: revoked + PCI-blocked */
};

struct vtd_dev {
    uint16_t bdf;
    uint16_t did;
    uint8_t state;
    uint8_t blocked;
    uint8_t granted;
    uint8_t revoke_failed;
    uint8_t grant_page;
    uint64_t grant_iova;
    uint64_t grant_pa;
    uint32_t grant_start_tick;
    uint32_t grant_ttl_ticks;
    uint64_t *pml4;
    uint64_t *pdpt;
    uint64_t *pd;
    uint64_t *pt;
};

static volatile uint8_t *vtd_base;
static uint8_t vtd_root_page[4096] __attribute__((aligned(4096)));
static uint8_t vtd_ctx_tables[4][4096] __attribute__((aligned(4096)));
/* Per-device 4-level second-level tables: [slot][0]=PML4 [1]=PDPT [2]=PD [3]=PT */
static uint8_t vtd_s2_pool[VTD_MAX_DEVICES][4][4096] __attribute__((aligned(4096)));
static struct vtd_dev vtd_devs[VTD_MAX_DEVICES];
static int vtd_ready;
static uint16_t vtd_pm_port;
static uint16_t vtd_edu_bdf = 0xFFFFu;

static uint32_t mmio_r32(uint32_t off){ return *(volatile uint32_t *)(vtd_base + off); }
static void mmio_w32(uint32_t off, uint32_t v){ *(volatile uint32_t *)(vtd_base + off) = v; }
static uint64_t mmio_r64(uint32_t off){ return *(volatile uint64_t *)(vtd_base + off); }
static void mmio_w64(uint32_t off, uint64_t v){ *(volatile uint64_t *)(vtd_base + off) = v; }

static uint64_t pa_of(const void *p){ return (uint64_t)(uintptr_t)p; }
/* SPTM device owner id for a slot: distinct from the legacy sentinel and
 * from every possible device/slot value (< 0xFFFF). */
static uint32_t vtd_dma_owner(int slot)
{
    return 0x200u + (uint32_t)slot;
}

static uint32_t vtd_pm_now(void)
{
    return vtd_pm_port ? acpi_pm_timer_read(vtd_pm_port) : 0;
}

static int poll_gsts(uint32_t bit)
{
    for (int i = 0; i < 200000; i++) {
        if (mmio_r32(VTD_GSTS) & bit) return 0;
    }
    return -1;
}

int vtd_init(void)
{
    const uint8_t *rsdp = acpi_find_rsdp();
    if (!rsdp) { serial_puts("[VTD] no RSDP found (ACPI scan)\n"); return 1; }
    const uint8_t *dmar = acpi_find_table(rsdp, "DMAR");
    if (!dmar) { serial_puts("[VTD] no DMAR table (add -device intel-iommu to QEMU)\n"); return 1; }
    /* DMAR: 36B ACPI header + Width(1) Flags(1) Reserved[10] = structures at +48.
       DRHD: Type u16@+0, Length u16@+2, Flags u8@+4, Reserved u8@+5,
       Segment u16@+6, Base u64@+8. */
    const uint8_t *p = dmar + 48;
    uint64_t base = 0;
    int found = 0;
    uint32_t dmar_len = *(volatile uint32_t *)(dmar + 4);
    for (int guard = 0; guard < 64; guard++) {
        if ((uint64_t)(p - dmar) + 16 > dmar_len) break;
        uint16_t type = *(volatile uint16_t *)(p + 0);
        uint32_t tlen = *(volatile uint16_t *)(p + 2);
        if (tlen < 8) break;
        if (type == 0) { base = *(volatile uint64_t *)(p + 8); found = 1; break; }
        p += tlen;
    }
    if (!found || base == 0 || base >= 0x100000000ULL) {
        serial_puts("[VTD] no DRHD unit with usable base\n");
        return 1;
    }
    vtd_base = (volatile uint8_t *)(uintptr_t)base;
    uint64_t cap = mmio_r64(VTD_CAP);
    uint64_t ecap = mmio_r64(VTD_ECAP);
    serial_print_hex("vtd_cap=", cap); serial_puts("\n");
    serial_print_hex("vtd_ecap=", ecap); serial_puts("\n");
    serial_print_hex("vtd_base=", base); serial_puts("\n");

    /* Root table in HV_PRIVATE RAM (zeroed = default-deny: all root entries absent). */
    for (int i = 0; i < 4096; i++) vtd_root_page[i] = 0;
    for (int i = 0; i < 4; i++) for (int j = 0; j < 4096; j++) vtd_ctx_tables[i][j] = 0;
    for (int s = 0; s < VTD_MAX_DEVICES; s++) {
        vtd_devs[s].state = VTD_DEV_UNUSED;
        vtd_devs[s].blocked = 0;
        vtd_devs[s].granted = 0;
    }
    sptm_set_range(pa_of(vtd_root_page), 4096, SPTM_HV_PRIVATE);
    for (int i = 0; i < 4; i++)
        sptm_set_range(pa_of(vtd_ctx_tables[i]), 4096, SPTM_HV_PRIVATE);

    /* Mask fault-event interrupts (no interrupt remapping configured); faults
       are still recorded in FSTS/FRCD and polled by vtd_poll_faults(). */
    mmio_w32(VTD_FECTL, FECTL_IM);
    mmio_w32(VTD_FSTS, mmio_r32(VTD_FSTS));

    /* Program root table address (legacy mode: SMT bit10 = 0), then SRTP, then TE. */
    mmio_w64(VTD_RTADR, pa_of(vtd_root_page));
    mmio_w32(VTD_GCMD, GCMD_SRTP);
    if (poll_gsts(GSTS_RTPS) != 0) { serial_puts("[FAIL] VT-d GSTS.RTPS timeout\n"); return -1; }
    mmio_w32(VTD_GCMD, GCMD_SRTP | GCMD_TE);
    if (poll_gsts(GSTS_TES) != 0) { serial_puts("[FAIL] VT-d GSTS.TES timeout\n"); return -1; }

    vtd_pm_port = acpi_pm_timer_port();
    vtd_ready = 1;
    serial_puts("[PASS] VT-d enabled (GCMD.TE=1, root table programmed, default-deny)\n");
    return 0;
}

int vtd_present(void) { return vtd_ready; }

/* Device-selective context-cache invalidation + global IOTLB flush. */
static void vtd_flush_device(uint8_t bus, uint8_t devfn, uint16_t domain_id)
{
    uint32_t sid = ((uint32_t)bus << 8) | devfn;
    mmio_w64(VTD_CCMD, (1ULL << 63) | (3ULL << 61) |
                        (uint64_t)(domain_id & 0xFFFFu) | ((uint64_t)sid << 16));
    for (int i = 0; i < 200000; i++)
        if (!(mmio_r64(VTD_CCMD) & (1ULL << 63))) break;
    /* Global IOTLB invalidation (IVT | IIRG=global) so a just-revoked or
       just-blocked device cannot keep a stale translation. */
    mmio_w64(VTD_IOTLB, (1ULL << 63) | (1ULL << 60));
    for (int i = 0; i < 200000; i++)
        if (!(mmio_r64(VTD_IOTLB) & (1ULL << 63))) break;
}

static int vtd_dev_find(uint16_t bdf)
{
    for (int s = 0; s < VTD_MAX_DEVICES; s++)
        if (vtd_devs[s].state != VTD_DEV_UNUSED && vtd_devs[s].bdf == bdf) return s;
    return -1;
}

static int vtd_dev_alloc(uint16_t bdf)
{
    for (int s = 0; s < VTD_MAX_DEVICES; s++) {
        if (vtd_devs[s].state != VTD_DEV_UNUSED) continue;
        uint8_t *base = &vtd_s2_pool[s][0][0];
        for (int i = 0; i < 4 * 4096; i++) base[i] = 0;
        for (int t = 0; t < 4; t++)
            sptm_set_range(pa_of(vtd_s2_pool[s][t]), 4096, SPTM_HV_PRIVATE);
        struct vtd_dev *d = &vtd_devs[s];
        d->bdf = bdf;
        d->did = (uint16_t)(VTD_DID_BASE + s);
        d->state = VTD_DEV_STAGING;
        d->blocked = 0;
        d->granted = 0;
        d->revoke_failed = 0;
        d->grant_page = 0;
        d->grant_iova = VTD_IOVA_BASE + (uint64_t)s * VTD_IOVA_STRIDE;
        d->grant_pa = VTD_GRANT_PA_BASE + (uint64_t)s * VTD_PAGE_SIZE;
        d->grant_start_tick = 0;
        d->grant_ttl_ticks = VTD_GRANT_TTL_TICKS;
        d->pml4 = (uint64_t *)vtd_s2_pool[s][0];
        d->pdpt = (uint64_t *)vtd_s2_pool[s][1];
        d->pd   = (uint64_t *)vtd_s2_pool[s][2];
        d->pt   = (uint64_t *)vtd_s2_pool[s][3];
        return s;
    }
    return -1;
}

int vtd_stage_device(uint8_t bus, uint8_t devfn)
{
    if (!vtd_ready || bus >= 4) return -1;
    uint16_t bdf = (uint16_t)(((uint16_t)bus << 8) | devfn);
    int s = vtd_dev_find(bdf);
    if (s >= 0) return s;
    s = vtd_dev_alloc(bdf);
    if (s < 0) {
        serial_print_hex("[FAIL] VT-d staging table full, cannot stage bdf=", bdf);
        serial_puts("\n");
        return -1;
    }
    struct vtd_dev *d = &vtd_devs[s];
    uint64_t *root = (uint64_t *)vtd_root_page;
    root[bus * 2]     = (pa_of(vtd_ctx_tables[bus]) & ~0xFFFULL) | 1ULL;
    root[bus * 2 + 1] = 0;
    /* Legacy context entry: P(1) | TT(0 = multi-level) | SLPTPTR; hi AW=2 (48-bit, 4-level) | DID<<8 */
    uint64_t *ctx = (uint64_t *)(vtd_ctx_tables[bus] + (uint32_t)devfn * 16);
    ctx[0] = 1ULL | (pa_of(d->pml4) & ~0xFFFULL);
    ctx[1] = 2ULL | ((uint64_t)d->did << 8);
    vtd_flush_device(bus, devfn, d->did);

    /* Remember QEMU's edu test device for the real DMA-fault self-test. */
    uint32_t id = pci_cfg_read32(bus, devfn, 0x00);
    if (id == 0x11e81234u) vtd_edu_bdf = bdf; /* QEMU edu: vendor 0x1234 device 0x11e8 */

    serial_print_hex("[VTD] stage bdf=", bdf);
    serial_print_hex(" did=", d->did);
    serial_print_hex(" s2=", pa_of(d->pml4));
    serial_puts(" (own empty domain, default-deny)\n");
    return s;
}

/* Build PML4->PDPT->PD->PT chain for this device's 2 MiB IOVA region.
 * All entries stay non-present until a page is explicitly granted. */
static int vtd_s2_ensure(struct vtd_dev *d)
{
    if (d->pml4[0] != 0) return 0;
    uint64_t iova_base = d->grant_iova;
    uint64_t pdpt_idx = (iova_base >> 30) & 0x1FFULL;
    uint64_t pd_idx   = (iova_base >> 21) & 0x1FFULL;
    if (pdpt_idx != 0) return -1; /* all tracked devices live below 1 GiB */
    d->pml4[0] = (pa_of(d->pdpt) & ~0xFFFULL) | 3ULL; /* R|W */
    d->pdpt[0] = (pa_of(d->pd)   & ~0xFFFULL) | 3ULL;
    d->pd[pd_idx] = (pa_of(d->pt) & ~0xFFFULL) | 3ULL;
    return 0;
}

static int vtd_grant_page(int slot, uint32_t page_idx, uint64_t pa)
{
    struct vtd_dev *d = &vtd_devs[slot];
    if (page_idx >= 512 || (pa & 0xFFFULL) || pa >= SPTM_MAX_PHYS) return -1;
    if (vtd_s2_ensure(d) != 0) return -1;
    if (d->pt[page_idx] != 0) return -1; /* already granted */
    uint32_t owner = vtd_dma_owner(slot);
    if (sptm_dma_allow_device(pa, VTD_PAGE_SIZE, owner) != 0) return -1;
    /* Verify the single-device SPTM grant before installing the IOMMU leaf. */
    if (sptm_dma_owner_of(pa) != owner || sptm_check_dma(pa, owner) != 0) {
        serial_print_hex("[FAIL] VT-d SPTM grant owner mismatch pa=", pa);
        serial_print_hex(" owner=", owner);
        serial_puts("\n");
        if (sptm_dma_revoke_device(pa, VTD_PAGE_SIZE, owner) != 0) {
            serial_print_hex("[FAIL] VT-d SPTM rollback revoke failed pa=", pa);
            serial_puts("\n");
        }
        return -1;
    }
    d->pt[page_idx] = (pa & ~0xFFFULL) | 3ULL; /* R|W, 4 KiB */
    d->granted = 1;
    d->revoke_failed = 0;
    d->grant_page = (uint8_t)page_idx;
    d->grant_pa = pa;
    d->grant_iova = VTD_IOVA_BASE + (uint64_t)slot * VTD_IOVA_STRIDE +
                    (uint64_t)page_idx * VTD_PAGE_SIZE;
    d->grant_start_tick = vtd_pm_now();
    d->grant_ttl_ticks = VTD_GRANT_TTL_TICKS;
    uint8_t bus = (uint8_t)(d->bdf >> 8), devfn = (uint8_t)(d->bdf & 0xFF);
    vtd_flush_device(bus, devfn, d->did);
    return 0;
}

static int vtd_revoke(int slot)
{
    struct vtd_dev *d = &vtd_devs[slot];
    if (!d->granted) return 0;
    uint32_t owner = vtd_dma_owner(slot);
    d->pt[d->grant_page] = 0;
    int rrc = sptm_dma_revoke_device(d->grant_pa, VTD_PAGE_SIZE, owner);
    if (rrc != 0) {
        serial_print_hex("[FAIL] VT-d SPTM revoke failed bdf=", d->bdf);
        serial_print_hex(" pa=", d->grant_pa);
        serial_print_hex(" owner=", owner);
        serial_puts("\n");
    }
    d->granted = 0;
    d->revoke_failed = (rrc != 0) ? 1 : 0;
    uint8_t bus = (uint8_t)(d->bdf >> 8), devfn = (uint8_t)(d->bdf & 0xFF);
    vtd_flush_device(bus, devfn, d->did);
    return rrc;
}

static uint16_t vtd_block(int slot)
{
    struct vtd_dev *d = &vtd_devs[slot];
    uint8_t bus = (uint8_t)(d->bdf >> 8), devfn = (uint8_t)(d->bdf & 0xFF);
    uint16_t cmd = pci_block_device(bus, devfn);
    d->blocked = 1;
    return cmd;
}

int vtd_ctx_readback(uint8_t bus, uint8_t devfn, uint64_t *lo, uint64_t *hi)
{
    if (!vtd_ready || bus >= 4) return -1;
    uint64_t *ctx = (uint64_t *)(vtd_ctx_tables[bus] + (uint32_t)devfn * 16);
    if (lo) *lo = ctx[0];
    if (hi) *hi = ctx[1];
    return 0;
}

int vtd_refresh_grant(uint16_t bdf)
{
    int s = vtd_dev_find(bdf);
    if (s < 0) return -1;
    struct vtd_dev *d = &vtd_devs[s];
    if (d->state != VTD_DEV_ALLOWED || !d->granted) return -1;
    d->grant_start_tick = vtd_pm_now();
    return 0;
}

int vtd_tick(void)
{
    if (!vtd_ready || !vtd_pm_port) return 0;
    int expired = 0;
    for (int s = 0; s < VTD_MAX_DEVICES; s++) {
        struct vtd_dev *d = &vtd_devs[s];
        if (d->state != VTD_DEV_ALLOWED || !d->granted) continue;
        uint32_t now = acpi_pm_timer_read(vtd_pm_port);
        uint32_t elapsed = (now - d->grant_start_tick) & 0xFFFFFFu;
        if (elapsed < d->grant_ttl_ticks) continue;
        uint64_t pa = d->grant_pa;
        int rrc = vtd_revoke(s);
        uint16_t cmd = vtd_block(s);
        d->state = VTD_DEV_EXPIRED;
        if (rrc == 0) {
            serial_print_hex("[PASS] VT-d grant expired bdf=", d->bdf);
            serial_print_hex(" did=", d->did);
            serial_print_hex(" elapsed_ticks=", elapsed);
            serial_print_hex(" pci_cmd=", cmd);
            serial_print_hex(" sptm=", (uint64_t)sptm_state_of(pa));
            serial_print_hex(" sptm_owner=", sptm_dma_owner_of(pa));
            serial_puts(" (revoked+blocked)\n");
        } else {
            serial_print_hex("[FAIL] VT-d grant expiry revoke failed bdf=", d->bdf);
            serial_print_hex(" did=", d->did);
            serial_print_hex(" elapsed_ticks=", elapsed);
            serial_print_hex(" pci_cmd=", cmd);
            serial_print_hex(" sptm=", (uint64_t)sptm_state_of(pa));
            serial_puts(" (blocked, revoke error)\n");
        }
        hv_ring_push(RING_TYPE_DMA_GRANT_EXPIRED, (uint64_t)s, d->bdf, elapsed, 0);
        expired++;
    }
    return expired;
}

int vtd_verify_expiry(void)
{
    if (!vtd_ready || !vtd_pm_port) return 0;
    int allowed = 0;
    for (int s = 0; s < VTD_MAX_DEVICES; s++) {
        struct vtd_dev *d = &vtd_devs[s];
        if (d->state == VTD_DEV_ALLOWED && d->granted) allowed++;
    }
    if (!allowed) return 0;
    /* Grants are created sequentially, so their start ticks differ. Poll and
     * call vtd_tick() until every allowed grant has reached its own TTL;
     * bounded by 3x TTL + 1 s on the 24-bit ACPI PM timer. */
    int expired = 0;
    uint32_t start = vtd_pm_now();
    uint32_t deadline = 3u * VTD_GRANT_TTL_TICKS + VTD_PM_HZ;
    for (;;) {
        expired += vtd_tick();
        int still = 0;
        for (int s = 0; s < VTD_MAX_DEVICES; s++) {
            struct vtd_dev *d = &vtd_devs[s];
            if (d->state == VTD_DEV_ALLOWED && d->granted) still++;
        }
        if (!still) break;
        if (((vtd_pm_now() - start) & 0xFFFFFFu) >= deadline) {
            serial_print_hex("[FAIL] VT-d grant expiry timeout, still_allowed=", (uint64_t)still);
            serial_puts("\n");
            break;
        }
    }
    int revoked = 0, blocked = 0, restored = 0;
    for (int s = 0; s < VTD_MAX_DEVICES; s++) {
        struct vtd_dev *d = &vtd_devs[s];
        if (d->state != VTD_DEV_EXPIRED) continue;
        if (!d->granted && !d->revoke_failed) revoked++;
        if (d->blocked) blocked++;
        if (sptm_state_of(d->grant_pa) == SPTM_GUEST_DATA &&
            sptm_dma_owner_of(d->grant_pa) == 0) restored++;
    }
    if (expired == allowed && revoked == allowed && blocked == allowed && restored == allowed) {
        serial_print_hex("[PASS] VT-d grant expiry verified: allowed=", (uint64_t)allowed);
        serial_print_hex(" expired=", (uint64_t)expired);
        serial_print_hex(" revoked=", (uint64_t)revoked);
        serial_print_hex(" blocked=", (uint64_t)blocked);
        serial_print_hex(" sptm_restored=", (uint64_t)restored);
        serial_puts("\n");
    } else {
        serial_puts("[FAIL] VT-d grant expiry verification incomplete\n");
    }
    return expired;
}

int vtd_apply_verdicts(const void *ring_page)
{
    if (!vtd_ready || !ring_page) return 0;
    const struct trap_ring *ring = (const struct trap_ring *)ring_page;
    const volatile struct verdict_area *va = &ring->verdicts;
    uint32_t count = va->count;
    if (count > VERDICT_MAX) count = VERDICT_MAX;
    int allowed = 0, quarantined = 0, failed = 0;

    serial_print_hex("[IOMMU] applying strict per-device verdicts count=", count);
    serial_puts(va->done ? " done=1\n" : " done=0\n");

    for (uint32_t i = 0; i < count; i++) {
        uint32_t bdf = va->entries[i].bdf;
        uint32_t action = va->entries[i].action;
        uint32_t cls = va->entries[i].class_code;
        uint8_t bus = (uint8_t)((bdf >> 8) & 0xFFu);
        uint8_t devfn = (uint8_t)(bdf & 0xFFu);
        int slot = vtd_dev_find((uint16_t)bdf);
        if (slot < 0) slot = vtd_stage_device(bus, devfn);
        if (slot < 0) { failed++; continue; }
        struct vtd_dev *d = &vtd_devs[slot];
        uint64_t lo = ~0ULL, hi = ~0ULL, s2_root = pa_of(d->pml4);
        vtd_ctx_readback(bus, devfn, &lo, &hi);
        int ctx_ok = (lo & 1ULL) && ((lo & ~0xFFFULL) == (s2_root & ~0xFFFULL)) &&
                     ((hi & 7ULL) == 2ULL) &&
                     (((hi >> 8) & 0xFFFFULL) == (uint64_t)d->did);

        if (action == VERDICT_ALLOW) {
            int rc = vtd_grant_page(slot, 0, d->grant_pa);
            uint64_t iova = d->grant_iova;
            uint64_t gpa = d->grant_pa;
            enum sptm_state st = sptm_state_of(gpa);
            uint32_t owner = vtd_dma_owner(slot);
            int sptm_ok = (sptm_dma_owner_of(gpa) == owner) &&
                          (sptm_check_dma(gpa, owner) == 0);
            int ok = (rc == 0) && ctx_ok && (d->pt[0] == (gpa | 3ULL)) &&
                     (d->pt[1] == 0) && (st == SPTM_DMA_ALLOWED) && sptm_ok && d->granted;
            d->state = ok ? VTD_DEV_ALLOWED : VTD_DEV_STAGING;
            serial_puts(ok ? "[PASS] IOMMU allow " : "[FAIL] IOMMU allow ");
            serial_print_hex("bdf=", bdf);
            serial_print_hex(" class=", cls);
            serial_print_hex(" did=", d->did);
            serial_print_hex(" s2_root=", s2_root);
            serial_print_hex(" iova=", iova);
            serial_print_hex(" pa=", gpa);
            serial_print_hex(" ctx_lo=", lo);
            serial_print_hex(" ctx_hi=", hi);
            serial_print_hex(" sptm=", (uint64_t)st);
            serial_puts(" pt_entries=1\n");
            if (ok) allowed++; else failed++;
        } else {
            vtd_revoke(slot); /* keep staging: no grants remain */
            uint16_t cmd = vtd_block(slot);
            d->state = VTD_DEV_BLOCKED;
            int ok = ctx_ok && (d->pt[0] == 0) && !d->granted && !d->revoke_failed &&
                     ((cmd & 7u) == 0);
            serial_puts(ok ? "[PASS] IOMMU quarantine " : "[FAIL] IOMMU quarantine ");
            serial_print_hex("bdf=", bdf);
            serial_print_hex(" class=", cls);
            serial_print_hex(" did=", d->did);
            serial_print_hex(" staging_s2=", s2_root);
            serial_print_hex(" ctx_lo=", lo);
            serial_print_hex(" ctx_hi=", hi);
            serial_print_hex(" pci_cmd=", cmd);
            serial_puts(" grants=0 blocked\n");
            if (ok) quarantined++; else failed++;
        }
    }

    /* Verify every tracked device owns a distinct second-level root. */
    int distinct = 0, shared = 0;
    for (int a = 0; a < VTD_MAX_DEVICES; a++) {
        if (vtd_devs[a].state == VTD_DEV_UNUSED) continue;
        distinct++;
        for (int b = 0; b < a; b++)
            if (vtd_devs[b].state != VTD_DEV_UNUSED &&
                vtd_devs[b].pml4 == vtd_devs[a].pml4) shared++;
    }

    if (failed == 0 && count > 0 && (allowed + quarantined) == (int)count && shared == 0) {
        serial_print_hex("[PASS] IOMMU GATEKEEPER COMPLETE (strict): allowed=", (uint64_t)allowed);
        serial_print_hex(" quarantined=", (uint64_t)quarantined);
        serial_print_hex(" distinct_s2=", (uint64_t)distinct);
        serial_print_hex(" shared_s2=", (uint64_t)shared);
        serial_puts("\n");
    } else {
        serial_puts("[FAIL] IOMMU GATEKEEPER incomplete\n");
    }
    return allowed + quarantined;
}

int vtd_poll_faults(void)
{
    if (!vtd_ready) return 0;
    int handled = 0;
    for (int n = 0; n < 8; n++) {
        uint32_t fsts = mmio_r32(VTD_FSTS);
        if (!(fsts & FSTS_PPF)) {
            if (fsts & (FSTS_PFO | FSTS_IQE | 0x1Cu)) {
                serial_print_hex("[VTD] FSTS error bits=", fsts);
                serial_puts("\n");
                mmio_w32(VTD_FSTS, fsts); /* W1C */
            }
            break;
        }
        uint64_t hi = mmio_r64(VTD_FRCD_HI);
        uint64_t lo = mmio_r64(VTD_FRCD_LO);
        if (!(hi & FRCD_F)) {
            mmio_w32(VTD_FSTS, FSTS_PPF); /* stale PPF with no pending record */
            break;
        }
        uint16_t sid = (uint16_t)(hi & 0xFFFFu);
        uint32_t reason = (uint32_t)((hi >> 32) & 0xFFu);
        uint64_t addr = lo & ~0xFFFULL;
        int is_read = (int)((hi >> 62) & 1ULL);

        serial_puts("[VTD] DMA fault: ");
        serial_print_hex("sid=", sid);
        serial_print_hex(" reason=", reason);
        serial_print_hex(" iova=", addr);
        serial_puts(is_read ? " read" : " write");
        serial_puts("\n");

        /* Clear F (W1C bit 127) before acting so a new fault is not lost. */
        mmio_w64(VTD_FRCD_HI, FRCD_F);

        int slot = vtd_dev_find(sid);
        if (slot >= 0) {
            struct vtd_dev *d = &vtd_devs[slot];
            int rrc = vtd_revoke(slot);
            uint16_t cmd = vtd_block(slot);
            d->state = VTD_DEV_BLOCKED;
            if (rrc == 0) {
                serial_print_hex("[PASS] VT-d fault handled: revoked+blocked bdf=", sid);
                serial_print_hex(" pci_cmd=", cmd);
                serial_puts("\n");
            } else {
                serial_print_hex("[FAIL] VT-d fault blocked but SPTM revoke failed bdf=", sid);
                serial_print_hex(" pci_cmd=", cmd);
                serial_puts("\n");
            }
        } else {
            serial_print_hex("[VTD] fault from unstaged SID=", sid);
            serial_puts(" (default-deny, nothing to revoke)\n");
        }
        hv_ring_push(RING_TYPE_DMA_FAULT, reason, addr,
                     (uint64_t)sid | (is_read ? 0x10000ULL : 0), 0);
        handled++;
    }
    return handled;
}

int vtd_selftest_fault(void)
{
    if (!vtd_ready || vtd_edu_bdf == 0xFFFFu) {
        serial_puts("[VTD] DMA fault injection skipped (no edu device)\n");
        return 0;
    }
    uint8_t bus = (uint8_t)(vtd_edu_bdf >> 8), devfn = (uint8_t)(vtd_edu_bdf & 0xFF);
    uint32_t bar = pci_cfg_read32(bus, devfn, 0x10) & ~0xFu;
    if (bar == 0) {
        serial_puts("[VTD] DMA fault injection skipped (edu BAR0 unassigned)\n");
        return 0;
    }
    serial_print_hex("[VTD] edu bdf=", vtd_edu_bdf);
    serial_print_hex(" bar0=", bar);
    serial_puts("\n");
    uint16_t cmd = pci_get_command(bus, devfn);
    pci_set_command(bus, devfn, (uint16_t)(cmd | PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER));
    volatile uint8_t *mmio = (volatile uint8_t *)(uintptr_t)bar;
    /* QEMU edu DMA registers: 0x80 src, 0x88 dst, 0x90 cnt, 0x98 cmd.
       RUN(1), direction FROM_PCI(0) => pci_dma_read(src); dst must lie in the
       device's internal [0x40000,0x41000) buffer window. src is NOT granted in
       this device's staging domain, so VT-d must fault. */
    *(volatile uint64_t *)(mmio + 0x80) = 0x0DEAD000ULL;
    *(volatile uint64_t *)(mmio + 0x88) = 0x40000ULL;
    *(volatile uint64_t *)(mmio + 0x90) = 16ULL;
    *(volatile uint32_t *)(mmio + 0x98) = 1u;

    uint32_t start = vtd_pm_now();
    for (uint64_t spin = 0; spin < 200000000ULL; spin++) {
        if (mmio_r32(VTD_FSTS) & FSTS_PPF) break;
        if (vtd_pm_port) {
            uint32_t now = acpi_pm_timer_read(vtd_pm_port);
            if (((now - start) & 0xFFFFFFu) > VTD_PM_HZ) break; /* 1 s timeout */
        }
    }
    int faults = vtd_poll_faults();
    if (faults > 0) {
        serial_puts("[PASS] VT-d real DMA fault caught (staging default-deny, ring notified)\n");
        return faults;
    }
    serial_puts("[FAIL] VT-d DMA fault injection: no fault recorded\n");
    return 0;
}
