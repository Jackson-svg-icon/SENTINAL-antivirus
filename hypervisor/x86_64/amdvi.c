#include <stdint.h>
#include <stddef.h>
#include "serial.h"
#include "amdvi.h"
#include "acpi.h"
#include "pci.h"
#include "../common/sptm.h"
#include "../common/ringbuf.h"

extern void hv_ring_push(uint32_t type, uint64_t reason, uint64_t gpa,
                         uint64_t aux, uint64_t rip);

/* AMD-Vi MMIO register offsets (AMD IOV spec; QEMU hw/i386/amd_iommu.h agrees). */
#define AMDVI_DEV_TABLE   0x0000
#define AMDVI_CMD_BASE    0x0008
#define AMDVI_EVT_BASE    0x0010
#define AMDVI_CONTROL     0x0018
#define AMDVI_EXT_FEAT    0x0030
#define AMDVI_CMD_HEAD    0x2000
#define AMDVI_CMD_TAIL    0x2008
#define AMDVI_EVT_HEAD    0x2010
#define AMDVI_EVT_TAIL    0x2018
#define AMDVI_STATUS      0x2020

#define AMDVI_CTRL_EN         (1ULL << 0)  /* IOMMUEn */
#define AMDVI_CTRL_EVT_EN     (1ULL << 2)  /* EventLogEn */
#define AMDVI_CTRL_CMD_EN     (1ULL << 12) /* ComBufEn */
#define AMDVI_STATUS_EVT_OVF  (1ULL << 0)
#define AMDVI_STATUS_EVT_RUN  (1ULL << 3)
#define AMDVI_STATUS_CMD_RUN  (1ULL << 4)

/* Table geometry (all static arrays live in HV_PRIVATE .bss). */
#define AMDVI_DEVTAB_ENTRIES 65536u
#define AMDVI_DEVTAB_ENTRY   32u
#define AMDVI_DEVTAB_BYTES   (AMDVI_DEVTAB_ENTRIES * AMDVI_DEVTAB_ENTRY)
#define AMDVI_DEVTAB_SZFIELD 511ULL        /* ((511 + 1) * 128) = 65536 entries */
#define AMDVI_CMDBUF_ENTRIES 256u
#define AMDVI_CMDBUF_BYTES   (AMDVI_CMDBUF_ENTRIES * 16u)
#define AMDVI_CMDBUF_SZFIELD 8ULL          /* 1 << 8 = 256 commands */
#define AMDVI_EVTLOG_ENTRIES 1024u
#define AMDVI_EVTLOG_BYTES   (AMDVI_EVTLOG_ENTRIES * 16u)
#define AMDVI_EVTLOG_SZFIELD 10ULL         /* 1 << 10 = 1024 events */
#define AMDVI_EVTLOG_MASK    0x7FFF0ULL    /* bits 18:4 (16-byte event offsets) */

#define AMDVI_PA_MASK        0x000FFFFFFFFFF000ULL /* bits 51:12 */
#define AMDVI_DTE_V          (1ULL << 0)
#define AMDVI_DTE_TV         (1ULL << 1)
#define AMDVI_DTE_MODE_SHIFT 9
#define AMDVI_DTE_MODE_4     (4ULL << 9)
#define AMDVI_PTE_PR         (1ULL << 0)
#define AMDVI_PTE_IR         (1ULL << 61)
#define AMDVI_PTE_IW         (1ULL << 62)
#define AMDVI_PTE_RW         (AMDVI_PTE_PR | AMDVI_PTE_IR | AMDVI_PTE_IW)

/* Strict per-device policy limits (mirrors vtd.c). */
#define AMDVI_MAX_DEVICES    32
#define AMDVI_DOMID_BASE     0x100u
#define AMDVI_IOVA_BASE      0x4000000ULL  /* 64 MiB, below 1 GiB */
#define AMDVI_IOVA_STRIDE    0x200000ULL   /* one 2 MiB region per device slot */
#define AMDVI_GRANT_PA_BASE  0x810000ULL   /* GUEST_DATA pages handed to allowed devices */
#define AMDVI_PAGE_SIZE      4096ULL
#define AMDVI_PM_HZ          3579545ULL
#define AMDVI_GRANT_TTL_TICKS (2u * 3579545u) /* 2 seconds on the ACPI PM timer */

enum amdvi_dev_state {
    AMDVI_DEV_UNUSED = 0,
    AMDVI_DEV_STAGING,   /* own empty 4-level I/O table, DTE valid */
    AMDVI_DEV_ALLOWED,   /* own table with explicit page grant(s) */
    AMDVI_DEV_BLOCKED,   /* quarantined or faulted: empty + PCI command cleared */
    AMDVI_DEV_EXPIRED,   /* grant TTL elapsed: revoked + PCI-blocked */
};

struct amdvi_dev {
    uint16_t bdf;
    uint16_t domid;
    uint8_t state;
    uint8_t blocked;
    uint8_t granted;
    uint8_t revoke_failed;
    uint8_t grant_page;
    uint64_t grant_iova;
    uint64_t grant_pa;
    uint32_t grant_start_tick;
    uint32_t grant_ttl_ticks;
    uint64_t *l3;  /* root table, indexed by IOVA[47:39] */
    uint64_t *l2;  /* indexed by IOVA[38:30] */
    uint64_t *l1;  /* indexed by IOVA[29:21] */
    uint64_t *l0;  /* leaf table, indexed by IOVA[20:12] */
};

static volatile uint8_t *amdvi_base;
static uint8_t amdvi_devtab[AMDVI_DEVTAB_BYTES] __attribute__((aligned(4096)));
static uint8_t amdvi_cmd_buf[AMDVI_CMDBUF_BYTES] __attribute__((aligned(4096)));
static uint8_t amdvi_evt_log[AMDVI_EVTLOG_BYTES] __attribute__((aligned(4096)));
static uint8_t amdvi_empty_root[4096] __attribute__((aligned(4096)));
/* Per-device 4-level I/O page tables: [slot][0]=L3 [1]=L2 [2]=L1 [3]=L0 */
static uint8_t amdvi_pt_pool[AMDVI_MAX_DEVICES][4][4096] __attribute__((aligned(4096)));
static struct amdvi_dev amdvi_devs[AMDVI_MAX_DEVICES];
static volatile uint64_t amdvi_sem __attribute__((aligned(8)));
static uint32_t amdvi_cmd_tail;
static uint32_t amdvi_evt_head;
static int amdvi_ready;
static uint16_t amdvi_pm_port;
static uint16_t amdvi_self_bdf = 0xFFFFu;
static uint16_t amdvi_edu_bdf = 0xFFFFu;

static uint64_t mmio_r64(uint32_t off)
{
    return *(volatile uint64_t *)(amdvi_base + off);
}
static void mmio_w64(uint32_t off, uint64_t v)
{
    *(volatile uint64_t *)(amdvi_base + off) = v;
}
static uint64_t pa_of(const void *p) { return (uint64_t)(uintptr_t)p; }
/* SPTM device owner id for a slot: distinct from the legacy sentinel and
 * from every possible device/slot value (< 0xFFFF). */
static uint32_t amdvi_dma_owner(int slot)
{
    return 0x100u + (uint32_t)slot;
}
static void zero_mem(void *p, uint64_t n)
{
    uint8_t *b = (uint8_t *)p;
    for (uint64_t i = 0; i < n; i++) b[i] = 0;
}
static void mfence(void) { __asm__ volatile("mfence" ::: "memory"); }

static uint32_t amdvi_pm_now(void)
{
    return amdvi_pm_port ? acpi_pm_timer_read(amdvi_pm_port) : 0;
}

/* ---- command buffer / completion wait ---------------------------------- */

static int amdvi_cmd_submit(uint64_t c0, uint64_t c1)
{
    if (!amdvi_ready) return -1;
    uint32_t tail = amdvi_cmd_tail;
    volatile uint64_t *slot = (volatile uint64_t *)(amdvi_cmd_buf + tail);
    slot[0] = c0;
    slot[1] = c1;
    mfence();
    tail = (tail + 16u) % AMDVI_CMDBUF_BYTES;
    amdvi_cmd_tail = tail;
    mmio_w64(AMDVI_CMD_TAIL, (uint64_t)tail);
    for (uint32_t i = 0; i < 200000u; i++) {
        if ((uint32_t)(mmio_r64(AMDVI_CMD_HEAD) & AMDVI_EVTLOG_MASK) == tail)
            return 0;
    }
    serial_puts("[FAIL] AMD-Vi command head timeout\n");
    return -1;
}

/* Completion wait with store to a semaphore in HV RAM (QEMU writes it via
 * dma_memory_write synchronously; real hardware signals when prior commands
 * have completed). */
static int amdvi_wait_completion(void)
{
    if (!amdvi_ready) return -1;
    const uint64_t magic = 0xA3D1C0DE5E47E1A5ULL;
    amdvi_sem = 0;
    mfence();
    uint64_t spa = pa_of((const void *)&amdvi_sem);
    /* QEMU's amdvi_completion_wait decodes addr = extract64(cmd[0], 3, 49) << 3,
     * i.e. the store address lives in bits 51:3 (8-byte aligned). Keep bits
     * 11:3 so the write lands on amdvi_sem, not on its 4 KiB page base. */
    uint64_t c0 = (1ULL << 60) | (spa & 0x000FFFFFFFFFFFF8ULL) | 1ULL;
    if (amdvi_cmd_submit(c0, magic) != 0) return -1;
    for (uint64_t spin = 0; spin < 50000000ULL; spin++) {
        if (amdvi_sem == magic) return 0;
    }
    serial_puts("[FAIL] AMD-Vi completion wait timeout\n");
    return -1;
}

static int amdvi_cmd_inval_devtab(uint16_t devid)
{
    if (amdvi_cmd_submit((2ULL << 60) | (uint64_t)devid, 0) != 0) return -1;
    return amdvi_wait_completion();
}

static int amdvi_cmd_inval_domain(uint16_t domid)
{
    /* INVALIDATE_IOMMU_PAGES: domid in cmd[0][47:32], all-pages address with
     * S=1 + PDE=1 in cmd[1] bits 2:0 (Linux CMD_INV_IOMMU_ALL_PAGES_ADDRESS). */
    uint64_t c0 = (3ULL << 60) | ((uint64_t)domid << 32);
    uint64_t c1 = 0x7FFFFFFFFFFFF003ULL;
    if (amdvi_cmd_submit(c0, c1) != 0) return -1;
    return amdvi_wait_completion();
}

/* ---- Device Table ------------------------------------------------------- */

static void amdvi_write_dte(uint16_t devid, uint64_t root_pa, uint16_t domid)
{
    volatile uint64_t *dte = (volatile uint64_t *)(amdvi_devtab +
                                                   (uint32_t)devid * AMDVI_DEVTAB_ENTRY);
    dte[1] = (uint64_t)domid;
    dte[2] = 0;
    dte[3] = 0;
    mfence();
    dte[0] = AMDVI_DTE_V | AMDVI_DTE_TV | AMDVI_DTE_MODE_4 |
             (root_pa & AMDVI_PA_MASK) | AMDVI_PTE_IR | AMDVI_PTE_IW;
    mfence();
}

static int amdvi_parse_ivrs(uint64_t *base_out, uint16_t *self_out)
{
    const uint8_t *rsdp = acpi_find_rsdp();
    if (!rsdp) { serial_puts("[AMDVI] no RSDP found (ACPI scan)\n"); return 1; }
    const uint8_t *ivrs = acpi_find_table(rsdp, "IVRS");
    if (!ivrs) {
        serial_puts("[AMDVI] no IVRS table (add -device amd-iommu to QEMU)\n");
        return 1;
    }
    uint32_t ivrs_len = *(volatile uint32_t *)(ivrs + 4);
    if (ivrs_len < 48) {
        serial_puts("[AMDVI] IVRS table too short\n");
        return -1;
    }
    /* IVRS: 36B ACPI header + IVinfo(4) + reserved(8) -> entries at +48.
     * IVHD type 0x10 (24B header) / 0x11 (40B header): type u8@0, length
     * u16@2, DeviceID u16@4, MMIO base u64@8. IVMD (0x20..0x2F) is skipped by
     * its length. */
    uint64_t base = 0;
    uint16_t self = 0xFFFFu;
    int found = 0;
    uint32_t off = 48;
    for (int guard = 0; guard < 64 && off + 4 <= ivrs_len; guard++) {
        const uint8_t *p = ivrs + off;
        uint8_t type = p[0];
        if (type == 0x10 || type == 0x11) {
            uint16_t len = *(volatile uint16_t *)(p + 2);
            uint32_t hdr = (type == 0x10) ? 24u : 40u;
            if (len < hdr || (uint64_t)off + len > ivrs_len) break;
            uint16_t devid = *(volatile uint16_t *)(p + 4);
            uint64_t b = *(volatile uint64_t *)(p + 8);
            serial_print_hex("[AMDVI] IVHD type=", type);
            serial_print_hex(" devid=", devid);
            serial_print_hex(" base=", b);
            serial_print_hex(" len=", len);
            serial_puts("\n");
            if (!found && b != 0) {
                base = b;
                self = devid;
                found = 1;
            }
            off += len;
        } else if (type >= 0x20 && type <= 0x2F) {
            uint16_t len = *(volatile uint16_t *)(p + 2);
            if (len < 8 || (uint64_t)off + len > ivrs_len) break;
            off += len;
        } else {
            serial_print_hex("[AMDVI] unknown IVRS entry type=", type);
            serial_puts("\n");
            break;
        }
    }
    if (!found) { serial_puts("[AMDVI] no usable IVHD entry in IVRS\n"); return -1; }
    if ((base & 0xFFFULL) || base >= 0x100000000ULL ||
        base + 0x4000ULL > 0x100000000ULL) {
        serial_print_hex("[AMDVI] unusable MMIO base=", base);
        serial_puts("\n");
        return -1;
    }
    *base_out = base;
    *self_out = self;
    return 0;
}

int amdvi_init(void)
{
    uint64_t base = 0;
    uint16_t self = 0xFFFFu;
    int rc = amdvi_parse_ivrs(&base, &self);
    if (rc != 0) return rc;
    amdvi_base = (volatile uint8_t *)(uintptr_t)base;
    amdvi_self_bdf = self;
    serial_print_hex("amdvi_base=", base); serial_puts("\n");
    serial_print_hex("amdvi_self_bdf=", self); serial_puts("\n");
    serial_print_hex("amdvi_ext_features=", mmio_r64(AMDVI_EXT_FEAT)); serial_puts("\n");

    /* HV_PRIVATE tables in .bss (identity VA==PA under host tables). */
    zero_mem(amdvi_devtab, AMDVI_DEVTAB_BYTES);
    zero_mem(amdvi_cmd_buf, AMDVI_CMDBUF_BYTES);
    zero_mem(amdvi_evt_log, AMDVI_EVTLOG_BYTES);
    zero_mem(amdvi_empty_root, sizeof(amdvi_empty_root));
    zero_mem(amdvi_pt_pool, sizeof(amdvi_pt_pool));
    for (int s = 0; s < AMDVI_MAX_DEVICES; s++) {
        amdvi_devs[s].state = AMDVI_DEV_UNUSED;
        amdvi_devs[s].blocked = 0;
        amdvi_devs[s].granted = 0;
    }
    amdvi_cmd_tail = 0;
    amdvi_evt_head = 0;
    amdvi_edu_bdf = 0xFFFFu;
    amdvi_pm_port = acpi_pm_timer_port();

    sptm_set_range(pa_of(amdvi_devtab), AMDVI_DEVTAB_BYTES, SPTM_HV_PRIVATE);
    sptm_set_range(pa_of(amdvi_cmd_buf), AMDVI_CMDBUF_BYTES, SPTM_HV_PRIVATE);
    sptm_set_range(pa_of(amdvi_evt_log), AMDVI_EVTLOG_BYTES, SPTM_HV_PRIVATE);
    sptm_set_range(pa_of(amdvi_empty_root), sizeof(amdvi_empty_root), SPTM_HV_PRIVATE);
    sptm_set_range(pa_of(amdvi_pt_pool), sizeof(amdvi_pt_pool), SPTM_HV_PRIVATE);

    /* Default-deny for every PCIe requester ID: V=1, TV=1, Mode=4, empty
     * 4-level root table, IR|IW. Any DMA before an explicit grant walks the
     * empty table and raises an IOPF event. */
    for (uint32_t id = 0; id < AMDVI_DEVTAB_ENTRIES; id++)
        amdvi_write_dte((uint16_t)id, pa_of(amdvi_empty_root), 0);
    mfence();

    /* Program table bases + log sizes, then enable the unit. */
    mmio_w64(AMDVI_DEV_TABLE, (pa_of(amdvi_devtab) & AMDVI_PA_MASK) | AMDVI_DEVTAB_SZFIELD);
    mmio_w64(AMDVI_CMD_BASE, (pa_of(amdvi_cmd_buf) & AMDVI_PA_MASK) |
                             (AMDVI_CMDBUF_SZFIELD << 56));
    mmio_w64(AMDVI_EVT_BASE, (pa_of(amdvi_evt_log) & AMDVI_PA_MASK) |
                             (AMDVI_EVTLOG_SZFIELD << 56));
    mmio_w64(AMDVI_CMD_HEAD, 0);
    mmio_w64(AMDVI_CMD_TAIL, 0);
    mmio_w64(AMDVI_EVT_HEAD, 0);
    mmio_w64(AMDVI_EVT_TAIL, 0);
    uint64_t devtab_rb = mmio_r64(AMDVI_DEV_TABLE);
    uint64_t cmd_rb = mmio_r64(AMDVI_CMD_BASE);
    uint64_t evt_rb = mmio_r64(AMDVI_EVT_BASE);
    serial_print_hex("amdvi_devtab_reg=", devtab_rb); serial_puts("\n");
    serial_print_hex("amdvi_cmdbuf_reg=", cmd_rb); serial_puts("\n");
    serial_print_hex("amdvi_evtlog_reg=", evt_rb); serial_puts("\n");

    mmio_w64(AMDVI_CONTROL, AMDVI_CTRL_EN | AMDVI_CTRL_EVT_EN | AMDVI_CTRL_CMD_EN);
    int ok = 0;
    for (int i = 0; i < 200000; i++) {
        uint64_t st = mmio_r64(AMDVI_STATUS);
        if ((st & (AMDVI_STATUS_EVT_RUN | AMDVI_STATUS_CMD_RUN)) ==
            (AMDVI_STATUS_EVT_RUN | AMDVI_STATUS_CMD_RUN)) { ok = 1; break; }
    }
    uint64_t ctrl = mmio_r64(AMDVI_CONTROL);
    uint64_t status = mmio_r64(AMDVI_STATUS);
    serial_print_hex("amdvi_control=", ctrl); serial_puts("\n");
    serial_print_hex("amdvi_status=", status); serial_puts("\n");
    if (!ok) {
        serial_puts("[FAIL] AMD-Vi enable timeout (status EVT_RUN/CMDBUF_RUN not set)\n");
        return -1;
    }
    amdvi_ready = 1;
    serial_puts("[PASS] AMD-Vi enabled (Control.IOMMUEn=1, EventLogEn=1, CmdBufEn=1, 65536 DTEs default-deny)\n");
    return 0;
}

int amdvi_present(void) { return amdvi_ready; }

int amdvi_is_self_device(uint8_t bus, uint8_t devfn)
{
    if (!amdvi_ready || amdvi_self_bdf == 0xFFFFu) return 0;
    uint16_t bdf = (uint16_t)(((uint16_t)bus << 8) | devfn);
    return bdf == amdvi_self_bdf;
}

int amdvi_dte_readback(uint8_t bus, uint8_t devfn, uint64_t dte[4])
{
    if (!amdvi_ready) return -1;
    uint32_t devid = ((uint32_t)bus << 8) | devfn;
    const volatile uint64_t *p = (const volatile uint64_t *)(amdvi_devtab +
                                                             devid * AMDVI_DEVTAB_ENTRY);
    dte[0] = p[0];
    dte[1] = p[1];
    dte[2] = p[2];
    dte[3] = p[3];
    return 0;
}

/* ---- per-device domains and page grants --------------------------------- */

static int amdvi_dev_find(uint16_t bdf)
{
    for (int s = 0; s < AMDVI_MAX_DEVICES; s++)
        if (amdvi_devs[s].state != AMDVI_DEV_UNUSED && amdvi_devs[s].bdf == bdf) return s;
    return -1;
}

static int amdvi_dev_alloc(uint16_t bdf)
{
    for (int s = 0; s < AMDVI_MAX_DEVICES; s++) {
        if (amdvi_devs[s].state != AMDVI_DEV_UNUSED) continue;
        zero_mem(&amdvi_pt_pool[s][0][0], 4u * 4096u);
        struct amdvi_dev *d = &amdvi_devs[s];
        d->bdf = bdf;
        d->domid = (uint16_t)(AMDVI_DOMID_BASE + (uint32_t)s);
        d->state = AMDVI_DEV_STAGING;
        d->blocked = 0;
        d->granted = 0;
        d->revoke_failed = 0;
        d->grant_page = 0;
        d->grant_iova = AMDVI_IOVA_BASE + (uint64_t)s * AMDVI_IOVA_STRIDE;
        d->grant_pa = AMDVI_GRANT_PA_BASE + (uint64_t)s * AMDVI_PAGE_SIZE;
        d->grant_start_tick = 0;
        d->grant_ttl_ticks = AMDVI_GRANT_TTL_TICKS;
        d->l3 = (uint64_t *)amdvi_pt_pool[s][0];
        d->l2 = (uint64_t *)amdvi_pt_pool[s][1];
        d->l1 = (uint64_t *)amdvi_pt_pool[s][2];
        d->l0 = (uint64_t *)amdvi_pt_pool[s][3];
        return s;
    }
    return -1;
}

int amdvi_stage_device(uint8_t bus, uint8_t devfn)
{
    if (!amdvi_ready) return -1;
    uint16_t bdf = (uint16_t)(((uint16_t)bus << 8) | devfn);
    int s = amdvi_dev_find(bdf);
    if (s >= 0) return s;
    s = amdvi_dev_alloc(bdf);
    if (s < 0) {
        serial_print_hex("[FAIL] AMD-Vi page-table pool full, cannot stage bdf=", bdf);
        serial_puts("\n");
        return -1;
    }
    struct amdvi_dev *d = &amdvi_devs[s];
    amdvi_write_dte(bdf, pa_of(d->l3), d->domid);
    mfence();
    if (amdvi_cmd_inval_devtab(bdf) != 0) {
        serial_print_hex("[FAIL] AMD-Vi INVALIDATE_DEVTAB_ENTRY failed bdf=", bdf);
        serial_puts("\n");
        return -1;
    }
    /* Remember QEMU's edu test device for the real DMA-fault self-test. */
    uint32_t id = pci_cfg_read32(bus, devfn, 0x00);
    if (id == 0x11e81234u) amdvi_edu_bdf = bdf; /* QEMU edu: vendor 0x1234 device 0x11e8 */

    serial_print_hex("[AMDVI] stage bdf=", bdf);
    serial_print_hex(" domid=", d->domid);
    serial_print_hex(" root=", pa_of(d->l3));
    serial_puts(" (own empty 4-level I/O table, default-deny)\n");
    return s;
}

/* Build L3 -> L2 -> L1 -> L0 chain for this device's 2 MiB IOVA region.
 * All leaf entries stay non-present until a page is explicitly granted.
 * Non-leaf NextLevel encoding: L3E=3, L2E=2, L1E=1; leaf NextLevel=0. */
static int amdvi_ensure_chain(struct amdvi_dev *d)
{
    uint64_t iova = d->grant_iova;
    uint64_t i3 = (iova >> 39) & 0x1FFULL;
    uint64_t i2 = (iova >> 30) & 0x1FFULL;
    uint64_t i1 = (iova >> 21) & 0x1FFULL;
    if (d->l3[i3] != 0) return 0;
    d->l3[i3] = (pa_of(d->l2) & AMDVI_PA_MASK) | AMDVI_PTE_RW | (3ULL << AMDVI_DTE_MODE_SHIFT);
    d->l2[i2] = (pa_of(d->l1) & AMDVI_PA_MASK) | AMDVI_PTE_RW | (2ULL << AMDVI_DTE_MODE_SHIFT);
    d->l1[i1] = (pa_of(d->l0) & AMDVI_PA_MASK) | AMDVI_PTE_RW | (1ULL << AMDVI_DTE_MODE_SHIFT);
    mfence();
    return 0;
}

int amdvi_grant_page(int slot, uint32_t page_idx, uint64_t pa)
{
    if (!amdvi_ready || slot < 0 || slot >= AMDVI_MAX_DEVICES) return -1;
    struct amdvi_dev *d = &amdvi_devs[slot];
    if (page_idx >= 512u || (pa & 0xFFFULL) || pa >= SPTM_MAX_PHYS) return -1;
    if (amdvi_ensure_chain(d) != 0) return -1;
    if (d->l0[page_idx] != 0) return -1; /* already granted */
    uint32_t owner = amdvi_dma_owner(slot);
    if (sptm_dma_allow_device(pa, AMDVI_PAGE_SIZE, owner) != 0) return -1;
    /* Verify the single-device SPTM grant before installing the IOMMU leaf. */
    if (sptm_dma_owner_of(pa) != owner || sptm_check_dma(pa, owner) != 0) {
        serial_print_hex("[FAIL] AMD-Vi SPTM grant owner mismatch pa=", pa);
        serial_print_hex(" owner=", owner);
        serial_puts("\n");
        if (sptm_dma_revoke_device(pa, AMDVI_PAGE_SIZE, owner) != 0) {
            serial_print_hex("[FAIL] AMD-Vi SPTM rollback revoke failed pa=", pa);
            serial_puts("\n");
        }
        return -1;
    }
    d->l0[page_idx] = (pa & AMDVI_PA_MASK) | AMDVI_PTE_RW; /* 4 KiB leaf, NextLevel=0 */
    mfence();
    if (amdvi_cmd_inval_domain(d->domid) != 0) {
        d->l0[page_idx] = 0;
        mfence();
        int rrc = sptm_dma_revoke_device(pa, AMDVI_PAGE_SIZE, owner);
        if (rrc != 0) {
            serial_print_hex("[FAIL] AMD-Vi rollback SPTM revoke failed pa=", pa);
            serial_print_hex(" owner=", owner);
            serial_puts("\n");
            d->revoke_failed = 1;
        }
        return -1;
    }
    d->granted = 1;
    d->revoke_failed = 0;
    d->grant_page = (uint8_t)page_idx;
    d->grant_pa = pa;
    d->grant_iova = AMDVI_IOVA_BASE + (uint64_t)slot * AMDVI_IOVA_STRIDE +
                    (uint64_t)page_idx * AMDVI_PAGE_SIZE;
    d->grant_start_tick = amdvi_pm_now();
    d->grant_ttl_ticks = AMDVI_GRANT_TTL_TICKS;
    return 0;
}

static int amdvi_revoke(int slot)
{
    struct amdvi_dev *d = &amdvi_devs[slot];
    if (!d->granted) return 0;
    uint32_t owner = amdvi_dma_owner(slot);
    d->l0[d->grant_page] = 0;
    mfence();
    int rrc = sptm_dma_revoke_device(d->grant_pa, AMDVI_PAGE_SIZE, owner);
    if (rrc != 0) {
        serial_print_hex("[FAIL] AMD-Vi SPTM revoke failed bdf=", d->bdf);
        serial_print_hex(" pa=", d->grant_pa);
        serial_print_hex(" owner=", owner);
        serial_puts("\n");
    }
    d->granted = 0;
    d->revoke_failed = (rrc != 0) ? 1 : 0;
    if (amdvi_cmd_inval_domain(d->domid) != 0) {
        serial_print_hex("[FAIL] AMD-Vi revoke invalidation failed bdf=", d->bdf);
        serial_puts("\n");
        return -1;
    }
    return rrc;
}

static uint16_t amdvi_block(int slot)
{
    struct amdvi_dev *d = &amdvi_devs[slot];
    uint8_t bus = (uint8_t)(d->bdf >> 8), devfn = (uint8_t)(d->bdf & 0xFF);
    uint16_t cmd = pci_block_device(bus, devfn);
    d->blocked = 1;
    return cmd;
}

/* QUARANTINE: revoke any grant, keep the empty staging domain, clear the
 * device's PCI I/O + memory + bus-master enables. Returns resulting PCI cmd. */
int amdvi_quarantine_device(int slot)
{
    if (!amdvi_ready || slot < 0 || slot >= AMDVI_MAX_DEVICES) return -1;
    struct amdvi_dev *d = &amdvi_devs[slot];
    amdvi_revoke(slot);
    uint16_t cmd = amdvi_block(slot);
    d->state = AMDVI_DEV_BLOCKED;
    return (int)cmd;
}

int amdvi_refresh_grant(uint16_t bdf)
{
    int s = amdvi_dev_find(bdf);
    if (s < 0) return -1;
    struct amdvi_dev *d = &amdvi_devs[s];
    if (d->state != AMDVI_DEV_ALLOWED || !d->granted) return -1;
    d->grant_start_tick = amdvi_pm_now();
    return 0;
}

int amdvi_tick(void)
{
    if (!amdvi_ready || !amdvi_pm_port) return 0;
    int expired = 0;
    for (int s = 0; s < AMDVI_MAX_DEVICES; s++) {
        struct amdvi_dev *d = &amdvi_devs[s];
        if (d->state != AMDVI_DEV_ALLOWED || !d->granted) continue;
        uint32_t now = acpi_pm_timer_read(amdvi_pm_port);
        uint32_t elapsed = (now - d->grant_start_tick) & 0xFFFFFFu;
        if (elapsed < d->grant_ttl_ticks) continue;
        uint64_t pa = d->grant_pa;
        int rrc = amdvi_revoke(s);
        uint16_t cmd = amdvi_block(s);
        d->state = AMDVI_DEV_EXPIRED;
        if (rrc == 0) {
            serial_print_hex("[PASS] AMD-Vi grant expired bdf=", d->bdf);
            serial_print_hex(" domid=", d->domid);
            serial_print_hex(" elapsed_ticks=", elapsed);
            serial_print_hex(" pci_cmd=", cmd);
            serial_print_hex(" sptm=", (uint64_t)sptm_state_of(pa));
            serial_print_hex(" sptm_owner=", sptm_dma_owner_of(pa));
            serial_puts(" (revoked+blocked)\n");
        } else {
            serial_print_hex("[FAIL] AMD-Vi grant expiry revoke failed bdf=", d->bdf);
            serial_print_hex(" domid=", d->domid);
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

int amdvi_verify_expiry(void)
{
    if (!amdvi_ready || !amdvi_pm_port) return 0;
    int allowed = 0;
    for (int s = 0; s < AMDVI_MAX_DEVICES; s++) {
        struct amdvi_dev *d = &amdvi_devs[s];
        if (d->state == AMDVI_DEV_ALLOWED && d->granted) allowed++;
    }
    if (!allowed) return 0;
    /* Grants are created sequentially, so their start ticks differ. Poll and
     * call amdvi_tick() until every allowed grant has reached its own TTL;
     * bounded by 3x TTL + 1 s on the 24-bit ACPI PM timer. */
    int expired = 0;
    uint32_t start = amdvi_pm_now();
    uint32_t deadline = 3u * AMDVI_GRANT_TTL_TICKS + AMDVI_PM_HZ;
    for (;;) {
        expired += amdvi_tick();
        int still = 0;
        for (int s = 0; s < AMDVI_MAX_DEVICES; s++) {
            struct amdvi_dev *d = &amdvi_devs[s];
            if (d->state == AMDVI_DEV_ALLOWED && d->granted) still++;
        }
        if (!still) break;
        if (((amdvi_pm_now() - start) & 0xFFFFFFu) >= deadline) {
            serial_print_hex("[FAIL] AMD-Vi grant expiry timeout, still_allowed=", (uint64_t)still);
            serial_puts("\n");
            break;
        }
    }
    int revoked = 0, blocked = 0, restored = 0;
    for (int s = 0; s < AMDVI_MAX_DEVICES; s++) {
        struct amdvi_dev *d = &amdvi_devs[s];
        if (d->state != AMDVI_DEV_EXPIRED) continue;
        if (!d->granted && !d->revoke_failed) revoked++;
        if (d->blocked) blocked++;
        if (sptm_state_of(d->grant_pa) == SPTM_GUEST_DATA &&
            sptm_dma_owner_of(d->grant_pa) == 0) restored++;
    }
    if (expired == allowed && revoked == allowed && blocked == allowed && restored == allowed) {
        serial_print_hex("[PASS] AMD-Vi grant expiry verified: allowed=", (uint64_t)allowed);
        serial_print_hex(" expired=", (uint64_t)expired);
        serial_print_hex(" revoked=", (uint64_t)revoked);
        serial_print_hex(" blocked=", (uint64_t)blocked);
        serial_print_hex(" sptm_restored=", (uint64_t)restored);
        serial_puts("\n");
    } else {
        serial_puts("[FAIL] AMD-Vi grant expiry verification incomplete\n");
    }
    return expired;
}

int amdvi_apply_verdicts(const void *ring_page)
{
    if (!amdvi_ready || !ring_page) return 0;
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
        int slot = amdvi_dev_find((uint16_t)bdf);
        if (slot < 0) slot = amdvi_stage_device(bus, devfn);
        if (slot < 0) { failed++; continue; }
        struct amdvi_dev *d = &amdvi_devs[slot];
        uint64_t dte[4] = { 0, 0, 0, 0 };
        uint64_t pt_root = pa_of(d->l3);
        amdvi_dte_readback(bus, devfn, dte);
        int dte_ok = (dte[0] & AMDVI_DTE_V) && (dte[0] & AMDVI_DTE_TV) &&
                     (((dte[0] >> AMDVI_DTE_MODE_SHIFT) & 7ULL) == 4ULL) &&
                     ((dte[0] & AMDVI_PA_MASK) == (pt_root & AMDVI_PA_MASK)) &&
                     ((dte[0] & (AMDVI_PTE_IR | AMDVI_PTE_IW)) == (AMDVI_PTE_IR | AMDVI_PTE_IW)) &&
                     ((dte[1] & 0xFFFFULL) == (uint64_t)d->domid);

        if (action == VERDICT_ALLOW) {
            int rc = amdvi_grant_page(slot, 0, d->grant_pa);
            uint64_t iova = d->grant_iova;
            uint64_t gpa = d->grant_pa;
            enum sptm_state st = sptm_state_of(gpa);
            uint32_t owner = amdvi_dma_owner(slot);
            int sptm_ok = (sptm_dma_owner_of(gpa) == owner) &&
                          (sptm_check_dma(gpa, owner) == 0);
            int others_zero = 1;
            for (int e = 1; e < 512; e++) if (d->l0[e] != 0) { others_zero = 0; break; }
            uint64_t leaf_ok = d->l0[0] == ((gpa & AMDVI_PA_MASK) | AMDVI_PTE_RW);
            int ok = (rc == 0) && dte_ok && leaf_ok && others_zero &&
                     (st == SPTM_DMA_ALLOWED) && sptm_ok && d->granted;
            d->state = ok ? AMDVI_DEV_ALLOWED : AMDVI_DEV_STAGING;
            serial_puts(ok ? "[PASS] AMD-Vi allow " : "[FAIL] AMD-Vi allow ");
            serial_print_hex("bdf=", bdf);
            serial_print_hex(" class=", cls);
            serial_print_hex(" domid=", d->domid);
            serial_print_hex(" root=", pt_root);
            serial_print_hex(" iova=", iova);
            serial_print_hex(" pa=", gpa);
            serial_print_hex(" dte0=", dte[0]);
            serial_print_hex(" dte1=", dte[1]);
            serial_print_hex(" sptm=", (uint64_t)st);
            serial_puts(" pt_entries=1\n");
            if (ok) allowed++; else failed++;
        } else {
            int cmd_ret = amdvi_quarantine_device(slot);
            uint16_t cmd = (uint16_t)cmd_ret;
            int ok = dte_ok && (d->l0[0] == 0) && !d->granted && !d->revoke_failed &&
                     ((cmd & 7u) == 0);
            serial_puts(ok ? "[PASS] AMD-Vi quarantine " : "[FAIL] AMD-Vi quarantine ");
            serial_print_hex("bdf=", bdf);
            serial_print_hex(" class=", cls);
            serial_print_hex(" domid=", d->domid);
            serial_print_hex(" staging_pt=", pt_root);
            serial_print_hex(" dte0=", dte[0]);
            serial_print_hex(" dte1=", dte[1]);
            serial_print_hex(" pci_cmd=", cmd);
            serial_puts(" grants=0 blocked\n");
            if (ok) quarantined++; else failed++;
        }
    }

    /* Verify every tracked device owns a distinct 4-level I/O table root. */
    int distinct = 0, shared = 0;
    for (int a = 0; a < AMDVI_MAX_DEVICES; a++) {
        if (amdvi_devs[a].state == AMDVI_DEV_UNUSED) continue;
        distinct++;
        for (int b = 0; b < a; b++)
            if (amdvi_devs[b].state != AMDVI_DEV_UNUSED &&
                amdvi_devs[b].l3 == amdvi_devs[a].l3) shared++;
    }

    if (failed == 0 && count > 0 && (allowed + quarantined) == (int)count && shared == 0) {
        serial_print_hex("[PASS] AMD-Vi GATEKEEPER COMPLETE (strict): allowed=", (uint64_t)allowed);
        serial_print_hex(" quarantined=", (uint64_t)quarantined);
        serial_print_hex(" distinct_pt=", (uint64_t)distinct);
        serial_print_hex(" shared_pt=", (uint64_t)shared);
        serial_puts("\n");
    } else {
        serial_puts("[FAIL] AMD-Vi GATEKEEPER incomplete\n");
    }
    return allowed + quarantined;
}

int amdvi_poll_faults(void)
{
    if (!amdvi_ready) return 0;
    int handled = 0;
    for (int n = 0; n < 16; n++) {
        uint32_t head = amdvi_evt_head;
        uint32_t tail = (uint32_t)(mmio_r64(AMDVI_EVT_TAIL) & AMDVI_EVTLOG_MASK);
        if (head == tail) break;
        const volatile uint64_t *evt = (const volatile uint64_t *)(amdvi_evt_log + head);
        uint64_t e0 = evt[0];
        uint64_t e1 = evt[1];
        mfence();
        amdvi_evt_head = (head + 16u) % AMDVI_EVTLOG_BYTES;
        mmio_w64(AMDVI_EVT_HEAD, (uint64_t)amdvi_evt_head);

        uint16_t devid = (uint16_t)(e0 & 0xFFFFu);
        uint16_t info = (uint16_t)((e0 >> 48) & 0xFFFFu);
        uint32_t code = (uint32_t)(info >> 12);
        int is_read = (info & 1u) != 0;
        int is_write = (info & 2u) != 0;
        uint64_t iova = e1 & ~0xFFFULL;

        serial_puts("[AMDVI] event: ");
        serial_print_hex("devid=", devid);
        serial_print_hex(" code=", code);
        serial_print_hex(" info=", info);
        serial_print_hex(" iova=", iova);
        serial_puts(is_write ? " write" : (is_read ? " read" : " none"));
        serial_puts("\n");

        int slot = amdvi_dev_find(devid);
        if (code == 2) { /* IOPF: I/O page fault */
            if (slot >= 0) {
                struct amdvi_dev *d = &amdvi_devs[slot];
                int rrc = amdvi_revoke(slot);
                uint16_t cmd = amdvi_block(slot);
                d->state = AMDVI_DEV_BLOCKED;
                if (rrc == 0) {
                    serial_print_hex("[PASS] AMD-Vi fault handled: revoked+blocked bdf=", devid);
                    serial_print_hex(" domid=", d->domid);
                    serial_print_hex(" pci_cmd=", cmd);
                    serial_puts("\n");
                } else {
                    serial_print_hex("[FAIL] AMD-Vi fault blocked but SPTM revoke failed bdf=", devid);
                    serial_print_hex(" domid=", d->domid);
                    serial_print_hex(" pci_cmd=", cmd);
                    serial_puts("\n");
                }
            } else {
                uint8_t bus = (uint8_t)(devid >> 8), devfn = (uint8_t)(devid & 0xFF);
                uint16_t cmd = pci_block_device(bus, devfn);
                serial_print_hex("[AMDVI] fault from unstaged devid=", devid);
                serial_print_hex(" pci_cmd=", cmd);
                serial_puts(" (default-deny, blocked)\n");
            }
            hv_ring_push(RING_TYPE_DMA_FAULT, code, iova,
                         (uint64_t)devid | (is_read ? 0x10000ULL : 0), 0);
            handled++;
        } else {
            if (code == 1 && slot >= 0) { /* illegal device table entry */
                int rrc = amdvi_revoke(slot);
                uint16_t cmd = amdvi_block(slot);
                amdvi_devs[slot].state = AMDVI_DEV_BLOCKED;
                if (rrc == 0) {
                    serial_print_hex("[PASS] AMD-Vi illegal-DTE event: blocked bdf=", devid);
                    serial_print_hex(" pci_cmd=", cmd);
                    serial_puts("\n");
                } else {
                    serial_print_hex("[FAIL] AMD-Vi illegal-DTE blocked but SPTM revoke failed bdf=", devid);
                    serial_print_hex(" pci_cmd=", cmd);
                    serial_puts("\n");
                }
            }
            hv_ring_push(RING_TYPE_DMA_FAULT, code, iova,
                         (uint64_t)devid | (is_read ? 0x10000ULL : 0), 0);
            handled++;
        }
    }
    uint64_t st = mmio_r64(AMDVI_STATUS);
    if (st & AMDVI_STATUS_EVT_OVF) {
        serial_print_hex("[AMDVI] event log overflow status=", st);
        serial_puts("\n");
    }
    return handled;
}

int amdvi_selftest_fault(void)
{
    if (!amdvi_ready) {
        serial_puts("[AMDVI] DMA fault injection skipped (AMD-Vi not initialized)\n");
        return 0;
    }
    if (amdvi_edu_bdf == 0xFFFFu) {
        serial_puts("[AMDVI] DMA fault injection skipped (no edu device)\n");
        return 0;
    }
    uint8_t bus = (uint8_t)(amdvi_edu_bdf >> 8), devfn = (uint8_t)(amdvi_edu_bdf & 0xFF);
    uint32_t bar = pci_cfg_read32(bus, devfn, 0x10) & ~0xFu;
    if (bar == 0) {
        serial_puts("[AMDVI] DMA fault injection skipped (edu BAR0 unassigned)\n");
        return 0;
    }
    serial_print_hex("[AMDVI] edu bdf=", amdvi_edu_bdf);
    serial_print_hex(" bar0=", bar);
    serial_puts("\n");
    uint16_t cmd = pci_get_command(bus, devfn);
    pci_set_command(bus, devfn, (uint16_t)(cmd | PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER));
    volatile uint8_t *mmio = (volatile uint8_t *)(uintptr_t)bar;
    /* QEMU edu DMA registers: 0x80 src, 0x88 dst, 0x90 cnt, 0x98 cmd.
       RUN(1), direction FROM_PCI(0) => pci_dma_read(src); dst must lie in the
       device's internal [0x40000,0x41000) buffer window. src is NOT mapped in
       this device's 4-level I/O table, so AMD-Vi must log an IOPF event. */
    *(volatile uint64_t *)(mmio + 0x80) = 0x0DEAD000ULL;
    *(volatile uint64_t *)(mmio + 0x88) = 0x40000ULL;
    *(volatile uint64_t *)(mmio + 0x90) = 16ULL;
    *(volatile uint32_t *)(mmio + 0x98) = 1u;

    uint32_t start = amdvi_pm_now();
    for (uint64_t spin = 0; spin < 200000000ULL; spin++) {
        uint32_t tail = (uint32_t)(mmio_r64(AMDVI_EVT_TAIL) & AMDVI_EVTLOG_MASK);
        if (tail != amdvi_evt_head) break;
        if (amdvi_pm_port) {
            uint32_t now = acpi_pm_timer_read(amdvi_pm_port);
            if (((now - start) & 0xFFFFFFu) > AMDVI_PM_HZ) break; /* 1 s timeout */
        }
    }
    int faults = amdvi_poll_faults();
    if (faults > 0) {
        serial_puts("[PASS] AMD-Vi real DMA fault caught (staging default-deny, ring notified)\n");
        return faults;
    }
    serial_puts("[FAIL] AMD-Vi DMA fault injection: no fault recorded\n");
    return 0;
}
