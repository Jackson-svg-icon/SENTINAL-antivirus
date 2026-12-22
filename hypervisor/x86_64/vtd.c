#include <stdint.h>
#include <stddef.h>
#include "serial.h"
#include "vtd.h"
#include "../common/sptm.h"
#include "../common/ringbuf.h"

/* Register offsets (Intel VT-d spec; QEMU intel_iommu_internal.h agrees). */
#define VTD_CAP   0x08
#define VTD_ECAP  0x10
#define VTD_GCMD  0x18
#define VTD_GSTS  0x1C
#define VTD_RTADR 0x20
#define VTD_CCMD  0x28
#define VTD_FSTS  0x34
#define VTD_FECTL 0x38
#define VTD_IOTLB 0xF8   /* 64-bit IOTLB Invalidate Register (IVA at 0xF0) */

#define GCMD_TE    (1u << 31)
#define GCMD_SRTP  (1u << 30)
#define GSTS_TES   (1u << 31)
#define GSTS_RTPS  (1u << 30)
#define FSTS_FED   (1u << 0)

/* Shared second-level (IOVA -> HPA) DMA window: the only guest frames a
 * gatekeeper-approved device may touch. 64 KiB at 0x810000..0x820000,
 * identity mapped RW, 4 KiB pages; everything else in the 48-bit IOVA space
 * is unmapped and faults. */
#define VTD_DMA_WINDOW_BASE 0x810000ULL
#define VTD_DMA_WINDOW_SIZE 0x10000ULL

static volatile uint8_t *vtd_base;
static uint8_t vtd_root_page[4096] __attribute__((aligned(4096)));
static uint8_t vtd_ctx_tables[4][4096] __attribute__((aligned(4096)));
static uint8_t vtd_s2_pml4[4096] __attribute__((aligned(4096)));
static uint8_t vtd_s2_pdpt[4096] __attribute__((aligned(4096)));
static uint8_t vtd_s2_pd[4096] __attribute__((aligned(4096)));
static uint8_t vtd_s2_pt[4096] __attribute__((aligned(4096)));
static int vtd_ready;
static int vtd_s2_built;
static int vtd_dma_window_allowed;

static uint32_t mmio_r32(uint32_t off){ return *(volatile uint32_t *)(vtd_base + off); }
static void mmio_w32(uint32_t off, uint32_t v){ *(volatile uint32_t *)(vtd_base + off) = v; }
static uint64_t mmio_r64(uint32_t off){ return *(volatile uint64_t *)(vtd_base + off); }
static void mmio_w64(uint32_t off, uint64_t v){ *(volatile uint64_t *)(vtd_base + off) = v; }

static int rsdp_checksum_ok(const char *p)
{
    uint32_t sum = 0;
    for (int i = 0; i < 20; i++) sum += (uint8_t)p[i];
    return (sum % 256) == 0;
}

/* fw_cfg PIO reader (ports 0x510/0x511): fetch a named file into buf.
   Firmware-independent RSDP source: QEMU exposes "etc/acpi/rsdp" even when
   no BIOS ran to copy ACPI tables into RAM (PVH boot). Returns byte count. */
static uint8_t fwcfg_rsdp_buf[64];
static inline void fwcfg_out_port(uint16_t port, uint16_t v){
    __asm__ volatile("outw %0,%1" :: "a"(v), "d"(port));
}
static inline uint8_t fwcfg_in_port(uint16_t port){
    uint8_t b;
    __asm__ volatile("inb %1,%b0" : "=a"(b) : "d"(port));
    return b;
}
static const char *find_rsdp_fwcfg(void)
{
    /* Read file directory (selector 0x19): u32be count, then 64-byte entries. */
    fwcfg_out_port(0x510, 0x19);
    uint32_t count = 0;
    for (int i = 0; i < 4; i++) {
        uint8_t b = fwcfg_in_port(0x511);
        count = (count << 8) | b;
    }
    if (count == 0 || count > 512) return NULL;
    for (uint32_t e = 0; e < count; e++) {
        uint8_t ent[64];
        for (int i = 0; i < 64; i++) {
            ent[i] = fwcfg_in_port(0x511);
        }
        uint32_t size = ((uint32_t)ent[0] << 24) | ((uint32_t)ent[1] << 16) |
                        ((uint32_t)ent[2] << 8) | ent[3];
        uint16_t sel = (uint16_t)(((uint16_t)ent[4] << 8) | ent[5]);
        const char *want = "etc/acpi/rsdp";
        int match = 1;
        for (int i = 0; want[i]; i++) if (ent[8 + i] != (uint8_t)want[i]) { match = 0; break; }
        if (!match || ent[8 + 13] != 0) continue;
        if (size > sizeof(fwcfg_rsdp_buf)) return NULL;
        fwcfg_out_port(0x510, sel);
        for (uint32_t i = 0; i < size; i++) {
            fwcfg_rsdp_buf[i] = fwcfg_in_port(0x511);
        }
        /* NOTE: QEMU's fw_cfg "etc/acpi/rsdp" blob is unpatched (checksum and
           RSDT address are filled by firmware's ACPI linker-loader), so it only
           passes the checksum test after firmware boot. Without firmware (PVH
           direct boot) no RSDP exists in RAM; use OVMF+GRUB-EFI for VT-d tests. */
        if (rsdp_checksum_ok((const char *)fwcfg_rsdp_buf))
            return (const char *)fwcfg_rsdp_buf;
        return NULL;
    }
    return NULL;
}

static uint64_t fwcfg_ram_size(void)
{
    uint8_t b[8];
    fwcfg_out_port(0x510, 0x0003); /* FW_CFG_RAM_SIZE: 8 bytes LE */
    for (int i = 0; i < 8; i++) b[i] = fwcfg_in_port(0x511);
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | b[i];
    if (v < 0x1000000ULL || v > 0x40000000ULL) v = 0x20000000ULL; /* clamp 512 MiB */
    return v;
}

static int rsdp_sig_ok(const char *p)
{
    return p[0]=='R' && p[1]=='S' && p[2]=='D' && p[3]==' ' &&
           p[4]=='P' && p[5]=='T' && p[6]=='R' && p[7]==' ' && rsdp_checksum_ok(p);
}

static const char *find_rsdp(void)
{
    const char *fw = find_rsdp_fwcfg();
    if (fw) return fw;
    /* 1) EBDA (BIOS boot) and low 1 MiB. */
    volatile uint16_t *ebda_seg = (volatile uint16_t *)0x40E;
    uint32_t bases[2];
    bases[0] = ((uint32_t)*ebda_seg) << 4;
    bases[1] = 0xE0000;
    for (int b = 0; b < 2; b++) {
        for (uint32_t off = 0; off < 0x10000; off += 16) {
            const char *p = (const char *)(uintptr_t)(bases[b] + off);
            if (rsdp_sig_ok(p)) return p;
            if (b == 0 && off > 0x400) break; /* EBDA is ~1 KiB */
        }
    }
    /* 2) Firmware RAM scan (OVMF places the patched RSDP near the top of low
       RAM, beyond the 128 MiB mark). Top-down: ACPI blobs live high. */
    uint64_t ram = fwcfg_ram_size();
    for (uint64_t addr = (ram - 16) & ~15ULL; addr >= 0x100000ULL; addr -= 16) {
        const char *p = (const char *)(uintptr_t)addr;
        if (rsdp_sig_ok(p)) return p;
    }
    return NULL;
}

static const uint8_t *find_dmar(const char *rsdp)
{
    uint8_t rev = (uint8_t)rsdp[15];
    uint64_t tbl_addr;
    int is_xsdt = 0;
    if (rev >= 2) {
        tbl_addr = *(volatile uint64_t *)(rsdp + 24);
        is_xsdt = 1;
    } else {
        tbl_addr = *(volatile uint32_t *)(rsdp + 16);
    }
    if (tbl_addr == 0 || tbl_addr >= 0x100000000ULL) return NULL;
    const uint8_t *tbl = (const uint8_t *)(uintptr_t)tbl_addr;
    uint32_t len = *(volatile uint32_t *)(tbl + 4);
    if (len < 36) return NULL;
    uint32_t count = (len - 36) / (is_xsdt ? 8 : 4);
    for (uint32_t i = 0; i < count; i++) {
        uint64_t a = is_xsdt ? *(volatile uint64_t *)(tbl + 36 + i * 8)
                              : *(volatile uint32_t *)(tbl + 36 + i * 4);
        if (a == 0 || a >= 0x100000000ULL) continue;
        const uint8_t *t = (const uint8_t *)(uintptr_t)a;
        if (t[0]=='D' && t[1]=='M' && t[2]=='A' && t[3]=='R') return t;
    }
    return NULL;
}

static int poll_gsts(uint32_t bit, uint32_t toggle_at_start)
{
    (void)toggle_at_start;
    for (int i = 0; i < 200000; i++) {
        if (mmio_r32(VTD_GSTS) & bit) return 0;
    }
    return -1;
}

int vtd_init(void)
{
    const char *rsdp = find_rsdp();
    if (!rsdp) { serial_puts("[VTD] no RSDP found (ACPI scan)\n"); return 1; }
    const uint8_t *dmar = find_dmar(rsdp);
    if (!dmar) { serial_puts("[VTD] no DMAR table (add -device intel-iommu to QEMU)\n"); return 1; }
    /* DMAR: 36B ACPI header + Width(1) Flags(1) Reserved[10] = structures at +48.
       DRHD: Type u16@+0, Length u16@+2, Flags u8@+4, Reserved u8@+5,
       Segment u16@+6, Base u64@+8. (Layout per QEMU acpi-build build_dmar_q35.) */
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
    sptm_set_range((uint64_t)(uintptr_t)vtd_root_page, 4096, SPTM_HV_PRIVATE);
    for (int i = 0; i < 4; i++)
        sptm_set_range((uint64_t)(uintptr_t)vtd_ctx_tables[i], 4096, SPTM_HV_PRIVATE);

    /* Program root table address (legacy mode: SMT bit10 = 0), then SRTP, then TE. */
    mmio_w64(VTD_RTADR, (uint64_t)(uintptr_t)vtd_root_page);
    mmio_w32(VTD_GCMD, GCMD_SRTP);
    if (poll_gsts(GSTS_RTPS, 0) != 0) { serial_puts("[FAIL] VT-d GSTS.RTPS timeout\n"); return -1; }
    mmio_w32(VTD_GCMD, GCMD_SRTP | GCMD_TE);
    if (poll_gsts(GSTS_TES, 0) != 0) { serial_puts("[FAIL] VT-d GSTS.TES timeout\n"); return -1; }

    vtd_ready = 1;
    serial_puts("[PASS] VT-d enabled (GCMD.TE=1, root table programmed, default-deny)\n");
    return 0;
}

int vtd_present(void) { return vtd_ready; }

/* Device-selective context-cache invalidation + global IOTLB flush. */
static void vtd_flush_device(uint16_t bus, uint8_t devfn, uint16_t domain_id)
{
    uint32_t sid = ((uint32_t)bus << 8) | devfn;
    mmio_w64(VTD_CCMD, (1ULL << 63) | (3ULL << 61) |
                        (uint64_t)(domain_id & 0xFFFFu) | ((uint64_t)sid << 16));
    for (int i = 0; i < 200000; i++)
        if (!(mmio_r64(VTD_CCMD) & (1ULL << 63))) break;
    /* Global IOTLB invalidation (IVT | IIRG=global) so a just-quarantined
       device cannot keep a stale translation. */
    mmio_w64(VTD_IOTLB, (1ULL << 63) | (1ULL << 60));
    for (int i = 0; i < 200000; i++)
        if (!(mmio_r64(VTD_IOTLB) & (1ULL << 63))) break;
}

uint64_t vtd_s2_root_pa(void)
{
    if (!vtd_s2_built) {
        uint64_t *pml4 = (uint64_t *)vtd_s2_pml4;
        uint64_t *pdpt = (uint64_t *)vtd_s2_pdpt;
        uint64_t *pd   = (uint64_t *)vtd_s2_pd;
        uint64_t *pt   = (uint64_t *)vtd_s2_pt;
        for (int i = 0; i < 512; i++) { pml4[i] = 0; pdpt[i] = 0; pd[i] = 0; pt[i] = 0; }
        /* 4-level walk for 0x810000: PML4[0] -> PDPT[0] -> PD[0] -> PT[0x10..0x1F]. */
        pml4[0] = (uint64_t)(uintptr_t)vtd_s2_pdpt | 3ULL; /* R|W */
        pdpt[0] = (uint64_t)(uintptr_t)vtd_s2_pd   | 3ULL;
        pd[0]   = (uint64_t)(uintptr_t)vtd_s2_pt   | 3ULL;
        for (uint64_t off = 0; off < VTD_DMA_WINDOW_SIZE; off += 4096) {
            uint64_t pa = VTD_DMA_WINDOW_BASE + off;
            pt[(pa >> 12) & 0x1FF] = pa | 3ULL; /* R|W, identity */
        }
        sptm_set_range((uint64_t)(uintptr_t)vtd_s2_pml4, 4096, SPTM_HV_PRIVATE);
        sptm_set_range((uint64_t)(uintptr_t)vtd_s2_pdpt, 4096, SPTM_HV_PRIVATE);
        sptm_set_range((uint64_t)(uintptr_t)vtd_s2_pd,   4096, SPTM_HV_PRIVATE);
        sptm_set_range((uint64_t)(uintptr_t)vtd_s2_pt,   4096, SPTM_HV_PRIVATE);
        vtd_s2_built = 1;
    }
    return (uint64_t)(uintptr_t)vtd_s2_pml4;
}

int vtd_allow_device(uint16_t bus, uint8_t devfn, uint16_t domain_id, uint64_t s2_root_pa)
{
    if (!vtd_ready || bus >= 4) return -1;
    uint64_t *root = (uint64_t *)vtd_root_page;
    /* Root entry (128-bit): lo = context-table ptr | Present, hi = 0 (legacy). */
    root[bus * 2]     = ((uint64_t)(uintptr_t)vtd_ctx_tables[bus] & ~0xFFFULL) | 1ULL;
    root[bus * 2 + 1] = 0;
    /* Context entry (16 bytes at devfn*16), legacy mode:
       lo: P(1) | TT(0 = multi-level) | SLPTPTR
       hi: AW(2 = 48-bit AGAW, 4-level walk) | DID << 8 */
    uint64_t *ctx = (uint64_t *)(vtd_ctx_tables[bus] + (uint32_t)devfn * 16);
    ctx[0] = 1ULL | (s2_root_pa & ~0xFFFULL);
    ctx[1] = 2ULL | ((uint64_t)(domain_id & 0xFFFFu) << 8);
    vtd_flush_device(bus, devfn, domain_id);
    return 0;
}

void vtd_quarantine_device(uint16_t bus, uint8_t devfn)
{
    if (!vtd_ready || bus >= 4) return;
    uint64_t *ctx = (uint64_t *)(vtd_ctx_tables[bus] + (uint32_t)devfn * 16);
    ctx[0] = 0; /* zero the context entry: present bit cleared (default-deny) */
    ctx[1] = 0;
    vtd_flush_device(bus, devfn, 0);
}

int vtd_ctx_readback(uint16_t bus, uint8_t devfn, uint64_t *lo, uint64_t *hi)
{
    if (!vtd_ready || bus >= 4) return -1;
    uint64_t *ctx = (uint64_t *)(vtd_ctx_tables[bus] + (uint32_t)devfn * 16);
    if (lo) *lo = ctx[0];
    if (hi) *hi = ctx[1];
    return 0;
}

int vtd_apply_verdicts(const void *ring_page)
{
    if (!vtd_ready || !ring_page) return 0;
    const volatile struct verdict_area *va =
        (const volatile struct verdict_area *)((const uint8_t *)ring_page + VERDICT_AREA_OFFSET);
    uint32_t count = va->count;
    if (count > VERDICT_MAX) count = VERDICT_MAX;
    int allowed = 0, quarantined = 0, failed = 0;

    serial_print_hex("[IOMMU] applying device verdicts count=", count);
    serial_puts(va->done ? " done=1\n" : " done=0\n");

    if (count > 0 && !vtd_dma_window_allowed) {
        if (sptm_dma_allow(VTD_DMA_WINDOW_BASE, VTD_DMA_WINDOW_SIZE) == 0) {
            vtd_dma_window_allowed = 1;
            serial_print_hex("[PASS] SPTM DMA window 0x810000..0x820000 state=",
                             (uint64_t)sptm_state_of(VTD_DMA_WINDOW_BASE));
            serial_puts(" (");
            serial_puts(sptm_state_name(sptm_state_of(VTD_DMA_WINDOW_BASE)));
            serial_puts(")\n");
        } else {
            serial_puts("[FAIL] SPTM DMA window transition denied\n");
            failed++;
        }
    }

    uint64_t s2_root = count ? vtd_s2_root_pa() : 0;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t bdf = va->entries[i].bdf;
        uint32_t action = va->entries[i].action;
        uint32_t did = va->entries[i].did;
        uint32_t cls = va->entries[i].class_code;
        uint16_t bus = (uint16_t)((bdf >> 8) & 0xFFu);
        uint8_t devfn = (uint8_t)(bdf & 0xFFu);
        uint64_t lo = ~0ULL, hi = ~0ULL;

        if (action == VERDICT_ALLOW && vtd_dma_window_allowed) {
            if (did == 0) did = 0x10;
            int rc = vtd_allow_device(bus, devfn, (uint16_t)did, s2_root);
            vtd_ctx_readback(bus, devfn, &lo, &hi);
            int ok = (rc == 0) && (lo & 1ULL) &&
                     ((lo & ~0xFFFULL) == (s2_root & ~0xFFFULL)) &&
                     ((hi & 7ULL) == 2ULL) &&
                     (((hi >> 8) & 0xFFFFULL) == (uint64_t)(did & 0xFFFFu));
            serial_puts(ok ? "[PASS] IOMMU allow " : "[FAIL] IOMMU allow ");
            serial_print_hex("bdf=", bdf);
            serial_print_hex(" class=", cls);
            serial_print_hex(" did=", did);
            serial_print_hex(" ctx_lo=", lo);
            serial_print_hex(" ctx_hi=", hi);
            serial_puts("\n");
            if (ok) allowed++; else failed++;
        } else if (action == VERDICT_ALLOW) {
            serial_print_hex("[FAIL] IOMMU allow rejected (no SPTM DMA window) bdf=", bdf);
            serial_puts("\n");
            failed++;
        } else {
            vtd_quarantine_device(bus, devfn);
            vtd_ctx_readback(bus, devfn, &lo, &hi);
            int ok = (lo == 0 && hi == 0);
            serial_puts(ok ? "[PASS] IOMMU quarantine " : "[FAIL] IOMMU quarantine ");
            serial_print_hex("bdf=", bdf);
            serial_print_hex(" class=", cls);
            serial_print_hex(" ctx_lo=", lo);
            serial_print_hex(" ctx_hi=", hi);
            serial_puts("\n");
            if (ok) quarantined++; else failed++;
        }
    }

    if (failed == 0 && count > 0 && (allowed + quarantined) == (int)count) {
        serial_print_hex("[PASS] IOMMU GATEKEEPER COMPLETE: allowed=", (uint64_t)allowed);
        serial_print_hex(" quarantined=", (uint64_t)quarantined);
        serial_print_hex(" s2_root=", s2_root);
        serial_puts("\n");
    } else {
        serial_puts("[FAIL] IOMMU GATEKEEPER incomplete\n");
    }
    return allowed + quarantined;
}

int vtd_poll_faults(void)
{
    if (!vtd_ready) return 0;
    uint32_t fsts = mmio_r32(VTD_FSTS);
    if (fsts == 0) return 0;
    serial_puts("[VTD] fault status=");
    serial_print_hex("", fsts); serial_puts("\n");
    mmio_w32(VTD_FSTS, fsts); /* W1C clear reported bits */
    return 1;
}
