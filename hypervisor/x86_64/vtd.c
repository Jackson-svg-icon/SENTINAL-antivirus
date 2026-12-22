#include <stdint.h>
#include <stddef.h>
#include "serial.h"
#include "vtd.h"
#include "../common/sptm.h"

/* Register offsets (Intel VT-d spec; QEMU intel_iommu_internal.h agrees). */
#define VTD_CAP   0x08
#define VTD_ECAP  0x10
#define VTD_GCMD  0x18
#define VTD_GSTS  0x1C
#define VTD_RTADR 0x20
#define VTD_CCMD  0x28
#define VTD_FSTS  0x34
#define VTD_FECTL 0x38

#define GCMD_TE    (1u << 31)
#define GCMD_SRTP  (1u << 30)
#define GSTS_TES   (1u << 31)
#define GSTS_RTPS  (1u << 30)
#define FSTS_FED   (1u << 0)

static volatile uint8_t *vtd_base;
static uint8_t vtd_root_page[4096] __attribute__((aligned(4096)));
static uint8_t vtd_ctx_tables[4][4096] __attribute__((aligned(4096)));
static int vtd_ready;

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
        if (rsdp_checksum_ok((const char *)fwcfg_rsdp_buf))
            return (const char *)fwcfg_rsdp_buf;
        return NULL;
    }
    return NULL;
}

static const char *find_rsdp(void)
{
    const char *fw = find_rsdp_fwcfg();
    if (fw) return fw;
    /* 1) EBDA (BIOS boot) and low 1 MiB. 2) RAM scan (PVH/firmware-less boot:
       QEMU places ACPI tables near top of guest RAM, no EBDA setup). */
    volatile uint16_t *ebda_seg = (volatile uint16_t *)0x40E;
    uint32_t bases[2];
    bases[0] = ((uint32_t)*ebda_seg) << 4;
    bases[1] = 0xE0000;
    for (int b = 0; b < 2; b++) {
        for (uint32_t off = 0; off < 0x10000; off += 16) {
            const char *p = (const char *)(uintptr_t)(bases[b] + off);
            if (p[0]=='R' && p[1]=='S' && p[2]=='D' && p[3]==' ' &&
                p[4]=='P' && p[5]=='T' && p[6]=='R' && p[7]==' ' && rsdp_checksum_ok(p))
                return p;
            if (b == 0 && off > 0x400) break; /* EBDA is ~1 KiB */
        }
    }
    for (uint64_t addr = 0x100000ULL; addr < 0x8000000ULL; addr += 16) {
        const char *p = (const char *)(uintptr_t)addr;
        if (p[0]=='R' && p[1]=='S' && p[2]=='D' && p[3]==' ' &&
            p[4]=='P' && p[5]=='T' && p[6]=='R' && p[7]==' ' && rsdp_checksum_ok(p))
            return p;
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

int vtd_allow_device(uint16_t bus, uint8_t devfn, uint16_t domain_id, uint64_t s2_root_pa)
{
    if (!vtd_ready || bus >= 4) return -1;
    uint64_t *root = (uint64_t *)vtd_root_page;
    /* Root entry (128-bit): low64 = context-table ptr | Present. */
    root[bus * 2] = ((uint64_t)(uintptr_t)vtd_ctx_tables[bus] & ~0xFFFULL) | 1ULL;
    root[bus * 2 + 1] = 0;
    /* Context entry (16 bytes at devfn): P | DID<<8 | second-level root (SSPTPTR). */
    uint64_t *ctx = (uint64_t *)(vtd_ctx_tables[bus] + (uint32_t)devfn * 16);
    ctx[0] = 1ULL /* P */ | ((uint64_t)(domain_id & 0xFF) << 8) | (s2_root_pa & ~0xFFFULL);
    ctx[1] = 0;
    /* Device-selective context flush: CCMD ICC | CIRG=device(3<<61) | DID | SID<<16. */
    uint32_t sid = ((uint32_t)bus << 8) | devfn;
    mmio_w64(VTD_CCMD, (1ULL << 63) | (3ULL << 61) | (uint64_t)(domain_id & 0xFF) | ((uint64_t)sid << 16));
    for (int i = 0; i < 200000; i++) if (!(mmio_r64(VTD_CCMD) & (1ULL << 63))) break;
    return 0;
}

void vtd_quarantine_device(uint16_t bus, uint8_t devfn)
{
    if (!vtd_ready || bus >= 4) return;
    uint64_t *ctx = (uint64_t *)(vtd_ctx_tables[bus] + (uint32_t)devfn * 16);
    ctx[0] = 0; /* zero the context entry: present bit cleared */
    ctx[1] = 0;
    uint32_t sid = ((uint32_t)bus << 8) | devfn;
    mmio_w64(VTD_CCMD, (1ULL << 63) | (3ULL << 61) | ((uint64_t)sid << 16));
    for (int i = 0; i < 200000; i++) if (!(mmio_r64(VTD_CCMD) & (1ULL << 63))) break;
    serial_puts("[VTD] quarantined device context zeroed+flushed\n");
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
