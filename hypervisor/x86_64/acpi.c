#include <stdint.h>
#include <stddef.h>
#include "acpi.h"

/* ACPI discovery extracted from the VT-d bring-up (same fw_cfg / EBDA / RAM
 * scan that was verified under OVMF; see README-x86.md for the PVH caveat). */

static uint64_t acpi_rsdp_cached;
static int acpi_rsdp_scanned;

static int rsdp_checksum_ok(const char *p)
{
    uint32_t sum = 0;
    for (int i = 0; i < 20; i++) sum += (uint8_t)p[i];
    return (sum % 256) == 0;
}

/* fw_cfg PIO reader (ports 0x510/0x511): fetch a named file into buf. */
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

static const char *find_rsdp_raw(void)
{
    const char *fw = find_rsdp_fwcfg();
    if (fw) return fw;
    /* 1) EBDA (BIOS boot) and low 1 MiB. */
    uint16_t ebda_seg_val;
    __asm__ volatile("movw 0x40e, %0" : "=r"(ebda_seg_val));
    uint32_t bases[2];
    bases[0] = ((uint32_t)ebda_seg_val) << 4;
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

const uint8_t *acpi_find_rsdp(void)
{
    if (!acpi_rsdp_scanned) {
        acpi_rsdp_cached = (uint64_t)(uintptr_t)find_rsdp_raw();
        acpi_rsdp_scanned = 1;
    }
    return (const uint8_t *)(uintptr_t)acpi_rsdp_cached;
}

const uint8_t *acpi_find_table(const uint8_t *rsdp, const char sig[4])
{
    if (!rsdp) return NULL;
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
        if (t[0]==(uint8_t)sig[0] && t[1]==(uint8_t)sig[1] &&
            t[2]==(uint8_t)sig[2] && t[3]==(uint8_t)sig[3]) return t;
    }
    return NULL;
}

uint16_t acpi_pm_timer_port(void)
{
    const uint8_t *fadt = acpi_find_table(acpi_find_rsdp(), "FACP");
    if (!fadt) return 0;
    uint32_t len = *(volatile uint32_t *)(fadt + 4);
    if (len < 80) return 0;
    uint32_t blk = *(volatile uint32_t *)(fadt + 76); /* PM_TMR_BLK */
    if (blk == 0 || blk > 0xFFFFu) return 0;
    return (uint16_t)blk;
}

uint32_t acpi_pm_timer_read(uint16_t port)
{
    uint32_t v;
    __asm__ volatile("inl %1,%0" : "=a"(v) : "d"(port));
    return v & 0x00FFFFFFu; /* 24-bit counter, 3.579545 MHz */
}
