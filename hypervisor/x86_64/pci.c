#include <stdint.h>
#include "pci.h"

#define PCI_CONFIG_ADDR 0xCF8
#define PCI_CONFIG_DATA 0xCFC

static inline void pci_outl(uint16_t port, uint32_t v)
{
    __asm__ volatile("outl %0,%1" :: "a"(v), "d"(port));
}

static inline uint32_t pci_inl(uint16_t port)
{
    uint32_t v;
    __asm__ volatile("inl %1,%0" : "=a"(v) : "d"(port));
    return v;
}

uint32_t pci_cfg_read32(uint8_t bus, uint8_t devfn, uint8_t offset)
{
    uint32_t addr = 0x80000000u | ((uint32_t)bus << 16) |
                    ((uint32_t)devfn << 8) | (uint32_t)(offset & 0xFC);
    pci_outl(PCI_CONFIG_ADDR, addr);
    return pci_inl(PCI_CONFIG_DATA);
}

int pci_scan_bus0(struct pci_device *out, int max)
{
    int n = 0;
    for (uint32_t devfn = 0; devfn < 256 && n < max; devfn++) {
        uint32_t id = pci_cfg_read32(0, (uint8_t)devfn, 0x00);
        uint16_t vendor = (uint16_t)(id & 0xFFFFu);
        if (vendor == 0xFFFFu) continue;
        uint32_t cls = pci_cfg_read32(0, (uint8_t)devfn, 0x08);
        out[n].bus = 0;
        out[n].devfn = (uint8_t)devfn;
        out[n].vendor = vendor;
        out[n].device = (uint16_t)(id >> 16);
        out[n].revision = (uint8_t)(cls & 0xFFu);
        out[n].prog_if = (uint8_t)((cls >> 8) & 0xFFu);
        out[n].subclass = (uint8_t)((cls >> 16) & 0xFFu);
        out[n].base_class = (uint8_t)((cls >> 24) & 0xFFu);
        n++;
    }
    return n;
}
