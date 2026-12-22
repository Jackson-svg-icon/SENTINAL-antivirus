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

static inline uint32_t pci_addr(uint8_t bus, uint8_t devfn, uint8_t offset)
{
    return 0x80000000u | ((uint32_t)bus << 16) |
           ((uint32_t)devfn << 8) | (uint32_t)(offset & 0xFC);
}

uint32_t pci_cfg_read32(uint8_t bus, uint8_t devfn, uint8_t offset)
{
    pci_outl(PCI_CONFIG_ADDR, pci_addr(bus, devfn, offset));
    return pci_inl(PCI_CONFIG_DATA);
}

void pci_cfg_write32(uint8_t bus, uint8_t devfn, uint8_t offset, uint32_t val)
{
    pci_outl(PCI_CONFIG_ADDR, pci_addr(bus, devfn, offset));
    pci_outl(PCI_CONFIG_DATA, val);
}

uint16_t pci_get_command(uint8_t bus, uint8_t devfn)
{
    return (uint16_t)(pci_cfg_read32(bus, devfn, 0x04) & 0xFFFFu);
}

void pci_set_command(uint8_t bus, uint8_t devfn, uint16_t cmd)
{
    uint32_t old = pci_cfg_read32(bus, devfn, 0x04);
    pci_cfg_write32(bus, devfn, 0x04, (old & 0xFFFF0000u) | (uint32_t)cmd);
}

uint16_t pci_block_device(uint8_t bus, uint8_t devfn)
{
    uint16_t cmd = pci_get_command(bus, devfn);
    cmd &= (uint16_t)~(PCI_CMD_IO_SPACE | PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER);
    pci_set_command(bus, devfn, cmd);
    return pci_get_command(bus, devfn);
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
