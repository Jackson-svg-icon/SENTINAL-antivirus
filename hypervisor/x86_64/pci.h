#pragma once
#include <stdint.h>

/* Minimal PCI configuration-space access via legacy I/O ports 0xCF8/0xCFC
 * (mechanism #1). Used to enumerate bus 0 devices for the IOMMU gatekeeper
 * probe and to enforce quarantine by clearing a device's command register
 * (I/O, memory space and bus-master enable). No driver, no BAR programming. */

struct pci_device {
    uint8_t bus;
    uint8_t devfn;
    uint16_t vendor;
    uint16_t device;
    uint8_t revision;
    uint8_t prog_if;
    uint8_t subclass;
    uint8_t base_class;
};

uint32_t pci_cfg_read32(uint8_t bus, uint8_t devfn, uint8_t offset);
void pci_cfg_write32(uint8_t bus, uint8_t devfn, uint8_t offset, uint32_t val);

/* PCI command register (offset 0x04, low 16 bits). */
#define PCI_CMD_IO_SPACE   (1u << 0)
#define PCI_CMD_MEM_SPACE  (1u << 1)
#define PCI_CMD_BUS_MASTER (1u << 2)
uint16_t pci_get_command(uint8_t bus, uint8_t devfn);
void pci_set_command(uint8_t bus, uint8_t devfn, uint16_t cmd);

/* Hardware quarantine: clear I/O, memory-space and bus-master enable, then
 * read back the command register. Returns the resulting command register. */
uint16_t pci_block_device(uint8_t bus, uint8_t devfn);

/* Enumerate bus 0 (all 256 devfn), returning the number of present devices
 * written to out[] (vendor != 0xFFFF), capped at max. */
int pci_scan_bus0(struct pci_device *out, int max);
