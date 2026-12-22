#pragma once
#include <stdint.h>

/* Minimal PCI configuration-space access via legacy I/O ports 0xCF8/0xCFC
 * (mechanism #1). Used only to enumerate bus 0 devices for the IOMMU
 * gatekeeper probe; no driver, no BAR programming. */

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

/* Enumerate bus 0 (all 256 devfn), returning the number of present devices
 * written to out[] (vendor != 0xFFFF), capped at max. */
int pci_scan_bus0(struct pci_device *out, int max);
