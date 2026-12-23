#pragma once
#include <stdint.h>

/* AMD-Vi (AMD IOMMU, IVRS) driver for QEMU amd-iommu — strict per-device mode:
 *  - ACPI IVRS is parsed for the first IVHD unit's MMIO base and the IOMMU's
 *    own PCI requester ID;
 *  - Device Table (65,536 entries, 2 MiB), Command Buffer (256 entries, 4 KiB)
 *    and Event Log (1,024 entries, 16 KiB) live in HV_PRIVATE RAM and are
 *    registered with the SPTM ownership map;
 *  - every possible PCIe requester ID starts default-deny: V=1, TV=1,
 *    Mode=4 (4-level I/O page table), an empty shared root table and IR|IW
 *    (permission bits are ANDed down the walk; an empty table faults);
 *  - every probed endpoint is moved into its own domain (DOMID 0x100+slot)
 *    with its own 4-page 4-level I/O page table (L3 root, L2, L1, L0 leaf);
 *    INVALIDATE_DEVTAB_ENTRY switches QEMU's per-device address space to
 *    translation mode;
 *  - ALLOW grants only explicitly listed 4 KiB pages into that device's own
 *    leaf table + SPTM DMA_ALLOWED; QUARANTINE keeps the empty table, clears
 *    the PCI command register (I/O + memory + bus-master) and blocks DMA;
 *  - Event Log IOPF (code 2) / devtab events are decoded (device ID, event
 *    code, IOVA, read/write), pushed to the trap ring, and revoke + PCI-block
 *    the offending device; grants carry an ACPI PM timer TTL and are revoked,
 *    blocked and reported on expiry;
 *  - the IOMMU's own PCI function (IVHD DeviceID) is never handed to the
 *    endpoint gatekeeper so its command register is never cleared.
 *
 * Limits (documented honestly): bus 0..255 all 65,536 BDFs are covered by the
 * Device Table, but only 32 endpoints are tracked with dedicated page tables
 * (probe scans bus 0), 4 KiB leaf pages, one 2 MiB IOVA region per device slot
 * starting at 0x4000000 with explicit page grants. Verified only against QEMU
 * TCG's amd-iommu model; real-silicon AMD-Vi is unverified here. QEMU requires
 * dma-remap=on for translation to be applied (default dma-remap=off keeps
 * every device in passthrough). Register/DTE/command/event layouts follow the
 * AMD I/O Virtualization Technology specification and QEMU 10.2.1
 * hw/i386/amd_iommu.{c,h}. */

/* Returns 0 = enabled, 1 = no IVRS/IVHD found (note printed), -1 = error. */
int amdvi_init(void);
int amdvi_present(void);

/* True when bus:devfn is the AMD-Vi PCI function itself (IVHD DeviceID). */
int amdvi_is_self_device(uint8_t bus, uint8_t devfn);

/* Place an endpoint in its own empty 4-level I/O page-table domain
 * (DTE V=1, TV=1, Mode=4, unique DOMID, empty root) and issue
 * INVALIDATE_DEVTAB_ENTRY. Idempotent. Returns slot (>=0) or -1. */
int amdvi_stage_device(uint8_t bus, uint8_t devfn);

/* Read back the 32-byte Device Table Entry (4 qwords). 0 ok, -1 out of range. */
int amdvi_dte_readback(uint8_t bus, uint8_t devfn, uint64_t dte[4]);

/* Explicit per-device 4 KiB grant: SPTM GUEST_DATA -> DMA_ALLOWED, install the
 * leaf PTE in this slot's own L0 table, invalidate the domain. 0 ok, -1 error. */
int amdvi_grant_page(int slot, uint32_t page_idx, uint64_t pa);

/* QUARANTINE: revoke any grant, keep the empty staging table, clear the PCI
 * command register (I/O + memory + bus-master). Returns resulting PCI cmd
 * (or -1 on bad slot). */
int amdvi_quarantine_device(int slot);

/* Apply Dom1 device verdicts from the shared ring page: ALLOW -> explicit
 * per-device 4 KiB grant + SPTM DMA_ALLOWED; QUARANTINE -> revoke any grant,
 * keep the empty table, PCI-block. Returns number of verdicts applied. */
int amdvi_apply_verdicts(const void *ring_page);

/* Poll the Event Log: decode events, push RING_TYPE_DMA_FAULT for IOPFs,
 * revoke grants + PCI-block the offending endpoint. Returns events handled. */
int amdvi_poll_faults(void);

/* Expire grants whose TTL elapsed: revoke, restore SPTM ownership, PCI-block,
 * push RING_TYPE_DMA_GRANT_EXPIRED. Returns number expired. */
int amdvi_tick(void);
/* Refresh a device's grant TTL (0 ok, -1 not granted). */
int amdvi_refresh_grant(uint16_t bdf);
/* Wait for the first grant TTL to elapse, then call amdvi_tick() and verify
 * that all allowed devices were revoked, blocked and SPTM-restored. */
int amdvi_verify_expiry(void);

/* Verification only: program QEMU's edu device to DMA from an IOVA that is
 * not mapped in its staging page table, then poll/handle the real AMD-Vi
 * IOPF event. No-op (returns 0) when no edu device is present. */
int amdvi_selftest_fault(void);
