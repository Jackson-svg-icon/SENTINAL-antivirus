#pragma once
#include <stdint.h>

/* Intel VT-d (DMAR) driver for QEMU intel-iommu — strict per-device mode:
 *  - root + context tables in HV_PRIVATE RAM, zeroed = default-deny;
 *  - every probed device is placed in its own staging domain (per-device
 *    4-level second-level table, all entries non-present, unique DID);
 *  - ALLOW grants only explicitly listed 4 KiB pages into that device's own
 *    second-level table (no shared identity domain, no pass-through);
 *  - QUARANTINE keeps the empty staging domain and clears the PCI command
 *    register (I/O + memory + bus-master) so the device cannot initiate DMA;
 *  - a translation fault is decoded from FRCD (0x220/0x228: SID, reason,
 *    faulting IOVA, read/write), pushed to the trap ring, revokes all grants
 *    and blocks the offending device;
 *  - grants carry a TTL (ACPI PM timer); vtd_tick() revokes + blocks expired
 *    grants and notifies Dom1 through the ring.
 *
 * Limits (documented honestly): bus 0..3 context tables only (probe scans
 * bus 0), up to 32 tracked devices, 4 KiB second-level pages, one 2 MiB IOVA
 * region per device with explicit page grants. Register offsets/bits per
 * Intel VT-d spec and QEMU hw/i386/intel_iommu_internal.h (FRCD at 0x220). */

/* Returns 0 = enabled, 1 = no DMAR/unit found (note printed), -1 = error. */
int vtd_init(void);
int vtd_present(void);

/* Place a device in its own empty staging domain (context entry present,
 * per-device second-level table with no mappings). Idempotent.
 * Returns the device slot (>=0) or -1 on error/table full. */
int vtd_stage_device(uint8_t bus, uint8_t devfn);

/* Read back the 16-byte context entry for bus:devfn (0 ok, -1 out of range). */
int vtd_ctx_readback(uint8_t bus, uint8_t devfn, uint64_t *lo, uint64_t *hi);

/* Apply Dom1 device verdicts from the shared ring page: ALLOW -> explicit
 * per-device grant + SPTM DMA_ALLOWED; QUARANTINE -> keep staging, revoke
 * any grant, PCI-block. Returns number of verdicts applied. */
int vtd_apply_verdicts(const void *ring_page);

/* Poll FRCD translation faults: decode (SID, reason, IOVA, R/W), push a
 * RING_TYPE_DMA_FAULT record, revoke grants + block the device. Returns the
 * number of fault records handled. */
int vtd_poll_faults(void);

/* Expire grants whose TTL elapsed: revoke, restore SPTM ownership, PCI-block,
 * push RING_TYPE_DMA_GRANT_EXPIRED. Returns number expired. */
int vtd_tick(void);
/* Refresh a device's grant TTL (0 ok, -1 not granted). */
int vtd_refresh_grant(uint16_t bdf);
/* Wait for the first grant TTL to elapse, then call vtd_tick() and verify
 * that all allowed devices were revoked, blocked and SPTM-restored. */
int vtd_verify_expiry(void);

/* Verification only: program QEMU's edu device to DMA from an IOVA that is
 * not granted in its staging domain, then poll/handle the real VT-d fault.
 * No-op (returns 0) when no edu device is present. */
int vtd_selftest_fault(void);
