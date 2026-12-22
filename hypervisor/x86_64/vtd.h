#pragma once
#include <stdint.h>

/* Intel VT-d (DMAR) minimal driver for QEMU intel-iommu:
 * discover DRHD via ACPI DMAR, program legacy root table in HV_PRIVATE RAM,
 * enable translation (GCMD.SRTP then TE), default-deny (zeroed root/context).
 * Register offsets/bits per Intel VT-d spec (cross-checked vs QEMU
 * hw/i386/intel_iommu_internal.h and Linux drivers/iommu/intel). */

/* Returns 0 = enabled, 1 = no DMAR/unit found (note printed), -1 = error. */
int vtd_init(void);
/* Allow a device (bus:devfn) DMA via second-level root at s2_root_pa.
 * Legacy-mode context entry: lo = P | TT(0=multi-level) | SLPTPTR,
 * hi = AW(2 = 48-bit AGAW, 4-level) | DID<<8. 0 ok, -1 denied/error. */
int vtd_allow_device(uint16_t bus, uint8_t devfn, uint16_t domain_id, uint64_t s2_root_pa);
/* Hardware quarantine: zero the device context entry + device/global flush. */
void vtd_quarantine_device(uint16_t bus, uint8_t devfn);
/* Read back the 16-byte context entry for bus:devfn (0 ok, -1 out of range). */
int vtd_ctx_readback(uint16_t bus, uint8_t devfn, uint64_t *lo, uint64_t *hi);
/* Physical address of the shared second-level root (single 64 KiB identity
 * window 0x810000..0x820000, 4 KiB pages, RW); builds it on first call. */
uint64_t vtd_s2_root_pa(void);
/* Apply Dom1 device verdicts stored in the shared ring page (at offset
 * VERDICT_AREA_OFFSET): ALLOW -> context entry + S2 window + SPTM DMA_ALLOWED;
 * QUARANTINE -> zeroed context entry. Returns number of verdicts applied. */
int vtd_apply_verdicts(const void *ring_page);
/* Poll fault status; prints + clears; returns fault count this call. */
int vtd_poll_faults(void);
int vtd_present(void);
