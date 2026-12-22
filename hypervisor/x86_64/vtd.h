#pragma once
#include <stdint.h>

/* Intel VT-d (DMAR) minimal driver for QEMU intel-iommu:
 * discover DRHD via ACPI DMAR, program legacy root table in HV_PRIVATE RAM,
 * enable translation (GCMD.SRTP then TE), default-deny (zeroed root/context).
 * Register offsets/bits per Intel VT-d spec (cross-checked vs QEMU
 * hw/i386/intel_iommu_internal.h). */

/* Returns 0 = enabled, 1 = no DMAR/unit found (note printed), -1 = error. */
int vtd_init(void);
/* Allow a device (bus:devfn) DMA via second-level root at s2_root_pa (must be
 * frames marked DMA_ALLOWED in SPTM by caller). 0 ok, -1 denied/error. */
int vtd_allow_device(uint16_t bus, uint8_t devfn, uint16_t domain_id, uint64_t s2_root_pa);
/* Hardware quarantine: zero the device context entry + device flush. */
void vtd_quarantine_device(uint16_t bus, uint8_t devfn);
/* Poll fault status; prints + clears; returns fault count this call. */
int vtd_poll_faults(void);
int vtd_present(void);
