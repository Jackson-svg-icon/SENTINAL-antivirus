#pragma once
#include <stdint.h>

/* SPTM page-ownership engine (shared x86_64 EPT / ARM64 stage-2, pure C).
 * Central authority for who owns every 4 KiB frame in [0, SPTM_MAX_PHYS).
 * Hypervisor builders mark frames as they program second-level tables;
 * violation checks consult this table in trap handlers. */

enum sptm_state {
    SPTM_FREE = 0,
    SPTM_DOM0_DATA,
    SPTM_DOM0_KERNEL_RX,
    SPTM_DOM0_PT,
    SPTM_DOM1_BOT_PRIVATE,
    SPTM_DMA_ALLOWED,
    SPTM_HV_PRIVATE,
};

#define SPTM_MAX_PHYS (2ULL * 1024 * 1024 * 1024)
#define SPTM_FRAME_COUNT (SPTM_MAX_PHYS / 4096ULL)

void sptm_init(void);
/* Set range state with transition rules. Returns 0 ok, -1 violation (counted). */
int sptm_set_range(uint64_t base, uint64_t len, enum sptm_state state);
/* DMA gate: only via these (DOM0_DATA/FREE -> DMA_ALLOWED -> DOM0_DATA). */
int sptm_dma_allow(uint64_t base, uint64_t len);
int sptm_dma_revoke(uint64_t base, uint64_t len);
enum sptm_state sptm_state_of(uint64_t pa);
/* Guest/DMA access check: 0 = allowed, -1 = violation (counted, state in *state_out). */
int sptm_check_access(uint64_t pa, int is_write, int is_dma, enum sptm_state *state_out);
uint64_t sptm_violations(void);
const char *sptm_state_name(enum sptm_state s);
