#pragma once
#include <stdint.h>

/* SPTM page-ownership engine (shared x86_64 EPT/NPT / ARM64 stage-2, pure C).
 * Central authority for who owns every 4 KiB frame in [0, SPTM_MAX_PHYS).
 * Hypervisor builders mark frames as they program second-level tables;
 * violation checks consult this table in trap handlers.
 *
 * SPTM v2: 4 KiB guest page tables + page-ownership validator. The validator
 * composes the guest page table with the second-level table (NPT/EPT) and
 * enforces per-owner permission invariants (no writable code, no executable
 * data, guest page-table pages read-only in the second-level table). */

enum sptm_state {
    SPTM_FREE = 0,
    SPTM_GUEST_DATA,     /* guest data: RW NX in NPT/EPT */
    SPTM_GUEST_CODE,     /* guest code: R+X in NPT/EPT */
    SPTM_GUEST_PT,       /* guest page-table page: R-only NX in NPT/EPT */
    SPTM_AI_PRIVATE,     /* Dom1 watchdog private code/data/ring */
    SPTM_DMA_ALLOWED,    /* GUEST_DATA temporarily granted to one IOMMU device */
    SPTM_HV_PRIVATE,     /* hypervisor RAM: never mapped to any guest or DMA */
};

#define SPTM_MAX_PHYS (2ULL * 1024 * 1024 * 1024)
#define SPTM_FRAME_COUNT (SPTM_MAX_PHYS / 4096ULL)

/* Result of one composed guest-PT + NPT/EPT validation pass. */
struct sptm_pt_check {
    uint64_t leaves;      /* present guest leaf PTEs visited */
    uint64_t mapped;      /* leaves with a present second-level translation */
    uint64_t dead;        /* leaves whose second-level translation is absent */
    uint64_t violations;  /* invariant failures (also counted globally) */
    uint64_t err_gva;     /* first failing guest virtual address */
    uint64_t err_code;    /* first failure reason (enum sptm_validate_err) */
};

enum sptm_validate_err {
    SPTM_VALIDATE_OK = 0,
    SPTM_VALIDATE_ROOT_NOT_PT = 1,   /* guest root page not owned GUEST_PT */
    SPTM_VALIDATE_TABLE_NOT_PT = 2,  /* guest intermediate table not GUEST_PT */
    SPTM_VALIDATE_GUEST_PS = 3,      /* huge page (PS=1) in guest table */
    SPTM_VALIDATE_GUEST_LEAF = 4,    /* guest leaf missing P/RW/A/D or reserved bits */
    SPTM_VALIDATE_L2_PS = 5,         /* huge page (PS=1) in NPT/EPT: 4K only */
    SPTM_VALIDATE_L2_TABLE = 6,      /* bad second-level table pointer */
    SPTM_VALIDATE_OWNER = 7,         /* frame ownership not allowed in this domain */
    SPTM_VALIDATE_GUEST_PERM = 8,    /* guest leaf permission mismatch for owner */
    SPTM_VALIDATE_L2_PERM = 9,       /* NPT/EPT permission mismatch for owner */
};

void sptm_init(void);
/* Set range state with transition rules. Returns 0 ok, -1 violation (counted). */
int sptm_set_range(uint64_t base, uint64_t len, enum sptm_state state);
/* DMA gate: only via these (FREE/GUEST_DATA -> DMA_ALLOWED -> GUEST_DATA). */
int sptm_dma_allow(uint64_t base, uint64_t len);
int sptm_dma_revoke(uint64_t base, uint64_t len);
enum sptm_state sptm_state_of(uint64_t pa);
/* Guest/DMA access check: 0 = allowed, -1 = violation (counted, state in *state_out). */
int sptm_check_access(uint64_t pa, int is_write, int is_dma, enum sptm_state *state_out);
/* Validate guest 4-level 4K page tables (root at guest_root_pa) composed with
 * the 4-level NPT/EPT at l2_root_pa. domain: 0 = Dom0, 1 = Dom1 watchdog.
 * l2_is_ept: 0 = AMD NPT, 1 = Intel EPT. Returns 0 if no violations, -1 else. */
int sptm_validate_guest_pt(uint64_t guest_root_pa, uint64_t l2_root_pa,
                           int domain, int l2_is_ept,
                           struct sptm_pt_check *out);
uint64_t sptm_violations(void);
const char *sptm_state_name(enum sptm_state s);
