#pragma once
#include <stdint.h>

/* SENTINEL SPTM (shared x86_64 NPT/EPT and ARM64 stage-2 ownership metadata,
 * pure C). One authority for the state of every 4 KiB frame in
 * [0, SPTM_MAX_PHYS): owner class, monotonic generation and (for DMA grants)
 * the single device that owns the grant.
 *
 * SPTM v3:
 *   - actor-gated ownership transitions (only HV_CORE provisions; AI cannot
 *     mutate ownership; guest requests are restricted to SEAL_RX/UNSEAL_RW on
 *     already-owned guest pages and require the current generation);
 *   - per-frame generation counters detect stale metadata/TOCTOU transitions;
 *     a frame at generation 0xFFFF refuses further transitions (no wrap);
 *   - DMA grants are owned by one device id and can only be revoked by that
 *     device; grants are restricted to GUEST_DATA frames and always return
 *     them to GUEST_DATA;
 *   - safe reclamation scrubs GUEST_DATA bytes and refuses all protected,
 *     locked or DMA-owned states;
 *   - validator checks L2 table pages are HV_PRIVATE, detects orphan
 *     GUEST_PT ownership metadata and cycles, and verifies composed
 *     guest-PT + NPT/EPT permissions.
 *
 * SPTM is metadata plus validation, not a hardware feature: enforcement comes
 * from the platform's host stage-1 page tables, second-level (NPT/EPT or EL2
 * stage-2) translations, and real IOMMU translations. */

enum sptm_state {
    SPTM_FREE = 0,
    SPTM_GUEST_DATA,     /* guest data: RW NX in NPT/EPT */
    SPTM_GUEST_CODE,     /* guest code: R+X in NPT/EPT */
    SPTM_GUEST_PT,       /* guest page-table page: R-only NX in NPT/EPT */
    SPTM_AI_PRIVATE,     /* Dom1 watchdog private code/data/ring */
    SPTM_DMA_ALLOWED,    /* GUEST_DATA temporarily granted to one IOMMU device */
    SPTM_HV_PRIVATE,     /* hypervisor RAM: never mapped to any guest or DMA */
};

enum sptm_actor {
    SPTM_ACTOR_HV_CORE = 1,      /* boot/provisioning code only */
    SPTM_ACTOR_HV_IOMMU = 2,     /* IOMMU grant/revoke path */
    SPTM_ACTOR_HV_RECLAIM = 3,   /* safe reclamation path */
    SPTM_ACTOR_GUEST_REQUEST = 4,/* EL2 monitor acting on guest request */
    SPTM_ACTOR_AI = 5,           /* Dom1 watchdog/AI domain: never authorized */
};

/* Restricted operations the EL2 monitor may perform on a guest request. */
enum sptm_request_op {
    SPTM_REQ_QUERY = 0,
    SPTM_REQ_SEAL_RX = 1,    /* GUEST_DATA -> GUEST_CODE (W^X) */
    SPTM_REQ_UNSEAL_RW = 2,  /* GUEST_CODE -> GUEST_DATA (controlled) */
};

#define SPTM_MAX_PHYS (2ULL * 1024 * 1024 * 1024)
#define SPTM_FRAME_COUNT (SPTM_MAX_PHYS / 4096ULL)
#define SPTM_DMA_OWNER_LEGACY 65535u   /* only the legacy 2-arg DMA API uses this */

/* Result of one composed guest-PT + NPT/EPT validation pass. */
struct sptm_pt_check {
    uint64_t leaves;      /* present guest leaf PTEs visited */
    uint64_t mapped;      /* leaves with a present second-level translation */
    uint64_t dead;        /* leaves whose second-level translation is absent */
    uint64_t tables;      /* distinct GUEST_PT table pages reachable from root */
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
    SPTM_VALIDATE_L2_TABLE_OWNER = 10, /* L2 table page not HV_PRIVATE */
    SPTM_VALIDATE_ORPHAN_PT = 11,    /* GUEST_PT frame in window unreachable from root */
    SPTM_VALIDATE_TOO_MANY_TABLES = 12, /* PT table count exceeds validator bound */
    SPTM_VALIDATE_PT_CYCLE = 13,     /* same PT table page reachable twice */
    SPTM_VALIDATE_BAD_WINDOW = 14,   /* PT ownership window misaligned/out of range */
};

struct sptm_stats {
    uint64_t transitions;  /* accepted ownership state changes */
    uint64_t dma_grants;
    uint64_t dma_revokes;
    uint64_t reclaims;
    uint64_t scrub_bytes;
    uint64_t denied;       /* rejected transition/request attempts */
    uint64_t gen_exhausted;/* fail-closed refusals at generation 0xFFFF */
};

void sptm_init(void);

/* Set ownership of a range. Only SPTM_ACTOR_HV_CORE may provision; locked
 * states (HV_PRIVATE, AI_PRIVATE, GUEST_CODE, GUEST_PT) allow only idempotent
 * re-marks; DMA_ALLOWED and FREE are not valid targets here. Returns 0 ok,
 * -1 rejected (violation counted, no partial mutation). */
int sptm_set_range_as(uint64_t base, uint64_t len, enum sptm_state state,
                      enum sptm_actor actor);
int sptm_set_range(uint64_t base, uint64_t len, enum sptm_state state);

/* Generation-checked transition (compare-and-swap over a range): every frame
 * must match expect_state and expect_gen, and the transition must be legal
 * for actor. Fails closed without mutation on any mismatch. */
int sptm_transition_checked(uint64_t base, uint64_t len,
                            enum sptm_state expect_state, uint16_t expect_gen,
                            enum sptm_state new_state, enum sptm_actor actor,
                            uint16_t *new_gen_out);

/* Restricted guest memory-protection request evaluated by the EL2 monitor.
 * Only page-aligned ranges in GUEST_DATA/GUEST_CODE can move between those two
 * states, only with the current generation, and only via SEAL_RX/UNSEAL_RW.
 * Any other op/state/actor is rejected without mutation. */
int sptm_guest_request(uint64_t base, uint64_t len, int op,
                       uint16_t expect_gen, uint16_t *new_gen_out);

/* Device-owned DMA gates: GUEST_DATA -> DMA_ALLOWED (single device owner) and
 * back. device_id must be non-zero. Wrong owner, any other state or unaligned
 * input is rejected with no mutation. Legacy 2-arg wrappers use owner
 * SPTM_DMA_OWNER_LEGACY for interface compatibility. */
int sptm_dma_allow_device(uint64_t base, uint64_t len, uint32_t device_id);
int sptm_dma_revoke_device(uint64_t base, uint64_t len, uint32_t device_id);
int sptm_dma_allow(uint64_t base, uint64_t len);
int sptm_dma_revoke(uint64_t base, uint64_t len);
uint32_t sptm_dma_owner_of(uint64_t pa);
int sptm_check_dma(uint64_t pa, uint32_t device_id);

/* Safe memory reclamation: only HV_RECLAIM may call; only page-aligned ranges
 * consisting of GUEST_DATA/FREE frames are accepted. GUEST_DATA frames are
 * scrubbed before becoming FREE. Every protected/locked/DMA state is refused
 * atomically (whole range validated before any scrub or metadata write). */
int sptm_reclaim_range(uint64_t base, uint64_t len, enum sptm_actor actor,
                       uint64_t *reclaimed_pages_out);

enum sptm_state sptm_state_of(uint64_t pa);
uint16_t sptm_generation_of(uint64_t pa);

/* Guest/DMA access check: 0 = allowed, -1 = violation (counted, state in
 * *state_out). /dma/ checks DMA eligibility (state), use sptm_check_dma for
 * device-owner verification. */
int sptm_check_access(uint64_t pa, int is_write, int is_dma,
                      enum sptm_state *state_out);

/* Validate guest 4-level 4K page tables (root at guest_root_pa) composed with
 * the 4-level NPT/EPT at l2_root_pa. domain: 0 = Dom0, 1 = Dom1 watchdog.
 * l2_is_ept: 0 = AMD NPT, 1 = Intel EPT. Returns 0 if no violations, -1 else.
 * The _ex form additionally checks a GUEST_PT ownership window
 * [pt_win_base, pt_win_base+pt_win_len): every frame in that window marked
 * GUEST_PT must be reachable from the root (orphan/stale metadata check). */
int sptm_validate_guest_pt(uint64_t guest_root_pa, uint64_t l2_root_pa,
                           int domain, int l2_is_ept,
                           struct sptm_pt_check *out);
int sptm_validate_guest_pt_ex(uint64_t guest_root_pa, uint64_t l2_root_pa,
                              int domain, int l2_is_ept,
                              uint64_t pt_win_base, uint64_t pt_win_len,
                              struct sptm_pt_check *out);

struct sptm_stats sptm_stats_read(void);
uint64_t sptm_violations(void);
const char *sptm_state_name(enum sptm_state s);
const char *sptm_actor_name(enum sptm_actor a);

#ifdef SPTM_HOST_TEST
/* Host unit-test hooks: translate tracked PAs to host memory and observe
 * scrub writes without dereferencing physical addresses. */
typedef void (*sptm_host_scrub_fn)(uint64_t pa, uint64_t len);
typedef const uint64_t *(*sptm_host_ptr_fn)(uint64_t pa);
void sptm_test_set_hooks(sptm_host_scrub_fn scrub, sptm_host_ptr_fn ptr_at);
#endif
