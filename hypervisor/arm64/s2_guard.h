#pragma once
#include <stdint.h>

/* SENTINEL ARM64 Stage-2 guarded memory domains (EL2, QEMU virt).
 *
 * Two independent Stage-2 translation regimes are owned here:
 *   Domain 0 (Guest / EL1): minimal identity map of guest RX code, guest
 *     RW stack + memory-protection test page, and the PL011 UART page.
 *   Domain 1 (AI / Dom1): minimal identity map of AI RX code, AI RW stack, the
 *     shared trap-ring alias at IPA 0x43000000, and the UART page.
 * Everything else (including hypervisor RAM [0x40000000,0x42000000)) is
 * absent/default-deny. The tables live in HV_PRIVATE memory and are checked
 * against the SPTM ownership engine by an independent walker.
 *
 * The EL2 memory-request monitor exposes restricted guest requests on HVC #1:
 *   x0 = op (0 query, 1 seal_rx, 2 unseal_rw)
 *   x1 = page-aligned IPA in the guest MPU window [0x43000000,0x43002000)
 *   x2 = expected SPTM generation
 * Reply: x0 = 0 or negative error, x1 = current/new generation,
 *        x2 = current/new SPTM state. Only SEAL_RX (GUEST_DATA->GUEST_CODE)
 *        and UNSEAL_RW (GUEST_CODE->GUEST_DATA) are accepted, only for Domain 0,
 *        and only when validation, ownership state, generation and Stage-2
 *        leaf permissions all agree. Failures never modify state or PTE. */

#define S2_UART_PA            0x09000000ULL

#define S2_GUEST_CODE_BASE    0x42000000ULL
#define S2_GUEST_DATA_BASE    0x43000000ULL
#define S2_GUEST_DATA_LEN     0x2000ULL
#define S2_GUEST_STACK_BASE   S2_GUEST_DATA_BASE
#define S2_GUEST_STACK_TOP    (S2_GUEST_DATA_BASE + 0x1000ULL)
#define S2_GUEST_TEST_PAGE    (S2_GUEST_DATA_BASE + 0x1000ULL)

/* Restricted guest memory-protection window accepted by HVC #1. */
#define S2_MPU_WINDOW_BASE    S2_GUEST_DATA_BASE
#define S2_MPU_WINDOW_LEN     S2_GUEST_DATA_LEN

#define S2_DOM1_CODE_BASE     0x44000000ULL
#define S2_DOM1_STACK_BASE    0x45000000ULL
#define S2_DOM1_STACK_LEN     0x1000ULL
#define S2_DOM1_RING_IPA      0x43000000ULL

enum s2_domain {
    S2_DOM_GUEST = 0,
    S2_DOM_AI = 1,
};

enum s2_guard_valid_err {
    S2_VALID_OK = 0,
    S2_VALID_BAD_DOMAIN = 1,
    S2_VALID_ROOT_ALIGN = 2,
    S2_VALID_TABLE_OWNER = 3,      /* table page is not SPTM_HV_PRIVATE */
    S2_VALID_BAD_TABLE = 4,        /* unexpected/misaligned table pointer */
    S2_VALID_BAD_DESCRIPTOR = 5,   /* malformed/forbidden descriptor */
    S2_VALID_HUGE_BLOCK = 6,       /* block mapping (only 4K pages allowed) */
    S2_VALID_UNEXPECTED_LEAF = 7,  /* leaf outside declared domain windows */
    S2_VALID_LEAF_OWNER = 8,       /* SPTM owner state wrong for this domain */
    S2_VALID_LEAF_PA = 9,          /* wrong output PA / alias violation */
    S2_VALID_LEAF_PERM = 10,       /* Stage-2 R/W/X does not match owner */
    S2_VALID_LEAF_MEMATTR = 11,    /* wrong memory attributes */
    S2_VALID_MISSING_LEAF = 12,    /* owned guest/AI frame has no mapping */
    S2_VALID_ORPHAN_OWNER = 13,    /* SPTM-owned frame outside declared windows */
};

struct s2_guard_check {
    uint32_t tables;       /* reachable Stage-2 table pages (incl. L1 pairs) */
    uint32_t mapped;       /* RAM leaf pages mapped */
    uint32_t device;       /* whitelisted MMIO leaf pages */
    uint32_t owned;        /* SPTM-owned guest/AI pages expected mapped */
    uint32_t violations;
    uint64_t err_ipa;
    uint64_t err_code;
};

enum s2_req_status {
    S2_REQ_OK = 0,
    S2_REQ_ERR_DOMAIN = -1, /* domain has no request authority (AI) */
    S2_REQ_ERR_OP = -2,     /* unknown operation */
    S2_REQ_ERR_ALIGN = -3,  /* IPA not page aligned */
    S2_REQ_ERR_WINDOW = -4, /* IPA outside guest MPU window */
    S2_REQ_ERR_MAP = -5,    /* missing or inconsistent Stage-2 leaf */
    S2_REQ_ERR_STATE = -6,  /* SPTM state not valid for requested op */
    S2_REQ_ERR_GEN = -7,    /* stale/malformed generation */
    S2_REQ_ERR_UPDATE = -8, /* post-update readback failed; rolled back */
};

/* Build both domains from current SPTM ownership. Returns 0 ok, -1 if an
 * expected owner state/mapping precondition is not satisfied. */
int s2_guard_build(void);

/* VTTBR_EL2 value for domain (distinct VMID per domain + 8K-aligned L1 root). */
uint64_t s2_guard_vttbr(int domain);

/* Independently walk the domain's Stage-2 tables and verify table ownership,
 * leaf ownership/permissions, default-deny policy and complete accounting of
 * guest/AI-owned frames. Returns 0 valid, -1 with out->violations/err_* set. */
int s2_guard_validate(int domain, struct s2_guard_check *out);

/* Restricted EL2 memory-request handler. Returns 0 or negative s2_req_status;
 * gen_out/state_out are always filled with current or resulting values. */
long s2_guard_request(int domain, uint64_t op, uint64_t ipa, uint64_t expected_gen,
                      uint64_t *gen_out, uint64_t *state_out);

/* Negative validator tests and request-guard unit checks at EL2. Prints PASS/
 * FAIL lines and leaves tables/ownership unchanged. Returns 0 all passed. */
int s2_guard_selftest(void);

const char *s2_guard_err_name(uint64_t code);
