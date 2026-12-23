#pragma once
#include <stdint.h>

/* SENTINEL CTRR (Code Tamper-Resistant Region) update engine.
 *
 * Fixed .rodata policy table covers SENTINEL Core .text and Dom1 Watchdog
 * .text.  Active code is R+X only and is never self-modified.  Updates are
 * staged in HV_PRIVATE RW+NX memory, verified by immutable SHA-256 + Ed25519
 * + monotonic anti-rollback code inside never-writable HV .text, and may only
 * be committed to the inactive Slot B while an authorized window has the
 * inactive slot pages mapped RW+NX (never W+X).  Activation happens only at
 * cold boot through ctrr_boot_select(), with fallback to the last known-good
 * Slot A image if Slot B fails verification.
 *
 * QEMU verification uses TEST_KEY_ONLY fixtures (see ctrr_fixtures.h) until
 * production HSM / offline root signing keys exist. */

#define CTRR_COMP_CORE 0u
#define CTRR_COMP_DOM1 1u
#define CTRR_COMP_COUNT 2u
#define CTRR_SLOT_A 0u
#define CTRR_SLOT_B 1u
#define CTRR_SLOT_SIZE 65536u
#define CTRR_MAX_PAYLOAD CTRR_SLOT_SIZE
#define CTRR_MANIFEST_SIZE 128u

/* Audit operations recorded as RING_TYPE_CTRR_AUDIT. */
#define CTRR_AUDIT_UNLOCK         1u
#define CTRR_AUDIT_VERIFY_OK      2u
#define CTRR_AUDIT_VERIFY_FAIL    3u
#define CTRR_AUDIT_TIMEOUT_RELOCK 4u
#define CTRR_AUDIT_LOCK           5u

struct ctrr_manifest {
    uint8_t  magic[8];       /* "SCTRR1\0\0" */
    uint32_t component;      /* 0 = Core, 1 = Dom1 */
    uint32_t version;        /* monotonic, must exceed active/highest version */
    uint32_t payload_len;    /* bytes, <= CTRR_MAX_PAYLOAD */
    uint32_t flags;          /* must be 0 */
    uint8_t  sha256[32];     /* SHA-256(payload) */
    uint8_t  reserved[8];
    uint8_t  signature[64];  /* Ed25519(header[0..64) || payload) */
} __attribute__((packed));
_Static_assert(sizeof(struct ctrr_manifest) == CTRR_MANIFEST_SIZE,
               "ctrr_manifest must be 128 bytes");

struct ctrr_policy_entry {
    uint64_t base_pa;
    uint64_t size;
    uint8_t  expected_sha256[32];
    uint32_t slot_id;
    uint32_t min_version;
};

/* Engine lifecycle and update API. */
int ctrr_init(void);
int ctrr_selftest(void);
int ctrr_unlock(uint32_t comp, uint32_t timeout_ticks);
int ctrr_stage_verify_commit(uint32_t comp, const uint8_t *manifest,
                             const uint8_t *payload, uint32_t payload_len);
int ctrr_poll_timeout(uint32_t comp);
int ctrr_boot_select(uint32_t comp);
int ctrr_active_slot(uint32_t comp, uint32_t *slot, uint32_t *version);
int ctrr_window_open(uint32_t comp);

/* Architecture hooks implemented by x86_64/main.c or arm64/main.c. */
int ctrr_arch_set_perm(uint64_t base, uint64_t len, int writable, int executable);
int ctrr_arch_wx_ok(uint64_t base, uint64_t len);
int ctrr_arch_check_readonly(uint64_t base, uint64_t len);
void ctrr_arch_tlb_flush(uint64_t base, uint64_t len);
uint64_t ctrr_arch_ticks(void);
int ctrr_arch_probe_write_active(uint64_t addr);
void ctrr_arch_audit(uint32_t comp, uint32_t op, uint32_t arg);
void ctrr_arch_log(const char *s);
