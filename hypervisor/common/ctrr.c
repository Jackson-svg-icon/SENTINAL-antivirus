#include "ctrr.h"
#if defined(CTRR_POLICY_ADV)
#include "ctrr_policy_gen_adv.h"
#elif defined(CTRR_POLICY_BENIGN)
#include "ctrr_policy_gen_benign.h"
#else
#include "ctrr_policy_gen.h"
#endif
#include "ctrr_fixtures.h"
#include "ctrr_crypto.h"
#include "sptm.h"

/* Fixed .rodata policy table (never writable).  expected_sha256 is the hash
 * of the linked active Slot A .text image; min_version is the anti-rollback
 * floor.  Slot B images are signed with the TEST_KEY_ONLY fixture key until a
 * production HSM / offline root key exists. */
static const struct ctrr_policy_entry ctrr_policy[CTRR_COMP_COUNT]
    __attribute__((section(".rodata"), used)) = {
    {
        .base_pa = CTRR_CORE_BASE,
        .size = CTRR_CORE_SIZE,
        .expected_sha256 = CTRR_CORE_SHA256,
        .slot_id = CTRR_SLOT_A,
        .min_version = 1u,
    },
    {
        .base_pa = CTRR_DOM1_BASE,
        .size = CTRR_DOM1_SIZE,
        .expected_sha256 = CTRR_DOM1_SHA256,
        .slot_id = CTRR_SLOT_A,
        .min_version = 1u,
    },
};

/* Inactive update slots + staging buffer live in HV_PRIVATE .bss (never
 * mapped to any guest, never DMA_ALLOWED).  Slot B pages are mapped R+X by
 * default; an authorized window flips only Slot B to RW+NX, and W+X is never
 * permitted. */
static uint8_t ctrr_slot_b[CTRR_COMP_COUNT][CTRR_SLOT_SIZE]
    __attribute__((aligned(4096)));
static uint8_t ctrr_stage[CTRR_SLOT_SIZE] __attribute__((aligned(4096)));
static uint8_t ctrr_stage_manifest[CTRR_MANIFEST_SIZE] __attribute__((aligned(16)));

struct ctrr_comp_state {
    uint32_t active_slot;
    uint32_t active_version;
    uint32_t max_version;
    uint32_t window_open;
    uint32_t window_timeout;
    uint64_t window_start;
    uint32_t b_valid;
    uint32_t b_version;
    uint32_t b_len;
    uint8_t  b_manifest[CTRR_MANIFEST_SIZE];
};

static struct ctrr_comp_state ctrr_state[CTRR_COMP_COUNT];
static uint32_t ctrr_audit_mask;

static void ctrr_zero(void *p, uint64_t n)
{
    uint8_t *b = (uint8_t *)p;
    for (uint64_t i = 0; i < n; i++) b[i] = 0;
}
static void ctrr_copy(void *d, const void *s, uint64_t n)
{
    uint8_t *dd = (uint8_t *)d;
    const uint8_t *ss = (const uint8_t *)s;
    for (uint64_t i = 0; i < n; i++) dd[i] = ss[i];
}
static int ctrr_equal(const void *a, const void *b, uint64_t n)
{
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    uint8_t diff = 0;
    for (uint64_t i = 0; i < n; i++) diff |= (uint8_t)(x[i] ^ y[i]);
    return diff == 0;
}
static void ctrr_audit(uint32_t comp, uint32_t op, uint32_t arg)
{
    if (op < 32u) ctrr_audit_mask |= (1u << op);
    ctrr_arch_audit(comp, op, arg);
}
static void ctrr_log(const char *s) { ctrr_arch_log(s); }

static uint64_t ctrr_slot_b_addr(uint32_t comp)
{
    return (uint64_t)(uintptr_t)&ctrr_slot_b[comp][0];
}

static int ctrr_range_sptm(uint64_t base, uint64_t len, enum sptm_state want)
{
    if (len == 0) return 1;
    if (base & 0xFFFULL) return 0;
    uint64_t first = base >> 12;
    uint64_t last = (base + len - 1) >> 12;
    for (uint64_t f = first; f <= last; f++) {
        if (sptm_state_of(f << 12) != want) return 0;
    }
    return 1;
}

static int ctrr_verify_policy(uint32_t comp)
{
    if (comp >= CTRR_COMP_COUNT) return -1;
    const struct ctrr_policy_entry *p = &ctrr_policy[comp];
    if (p->slot_id != CTRR_SLOT_A || p->min_version == 0) return -1;
    uint8_t digest[32];
    ctrr_sha256((const uint8_t *)(uintptr_t)p->base_pa, p->size, digest);
    if (!ctrr_equal(digest, p->expected_sha256, 32)) { ctrr_log("[CTRR] policy hash mismatch\n"); return -1; }
    enum sptm_state want = (comp == CTRR_COMP_CORE) ? SPTM_HV_PRIVATE : SPTM_AI_PRIVATE;
    if (!ctrr_range_sptm(p->base_pa, p->size, want)) { ctrr_log("[CTRR] policy SPTM state mismatch\n"); return -1; }
    if (!ctrr_arch_check_readonly(p->base_pa, p->size)) { ctrr_log("[CTRR] policy page not RO\n"); return -1; }
    if (!ctrr_arch_wx_ok(p->base_pa, p->size)) { ctrr_log("[CTRR] policy page W+X\n"); return -1; }
    return 0;
}

static int ctrr_any_window_open(void)
{
    for (uint32_t c = 0; c < CTRR_COMP_COUNT; c++)
        if (ctrr_state[c].window_open) return 1;
    return 0;
}

static int ctrr_close_window(uint32_t comp, uint32_t audit_op, uint32_t arg)
{
    struct ctrr_comp_state *s = &ctrr_state[comp];
    if (!s->window_open) return 0;
    uint64_t base = ctrr_slot_b_addr(comp);
    int rc = ctrr_arch_set_perm(base, CTRR_SLOT_SIZE, 0, 1);
    ctrr_arch_tlb_flush(base, CTRR_SLOT_SIZE);
    if (!ctrr_arch_wx_ok(base, CTRR_SLOT_SIZE)) rc = -1;
    if (!ctrr_arch_check_readonly(base, CTRR_SLOT_SIZE)) rc = -1;
    ctrr_zero(ctrr_stage, sizeof(ctrr_stage));
    ctrr_zero(ctrr_stage_manifest, sizeof(ctrr_stage_manifest));
    s->window_open = 0;
    s->window_timeout = 0;
    s->window_start = 0;
    if (audit_op) ctrr_audit(comp, audit_op, arg);
    return rc;
}

int ctrr_poll_timeout(uint32_t comp)
{
    if (comp >= CTRR_COMP_COUNT) return -1;
    struct ctrr_comp_state *s = &ctrr_state[comp];
    if (!s->window_open) return 0;
    uint64_t now = ctrr_arch_ticks();
    if ((now - s->window_start) >= (uint64_t)s->window_timeout) {
        int rc = ctrr_close_window(comp, CTRR_AUDIT_TIMEOUT_RELOCK, s->window_timeout);
        ctrr_audit(comp, CTRR_AUDIT_LOCK, 0);
        return rc == 0 ? 1 : -1;
    }
    return 0;
}

int ctrr_init(void)
{
    ctrr_zero(ctrr_state, sizeof(ctrr_state));
    ctrr_audit_mask = 0;
    for (uint32_t comp = 0; comp < CTRR_COMP_COUNT; comp++) {
        ctrr_state[comp].active_slot = CTRR_SLOT_A;
        ctrr_state[comp].active_version = ctrr_policy[comp].min_version;
        ctrr_state[comp].max_version = ctrr_policy[comp].min_version;
        if (ctrr_verify_policy(comp) != 0) return -1;
        uint64_t sb = ctrr_slot_b_addr(comp);
        uint64_t st = (uint64_t)(uintptr_t)ctrr_stage;
        if (!ctrr_range_sptm(sb, CTRR_SLOT_SIZE, SPTM_HV_PRIVATE)) { ctrr_log("[CTRR] slot B SPTM mismatch\n"); return -1; }
        if (!ctrr_range_sptm(st, CTRR_SLOT_SIZE, SPTM_HV_PRIVATE)) { ctrr_log("[CTRR] stage SPTM mismatch\n"); return -1; }
        if (ctrr_arch_set_perm(sb, CTRR_SLOT_SIZE, 0, 1) != 0) { ctrr_log("[CTRR] slot B RX perm failed\n"); return -1; }
        ctrr_arch_tlb_flush(sb, CTRR_SLOT_SIZE);
        if (!ctrr_arch_wx_ok(sb, CTRR_SLOT_SIZE)) { ctrr_log("[CTRR] slot B WX check failed\n"); return -1; }
        if (!ctrr_arch_check_readonly(sb, CTRR_SLOT_SIZE)) { ctrr_log("[CTRR] slot B RO check failed\n"); return -1; }
        if (ctrr_arch_set_perm(st, CTRR_SLOT_SIZE, 1, 0) != 0) { ctrr_log("[CTRR] stage RW perm failed\n"); return -1; }
        ctrr_arch_tlb_flush(st, CTRR_SLOT_SIZE);
        if (!ctrr_arch_wx_ok(st, CTRR_SLOT_SIZE)) { ctrr_log("[CTRR] stage WX check failed\n"); return -1; }
    }
    ctrr_zero(ctrr_stage, sizeof(ctrr_stage));
    ctrr_zero(ctrr_stage_manifest, sizeof(ctrr_stage_manifest));
    return 0;
}

int ctrr_unlock(uint32_t comp, uint32_t timeout_ticks)
{
    if (comp >= CTRR_COMP_COUNT || timeout_ticks == 0) return -1;
    for (uint32_t c = 0; c < CTRR_COMP_COUNT; c++) {
        if (ctrr_poll_timeout(c) < 0) return -1;
    }
    if (ctrr_any_window_open()) return -1;
    if (ctrr_verify_policy(comp) != 0) return -1;
    struct ctrr_comp_state *s = &ctrr_state[comp];
    uint64_t base = ctrr_slot_b_addr(comp);
    /* Authorized window: flip ONLY the inactive Slot B pages to RW+NX. */
    if (ctrr_arch_set_perm(base, CTRR_SLOT_SIZE, 1, 0) != 0) return -1;
    ctrr_arch_tlb_flush(base, CTRR_SLOT_SIZE);
    if (!ctrr_arch_wx_ok(base, CTRR_SLOT_SIZE)) {
        (void)ctrr_close_window(comp, 0, 0);
        return -1;
    }
    s->window_open = 1;
    s->window_timeout = timeout_ticks;
    s->window_start = ctrr_arch_ticks();
    ctrr_audit(comp, CTRR_AUDIT_UNLOCK, timeout_ticks);
    return 0;
}

static int ctrr_fail_verify(uint32_t comp, uint32_t version)
{
    ctrr_zero(ctrr_stage, sizeof(ctrr_stage));
    ctrr_zero(ctrr_stage_manifest, sizeof(ctrr_stage_manifest));
    ctrr_audit(comp, CTRR_AUDIT_VERIFY_FAIL, version);
    (void)ctrr_close_window(comp, CTRR_AUDIT_LOCK, 0);
    return -1;
}

int ctrr_stage_verify_commit(uint32_t comp, const uint8_t *manifest,
                             const uint8_t *payload, uint32_t payload_len)
{
    if (comp >= CTRR_COMP_COUNT || !manifest || !payload) return -1;
    int ex = ctrr_poll_timeout(comp);
    if (ex != 0) return -1; /* expired (already re-locked + audited) or error */
    struct ctrr_comp_state *s = &ctrr_state[comp];
    if (!s->window_open) return -1;
    if (payload_len > CTRR_MAX_PAYLOAD) return ctrr_fail_verify(comp, 0);

    /* Stage the payload into HV_PRIVATE RW+NX memory before verification. */
    ctrr_copy(ctrr_stage_manifest, manifest, CTRR_MANIFEST_SIZE);
    ctrr_copy(ctrr_stage, payload, payload_len);
    const struct ctrr_manifest *m = (const struct ctrr_manifest *)ctrr_stage_manifest;
    static const uint8_t magic[8] = {'S','C','T','R','R','1',0,0};
    if (!ctrr_equal(m->magic, magic, 8)) return ctrr_fail_verify(comp, m->version);
    if (m->component != comp) return ctrr_fail_verify(comp, m->version);
    if (m->payload_len != payload_len || payload_len == 0) return ctrr_fail_verify(comp, m->version);
    if (m->flags != 0) return ctrr_fail_verify(comp, m->version);

    /* SHA-256 of the staged payload. */
    uint8_t digest[32];
    ctrr_sha256(ctrr_stage, payload_len, digest);
    if (!ctrr_equal(digest, m->sha256, 32)) return ctrr_fail_verify(comp, m->version);

    /* Monotonic anti-rollback: version must strictly exceed the highest
     * accepted/active version and the policy floor. */
    if (m->version < ctrr_policy[comp].min_version ||
        m->version <= s->max_version || m->version <= s->active_version)
        return ctrr_fail_verify(comp, m->version);

    /* Ed25519 over header[0..64) || staged payload (TEST_KEY_ONLY pubkey). */
    if (ctrr_ed25519_verify2(m->signature, ctrr_test_pubkey,
                             ctrr_stage_manifest, 64,
                             ctrr_stage, payload_len) != 0)
        return ctrr_fail_verify(comp, m->version);

    /* Commit to inactive Slot B while it is RW+NX. */
    uint8_t *slot = &ctrr_slot_b[comp][0];
    ctrr_zero(slot, CTRR_SLOT_SIZE);
    ctrr_copy(slot, ctrr_stage, payload_len);
    ctrr_sha256(slot, payload_len, digest);
    if (!ctrr_equal(digest, m->sha256, 32)) return ctrr_fail_verify(comp, m->version);

    s->b_valid = 1;
    s->b_version = m->version;
    s->b_len = payload_len;
    ctrr_copy(s->b_manifest, ctrr_stage_manifest, CTRR_MANIFEST_SIZE);
    if (m->version > s->max_version) s->max_version = m->version;
    ctrr_audit(comp, CTRR_AUDIT_VERIFY_OK, m->version);
    int rc = ctrr_close_window(comp, CTRR_AUDIT_LOCK, m->version);
    return rc == 0 ? 0 : -1;
}

static int ctrr_b_validate(uint32_t comp)
{
    struct ctrr_comp_state *s = &ctrr_state[comp];
    if (!s->b_valid || s->b_len == 0 || s->b_len > CTRR_SLOT_SIZE) return -1;
    const struct ctrr_manifest *m = (const struct ctrr_manifest *)s->b_manifest;
    static const uint8_t magic[8] = {'S','C','T','R','R','1',0,0};
    if (!ctrr_equal(m->magic, magic, 8)) return -1;
    if (m->component != comp || m->flags != 0) return -1;
    if (m->version != s->b_version || m->payload_len != s->b_len) return -1;
    if (m->version < ctrr_policy[comp].min_version) return -1;
    uint8_t digest[32];
    const uint8_t *slot = &ctrr_slot_b[comp][0];
    ctrr_sha256(slot, s->b_len, digest);
    if (!ctrr_equal(digest, m->sha256, 32)) return -1;
    if (ctrr_ed25519_verify2(m->signature, ctrr_test_pubkey,
                             s->b_manifest, 64, slot, s->b_len) != 0) return -1;
    return 0;
}

int ctrr_boot_select(uint32_t comp)
{
    if (comp >= CTRR_COMP_COUNT) return -1;
    struct ctrr_comp_state *s = &ctrr_state[comp];
    /* If Slot B was active, re-verify it at boot; fall back to A on failure. */
    if (s->active_slot == CTRR_SLOT_B) {
        if (ctrr_b_validate(comp) == 0) {
            if (ctrr_verify_policy(comp) == 0) return CTRR_SLOT_B;
        }
        s->b_valid = 0;
        s->active_slot = CTRR_SLOT_A;
        s->active_version = ctrr_policy[comp].min_version;
        ctrr_audit(comp, CTRR_AUDIT_VERIFY_FAIL, s->b_version);
        ctrr_audit(comp, CTRR_AUDIT_LOCK, 0);
        return ctrr_verify_policy(comp) == 0 ? (int)CTRR_SLOT_A : -1;
    }
    if (s->b_valid) {
        if (ctrr_b_validate(comp) == 0 && s->b_version > s->active_version) {
            if (ctrr_verify_policy(comp) == 0) {
                s->active_slot = CTRR_SLOT_B;
                s->active_version = s->b_version;
                return CTRR_SLOT_B;
            }
        }
        s->b_valid = 0;
        ctrr_audit(comp, CTRR_AUDIT_VERIFY_FAIL, s->b_version);
        ctrr_audit(comp, CTRR_AUDIT_LOCK, 0);
    }
    if (ctrr_verify_policy(comp) != 0) return -1;
    s->active_slot = CTRR_SLOT_A;
    s->active_version = ctrr_policy[comp].min_version;
    return CTRR_SLOT_A;
}

int ctrr_active_slot(uint32_t comp, uint32_t *slot, uint32_t *version)
{
    if (comp >= CTRR_COMP_COUNT) return -1;
    if (slot) *slot = ctrr_state[comp].active_slot;
    if (version) *version = ctrr_state[comp].active_version;
    return 0;
}

int ctrr_window_open(uint32_t comp)
{
    if (comp >= CTRR_COMP_COUNT) return 0;
    return (int)ctrr_state[comp].window_open;
}

int ctrr_selftest(void)
{
    int fail = 0;
    const uint32_t long_timeout = 0xFFFFFFFFu;

    if (ctrr_verify_policy(CTRR_COMP_CORE) == 0 &&
        ctrr_verify_policy(CTRR_COMP_DOM1) == 0)
        ctrr_log("[PASS] CTRR policy hashes verified (Core .text + Dom1 .text)\n");
    else { ctrr_log("[FAIL] CTRR policy hash verification\n"); fail++; }

    /* (a) Unauthorized write to active CTRR .text must cause a real host #PF. */
    int pcore = ctrr_arch_probe_write_active(ctrr_policy[CTRR_COMP_CORE].base_pa + 0x10);
    int pdom1 = ctrr_arch_probe_write_active(ctrr_policy[CTRR_COMP_DOM1].base_pa + 0x10);
    if (pcore == 1 && pdom1 == 1)
        ctrr_log("[PASS] CTRR (a) unauthorized write to active .text faults (Core + Dom1)\n");
    else { ctrr_log("[FAIL] CTRR (a) active .text write did not fault\n"); fail++; }

    /* (b) Valid staged v2 payload: hash + version + Ed25519 -> commit Slot B. */
    if (ctrr_unlock(CTRR_COMP_CORE, long_timeout) != 0) {
        ctrr_log("[FAIL] CTRR (b) unlock for valid fixture\n"); fail++;
    } else if (ctrr_stage_verify_commit(CTRR_COMP_CORE, ctrr_fixture_manifest,
                                        ctrr_fixture_payload,
                                        CTRR_FIXTURE_PAYLOAD_LEN) != 0) {
        ctrr_log("[FAIL] CTRR (b) valid staged payload rejected\n"); fail++;
    } else {
        ctrr_log("[PASS] CTRR (b) valid staged payload hash/version/Ed25519 verified + committed to Slot B\n");
    }
    uint32_t aslot = 0, aver = 0;
    (void)ctrr_active_slot(CTRR_COMP_CORE, &aslot, &aver);
    if (aslot == CTRR_SLOT_A && aver == 1)
        ctrr_log("[PASS] CTRR (b) active Slot A not self-modified; Slot B pending cold boot\n");
    else { ctrr_log("[FAIL] CTRR (b) active slot changed before boot select\n"); fail++; }

    /* Simulated cold boot: boot_select picks verified Slot B. */
    if (ctrr_boot_select(CTRR_COMP_CORE) == CTRR_SLOT_B) {
        (void)ctrr_active_slot(CTRR_COMP_CORE, &aslot, &aver);
        if (aslot == CTRR_SLOT_B && aver == CTRR_FIXTURE_VERSION)
            ctrr_log("[PASS] CTRR (b) cold-boot select activated Slot B (version 2)\n");
        else { ctrr_log("[FAIL] CTRR (b) cold-boot Slot B version mismatch\n"); fail++; }
    } else { ctrr_log("[FAIL] CTRR (b) cold-boot select did not pick Slot B\n"); fail++; }

    /* Tamper Slot B, simulate next cold boot: must fall back to Slot A. */
    uint64_t sb = ctrr_slot_b_addr(CTRR_COMP_CORE);
    if (ctrr_arch_set_perm(sb, 4096, 1, 0) != 0) {
        ctrr_log("[FAIL] CTRR (b) selftest tamper setup\n"); fail++;
    } else {
        ctrr_arch_tlb_flush(sb, 4096);
        ctrr_slot_b[CTRR_COMP_CORE][0] ^= 0xA5u;
        (void)ctrr_arch_set_perm(sb, 4096, 0, 1);
        ctrr_arch_tlb_flush(sb, 4096);
        if (ctrr_boot_select(CTRR_COMP_CORE) == CTRR_SLOT_A) {
            (void)ctrr_active_slot(CTRR_COMP_CORE, &aslot, &aver);
            if (aslot == CTRR_SLOT_A && aver == 1)
                ctrr_log("[PASS] CTRR (b) tampered Slot B rejected; boot select fell back to Slot A\n");
            else { ctrr_log("[FAIL] CTRR (b) fallback slot/version wrong\n"); fail++; }
        } else { ctrr_log("[FAIL] CTRR (b) tampered Slot B was not rejected\n"); fail++; }
    }

    /* Monotonic anti-rollback: signed v1 must be rejected. */
    if (ctrr_unlock(CTRR_COMP_CORE, long_timeout) != 0) {
        ctrr_log("[FAIL] CTRR (b) unlock for rollback test\n"); fail++;
    } else if (ctrr_stage_verify_commit(CTRR_COMP_CORE, ctrr_fixture_rollback_manifest,
                                        ctrr_fixture_payload,
                                        CTRR_FIXTURE_PAYLOAD_LEN) == 0) {
        ctrr_log("[FAIL] CTRR (b) rollback version 1 accepted\n"); fail++;
    } else {
        ctrr_log("[PASS] CTRR (b) rollback version 1 rejected (anti-rollback)\n");
    }

    /* (c) Tampered payload: hash mismatch -> verify_fail + discard + relock. */
    uint8_t bad_payload[CTRR_FIXTURE_PAYLOAD_LEN];
    ctrr_copy(bad_payload, ctrr_fixture_payload, CTRR_FIXTURE_PAYLOAD_LEN);
    bad_payload[100] ^= 0x01u;
    if (ctrr_unlock(CTRR_COMP_CORE, long_timeout) != 0) {
        ctrr_log("[FAIL] CTRR (c) unlock for tampered payload test\n"); fail++;
    } else if (ctrr_stage_verify_commit(CTRR_COMP_CORE, ctrr_fixture_manifest,
                                        bad_payload, CTRR_FIXTURE_PAYLOAD_LEN) == 0) {
        ctrr_log("[FAIL] CTRR (c) tampered payload accepted\n"); fail++;
    } else if (ctrr_window_open(CTRR_COMP_CORE) ||
               !ctrr_arch_wx_ok(sb, CTRR_SLOT_SIZE) ||
               !ctrr_arch_check_readonly(sb, CTRR_SLOT_SIZE)) {
        ctrr_log("[FAIL] CTRR (c) tampered payload did not relock cleanly\n"); fail++;
    } else {
        ctrr_log("[PASS] CTRR (c) tampered payload re-locked + discarded cleanly\n");
    }

    /* (c) Expired window: hardware tick timeout auto-relocks + discards. */
    if (ctrr_unlock(CTRR_COMP_CORE, 2u) != 0) {
        ctrr_log("[FAIL] CTRR (c) unlock for timeout test\n"); fail++;
    } else {
        uint64_t t0 = ctrr_arch_ticks();
        while ((ctrr_arch_ticks() - t0) < 32u) { __asm__ volatile("" ::: "memory"); }
        int ex = ctrr_poll_timeout(CTRR_COMP_CORE);
        if (ex == 1 && !ctrr_window_open(CTRR_COMP_CORE) &&
            ctrr_arch_wx_ok(sb, CTRR_SLOT_SIZE) &&
            ctrr_arch_check_readonly(sb, CTRR_SLOT_SIZE))
            ctrr_log("[PASS] CTRR (c) expired update window timeout re-locked + discarded cleanly\n");
        else { ctrr_log("[FAIL] CTRR (c) timeout relock failed\n"); fail++; }
    }

    /* Verify all required audit records were emitted. */
    const uint32_t need = (1u << CTRR_AUDIT_UNLOCK) |
                          (1u << CTRR_AUDIT_VERIFY_OK) |
                          (1u << CTRR_AUDIT_VERIFY_FAIL) |
                          (1u << CTRR_AUDIT_TIMEOUT_RELOCK) |
                          (1u << CTRR_AUDIT_LOCK);
    if ((ctrr_audit_mask & need) == need)
        ctrr_log("[PASS] CTRR audit records: unlock/verify_ok/verify_fail/timeout_relock/lock\n");
    else { ctrr_log("[FAIL] CTRR audit record coverage\n"); fail++; }

    /* Reset clean state: Slot B invalid/zero, active Slot A, no window. */
    if (ctrr_arch_set_perm(sb, CTRR_SLOT_SIZE, 1, 0) == 0) {
        ctrr_arch_tlb_flush(sb, CTRR_SLOT_SIZE);
        ctrr_zero(ctrr_slot_b[CTRR_COMP_CORE], CTRR_SLOT_SIZE);
        (void)ctrr_arch_set_perm(sb, CTRR_SLOT_SIZE, 0, 1);
        ctrr_arch_tlb_flush(sb, CTRR_SLOT_SIZE);
    } else { fail++; }
    ctrr_zero(&ctrr_state[CTRR_COMP_CORE], sizeof(ctrr_state[CTRR_COMP_CORE]));
    ctrr_state[CTRR_COMP_CORE].active_slot = CTRR_SLOT_A;
    ctrr_state[CTRR_COMP_CORE].active_version = ctrr_policy[CTRR_COMP_CORE].min_version;
    ctrr_state[CTRR_COMP_CORE].max_version = ctrr_policy[CTRR_COMP_CORE].min_version;
    ctrr_zero(ctrr_stage, sizeof(ctrr_stage));
    ctrr_zero(ctrr_stage_manifest, sizeof(ctrr_stage_manifest));
    if (ctrr_verify_policy(CTRR_COMP_CORE) != 0 ||
        !ctrr_arch_wx_ok(sb, CTRR_SLOT_SIZE) ||
        !ctrr_arch_check_readonly(sb, CTRR_SLOT_SIZE)) {
        ctrr_log("[FAIL] CTRR reset clean state\n"); fail++;
    }

    if (fail == 0) {
        ctrr_log("[PASS] CTRR self-test complete (A/B slot commit, cold-boot fallback, anti-rollback, timeout)\n");
        return 0;
    }
    ctrr_log("[FAIL] CTRR self-test failed\n");
    return -1;
}
