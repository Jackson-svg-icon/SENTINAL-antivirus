#include "sptm.h"
#include <stddef.h>

/* Compact per-frame metadata: 512 KiB state + 1 MiB generation + 1 MiB DMA
 * owner = 2.5 MiB total for the 2 GiB tracked window. */
static uint8_t frame_state[SPTM_FRAME_COUNT];
static uint16_t frame_gen[SPTM_FRAME_COUNT];
static uint16_t frame_dma_owner[SPTM_FRAME_COUNT];
static struct sptm_stats stats;
static uint64_t violation_count;

/* x86_64 Dom1 code window (mirrors x86_64/guestmem.h). */
#define SPTM_DOM1_CODE_GPA_START 0x880000ULL
#define SPTM_DOM1_CODE_GPA_END   0x890000ULL

#ifdef SPTM_HOST_TEST
static sptm_host_scrub_fn host_scrub_fn;
static sptm_host_ptr_fn host_ptr_fn;
void sptm_test_set_hooks(sptm_host_scrub_fn scrub, sptm_host_ptr_fn ptr_at)
{
    host_scrub_fn = scrub;
    host_ptr_fn = ptr_at;
}
static void scrub_pa(uint64_t pa, uint64_t len)
{
    if (host_scrub_fn) host_scrub_fn(pa, len);
}
static const uint64_t *pa_ptr(uint64_t pa)
{
    return host_ptr_fn ? host_ptr_fn(pa) : (const uint64_t *)0;
}
#else
static void scrub_pa(uint64_t pa, uint64_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)(uintptr_t)pa;
    for (uint64_t i = 0; i < len; i++) p[i] = 0;
}
static const uint64_t *pa_ptr(uint64_t pa)
{
    return (const uint64_t *)(uintptr_t)pa;
}
#endif

static int range_ok(uint64_t base, uint64_t len)
{
    if (len == 0) return 0;
    if (base >= SPTM_MAX_PHYS) return 0;
    if (len > SPTM_MAX_PHYS - base) return 0;
    return 1;
}

static int range_page_ok(uint64_t base, uint64_t len)
{
    if (!range_ok(base, len)) return 0;
    if ((base & 0xFFFULL) || (len & 0xFFFULL)) return 0;
    return 1;
}

static int valid_state(enum sptm_state s)
{
    return (int)s >= (int)SPTM_FREE && (int)s <= (int)SPTM_HV_PRIVATE;
}

static int locked_state(enum sptm_state s)
{
    return s == SPTM_HV_PRIVATE || s == SPTM_AI_PRIVATE ||
           s == SPTM_GUEST_CODE || s == SPTM_GUEST_PT;
}

static int deny(void)
{
    violation_count++;
    stats.denied++;
    return -1;
}

void sptm_init(void)
{
    for (uint64_t i = 0; i < SPTM_FRAME_COUNT; i++) {
        frame_state[i] = SPTM_FREE;
        frame_gen[i] = 0;
        frame_dma_owner[i] = 0;
    }
    violation_count = 0;
    stats.transitions = 0;
    stats.dma_grants = 0;
    stats.dma_revokes = 0;
    stats.reclaims = 0;
    stats.scrub_bytes = 0;
    stats.denied = 0;
    stats.gen_exhausted = 0;
}

/* Validate one provisioning transition target for a range; no mutation. */
static int validate_provision(uint64_t base, uint64_t len, enum sptm_state state,
                              enum sptm_actor actor)
{
    if (!range_ok(base, len)) return -1;
    if (!valid_state(state)) return -1;
    if (state == SPTM_DMA_ALLOWED || state == SPTM_FREE) return -1;
    if (actor != SPTM_ACTOR_HV_CORE) return -1;
    uint64_t first = base >> 12, last = (base + len - 1) >> 12;
    for (uint64_t f = first; f <= last; f++) {
        enum sptm_state cur = (enum sptm_state)frame_state[f];
        if (cur == state) continue;
        if (cur == SPTM_DMA_ALLOWED) return -1;
        if (locked_state(cur)) return -1;
        if (frame_gen[f] == 0xFFFFu) { stats.gen_exhausted++; return -1; }
    }
    return 0;
}

static void apply_provision(uint64_t base, uint64_t len, enum sptm_state state)
{
    uint64_t first = base >> 12, last = (base + len - 1) >> 12;
    for (uint64_t f = first; f <= last; f++) {
        if (frame_state[f] == (uint8_t)state) continue;
        frame_state[f] = (uint8_t)state;
        frame_gen[f] = (uint16_t)(frame_gen[f] + 1u);
        frame_dma_owner[f] = 0;
        stats.transitions++;
    }
}

int sptm_set_range_as(uint64_t base, uint64_t len, enum sptm_state state,
                      enum sptm_actor actor)
{
    if (validate_provision(base, len, state, actor) != 0) return deny();
    apply_provision(base, len, state);
    return 0;
}

int sptm_set_range(uint64_t base, uint64_t len, enum sptm_state state)
{
    return sptm_set_range_as(base, len, state, SPTM_ACTOR_HV_CORE);
}

int sptm_transition_checked(uint64_t base, uint64_t len,
                            enum sptm_state expect_state, uint16_t expect_gen,
                            enum sptm_state new_state, enum sptm_actor actor,
                            uint16_t *new_gen_out)
{
    if (!range_ok(base, len) || !valid_state(expect_state) || !valid_state(new_state))
        return deny();
    if (new_state == SPTM_DMA_ALLOWED || new_state == SPTM_FREE) return deny();
    if (actor != SPTM_ACTOR_HV_CORE) return deny();
    if (expect_state != new_state) {
        /* The checked-transition helper never declassifies locked states. */
        if (locked_state(expect_state) || expect_state == SPTM_DMA_ALLOWED) return deny();
        if (validate_provision(base, len, new_state, actor) != 0) return deny();
    }
    uint64_t first = base >> 12, last = (base + len - 1) >> 12;
    for (uint64_t f = first; f <= last; f++) {
        if (frame_state[f] != (uint8_t)expect_state || frame_gen[f] != expect_gen)
            return deny();
        if (expect_state != new_state && frame_gen[f] == 0xFFFFu) {
            stats.gen_exhausted++;
            return deny();
        }
    }
    if (expect_state != new_state) {
        for (uint64_t f = first; f <= last; f++) {
            frame_state[f] = (uint8_t)new_state;
            frame_gen[f] = (uint16_t)(frame_gen[f] + 1u);
            frame_dma_owner[f] = 0;
            stats.transitions++;
        }
    }
    if (new_gen_out) *new_gen_out = frame_gen[first];
    return 0;
}

int sptm_guest_request(uint64_t base, uint64_t len, int op,
                       uint16_t expect_gen, uint16_t *new_gen_out)
{
    enum sptm_state expect_state, new_state;
    if (op == SPTM_REQ_SEAL_RX) {
        expect_state = SPTM_GUEST_DATA; new_state = SPTM_GUEST_CODE;
    } else if (op == SPTM_REQ_UNSEAL_RW) {
        expect_state = SPTM_GUEST_CODE; new_state = SPTM_GUEST_DATA;
    } else {
        return deny();
    }
    if (!range_page_ok(base, len)) return deny();
    uint64_t first = base >> 12, last = (base + len - 1) >> 12;
    for (uint64_t f = first; f <= last; f++) {
        if (frame_state[f] != (uint8_t)expect_state || frame_gen[f] != expect_gen)
            return deny();
        if (frame_gen[f] == 0xFFFFu) { stats.gen_exhausted++; return deny(); }
    }
    for (uint64_t f = first; f <= last; f++) {
        frame_state[f] = (uint8_t)new_state;
        frame_gen[f] = (uint16_t)(frame_gen[f] + 1u);
        frame_dma_owner[f] = 0;
        stats.transitions++;
    }
    if (new_gen_out) *new_gen_out = frame_gen[first];
    return 0;
}

static int dma_allow_owner(uint64_t base, uint64_t len, uint16_t owner)
{
    uint64_t first = base >> 12, last = (base + len - 1) >> 12;
    for (uint64_t f = first; f <= last; f++) {
        if (frame_state[f] != SPTM_GUEST_DATA) return deny();
        if (frame_gen[f] == 0xFFFFu) { stats.gen_exhausted++; return deny(); }
    }
    for (uint64_t f = first; f <= last; f++) {
        frame_state[f] = SPTM_DMA_ALLOWED;
        frame_gen[f] = (uint16_t)(frame_gen[f] + 1u);
        frame_dma_owner[f] = owner;
        stats.transitions++;
        stats.dma_grants++;
    }
    return 0;
}

int sptm_dma_allow_device(uint64_t base, uint64_t len, uint32_t device_id)
{
    if (!range_page_ok(base, len)) return deny();
    if (device_id == 0 || device_id >= SPTM_DMA_OWNER_LEGACY) return deny();
    return dma_allow_owner(base, len, (uint16_t)device_id);
}

int sptm_dma_allow(uint64_t base, uint64_t len)
{
    if (!range_page_ok(base, len)) return deny();
    return dma_allow_owner(base, len, (uint16_t)SPTM_DMA_OWNER_LEGACY);
}

static int dma_revoke_owner(uint64_t base, uint64_t len, uint16_t owner)
{
    uint64_t first = base >> 12, last = (base + len - 1) >> 12;
    for (uint64_t f = first; f <= last; f++) {
        if (frame_state[f] != SPTM_DMA_ALLOWED || frame_dma_owner[f] != owner)
            return deny();
        if (frame_gen[f] == 0xFFFFu) { stats.gen_exhausted++; return deny(); }
    }
    for (uint64_t f = first; f <= last; f++) {
        frame_state[f] = SPTM_GUEST_DATA;
        frame_gen[f] = (uint16_t)(frame_gen[f] + 1u);
        frame_dma_owner[f] = 0;
        stats.transitions++;
        stats.dma_revokes++;
    }
    return 0;
}

int sptm_dma_revoke_device(uint64_t base, uint64_t len, uint32_t device_id)
{
    if (!range_page_ok(base, len)) return deny();
    if (device_id == 0 || device_id >= SPTM_DMA_OWNER_LEGACY) return deny();
    return dma_revoke_owner(base, len, (uint16_t)device_id);
}

int sptm_dma_revoke(uint64_t base, uint64_t len)
{
    if (!range_page_ok(base, len)) return deny();
    return dma_revoke_owner(base, len, (uint16_t)SPTM_DMA_OWNER_LEGACY);
}

uint32_t sptm_dma_owner_of(uint64_t pa)
{
    if (pa >= SPTM_MAX_PHYS) return 0;
    uint64_t f = pa >> 12;
    if (frame_state[f] != SPTM_DMA_ALLOWED) return 0;
    return frame_dma_owner[f];
}

int sptm_check_dma(uint64_t pa, uint32_t device_id)
{
    int ok = 0;
    if (pa < SPTM_MAX_PHYS && device_id != 0 &&
        device_id < SPTM_DMA_OWNER_LEGACY) {
        uint64_t f = pa >> 12;
        ok = (frame_state[f] == SPTM_DMA_ALLOWED &&
              frame_dma_owner[f] == (uint16_t)device_id);
    }
    if (!ok) violation_count++;
    return ok ? 0 : -1;
}

int sptm_reclaim_range(uint64_t base, uint64_t len, enum sptm_actor actor,
                       uint64_t *reclaimed_pages_out)
{
    if (actor != SPTM_ACTOR_HV_RECLAIM) return deny();
    if (!range_page_ok(base, len)) return deny();
    uint64_t first = base >> 12, last = (base + len - 1) >> 12;
    /* Validate the whole range before scrubbing or mutating anything. */
    for (uint64_t f = first; f <= last; f++) {
        enum sptm_state st = (enum sptm_state)frame_state[f];
        if (st != SPTM_FREE && st != SPTM_GUEST_DATA) return deny();
        if (st == SPTM_GUEST_DATA && frame_gen[f] == 0xFFFFu) {
            stats.gen_exhausted++;
            return deny();
        }
    }
    for (uint64_t f = first; f <= last; f++) {
        if (frame_state[f] != SPTM_GUEST_DATA) continue;
        scrub_pa(f << 12, 4096);
        stats.scrub_bytes += 4096;
    }
    uint64_t n = 0;
    for (uint64_t f = first; f <= last; f++) {
        if (frame_state[f] != SPTM_GUEST_DATA) continue;
        frame_state[f] = SPTM_FREE;
        frame_gen[f] = (uint16_t)(frame_gen[f] + 1u);
        frame_dma_owner[f] = 0;
        stats.transitions++;
        stats.reclaims++;
        n++;
    }
    if (reclaimed_pages_out) *reclaimed_pages_out = n;
    return 0;
}

enum sptm_state sptm_state_of(uint64_t pa)
{
    if (pa >= SPTM_MAX_PHYS) return SPTM_HV_PRIVATE; /* untracked: protected */
    return (enum sptm_state)frame_state[pa >> 12];
}

uint16_t sptm_generation_of(uint64_t pa)
{
    if (pa >= SPTM_MAX_PHYS) return 0xFFFFu;
    return frame_gen[pa >> 12];
}

int sptm_check_access(uint64_t pa, int is_write, int is_dma,
                      enum sptm_state *state_out)
{
    enum sptm_state s = sptm_state_of(pa);
    if (state_out) *state_out = s;
    int bad = 0;
    if (is_dma) {
        if (s != SPTM_DMA_ALLOWED) bad = 1;
    } else if (is_write) {
        if (s == SPTM_HV_PRIVATE || s == SPTM_AI_PRIVATE ||
            s == SPTM_GUEST_CODE || s == SPTM_GUEST_PT) bad = 1;
    } else {
        if (s == SPTM_HV_PRIVATE || s == SPTM_AI_PRIVATE) bad = 1;
    }
    if (bad) violation_count++;
    return bad ? -1 : 0;
}

/* ---- SPTM v3 ownership validator (composed guest PT + NPT/EPT) ---- */

#define SPTM_MAX_PT_TABLES 64

struct pt_walk_ctx {
    struct sptm_pt_check *out;
    uint64_t l2_root_pa;
    int domain;
    int l2_is_ept;
    uint64_t visited[SPTM_MAX_PT_TABLES];
    int nvisited;
};

static void record_violation(struct sptm_pt_check *out, uint64_t gva, uint64_t code)
{
    if (out->violations == 0) {
        out->err_gva = gva;
        out->err_code = code;
    }
    out->violations++;
    violation_count++;
}

static int ctx_add_table(struct pt_walk_ctx *ctx, uint64_t pa, uint64_t gva)
{
    for (int i = 0; i < ctx->nvisited; i++) {
        if (ctx->visited[i] == pa) {
            record_violation(ctx->out, gva, SPTM_VALIDATE_PT_CYCLE);
            return -1;
        }
    }
    if (ctx->nvisited >= SPTM_MAX_PT_TABLES) {
        record_violation(ctx->out, gva, SPTM_VALIDATE_TOO_MANY_TABLES);
        return -1;
    }
    ctx->visited[ctx->nvisited++] = pa;
    return 0;
}

static int ctx_has_table(const struct pt_walk_ctx *ctx, uint64_t pa)
{
    for (int i = 0; i < ctx->nvisited; i++)
        if (ctx->visited[i] == pa) return 1;
    return 0;
}

/* Walk 4-level NPT/EPT for guest physical page gpa. Returns 1 = mapped
 * (hpa_out, w_out, x_out set), 0 = dead (absent entry, allowed), -1 = bad
 * second-level entry (err_out set). Only 4 KiB leaves are accepted. Every
 * second-level table page must be SPTM_HV_PRIVATE (protected hypervisor
 * memory): a table pointer into guest-owned memory is rejected. */
static int l2_walk(uint64_t l2_root_pa, int is_ept, uint64_t gpa,
                   uint64_t *hpa_out, int *w_out, int *x_out, uint64_t *err_out)
{
    uint64_t table = l2_root_pa;
    for (int level = 3; level >= 0; level--) {
        if ((table & 0xFFFULL) || table >= SPTM_MAX_PHYS) {
            *err_out = SPTM_VALIDATE_L2_TABLE;
            return -1;
        }
        if (sptm_state_of(table) != SPTM_HV_PRIVATE) {
            *err_out = SPTM_VALIDATE_L2_TABLE_OWNER;
            return -1;
        }
        const uint64_t *tbl = pa_ptr(table);
        if (!tbl) { *err_out = SPTM_VALIDATE_L2_TABLE; return -1; }
        uint64_t idx = (gpa >> (12 + level * 9)) & 0x1FFULL;
        uint64_t e = tbl[idx];
        if (!(e & 1ULL)) return 0; /* absent -> dead leaf */
        if (level == 0) {
            uint64_t hpa = e & 0x000FFFFFFFFFF000ULL;
            if (hpa >= SPTM_MAX_PHYS) { *err_out = SPTM_VALIDATE_L2_TABLE; return -1; }
            if (is_ept) {
                if (e & (1ULL << 7)) { *err_out = SPTM_VALIDATE_L2_PS; return -1; }
                if ((e & 0x300ULL) != 0x300ULL) { *err_out = SPTM_VALIDATE_L2_PERM; return -1; }
                *hpa_out = hpa;
                *w_out = (e & 2ULL) != 0;
                *x_out = (e & 4ULL) != 0;
            } else {
                if ((e & 0x60ULL) != 0x60ULL) { *err_out = SPTM_VALIDATE_L2_PERM; return -1; }
                if (!(e & 4ULL)) { *err_out = SPTM_VALIDATE_L2_PERM; return -1; } /* U/S required */
                *hpa_out = hpa;
                *w_out = (e & 2ULL) != 0;
                *x_out = (e & (1ULL << 63)) == 0;
            }
            return 1;
        }
        if (e & (1ULL << 7)) { *err_out = SPTM_VALIDATE_L2_PS; return -1; } /* huge page */
        table = e & 0x000FFFFFFFFFF000ULL;
        if (table == 0) { *err_out = SPTM_VALIDATE_L2_TABLE; return -1; }
    }
    *err_out = SPTM_VALIDATE_L2_TABLE;
    return -1;
}

static void check_mapped_leaf(uint64_t gva, uint64_t pte, uint64_t hpa,
                              int l2w, int l2x, int domain,
                              struct sptm_pt_check *out)
{
    enum sptm_state st = sptm_state_of(hpa);
    int guest_w = (pte & 2ULL) != 0;
    int guest_x = (pte & (1ULL << 63)) == 0;
    int owner_ok = 1, gx_exp = 0, l2w_exp = 0, l2x_exp = 0;

    if (domain == 0) {
        if (st == SPTM_GUEST_CODE) {
            gx_exp = 1; l2w_exp = 0; l2x_exp = 1;
        } else if (st == SPTM_GUEST_DATA || st == SPTM_DMA_ALLOWED) {
            gx_exp = 0; l2w_exp = 1; l2x_exp = 0;
        } else if (st == SPTM_GUEST_PT) {
            gx_exp = 0; l2w_exp = 0; l2x_exp = 0;
        } else {
            owner_ok = 0;
        }
    } else {
        if (st == SPTM_AI_PRIVATE) {
            int is_code = (gva >= SPTM_DOM1_CODE_GPA_START &&
                           gva < SPTM_DOM1_CODE_GPA_END);
            if (is_code) { gx_exp = 1; l2w_exp = 0; l2x_exp = 1; }
            else         { gx_exp = 0; l2w_exp = 1; l2x_exp = 0; }
        } else if (st == SPTM_GUEST_PT) {
            gx_exp = 0; l2w_exp = 0; l2x_exp = 0;
        } else {
            owner_ok = 0;
        }
    }
    if (!owner_ok) { record_violation(out, gva, SPTM_VALIDATE_OWNER); return; }
    /* Every live leaf must be guest-writable in the guest PT so that writes to
     * read-only code/PT pages reach the NPT/EPT and trap; guest NX must match
     * the owner class. */
    if (!guest_w || guest_x != gx_exp) {
        record_violation(out, gva, SPTM_VALIDATE_GUEST_PERM);
        return;
    }
    if (l2w != l2w_exp || l2x != l2x_exp) {
        record_violation(out, gva, SPTM_VALIDATE_L2_PERM);
        return;
    }
}

static void walk_guest_table(struct pt_walk_ctx *ctx, uint64_t table_pa,
                             int level, uint64_t gva_base)
{
    const uint64_t *tbl = pa_ptr(table_pa);
    if (!tbl) {
        record_violation(ctx->out, gva_base, SPTM_VALIDATE_TABLE_NOT_PT);
        return;
    }
    int shift = 12 + level * 9;
    for (int i = 0; i < 512; i++) {
        uint64_t e = tbl[i];
        if (!(e & 1ULL)) continue;
        uint64_t gva = gva_base + ((uint64_t)i << shift);
        if (level > 0) {
            if (e & (1ULL << 7)) { /* PS: huge page not allowed in guest PT */
                record_violation(ctx->out, gva, SPTM_VALIDATE_GUEST_PS);
                continue;
            }
            if (e & 0x7FF0000000000000ULL) { /* reserved bits 52..62 */
                record_violation(ctx->out, gva, SPTM_VALIDATE_GUEST_LEAF);
                continue;
            }
            uint64_t child = e & 0x000FFFFFFFFFF000ULL;
            if (child >= SPTM_MAX_PHYS || sptm_state_of(child) != SPTM_GUEST_PT) {
                record_violation(ctx->out, gva, SPTM_VALIDATE_TABLE_NOT_PT);
                continue;
            }
            if (ctx_add_table(ctx, child, gva) != 0) continue;
            walk_guest_table(ctx, child, level - 1, gva);
        } else {
            ctx->out->leaves++;
            if ((e & 0x63ULL) != 0x63ULL || (e & 0x7FF0000000000000ULL)) {
                record_violation(ctx->out, gva, SPTM_VALIDATE_GUEST_LEAF);
                continue;
            }
            uint64_t gpa = e & 0x000FFFFFFFFFF000ULL;
            uint64_t hpa = 0, l2err = 0;
            int l2w = 0, l2x = 0;
            int r = l2_walk(ctx->l2_root_pa, ctx->l2_is_ept, gpa, &hpa, &l2w, &l2x, &l2err);
            if (r == 0) { ctx->out->dead++; continue; }
            if (r < 0) { record_violation(ctx->out, gva, l2err); continue; }
            ctx->out->mapped++;
            check_mapped_leaf(gva, e, hpa, l2w, l2x, ctx->domain, ctx->out);
        }
    }
}

int sptm_validate_guest_pt_ex(uint64_t guest_root_pa, uint64_t l2_root_pa,
                              int domain, int l2_is_ept,
                              uint64_t pt_win_base, uint64_t pt_win_len,
                              struct sptm_pt_check *out)
{
    struct sptm_pt_check local;
    if (!out) out = &local;
    out->leaves = 0; out->mapped = 0; out->dead = 0; out->tables = 0;
    out->violations = 0; out->err_gva = 0; out->err_code = SPTM_VALIDATE_OK;

    if ((guest_root_pa & 0xFFFULL) || guest_root_pa >= SPTM_MAX_PHYS ||
        sptm_state_of(guest_root_pa) != SPTM_GUEST_PT) {
        record_violation(out, 0, SPTM_VALIDATE_ROOT_NOT_PT);
        return -1;
    }
    if ((l2_root_pa & 0xFFFULL) || l2_root_pa >= SPTM_MAX_PHYS) {
        record_violation(out, 0, SPTM_VALIDATE_L2_TABLE);
        return -1;
    }
    if (sptm_state_of(l2_root_pa) != SPTM_HV_PRIVATE) {
        record_violation(out, 0, SPTM_VALIDATE_L2_TABLE_OWNER);
        return -1;
    }
    if (pt_win_len != 0) {
        if ((pt_win_base & 0xFFFULL) || (pt_win_len & 0xFFFULL) ||
            !range_ok(pt_win_base, pt_win_len)) {
            record_violation(out, 0, SPTM_VALIDATE_BAD_WINDOW);
            return -1;
        }
    }
    struct pt_walk_ctx ctx;
    ctx.out = out;
    ctx.l2_root_pa = l2_root_pa;
    ctx.domain = domain;
    ctx.l2_is_ept = l2_is_ept;
    ctx.nvisited = 0;
    (void)ctx_add_table(&ctx, guest_root_pa, 0);
    walk_guest_table(&ctx, guest_root_pa, 3, 0);
    if (pt_win_len != 0) {
        uint64_t first = pt_win_base >> 12;
        uint64_t last = (pt_win_base + pt_win_len - 1) >> 12;
        for (uint64_t f = first; f <= last; f++) {
            if (frame_state[f] != SPTM_GUEST_PT) continue;
            if (!ctx_has_table(&ctx, f << 12))
                record_violation(out, 0, SPTM_VALIDATE_ORPHAN_PT);
        }
    }
    out->tables = (uint64_t)ctx.nvisited;
    return out->violations ? -1 : 0;
}

int sptm_validate_guest_pt(uint64_t guest_root_pa, uint64_t l2_root_pa,
                           int domain, int l2_is_ept,
                           struct sptm_pt_check *out)
{
    return sptm_validate_guest_pt_ex(guest_root_pa, l2_root_pa, domain, l2_is_ept,
                                     0, 0, out);
}

struct sptm_stats sptm_stats_read(void) { return stats; }
uint64_t sptm_violations(void) { return violation_count; }

const char *sptm_state_name(enum sptm_state s)
{
    switch (s) {
    case SPTM_FREE: return "FREE";
    case SPTM_GUEST_DATA: return "GUEST_DATA";
    case SPTM_GUEST_CODE: return "GUEST_CODE";
    case SPTM_GUEST_PT: return "GUEST_PT";
    case SPTM_AI_PRIVATE: return "AI_PRIVATE";
    case SPTM_DMA_ALLOWED: return "DMA_ALLOWED";
    case SPTM_HV_PRIVATE: return "HV_PRIVATE";
    }
    return "?";
}

const char *sptm_actor_name(enum sptm_actor a)
{
    switch (a) {
    case SPTM_ACTOR_HV_CORE: return "HV_CORE";
    case SPTM_ACTOR_HV_IOMMU: return "HV_IOMMU";
    case SPTM_ACTOR_HV_RECLAIM: return "HV_RECLAIM";
    case SPTM_ACTOR_GUEST_REQUEST: return "GUEST_REQUEST";
    case SPTM_ACTOR_AI: return "AI";
    }
    return "?";
}
