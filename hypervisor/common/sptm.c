#include "sptm.h"
#include <stddef.h>

static uint8_t frame_state[SPTM_FRAME_COUNT];
static uint64_t violation_count;

/* x86_64 SPTM v2 Dom1 code window (mirrors x86_64/guestmem.h). */
#define SPTM_DOM1_CODE_GPA_START 0x880000ULL
#define SPTM_DOM1_CODE_GPA_END   0x890000ULL

static int range_ok(uint64_t base, uint64_t len)
{
    if (len == 0) return 0;
    if (base >= SPTM_MAX_PHYS) return 0;
    if (len > SPTM_MAX_PHYS - base) return 0;
    return 1;
}

static int locked_state(enum sptm_state s)
{
    return s == SPTM_HV_PRIVATE || s == SPTM_AI_PRIVATE ||
           s == SPTM_GUEST_CODE || s == SPTM_GUEST_PT;
}

void sptm_init(void)
{
    for (uint64_t i = 0; i < SPTM_FRAME_COUNT; i++) frame_state[i] = SPTM_FREE;
    violation_count = 0;
}

int sptm_set_range(uint64_t base, uint64_t len, enum sptm_state state)
{
    if (!range_ok(base, len)) { violation_count++; return -1; }
    if (state == SPTM_DMA_ALLOWED) { violation_count++; return -1; } /* only via dma_allow */
    uint64_t first = base >> 12, last = (base + len - 1) >> 12;
    for (uint64_t f = first; f <= last; f++) {
        enum sptm_state cur = (enum sptm_state)frame_state[f];
        if (locked_state(cur) && cur != state) { violation_count++; return -1; }
        if (cur == SPTM_DMA_ALLOWED && state != SPTM_GUEST_DATA) { violation_count++; return -1; }
    }
    for (uint64_t f = first; f <= last; f++) frame_state[f] = (uint8_t)state;
    return 0;
}

int sptm_dma_allow(uint64_t base, uint64_t len)
{
    if (!range_ok(base, len)) { violation_count++; return -1; }
    uint64_t first = base >> 12, last = (base + len - 1) >> 12;
    for (uint64_t f = first; f <= last; f++) {
        enum sptm_state cur = (enum sptm_state)frame_state[f];
        if (cur != SPTM_FREE && cur != SPTM_GUEST_DATA) { violation_count++; return -1; }
    }
    for (uint64_t f = first; f <= last; f++) frame_state[f] = SPTM_DMA_ALLOWED;
    return 0;
}

int sptm_dma_revoke(uint64_t base, uint64_t len)
{
    if (!range_ok(base, len)) { violation_count++; return -1; }
    uint64_t first = base >> 12, last = (base + len - 1) >> 12;
    for (uint64_t f = first; f <= last; f++)
        if (frame_state[f] == SPTM_DMA_ALLOWED) frame_state[f] = SPTM_GUEST_DATA;
    return 0;
}

enum sptm_state sptm_state_of(uint64_t pa)
{
    if (pa >= SPTM_MAX_PHYS) return SPTM_HV_PRIVATE; /* out of tracked space: treat as protected */
    return (enum sptm_state)frame_state[pa >> 12];
}

int sptm_check_access(uint64_t pa, int is_write, int is_dma, enum sptm_state *state_out)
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

/* ---- SPTM v2 page-ownership validator (composed guest PT + NPT/EPT) ---- */

static void record_violation(struct sptm_pt_check *out, uint64_t gva, uint64_t code)
{
    if (out->violations == 0) {
        out->err_gva = gva;
        out->err_code = code;
    }
    out->violations++;
    violation_count++;
}

/* Walk 4-level NPT/EPT for guest physical page gpa. Returns 1 = mapped
 * (hpa_out, w_out, x_out set), 0 = dead (absent entry, allowed), -1 = bad
 * second-level entry (err_out set). Only 4 KiB leaves are accepted. */
static int l2_walk(uint64_t l2_root_pa, int is_ept, uint64_t gpa,
                   uint64_t *hpa_out, int *w_out, int *x_out, uint64_t *err_out)
{
    uint64_t table = l2_root_pa;
    for (int level = 3; level >= 0; level--) {
        if ((table & 0xFFFULL) || table >= SPTM_MAX_PHYS) {
            *err_out = SPTM_VALIDATE_L2_TABLE;
            return -1;
        }
        const uint64_t *tbl = (const uint64_t *)(uintptr_t)table;
        uint64_t idx = (gpa >> (12 + level * 9)) & 0x1FFULL;
        uint64_t e = tbl[idx];
        if (!(e & 1ULL)) return 0; /* absent -> dead leaf */
        if (level == 0) {
            uint64_t hpa = e & 0x000FFFFFFFFFF000ULL;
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

static void walk_guest_table(uint64_t table_pa, int level, uint64_t gva_base,
                             uint64_t l2_root_pa, int domain, int l2_is_ept,
                             struct sptm_pt_check *out)
{
    const uint64_t *tbl = (const uint64_t *)(uintptr_t)table_pa;
    int shift = 12 + level * 9;
    for (int i = 0; i < 512; i++) {
        uint64_t e = tbl[i];
        if (!(e & 1ULL)) continue;
        uint64_t gva = gva_base + ((uint64_t)i << shift);
        if (level > 0) {
            if (e & (1ULL << 7)) { /* PS: huge page not allowed in guest PT */
                record_violation(out, gva, SPTM_VALIDATE_GUEST_PS);
                continue;
            }
            if (e & 0x7FF0000000000000ULL) { /* reserved bits 52..62 */
                record_violation(out, gva, SPTM_VALIDATE_GUEST_LEAF);
                continue;
            }
            uint64_t child = e & 0x000FFFFFFFFFF000ULL;
            if (sptm_state_of(child) != SPTM_GUEST_PT) {
                record_violation(out, gva, SPTM_VALIDATE_TABLE_NOT_PT);
                continue;
            }
            walk_guest_table(child, level - 1, gva, l2_root_pa, domain,
                             l2_is_ept, out);
        } else {
            out->leaves++;
            if ((e & 0x63ULL) != 0x63ULL || (e & 0x7FF0000000000000ULL)) {
                record_violation(out, gva, SPTM_VALIDATE_GUEST_LEAF);
                continue;
            }
            uint64_t gpa = e & 0x000FFFFFFFFFF000ULL;
            uint64_t hpa = 0, l2err = 0;
            int l2w = 0, l2x = 0;
            int r = l2_walk(l2_root_pa, l2_is_ept, gpa, &hpa, &l2w, &l2x, &l2err);
            if (r == 0) { out->dead++; continue; }
            if (r < 0) { record_violation(out, gva, l2err); continue; }
            out->mapped++;
            check_mapped_leaf(gva, e, hpa, l2w, l2x, domain, out);
        }
    }
}

int sptm_validate_guest_pt(uint64_t guest_root_pa, uint64_t l2_root_pa,
                           int domain, int l2_is_ept,
                           struct sptm_pt_check *out)
{
    struct sptm_pt_check local;
    if (!out) out = &local;
    out->leaves = 0; out->mapped = 0; out->dead = 0;
    out->violations = 0; out->err_gva = 0; out->err_code = SPTM_VALIDATE_OK;

    if ((guest_root_pa & 0xFFFULL) || sptm_state_of(guest_root_pa) != SPTM_GUEST_PT) {
        record_violation(out, 0, SPTM_VALIDATE_ROOT_NOT_PT);
        return -1;
    }
    if ((l2_root_pa & 0xFFFULL) || l2_root_pa >= SPTM_MAX_PHYS) {
        record_violation(out, 0, SPTM_VALIDATE_L2_TABLE);
        return -1;
    }
    walk_guest_table(guest_root_pa, 3, 0, l2_root_pa, domain, l2_is_ept, out);
    return out->violations ? -1 : 0;
}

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
