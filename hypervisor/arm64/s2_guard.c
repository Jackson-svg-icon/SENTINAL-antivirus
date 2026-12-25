#include <stdint.h>
#include <stddef.h>
#include "uart.h"
#include "s2_guard.h"
#include "../common/sptm.h"
#include "../common/ringbuf.h"

/* ARM64 EL2 Stage-2 guard domains + independent SPTM ownership validator. */

extern char __guest_start, __guest_end, __dom1_start, __dom1_end;
extern struct trap_ring trap_ring;
extern void *memset(void *d, int v, uint64_t n);

#define S2_MEM_NORMAL   0xFULL
#define S2_MEM_DEVICE   0x0ULL
#define S2_ADDR_MASK    0x0000FFFFFFFFF000ULL
#define S2_DESC_VALID   0x1ULL
#define S2_DESC_BLOCK   0x1ULL
#define S2_DESC_TABLE   0x3ULL
#define S2_DESC_PAGE    0x3ULL
#define S2_S2AP_R       (1ULL << 6)
#define S2_S2AP_W       (1ULL << 7)
#define S2_ATTR_SH      (3ULL << 8)
#define S2_ATTR_AF      (1ULL << 10)
#define S2_XN_MASK      (3ULL << 53)

struct s2_tables {
    uint64_t l1[1024] __attribute__((aligned(8192))); /* 2 concatenated L1 pages */
    uint64_t l2_lo[512] __attribute__((aligned(4096)));
    uint64_t l2_hi[512] __attribute__((aligned(4096)));
    uint64_t l3_uart[512] __attribute__((aligned(4096)));
    uint64_t l3_code[512] __attribute__((aligned(4096)));
    uint64_t l3_data[512] __attribute__((aligned(4096)));
    uint64_t l3_stack[512] __attribute__((aligned(4096)));
} __attribute__((aligned(8192)));

static struct s2_tables s2_tables[2] __attribute__((aligned(8192)));

static uint64_t pa_of(const void *p)
{
    return (uint64_t)(uintptr_t)p;
}

static uint64_t align_up_page(uint64_t v)
{
    return (v + 0xFFFULL) & ~0xFFFULL;
}

static uint64_t guest_code_end(void)
{
    return align_up_page(pa_of(&__guest_end));
}

static uint64_t dom1_code_end(void)
{
    return align_up_page(pa_of(&__dom1_end));
}

static uint64_t ring_page_pa(void)
{
    return pa_of(&trap_ring) & ~0xFFFULL;
}

static uint64_t s2_make_page(uint64_t pa, uint64_t memattr, int r, int w, int xn)
{
    uint64_t d = (pa & S2_ADDR_MASK) | S2_DESC_PAGE |
                 ((memattr & 0xFULL) << 2) | S2_ATTR_SH | S2_ATTR_AF;
    if (r) d |= S2_S2AP_R;
    if (w) d |= S2_S2AP_W;
    if (xn) d |= S2_XN_MASK;
    return d;
}

static uint64_t s2_make_block(uint64_t pa, uint64_t memattr, int r, int w, int xn)
{
    uint64_t d = (pa & S2_ADDR_MASK) | S2_DESC_BLOCK |
                 ((memattr & 0xFULL) << 2) | S2_ATTR_SH | S2_ATTR_AF;
    if (r) d |= S2_S2AP_R;
    if (w) d |= S2_S2AP_W;
    if (xn) d |= S2_XN_MASK;
    return d;
}

static uint64_t s2_make_table(uint64_t pa)
{
    return (pa & S2_ADDR_MASK) | S2_DESC_TABLE;
}

static uint64_t *l3_for_ipa(int domain, uint64_t ipa)
{
    struct s2_tables *t = &s2_tables[domain];
    if (ipa >= 0x09000000ULL && ipa < 0x09200000ULL) return t->l3_uart;
    if (domain == S2_DOM_GUEST) {
        if (ipa >= 0x42000000ULL && ipa < 0x42200000ULL) return t->l3_code;
    } else {
        if (ipa >= 0x44000000ULL && ipa < 0x44200000ULL) return t->l3_code;
        if (ipa >= 0x45000000ULL && ipa < 0x45200000ULL) return t->l3_stack;
    }
    if (ipa >= 0x43000000ULL && ipa < 0x43200000ULL) return t->l3_data;
    return 0;
}

static int map_leaf(int domain, uint64_t ipa, uint64_t pa, uint64_t memattr,
                    int r, int w, int xn)
{
    if (domain != S2_DOM_GUEST && domain != S2_DOM_AI) return -1;
    if ((ipa & 0xFFFULL) || (pa & 0xFFFULL)) return -1;
    struct s2_tables *t = &s2_tables[domain];
    uint64_t l1i = (ipa >> 30) & 0x3FFULL;
    if (l1i > 1) return -1;
    uint64_t *l2 = (l1i == 0) ? t->l2_lo : t->l2_hi;
    uint64_t *l3 = l3_for_ipa(domain, ipa);
    if (!l3) return -1;
    uint64_t l2i = (ipa >> 21) & 0x1FFULL;
    uint64_t l3i = (ipa >> 12) & 0x1FFULL;
    t->l1[l1i] = s2_make_table(pa_of(l2));
    l2[l2i] = s2_make_table(pa_of(l3));
    if (l3[l3i] & S2_DESC_VALID) return -1;
    l3[l3i] = s2_make_page(pa, memattr, r, w, xn);
    return 0;
}

int s2_guard_build(void)
{
    memset(s2_tables, 0, sizeof(s2_tables));
    if (pa_of(&__guest_start) != S2_GUEST_CODE_BASE) return -1;
    if (pa_of(&__dom1_start) != S2_DOM1_CODE_BASE) return -1;
    uint64_t gc_end = guest_code_end();
    uint64_t d1_end = dom1_code_end();
    if (gc_end <= S2_GUEST_CODE_BASE || gc_end > S2_GUEST_CODE_BASE + 0x200000ULL)
        return -1;
    if (d1_end <= S2_DOM1_CODE_BASE || d1_end > S2_DOM1_CODE_BASE + 0x200000ULL)
        return -1;
    uint64_t ring = ring_page_pa();
    if (ring < 0x40000000ULL || ring >= 0x42000000ULL || pa_of(&trap_ring) != ring)
        return -1;
    if (sptm_state_of(ring) != SPTM_AI_PRIVATE) return -1;

    /* PL011 UART page is a single whitelisted device leaf in both domains. */
    if (map_leaf(S2_DOM_GUEST, S2_UART_PA, S2_UART_PA, S2_MEM_DEVICE, 1, 1, 1) != 0)
        return -1;
    if (map_leaf(S2_DOM_AI, S2_UART_PA, S2_UART_PA, S2_MEM_DEVICE, 1, 1, 1) != 0)
        return -1;

    /* Domain 0: guest RX code + RW stack/test pages, identity mapped. */
    for (uint64_t ipa = S2_GUEST_CODE_BASE; ipa < gc_end; ipa += 4096) {
        if (sptm_state_of(ipa) != SPTM_GUEST_CODE) return -1;
        if (map_leaf(S2_DOM_GUEST, ipa, ipa, S2_MEM_NORMAL, 1, 0, 0) != 0) return -1;
    }
    for (uint64_t ipa = S2_GUEST_DATA_BASE;
         ipa < S2_GUEST_DATA_BASE + S2_GUEST_DATA_LEN; ipa += 4096) {
        if (sptm_state_of(ipa) != SPTM_GUEST_DATA) return -1;
        if (map_leaf(S2_DOM_GUEST, ipa, ipa, S2_MEM_NORMAL, 1, 1, 1) != 0) return -1;
    }

    /* Domain 1 (AI): Dom1 RX code + RW stack + ring alias, no guest/HV RAM. */
    for (uint64_t ipa = S2_DOM1_CODE_BASE; ipa < d1_end; ipa += 4096) {
        if (sptm_state_of(ipa) != SPTM_AI_PRIVATE) return -1;
        if (map_leaf(S2_DOM_AI, ipa, ipa, S2_MEM_NORMAL, 1, 0, 0) != 0) return -1;
    }
    if (sptm_state_of(S2_DOM1_STACK_BASE) != SPTM_AI_PRIVATE) return -1;
    if (map_leaf(S2_DOM_AI, S2_DOM1_STACK_BASE, S2_DOM1_STACK_BASE,
                 S2_MEM_NORMAL, 1, 1, 1) != 0) return -1;
    if (map_leaf(S2_DOM_AI, S2_DOM1_RING_IPA, ring, S2_MEM_NORMAL, 1, 1, 1) != 0)
        return -1;
    return 0;
}

uint64_t s2_guard_vttbr(int domain)
{
    if (domain != S2_DOM_GUEST && domain != S2_DOM_AI) return 0;
    uint64_t base = pa_of(s2_tables[domain].l1);
    return ((uint64_t)(domain + 1) << 48) | (base & 0x0000FFFFFFFFFFFFULL);
}

/* ---- independent Stage-2 validator against SPTM ownership ---- */

struct check_ctx {
    int domain;
    struct s2_tables *t;
    struct s2_guard_check *out;
    uint64_t gc_end;
    uint64_t d1_end;
    uint64_t ring_pa;
};

static void record(struct check_ctx *ctx, uint64_t ipa, uint64_t code)
{
    if (ctx->out->violations == 0) {
        ctx->out->err_ipa = ipa;
        ctx->out->err_code = code;
    }
    ctx->out->violations++;
}

static int check_table_page(struct check_ctx *ctx, uint64_t pa, uint64_t ipa)
{
    if ((pa & 0xFFFULL) || pa >= SPTM_MAX_PHYS ||
        sptm_state_of(pa) != SPTM_HV_PRIVATE) {
        record(ctx, ipa, S2_VALID_TABLE_OWNER);
        return -1;
    }
    return 0;
}

static int validate_leaf(struct check_ctx *ctx, uint64_t ipa, uint64_t desc)
{
    uint64_t pa = desc & S2_ADDR_MASK;
    uint64_t mem = (desc >> 2) & 0xFULL;
    uint64_t sh = (desc >> 8) & 3ULL;
    uint64_t af = (desc >> 10) & 1ULL;
    uint64_t xn = (desc >> 53) & 3ULL;
    int r = (desc & S2_S2AP_R) != 0;
    int w = (desc & S2_S2AP_W) != 0;

    if (sh != 3 || af != 1) {
        record(ctx, ipa, S2_VALID_BAD_DESCRIPTOR);
        return -1;
    }
    if (ipa == S2_UART_PA) {
        if (pa != S2_UART_PA) { record(ctx, ipa, S2_VALID_LEAF_PA); return -1; }
        if (mem != S2_MEM_DEVICE) { record(ctx, ipa, S2_VALID_LEAF_MEMATTR); return -1; }
        if (!(r && w) || xn != 3) { record(ctx, ipa, S2_VALID_LEAF_PERM); return -1; }
        ctx->out->device++;
        return 0;
    }
    if (pa >= SPTM_MAX_PHYS) { record(ctx, ipa, S2_VALID_LEAF_PA); return -1; }
    enum sptm_state st = sptm_state_of(pa);

    if (ctx->domain == S2_DOM_GUEST) {
        if (ipa >= S2_GUEST_CODE_BASE && ipa < ctx->gc_end) {
            if (st != SPTM_GUEST_CODE) { record(ctx, ipa, S2_VALID_LEAF_OWNER); return -1; }
            if (pa != ipa) { record(ctx, ipa, S2_VALID_LEAF_PA); return -1; }
            if (mem != S2_MEM_NORMAL) { record(ctx, ipa, S2_VALID_LEAF_MEMATTR); return -1; }
            if (!r || w || xn != 0) { record(ctx, ipa, S2_VALID_LEAF_PERM); return -1; }
            ctx->out->mapped++;
            return 0;
        }
        if (ipa >= S2_GUEST_DATA_BASE && ipa < S2_GUEST_DATA_BASE + S2_GUEST_DATA_LEN) {
            if (st != SPTM_GUEST_DATA && st != SPTM_GUEST_CODE) {
                record(ctx, ipa, S2_VALID_LEAF_OWNER);
                return -1;
            }
            if (pa != ipa) { record(ctx, ipa, S2_VALID_LEAF_PA); return -1; }
            if (mem != S2_MEM_NORMAL) { record(ctx, ipa, S2_VALID_LEAF_MEMATTR); return -1; }
            if (st == SPTM_GUEST_DATA) {
                if (!(r && w) || xn != 3) { record(ctx, ipa, S2_VALID_LEAF_PERM); return -1; }
            } else {
                if (!r || w || xn != 0) { record(ctx, ipa, S2_VALID_LEAF_PERM); return -1; }
            }
            ctx->out->mapped++;
            return 0;
        }
        record(ctx, ipa, S2_VALID_UNEXPECTED_LEAF);
        return -1;
    }

    if (ipa >= S2_DOM1_CODE_BASE && ipa < ctx->d1_end) {
        if (st != SPTM_AI_PRIVATE) { record(ctx, ipa, S2_VALID_LEAF_OWNER); return -1; }
        if (pa != ipa) { record(ctx, ipa, S2_VALID_LEAF_PA); return -1; }
        if (mem != S2_MEM_NORMAL) { record(ctx, ipa, S2_VALID_LEAF_MEMATTR); return -1; }
        if (!r || w || xn != 0) { record(ctx, ipa, S2_VALID_LEAF_PERM); return -1; }
        ctx->out->mapped++;
        return 0;
    }
    if (ipa >= S2_DOM1_STACK_BASE && ipa < S2_DOM1_STACK_BASE + S2_DOM1_STACK_LEN) {
        if (st != SPTM_AI_PRIVATE) { record(ctx, ipa, S2_VALID_LEAF_OWNER); return -1; }
        if (pa != ipa) { record(ctx, ipa, S2_VALID_LEAF_PA); return -1; }
        if (mem != S2_MEM_NORMAL) { record(ctx, ipa, S2_VALID_LEAF_MEMATTR); return -1; }
        if (!(r && w) || xn != 3) { record(ctx, ipa, S2_VALID_LEAF_PERM); return -1; }
        ctx->out->mapped++;
        return 0;
    }
    if (ipa == S2_DOM1_RING_IPA) {
        if (st != SPTM_AI_PRIVATE) { record(ctx, ipa, S2_VALID_LEAF_OWNER); return -1; }
        if (pa != ctx->ring_pa) { record(ctx, ipa, S2_VALID_LEAF_PA); return -1; }
        if (mem != S2_MEM_NORMAL) { record(ctx, ipa, S2_VALID_LEAF_MEMATTR); return -1; }
        if (!(r && w) || xn != 3) { record(ctx, ipa, S2_VALID_LEAF_PERM); return -1; }
        ctx->out->mapped++;
        return 0;
    }
    record(ctx, ipa, S2_VALID_UNEXPECTED_LEAF);
    return -1;
}

static uint64_t *expected_l3(struct check_ctx *ctx, uint64_t l1i, uint64_t l2i)
{
    if (l1i == 0 && l2i == 72) return ctx->t->l3_uart;
    if (l1i == 1) {
        if (l2i == 24) return ctx->t->l3_data;
        if (ctx->domain == S2_DOM_GUEST) {
            if (l2i == 16) return ctx->t->l3_code;
        } else {
            if (l2i == 32) return ctx->t->l3_code;
            if (l2i == 40) return ctx->t->l3_stack;
        }
    }
    return 0;
}

static int walk_l3(struct check_ctx *ctx, uint64_t *l3, uint64_t l1i, uint64_t l2i)
{
    for (uint64_t i = 0; i < 512; i++) {
        uint64_t e = l3[i];
        if (!e) continue;
        uint64_t ipa = (l1i << 30) | (l2i << 21) | (i << 12);
        if ((e & 3ULL) != S2_DESC_PAGE) {
            record(ctx, ipa, S2_VALID_BAD_DESCRIPTOR);
            return -1;
        }
        if (validate_leaf(ctx, ipa, e) != 0) return -1;
    }
    return 0;
}

static int walk_l2(struct check_ctx *ctx, uint64_t *l2, uint64_t l1i, uint64_t l2i)
{
    uint64_t e = l2[l2i];
    if (!e) return 0;
    uint64_t ipa = (l1i << 30) | (l2i << 21);
    if ((e & 3ULL) == S2_DESC_BLOCK) {
        record(ctx, ipa, S2_VALID_HUGE_BLOCK);
        return -1;
    }
    if ((e & 3ULL) != S2_DESC_TABLE) {
        record(ctx, ipa, S2_VALID_BAD_DESCRIPTOR);
        return -1;
    }
    uint64_t child = e & S2_ADDR_MASK;
    if (check_table_page(ctx, child, ipa) != 0) return -1;
    uint64_t *want = expected_l3(ctx, l1i, l2i);
    if (!want || child != pa_of(want)) {
        record(ctx, ipa, S2_VALID_BAD_TABLE);
        return -1;
    }
    ctx->out->tables++;
    return walk_l3(ctx, want, l1i, l2i);
}

static int walk_l1(struct check_ctx *ctx)
{
    struct s2_tables *t = ctx->t;
    for (uint64_t i = 0; i < 1024; i++) {
        uint64_t e = t->l1[i];
        if (!e) continue;
        uint64_t ipa = i << 30;
        if ((e & 3ULL) == S2_DESC_BLOCK) {
            record(ctx, ipa, S2_VALID_HUGE_BLOCK);
            return -1;
        }
        if ((e & 3ULL) != S2_DESC_TABLE) {
            record(ctx, ipa, S2_VALID_BAD_DESCRIPTOR);
            return -1;
        }
        uint64_t child = e & S2_ADDR_MASK;
        if (check_table_page(ctx, child, ipa) != 0) return -1;
        uint64_t *want = (i == 0) ? t->l2_lo : (i == 1) ? t->l2_hi : 0;
        if (!want || child != pa_of(want)) {
            record(ctx, ipa, S2_VALID_BAD_TABLE);
            return -1;
        }
        ctx->out->tables++;
        for (uint64_t j = 0; j < 512; j++) {
            if (walk_l2(ctx, want, i, j) != 0) return -1;
        }
    }
    return 0;
}

static int check_orphan_owners(struct check_ctx *ctx)
{
    for (uint64_t pa = 0x40000000ULL; pa < 0x46000000ULL; pa += 4096) {
        enum sptm_state st = sptm_state_of(pa);
        if (ctx->domain == S2_DOM_GUEST) {
            if (st != SPTM_GUEST_DATA && st != SPTM_GUEST_CODE) continue;
            int allowed = 0;
            if (pa >= S2_GUEST_CODE_BASE && pa < ctx->gc_end)
                allowed = (st == SPTM_GUEST_CODE);
            else if (pa >= S2_GUEST_DATA_BASE &&
                     pa < S2_GUEST_DATA_BASE + S2_GUEST_DATA_LEN)
                allowed = 1;
            if (!allowed) {
                record(ctx, pa, S2_VALID_ORPHAN_OWNER);
                return -1;
            }
        } else {
            if (st != SPTM_AI_PRIVATE) continue;
            int allowed = (pa >= S2_DOM1_CODE_BASE && pa < ctx->d1_end) ||
                          (pa >= S2_DOM1_STACK_BASE &&
                           pa < S2_DOM1_STACK_BASE + S2_DOM1_STACK_LEN) ||
                          (pa == ctx->ring_pa);
            if (!allowed) {
                record(ctx, pa, S2_VALID_ORPHAN_OWNER);
                return -1;
            }
        }
    }
    return 0;
}

int s2_guard_validate(int domain, struct s2_guard_check *out)
{
    struct s2_guard_check local;
    if (!out) out = &local;
    out->tables = 0;
    out->mapped = 0;
    out->device = 0;
    out->owned = 0;
    out->violations = 0;
    out->err_ipa = 0;
    out->err_code = S2_VALID_OK;
    if (domain != S2_DOM_GUEST && domain != S2_DOM_AI) {
        out->violations = 1;
        out->err_code = S2_VALID_BAD_DOMAIN;
        return -1;
    }

    struct check_ctx ctx;
    ctx.domain = domain;
    ctx.t = &s2_tables[domain];
    ctx.out = out;
    ctx.gc_end = guest_code_end();
    ctx.d1_end = dom1_code_end();
    ctx.ring_pa = ring_page_pa();

    uint64_t root = pa_of(ctx.t->l1);
    if ((root & 0x1FFFULL) != 0) {
        record(&ctx, 0, S2_VALID_ROOT_ALIGN);
        return -1;
    }
    if (check_table_page(&ctx, root, 0) != 0) return -1;
    if (check_table_page(&ctx, root + 4096, 0) != 0) return -1;
    out->tables += 2;

    if (walk_l1(&ctx) != 0) return -1;
    if (check_orphan_owners(&ctx) != 0) return -1;

    uint64_t gcode_pages = (ctx.gc_end - S2_GUEST_CODE_BASE) >> 12;
    uint64_t d1code_pages = (ctx.d1_end - S2_DOM1_CODE_BASE) >> 12;
    out->owned = (domain == S2_DOM_GUEST)
        ? (uint32_t)(gcode_pages + (S2_GUEST_DATA_LEN >> 12))
        : (uint32_t)(d1code_pages + (S2_DOM1_STACK_LEN >> 12) + 1);
    if (out->mapped != out->owned) {
        record(&ctx, 0, S2_VALID_MISSING_LEAF);
        return -1;
    }
    return 0;
}

/* ---- restricted EL2 memory-request handler ---- */

static uint64_t *leaf_slot(int domain, uint64_t ipa)
{
    if (domain != S2_DOM_GUEST && domain != S2_DOM_AI) return 0;
    if ((ipa & 0xFFFULL) || ipa >= SPTM_MAX_PHYS) return 0;
    struct s2_tables *t = &s2_tables[domain];
    uint64_t l1i = (ipa >> 30) & 0x3FFULL;
    if (l1i > 1) return 0;
    uint64_t *l2 = (l1i == 0) ? t->l2_lo : t->l2_hi;
    if ((t->l1[l1i] & 3ULL) != S2_DESC_TABLE ||
        (t->l1[l1i] & S2_ADDR_MASK) != pa_of(l2)) return 0;
    uint64_t l2i = (ipa >> 21) & 0x1FFULL;
    uint64_t *l3 = l3_for_ipa(domain, ipa);
    if (!l3) return 0;
    if ((l2[l2i] & 3ULL) != S2_DESC_TABLE ||
        (l2[l2i] & S2_ADDR_MASK) != pa_of(l3)) return 0;
    return &l3[(ipa >> 12) & 0x1FFULL];
}

static int leaf_matches_state(uint64_t desc, enum sptm_state st, uint64_t ipa)
{
    if ((desc & 3ULL) != S2_DESC_PAGE) return 0;
    if ((desc & S2_ADDR_MASK) != ipa) return 0;
    if (((desc >> 2) & 0xFULL) != S2_MEM_NORMAL) return 0;
    if (((desc >> 8) & 3ULL) != 3ULL || !(desc & S2_ATTR_AF)) return 0;
    uint64_t xn = (desc >> 53) & 3ULL;
    int r = (desc & S2_S2AP_R) != 0;
    int w = (desc & S2_S2AP_W) != 0;
    if (st == SPTM_GUEST_DATA) return r && w && xn == 3;
    if (st == SPTM_GUEST_CODE) return r && !w && xn == 0;
    return 0;
}

static void flush_stage2_current(void)
{
    __asm__ volatile("dsb ishst\n\ttlbi vmalls12e1is\n\tdsb ish\n\tisb\n" ::: "memory");
}

long s2_guard_request(int domain, uint64_t op, uint64_t ipa, uint64_t expected_gen,
                      uint64_t *gen_out, uint64_t *state_out)
{
    uint64_t gen = 0, st = 0;

#define REQ_RETURN(err) do { \
        if (gen_out) *gen_out = gen; \
        if (state_out) *state_out = st; \
        return (err); \
    } while (0)

    if (domain != S2_DOM_GUEST) REQ_RETURN(S2_REQ_ERR_DOMAIN);
    if (op != (uint64_t)SPTM_REQ_QUERY && op != (uint64_t)SPTM_REQ_SEAL_RX &&
        op != (uint64_t)SPTM_REQ_UNSEAL_RW)
        REQ_RETURN(S2_REQ_ERR_OP);
    if ((ipa & 0xFFFULL) != 0) REQ_RETURN(S2_REQ_ERR_ALIGN);
    if (ipa < S2_MPU_WINDOW_BASE || ipa >= S2_MPU_WINDOW_BASE + S2_MPU_WINDOW_LEN)
        REQ_RETURN(S2_REQ_ERR_WINDOW);

    uint64_t *slot = leaf_slot(domain, ipa);
    if (!slot) REQ_RETURN(S2_REQ_ERR_MAP);
    gen = sptm_generation_of(ipa);
    st = (uint64_t)sptm_state_of(ipa);
    if (!leaf_matches_state(*slot, (enum sptm_state)st, ipa))
        REQ_RETURN(S2_REQ_ERR_MAP);
    if (st != (uint64_t)SPTM_GUEST_DATA && st != (uint64_t)SPTM_GUEST_CODE)
        REQ_RETURN(S2_REQ_ERR_STATE);
    if (op == (uint64_t)SPTM_REQ_QUERY) REQ_RETURN(S2_REQ_OK);

    if (expected_gen > 0xFFFFULL) REQ_RETURN(S2_REQ_ERR_GEN);
    if (expected_gen != gen) REQ_RETURN(S2_REQ_ERR_GEN);
    if (op == (uint64_t)SPTM_REQ_SEAL_RX && st != (uint64_t)SPTM_GUEST_DATA)
        REQ_RETURN(S2_REQ_ERR_STATE);
    if (op == (uint64_t)SPTM_REQ_UNSEAL_RW && st != (uint64_t)SPTM_GUEST_CODE)
        REQ_RETURN(S2_REQ_ERR_STATE);

    enum sptm_state old_st = (enum sptm_state)st;
    uint64_t old_pte = *slot;
    uint16_t new_gen = 0;
    if (sptm_guest_request(ipa, 4096, (int)op, (uint16_t)expected_gen, &new_gen) != 0) {
        gen = sptm_generation_of(ipa);
        st = (uint64_t)sptm_state_of(ipa);
        if (expected_gen != gen) REQ_RETURN(S2_REQ_ERR_GEN);
        REQ_RETURN(S2_REQ_ERR_STATE);
    }
    enum sptm_state new_st = (op == (uint64_t)SPTM_REQ_SEAL_RX)
        ? SPTM_GUEST_CODE : SPTM_GUEST_DATA;
    int is_code = (new_st == SPTM_GUEST_CODE);
    uint64_t new_pte = s2_make_page(ipa, S2_MEM_NORMAL, 1, !is_code, !is_code);
    *slot = new_pte;
    flush_stage2_current();
    if (*slot != new_pte || sptm_state_of(ipa) != new_st ||
        sptm_generation_of(ipa) != new_gen ||
        !leaf_matches_state(*slot, new_st, ipa)) {
        /* Roll back both metadata and leaf; if rollback state transition
         * fails, leave the leaf absent (fail-closed) rather than mismatched. */
        *slot = old_pte;
        flush_stage2_current();
        uint16_t rb_gen = 0;
        int inv_op = (op == (uint64_t)SPTM_REQ_SEAL_RX)
            ? SPTM_REQ_UNSEAL_RW : SPTM_REQ_SEAL_RX;
        int rb_rc = sptm_guest_request(ipa, 4096, inv_op, new_gen, &rb_gen);
        if (rb_rc != 0 || sptm_state_of(ipa) != old_st) {
            *slot = 0;
            flush_stage2_current();
        }
        gen = sptm_generation_of(ipa);
        st = (uint64_t)sptm_state_of(ipa);
        REQ_RETURN(S2_REQ_ERR_UPDATE);
    }
    gen = new_gen;
    st = (uint64_t)new_st;
    REQ_RETURN(S2_REQ_OK);
#undef REQ_RETURN
}

/* ---- EL2 self-tests (negative validator + request guard) ---- */

static int selftest_report_domain(int domain, const char *name)
{
    struct s2_guard_check c;
    int rc = s2_guard_validate(domain, &c);
    if (rc == 0 && c.violations == 0 && c.device == 1 &&
        c.mapped == c.owned && c.tables > 0) {
        uart_puts("[PASS] Stage-2 validator accepts ");
        uart_puts(name);
        uart_print_hex(" tables=", c.tables);
        uart_print_hex(" mapped=", c.mapped);
        uart_print_hex(" device=", c.device);
        uart_print_hex(" owned=", c.owned);
        uart_puts(" violations=0\n");
        return 0;
    }
    uart_puts("[FAIL] Stage-2 validator baseline ");
    uart_puts(name);
    uart_print_hex(" rc=", (uint64_t)(int64_t)rc);
    uart_print_hex(" violations=", c.violations);
    uart_print_hex(" code=", c.err_code);
    uart_print_hex(" ipa=", c.err_ipa);
    uart_print_hex(" tables=", c.tables);
    uart_print_hex(" mapped=", c.mapped);
    uart_print_hex(" owned=", c.owned);
    uart_puts("\n");
    return -1;
}

static int selftest_reject(int domain, const char *name, uint64_t code)
{
    struct s2_guard_check c;
    int rc = s2_guard_validate(domain, &c);
    if (rc != 0 && c.violations == 1 && c.err_code == code) {
        uart_puts("[PASS] ");
        uart_puts(name);
        uart_puts("\n");
        return 0;
    }
    uart_puts("[FAIL] ");
    uart_puts(name);
    uart_print_hex(" rc=", (uint64_t)(int64_t)rc);
    uart_print_hex(" violations=", c.violations);
    uart_print_hex(" code=", c.err_code);
    uart_print_hex(" ipa=", c.err_ipa);
    uart_puts("\n");
    return -1;
}

static int selftest_bool(int cond, const char *pass_msg, const char *fail_msg)
{
    if (cond) {
        uart_puts("[PASS] ");
        uart_puts(pass_msg);
        uart_puts("\n");
        return 0;
    }
    uart_puts("[FAIL] ");
    uart_puts(fail_msg);
    uart_puts("\n");
    return -1;
}

int s2_guard_selftest(void)
{
    int fails = 0;
    struct s2_tables *g = &s2_tables[S2_DOM_GUEST];
    struct s2_tables *a = &s2_tables[S2_DOM_AI];

    fails += selftest_report_domain(S2_DOM_GUEST, "Dom0") ? 1 : 0;
    fails += selftest_report_domain(S2_DOM_AI, "Dom1") ? 1 : 0;

    uint64_t save = g->l3_code[0];
    g->l3_code[0] = s2_make_page(S2_GUEST_CODE_BASE, S2_MEM_NORMAL, 1, 1, 0);
    fails += selftest_reject(S2_DOM_GUEST,
        "Stage-2 validator rejects writable code leaf", S2_VALID_LEAF_PERM) ? 1 : 0;
    g->l3_code[0] = save;

    save = g->l3_data[0];
    g->l3_data[0] = s2_make_page(S2_GUEST_DATA_BASE, S2_MEM_NORMAL, 1, 1, 0);
    fails += selftest_reject(S2_DOM_GUEST,
        "Stage-2 validator rejects executable data leaf", S2_VALID_LEAF_PERM) ? 1 : 0;
    g->l3_data[0] = save;

    save = g->l2_hi[0];
    g->l2_hi[0] = s2_make_block(0x40000000ULL, S2_MEM_NORMAL, 1, 1, 1);
    fails += selftest_reject(S2_DOM_GUEST,
        "Stage-2 validator rejects HV block mapping", S2_VALID_HUGE_BLOCK) ? 1 : 0;
    g->l2_hi[0] = save;

    save = g->l3_data[1];
    g->l3_data[1] = s2_make_page(S2_DOM1_CODE_BASE, S2_MEM_NORMAL, 1, 1, 1);
    fails += selftest_reject(S2_DOM_GUEST,
        "Stage-2 validator rejects AI-private page mapped into Dom0",
        S2_VALID_LEAF_OWNER) ? 1 : 0;
    g->l3_data[1] = save;

    save = g->l1[1];
    g->l1[1] = s2_make_table(S2_GUEST_DATA_BASE);
    fails += selftest_reject(S2_DOM_GUEST,
        "Stage-2 validator rejects guest-owned table pointer",
        S2_VALID_TABLE_OWNER) ? 1 : 0;
    g->l1[1] = save;

    save = a->l3_data[0];
    a->l3_data[0] = s2_make_page(S2_GUEST_TEST_PAGE, S2_MEM_NORMAL, 1, 1, 1);
    fails += selftest_reject(S2_DOM_AI,
        "Stage-2 validator rejects guest page mapped into Dom1",
        S2_VALID_LEAF_OWNER) ? 1 : 0;
    a->l3_data[0] = save;

    int ok = (sptm_set_range(S2_GUEST_DATA_BASE + S2_GUEST_DATA_LEN, 4096,
                             SPTM_GUEST_DATA) == 0);
    fails += selftest_reject(S2_DOM_GUEST,
        "Stage-2 validator rejects orphan GUEST_DATA ownership",
        S2_VALID_ORPHAN_OWNER) ? 1 : 0;
    uint64_t reclaimed = 0;
    if (ok) {
        ok = sptm_reclaim_range(S2_GUEST_DATA_BASE + S2_GUEST_DATA_LEN, 4096,
                                SPTM_ACTOR_HV_RECLAIM, &reclaimed) == 0 &&
             reclaimed == 1 &&
             sptm_state_of(S2_GUEST_DATA_BASE + S2_GUEST_DATA_LEN) == SPTM_FREE;
    }
    fails += selftest_bool(ok,
        "Orphan ownership cleaned via safe HV_RECLAIM scrub reclamation",
        "Orphan ownership cleanup via safe reclamation failed") ? 1 : 0;

    int restored = s2_guard_validate(S2_DOM_GUEST, 0) == 0 &&
                   s2_guard_validate(S2_DOM_AI, 0) == 0;
    fails += selftest_bool(restored,
        "Stage-2 guard restored after negative tests (Dom0+Dom1 valid)",
        "Stage-2 guard restore check failed") ? 1 : 0;

    uint64_t gen = 0, st = 0;
    long rc = s2_guard_request(S2_DOM_GUEST, SPTM_REQ_QUERY, S2_GUEST_TEST_PAGE,
                               0, &gen, &st);
    fails += selftest_bool(rc == S2_REQ_OK && st == SPTM_GUEST_DATA && gen >= 1,
        "EL2 guard query returns GUEST_DATA + generation",
        "EL2 guard query failed") ? 1 : 0;

    uint64_t g2 = 0, s2 = 0;
    int denies = 1;
    if (s2_guard_request(S2_DOM_AI, SPTM_REQ_QUERY, S2_DOM1_CODE_BASE,
                         0, &g2, &s2) != S2_REQ_ERR_DOMAIN) denies = 0;
    if (s2_guard_request(S2_DOM_GUEST, SPTM_REQ_SEAL_RX, 0x40000000ULL,
                         gen, &g2, &s2) != S2_REQ_ERR_WINDOW) denies = 0;
    if (s2_guard_request(S2_DOM_GUEST, SPTM_REQ_SEAL_RX, S2_DOM1_CODE_BASE,
                         gen, &g2, &s2) != S2_REQ_ERR_WINDOW) denies = 0;
    if (s2_guard_request(S2_DOM_GUEST, SPTM_REQ_SEAL_RX, S2_UART_PA,
                         gen, &g2, &s2) != S2_REQ_ERR_WINDOW) denies = 0;
    if (s2_guard_request(S2_DOM_GUEST, SPTM_REQ_SEAL_RX, S2_GUEST_TEST_PAGE + 1,
                         gen, &g2, &s2) != S2_REQ_ERR_ALIGN) denies = 0;
    if (s2_guard_request(S2_DOM_GUEST, 7, S2_GUEST_TEST_PAGE,
                         gen, &g2, &s2) != S2_REQ_ERR_OP) denies = 0;
    if (s2_guard_request(S2_DOM_GUEST, SPTM_REQ_SEAL_RX, S2_GUEST_TEST_PAGE,
                         gen - 1, &g2, &s2) != S2_REQ_ERR_GEN) denies = 0;
    fails += selftest_bool(denies,
        "EL2 guard denies AI/HV/AI-page/UART/unaligned/invalid-op/stale-gen requests",
        "EL2 guard negative request matrix failed") ? 1 : 0;

    rc = s2_guard_request(S2_DOM_GUEST, SPTM_REQ_QUERY, S2_GUEST_TEST_PAGE,
                          0, &g2, &s2);
    int unchanged = rc == S2_REQ_OK && g2 == gen && s2 == SPTM_GUEST_DATA &&
                    s2_guard_validate(S2_DOM_GUEST, 0) == 0;
    fails += selftest_bool(unchanged,
        "Rejected requests leave SPTM state/generation and Stage-2 leaf unchanged",
        "Rejected request mutated state/leaf") ? 1 : 0;

    uint64_t g_seal = 0, s_seal = 0;
    rc = s2_guard_request(S2_DOM_GUEST, SPTM_REQ_SEAL_RX, S2_GUEST_TEST_PAGE,
                          gen, &g_seal, &s_seal);
    ok = rc == S2_REQ_OK && s_seal == SPTM_GUEST_CODE && g_seal == gen + 1 &&
         s2_guard_validate(S2_DOM_GUEST, 0) == 0;
    fails += selftest_bool(ok,
        "EL2 guard seal_rx updates SPTM + Stage-2 leaf (validated RX)",
        "EL2 guard seal_rx update failed") ? 1 : 0;

    uint64_t g_den = 0, s_den = 0;
    rc = s2_guard_request(S2_DOM_GUEST, SPTM_REQ_UNSEAL_RW, S2_GUEST_TEST_PAGE,
                          gen, &g_den, &s_den);
    ok = rc == S2_REQ_ERR_GEN && s_den == SPTM_GUEST_CODE && g_den == g_seal;
    fails += selftest_bool(ok,
        "EL2 guard stale-gen unseal denied, sealed page stays RX",
        "EL2 guard stale-gen unseal was not rejected cleanly") ? 1 : 0;

    uint64_t g_after = 0, s_after = 0;
    rc = s2_guard_request(S2_DOM_GUEST, SPTM_REQ_UNSEAL_RW, S2_GUEST_TEST_PAGE,
                          g_seal, &g_after, &s_after);
    ok = rc == S2_REQ_OK && s_after == SPTM_GUEST_DATA && g_after == g_seal + 1 &&
         s2_guard_validate(S2_DOM_GUEST, 0) == 0;
    fails += selftest_bool(ok,
        "EL2 guard recovers after denial: fresh-gen unseal restores RW data",
        "EL2 guard recovery unseal failed") ? 1 : 0;

    return fails ? -1 : 0;
}

const char *s2_guard_err_name(uint64_t code)
{
    switch (code) {
    case S2_VALID_OK: return "OK";
    case S2_VALID_BAD_DOMAIN: return "BAD_DOMAIN";
    case S2_VALID_ROOT_ALIGN: return "ROOT_ALIGN";
    case S2_VALID_TABLE_OWNER: return "TABLE_OWNER";
    case S2_VALID_BAD_TABLE: return "BAD_TABLE";
    case S2_VALID_BAD_DESCRIPTOR: return "BAD_DESCRIPTOR";
    case S2_VALID_HUGE_BLOCK: return "HUGE_BLOCK";
    case S2_VALID_UNEXPECTED_LEAF: return "UNEXPECTED_LEAF";
    case S2_VALID_LEAF_OWNER: return "LEAF_OWNER";
    case S2_VALID_LEAF_PA: return "LEAF_PA";
    case S2_VALID_LEAF_PERM: return "LEAF_PERM";
    case S2_VALID_LEAF_MEMATTR: return "LEAF_MEMATTR";
    case S2_VALID_MISSING_LEAF: return "MISSING_LEAF";
    case S2_VALID_ORPHAN_OWNER: return "ORPHAN_OWNER";
    }
    return "?";
}
