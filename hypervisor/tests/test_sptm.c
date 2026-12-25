#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "sptm.h"

/* Host unit tests for SPTM v3 ownership, transition authority, device-owned
 * DMA grants, safe reclamation (scrub + atomic refusal), stale-generation
 * detection, and the composed guest-PT + NPT ownership validator. */

static uint8_t mem[2u * 1024u * 1024u] __attribute__((aligned(4096)));
static int tests_run, tests_failed;
static int scrub_calls;
static uint64_t scrub_bytes;

static void *host_pa(uint64_t pa)
{
    if (pa >= sizeof(mem)) return NULL;
    return mem + pa;
}
static const uint64_t *host_ptr(uint64_t pa)
{
    return (const uint64_t *)host_pa(pa);
}
static void host_scrub(uint64_t pa, uint64_t len)
{
    void *p = host_pa(pa);
    scrub_calls++;
    scrub_bytes += len;
    if (p && pa + len <= sizeof(mem)) memset(p, 0, (size_t)len);
}
static void check(const char *name, int ok)
{
    tests_run++;
    if (ok) printf("[PASS] %s\n", name);
    else { printf("[FAIL] %s\n", name); tests_failed++; }
}

#define PA_DATA1 0x40000ULL
#define PA_DATA2 0x41000ULL
#define PA_DATA3 0x42000ULL
#define PA_DATA4 0x43000ULL
#define PA_GREQ  0x44000ULL
#define PA_PT    0x45000ULL
#define PA_GEN   0x46000ULL
#define PA_DMA1  0x47000ULL
#define PA_DMA2  0x48000ULL
#define PA_DMA3  0x4A000ULL
#define PA_RECL  0x4B000ULL
#define PA_CODE2 0x4C000ULL

static void test_transitions_and_actors(void)
{
    sptm_init();
    memset(mem, 0, sizeof(mem));
    sptm_test_set_hooks(host_scrub, host_ptr);

    check("init: frame FREE gen=0 violations=0",
          sptm_state_of(PA_DATA1) == SPTM_FREE &&
          sptm_generation_of(PA_DATA1) == 0 && sptm_violations() == 0);

    check("AI cannot provision FREE frame",
          sptm_set_range_as(PA_DATA1, 4096, SPTM_HV_PRIVATE, SPTM_ACTOR_AI) != 0 &&
          sptm_state_of(PA_DATA1) == SPTM_FREE);
    check("GUEST_REQUEST cannot directly provision",
          sptm_set_range_as(PA_DATA1, 4096, SPTM_HV_PRIVATE, SPTM_ACTOR_GUEST_REQUEST) != 0);
    check("HV_RECLAIM cannot direct-provision",
          sptm_set_range_as(PA_DATA1, 4096, SPTM_HV_PRIVATE, SPTM_ACTOR_HV_RECLAIM) != 0);
    check("HV_IOMMU cannot direct-provision",
          sptm_set_range_as(PA_DATA1, 4096, SPTM_HV_PRIVATE, SPTM_ACTOR_HV_IOMMU) != 0);

    check("HV_CORE provisions HV_PRIVATE gen=1",
          sptm_set_range(PA_DATA1, 4096, SPTM_HV_PRIVATE) == 0 &&
          sptm_state_of(PA_DATA1) == SPTM_HV_PRIVATE &&
          sptm_generation_of(PA_DATA1) == 1);
    check("locked HV_PRIVATE rejects reclassification",
          sptm_set_range(PA_DATA1, 4096, SPTM_GUEST_DATA) != 0 &&
          sptm_state_of(PA_DATA1) == SPTM_HV_PRIVATE &&
          sptm_generation_of(PA_DATA1) == 1);
    check("idempotent HV_PRIVATE re-mark keeps generation",
          sptm_set_range(PA_DATA1, 4096, SPTM_HV_PRIVATE) == 0 &&
          sptm_generation_of(PA_DATA1) == 1);

    check("set_range rejects DMA_ALLOWED target",
          sptm_set_range(PA_DATA2, 4096, SPTM_DMA_ALLOWED) != 0);
    check("set_range rejects FREE target (must use reclaim)",
          sptm_set_range(PA_DATA2, 4096, SPTM_FREE) != 0);
    check("set_range rejects invalid state 99",
          sptm_set_range(PA_DATA2, 4096, (enum sptm_state)99) != 0);
    check("set_range rejects out-of-range base",
          sptm_set_range(SPTM_MAX_PHYS, 4096, SPTM_GUEST_DATA) != 0);
    check("set_range rejects zero length",
          sptm_set_range(PA_DATA2, 0, SPTM_GUEST_DATA) != 0);

    check("provision GUEST_DATA gen=1",
          sptm_set_range(PA_DATA3, 4096, SPTM_GUEST_DATA) == 0 &&
          sptm_state_of(PA_DATA3) == SPTM_GUEST_DATA &&
          sptm_generation_of(PA_DATA3) == 1);
    check("provision GUEST_CODE from FREE",
          sptm_set_range(PA_DATA4, 4096, SPTM_GUEST_CODE) == 0 &&
          sptm_state_of(PA_DATA4) == SPTM_GUEST_CODE &&
          sptm_generation_of(PA_DATA4) == 1);

    uint16_t ng = 0;
    check("transition_checked wrong generation rejected",
          sptm_transition_checked(PA_DATA3, 4096, SPTM_GUEST_DATA, 0,
                                  SPTM_GUEST_CODE, SPTM_ACTOR_HV_CORE, &ng) != 0 &&
          sptm_state_of(PA_DATA3) == SPTM_GUEST_DATA &&
          sptm_generation_of(PA_DATA3) == 1);
    check("transition_checked current generation accepted",
          sptm_transition_checked(PA_DATA3, 4096, SPTM_GUEST_DATA, 1,
                                  SPTM_GUEST_CODE, SPTM_ACTOR_HV_CORE, &ng) == 0 &&
          ng == 2 && sptm_state_of(PA_DATA3) == SPTM_GUEST_CODE &&
          sptm_generation_of(PA_DATA3) == 2);
    check("transition_checked refuses to declassify locked GUEST_CODE",
          sptm_transition_checked(PA_DATA3, 4096, SPTM_GUEST_CODE, 2,
                                  SPTM_GUEST_DATA, SPTM_ACTOR_HV_CORE, &ng) != 0 &&
          sptm_state_of(PA_DATA3) == SPTM_GUEST_CODE);
}

static void test_guest_requests(void)
{
    uint16_t ng = 0;
    uint64_t v0 = sptm_violations();

    sptm_set_range(PA_GREQ, 4096, SPTM_GUEST_DATA);
    uint16_t g1 = sptm_generation_of(PA_GREQ);
    check("guest request stale gen seal rejected",
          sptm_guest_request(PA_GREQ, 4096, SPTM_REQ_SEAL_RX, (uint16_t)(g1 - 1), &ng) != 0 &&
          sptm_state_of(PA_GREQ) == SPTM_GUEST_DATA &&
          sptm_generation_of(PA_GREQ) == g1 && sptm_violations() > v0);

    check("guest request seal GUEST_DATA->GUEST_CODE",
          sptm_guest_request(PA_GREQ, 4096, SPTM_REQ_SEAL_RX, g1, &ng) == 0 &&
          ng == g1 + 1 && sptm_state_of(PA_GREQ) == SPTM_GUEST_CODE &&
          sptm_generation_of(PA_GREQ) == g1 + 1);
    uint16_t g2 = ng;

    check("direct set_range cannot unseal GUEST_CODE",
          sptm_set_range(PA_GREQ, 4096, SPTM_GUEST_DATA) != 0 &&
          sptm_state_of(PA_GREQ) == SPTM_GUEST_CODE &&
          sptm_generation_of(PA_GREQ) == g2);
    check("seal on already-sealed page rejected",
          sptm_guest_request(PA_GREQ, 4096, SPTM_REQ_SEAL_RX, g2, &ng) != 0 &&
          sptm_state_of(PA_GREQ) == SPTM_GUEST_CODE);
    check("stale-gen unseal rejected, state/gen unchanged",
          sptm_guest_request(PA_GREQ, 4096, SPTM_REQ_UNSEAL_RW, g1, &ng) != 0 &&
          sptm_state_of(PA_GREQ) == SPTM_GUEST_CODE &&
          sptm_generation_of(PA_GREQ) == g2);
    check("invalid op 0/99 rejected",
          sptm_guest_request(PA_GREQ, 4096, 0, g2, &ng) != 0 &&
          sptm_guest_request(PA_GREQ, 4096, 99, g2, &ng) != 0 &&
          sptm_state_of(PA_GREQ) == SPTM_GUEST_CODE);
    check("unaligned/zero-len guest request rejected",
          sptm_guest_request(PA_GREQ + 1, 4096, SPTM_REQ_UNSEAL_RW, g2, &ng) != 0 &&
          sptm_guest_request(PA_GREQ, 0, SPTM_REQ_UNSEAL_RW, g2, &ng) != 0);

    check("fresh-gen unseal GUEST_CODE->GUEST_DATA",
          sptm_guest_request(PA_GREQ, 4096, SPTM_REQ_UNSEAL_RW, g2, &ng) == 0 &&
          ng == g2 + 1 && sptm_state_of(PA_GREQ) == SPTM_GUEST_DATA);
    check("unseal on data page rejected",
          sptm_guest_request(PA_GREQ, 4096, SPTM_REQ_UNSEAL_RW, ng, &ng) != 0);
    check("seal on FREE frame rejected",
          sptm_guest_request(PA_DATA2, 4096, SPTM_REQ_SEAL_RX, 0, &ng) != 0 &&
          sptm_state_of(PA_DATA2) == SPTM_FREE);

    sptm_set_range(PA_PT, 4096, SPTM_GUEST_DATA);
    sptm_set_range(PA_PT, 4096, SPTM_GUEST_PT);
    uint16_t gpt = sptm_generation_of(PA_PT);
    check("seal on GUEST_PT page rejected",
          sptm_guest_request(PA_PT, 4096, SPTM_REQ_SEAL_RX, gpt, &ng) != 0 &&
          sptm_state_of(PA_PT) == SPTM_GUEST_PT);
    check("seal on HV_PRIVATE page rejected",
          sptm_guest_request(PA_DATA1, 4096, SPTM_REQ_SEAL_RX,
                             sptm_generation_of(PA_DATA1), &ng) != 0 &&
          sptm_state_of(PA_DATA1) == SPTM_HV_PRIVATE);

    /* Generation exhaustion fails closed: 16-bit generation never wraps. */
    sptm_set_range(PA_GEN, 4096, SPTM_GUEST_DATA);
    uint16_t g = sptm_generation_of(PA_GEN);
    enum sptm_state want = SPTM_GUEST_DATA;
    int ok = 1;
    for (int i = 0; i < 65534; i++) {
        int op = (want == SPTM_GUEST_DATA) ? SPTM_REQ_SEAL_RX : SPTM_REQ_UNSEAL_RW;
        if (sptm_guest_request(PA_GEN, 4096, op, g, &ng) != 0 || ng != (uint16_t)(g + 1)) {
            ok = 0; break;
        }
        g = ng;
        want = (want == SPTM_GUEST_DATA) ? SPTM_GUEST_CODE : SPTM_GUEST_DATA;
    }
    check("65,534 transitions advance generation to 0xFFFF",
          ok && g == 0xFFFFu && sptm_state_of(PA_GEN) == want);
    int op = (want == SPTM_GUEST_DATA) ? SPTM_REQ_SEAL_RX : SPTM_REQ_UNSEAL_RW;
    check("generation 0xFFFF fails closed, no wrap/reuse",
          sptm_guest_request(PA_GEN, 4096, op, g, &ng) != 0 &&
          sptm_generation_of(PA_GEN) == 0xFFFFu &&
          sptm_state_of(PA_GEN) == want &&
          sptm_stats_read().gen_exhausted >= 1);
}

static void test_dma(void)
{
    sptm_set_range(PA_DMA1, 4096, SPTM_GUEST_DATA);
    sptm_set_range(PA_DMA2, 4096, SPTM_GUEST_DATA);
    sptm_set_range(PA_DMA3, 4096, SPTM_GUEST_DATA);

    check("DMA allow rejects owner 0 / legacy sentinel / unaligned",
          sptm_dma_allow_device(PA_DMA1, 4096, 0) != 0 &&
          sptm_dma_allow_device(PA_DMA1, 4096, SPTM_DMA_OWNER_LEGACY) != 0 &&
          sptm_dma_allow_device(PA_DMA1, 100, 0x101) != 0 &&
          sptm_dma_allow_device(PA_DMA1 + 1, 4096, 0x101) != 0);
    check("DMA allow rejects FREE/HV/CODE/PT frames",
          sptm_dma_allow_device(PA_DATA2, 4096, 0x101) != 0 &&
          sptm_dma_allow_device(PA_DATA1, 4096, 0x101) != 0 &&
          sptm_dma_allow_device(PA_DATA4, 4096, 0x101) != 0 &&
          sptm_dma_allow_device(PA_PT, 4096, 0x101) != 0);

    check("device A grant: DMA_ALLOWED owner=0x101 gen bumped",
          sptm_dma_allow_device(PA_DMA1, 4096, 0x101) == 0 &&
          sptm_state_of(PA_DMA1) == SPTM_DMA_ALLOWED &&
          sptm_dma_owner_of(PA_DMA1) == 0x101 &&
          sptm_generation_of(PA_DMA1) == 2 &&
          sptm_check_dma(PA_DMA1, 0x101) == 0);
    check("device-owner checks reject wrong device/legacy",
          sptm_check_dma(PA_DMA1, 0x102) != 0 &&
          sptm_check_dma(PA_DMA1, SPTM_DMA_OWNER_LEGACY) != 0 &&
          sptm_check_dma(PA_DMA2, 0x101) != 0);
    enum sptm_state st = SPTM_FREE;
    check("access check: DMA_ALLOWED allowed for DMA, plain data denied",
          sptm_check_access(PA_DMA1, 0, 1, &st) == 0 && st == SPTM_DMA_ALLOWED &&
          sptm_check_access(PA_DMA2, 0, 1, &st) != 0);
    check("DMA-owned page rejects second grant/set_range/reclaim",
          sptm_dma_allow_device(PA_DMA1, 4096, 0x102) != 0 &&
          sptm_set_range(PA_DMA1, 4096, SPTM_GUEST_DATA) != 0 &&
          sptm_reclaim_range(PA_DMA1, 4096, SPTM_ACTOR_HV_RECLAIM, NULL) != 0);
    check("wrong-owner revoke rejected, owner/state unchanged",
          sptm_dma_revoke_device(PA_DMA1, 4096, 0x102) != 0 &&
          sptm_state_of(PA_DMA1) == SPTM_DMA_ALLOWED &&
          sptm_dma_owner_of(PA_DMA1) == 0x101);
    check("legacy revoke cannot revoke an explicit device grant",
          sptm_dma_revoke(PA_DMA1, 4096) != 0 &&
          sptm_state_of(PA_DMA1) == SPTM_DMA_ALLOWED);
    check("owner revoke restores GUEST_DATA, clears owner, gen bumped",
          sptm_dma_revoke_device(PA_DMA1, 4096, 0x101) == 0 &&
          sptm_state_of(PA_DMA1) == SPTM_GUEST_DATA &&
          sptm_dma_owner_of(PA_DMA1) == 0 &&
          sptm_generation_of(PA_DMA1) == 3);
    check("double revoke rejected",
          sptm_dma_revoke_device(PA_DMA1, 4096, 0x101) != 0);

    check("device B grant",
          sptm_dma_allow_device(PA_DMA2, 4096, 0x200) == 0 &&
          sptm_dma_owner_of(PA_DMA2) == 0x200);
    check("device A cannot revoke device B grant",
          sptm_dma_revoke_device(PA_DMA2, 4096, 0x101) != 0 &&
          sptm_state_of(PA_DMA2) == SPTM_DMA_ALLOWED &&
          sptm_dma_owner_of(PA_DMA2) == 0x200);
    check("device B revoke succeeds",
          sptm_dma_revoke_device(PA_DMA2, 4096, 0x200) == 0 &&
          sptm_state_of(PA_DMA2) == SPTM_GUEST_DATA);

    check("legacy DMA wrappers use legacy owner and revoke cleanly",
          sptm_dma_allow(PA_DMA3, 4096) == 0 &&
          sptm_dma_owner_of(PA_DMA3) == SPTM_DMA_OWNER_LEGACY &&
          sptm_dma_revoke_device(PA_DMA3, 4096, 0x101) != 0 &&
          sptm_dma_revoke(PA_DMA3, 4096) == 0 &&
          sptm_state_of(PA_DMA3) == SPTM_GUEST_DATA &&
          sptm_dma_owner_of(PA_DMA3) == 0);
}

static void test_reclaim(void)
{
    uint64_t reclaimed = 999;
    uint16_t ng = 0;
    sptm_set_range(PA_RECL, 0x2000, SPTM_GUEST_DATA);
    memset(host_pa(PA_RECL), 0xA5, 0x2000);
    scrub_calls = 0; scrub_bytes = 0;

    check("reclaim rejects non-RECLAIM actors",
          sptm_reclaim_range(PA_RECL, 4096, SPTM_ACTOR_HV_CORE, &reclaimed) != 0 &&
          sptm_reclaim_range(PA_RECL, 4096, SPTM_ACTOR_AI, &reclaimed) != 0 &&
          sptm_reclaim_range(PA_RECL, 4096, SPTM_ACTOR_GUEST_REQUEST, &reclaimed) != 0 &&
          sptm_state_of(PA_RECL) == SPTM_GUEST_DATA);
    check("reclaim rejects misaligned/zero range",
          sptm_reclaim_range(PA_RECL + 1, 4096, SPTM_ACTOR_HV_RECLAIM, NULL) != 0 &&
          sptm_reclaim_range(PA_RECL, 100, SPTM_ACTOR_HV_RECLAIM, NULL) != 0 &&
          sptm_reclaim_range(PA_RECL, 0, SPTM_ACTOR_HV_RECLAIM, NULL) != 0);

    /* Second page becomes locked GUEST_CODE via guest request. */
    sptm_guest_request(PA_RECL + 0x1000, 4096, SPTM_REQ_SEAL_RX,
                       sptm_generation_of(PA_RECL + 0x1000), &ng);
    check("atomic refusal: range containing locked page leaves data untouched",
          sptm_reclaim_range(PA_RECL, 0x2000, SPTM_ACTOR_HV_RECLAIM, &reclaimed) != 0 &&
          sptm_state_of(PA_RECL) == SPTM_GUEST_DATA &&
          sptm_state_of(PA_RECL + 0x1000) == SPTM_GUEST_CODE &&
          mem[PA_RECL] == 0xA5 && mem[PA_RECL + 0x1FFF] == 0xA5 &&
          scrub_calls == 0);

    check("reclaim HV_PRIVATE/GUEST_CODE/GUEST_PT/AI_PRIVATE refused",
          sptm_reclaim_range(PA_DATA1, 4096, SPTM_ACTOR_HV_RECLAIM, NULL) != 0 &&
          sptm_reclaim_range(PA_DATA4, 4096, SPTM_ACTOR_HV_RECLAIM, NULL) != 0 &&
          sptm_reclaim_range(PA_PT, 4096, SPTM_ACTOR_HV_RECLAIM, NULL) != 0);
    sptm_set_range(PA_DATA2, 4096, SPTM_AI_PRIVATE);
    check("reclaim AI_PRIVATE refused",
          sptm_reclaim_range(PA_DATA2, 4096, SPTM_ACTOR_HV_RECLAIM, NULL) != 0 &&
          sptm_state_of(PA_DATA2) == SPTM_AI_PRIVATE);

    uint16_t gbefore = sptm_generation_of(PA_RECL);
    check("reclaim GUEST_DATA scrubs then marks FREE, gen bumped",
          sptm_reclaim_range(PA_RECL, 4096, SPTM_ACTOR_HV_RECLAIM, &reclaimed) == 0 &&
          reclaimed == 1 && sptm_state_of(PA_RECL) == SPTM_FREE &&
          sptm_generation_of(PA_RECL) == (uint16_t)(gbefore + 1) &&
          scrub_calls == 1 && scrub_bytes == 4096 &&
          mem[PA_RECL] == 0 && mem[PA_RECL + 0xFFF] == 0);
    check("reclaim of already-FREE page is a no-op success",
          sptm_reclaim_range(PA_RECL, 4096, SPTM_ACTOR_HV_RECLAIM, &reclaimed) == 0 &&
          reclaimed == 0 && scrub_calls == 1);
    struct sptm_stats s = sptm_stats_read();
    check("stats track transitions/grants/revokes/reclaims/scrubs",
          s.transitions > 0 && s.dma_grants >= 3 && s.dma_revokes >= 3 &&
          s.reclaims >= 1 && s.scrub_bytes >= 4096 && s.denied > 0);
}

static void test_access_checks(void)
{
    enum sptm_state st = SPTM_FREE;
    sptm_init();
    sptm_test_set_hooks(host_scrub, host_ptr);
    sptm_set_range(PA_DATA1, 4096, SPTM_HV_PRIVATE);
    sptm_set_range(PA_DATA2, 4096, SPTM_AI_PRIVATE);
    sptm_set_range(PA_DATA3, 4096, SPTM_GUEST_CODE);
    sptm_set_range(PA_DATA4, 4096, SPTM_GUEST_DATA);
    sptm_set_range(PA_PT, 4096, SPTM_GUEST_PT);
    uint64_t v0 = sptm_violations();

    check("HV_PRIVATE: guest read and write denied",
          sptm_check_access(PA_DATA1, 0, 0, &st) != 0 && st == SPTM_HV_PRIVATE &&
          sptm_check_access(PA_DATA1, 1, 0, &st) != 0);
    check("AI_PRIVATE: guest read and write denied",
          sptm_check_access(PA_DATA2, 0, 0, &st) != 0 && st == SPTM_AI_PRIVATE &&
          sptm_check_access(PA_DATA2, 1, 0, &st) != 0);
    check("GUEST_CODE: read allowed, write denied",
          sptm_check_access(PA_DATA3, 0, 0, &st) == 0 && st == SPTM_GUEST_CODE &&
          sptm_check_access(PA_DATA3, 1, 0, &st) != 0);
    check("GUEST_PT: read allowed, write denied",
          sptm_check_access(PA_PT, 0, 0, &st) == 0 && st == SPTM_GUEST_PT &&
          sptm_check_access(PA_PT, 1, 0, &st) != 0);
    check("GUEST_DATA: read and write allowed",
          sptm_check_access(PA_DATA4, 0, 0, &st) == 0 &&
          sptm_check_access(PA_DATA4, 1, 0, &st) == 0);
    check("untracked PA treated as HV_PRIVATE and denied",
          sptm_state_of(SPTM_MAX_PHYS + 4096) == SPTM_HV_PRIVATE &&
          sptm_check_access(SPTM_MAX_PHYS + 4096, 0, 0, &st) != 0);
    check("denied access checks counted as violations",
          sptm_violations() >= v0 + 5);
}

/* ---- composed guest-PT + NPT validator tests ---- */
#define G_ROOT 0x100000ULL
#define G_PDPT 0x101000ULL
#define G_PD   0x102000ULL
#define G_PT   0x103000ULL
#define G_PTX  0x104000ULL
#define L2_ROOT 0x110000ULL
#define L2_PDPT 0x111000ULL
#define L2_PD   0x112000ULL
#define L2_PT   0x113000ULL
#define F_CODE 0x120000ULL
#define F_DATA 0x121000ULL
#define F_PT   0x122000ULL
#define F_DEAD 0x123000ULL
#define GBASE  0x800000ULL

#define TABLE_PTE 0x63ULL
#define LEAF_PTE  0x63ULL
#define NX_BIT    (1ULL << 63)
#define NPT_TABLE 0x27ULL
#define NPT_RW    0x67ULL
#define NPT_RO    0x65ULL

static void build_validator_fixture(void)
{
    sptm_init();
    memset(mem, 0, 0x200000);
    sptm_test_set_hooks(host_scrub, host_ptr);
    sptm_set_range(G_ROOT, 4 * 4096, SPTM_GUEST_PT);
    sptm_set_range(L2_ROOT, 4 * 4096, SPTM_HV_PRIVATE);
    sptm_set_range(F_CODE, 4096, SPTM_GUEST_CODE);
    sptm_set_range(F_DATA, 4096, SPTM_GUEST_DATA);
    sptm_set_range(F_PT, 4096, SPTM_GUEST_PT);
    sptm_set_range(F_DEAD, 4096, SPTM_GUEST_DATA);

    uint64_t *gr = (uint64_t *)host_pa(G_ROOT);
    uint64_t *gp = (uint64_t *)host_pa(G_PDPT);
    uint64_t *gd = (uint64_t *)host_pa(G_PD);
    uint64_t *gt = (uint64_t *)host_pa(G_PT);
    gr[0] = G_PDPT | TABLE_PTE;
    gp[0] = G_PD | TABLE_PTE;
    gd[4] = G_PT | TABLE_PTE;
    gt[0] = F_CODE | LEAF_PTE;
    gt[1] = F_DATA | LEAF_PTE | NX_BIT;
    gt[2] = F_PT | LEAF_PTE | NX_BIT;
    gt[3] = F_DEAD | LEAF_PTE | NX_BIT;

    uint64_t *lr = (uint64_t *)host_pa(L2_ROOT);
    uint64_t *lp = (uint64_t *)host_pa(L2_PDPT);
    uint64_t *ld = (uint64_t *)host_pa(L2_PD);
    uint64_t *lt = (uint64_t *)host_pa(L2_PT);
    lr[0] = L2_PDPT | NPT_TABLE;
    lp[0] = L2_PD | NPT_TABLE;
    ld[0] = L2_PT | NPT_TABLE;
    lt[F_CODE >> 12] = F_CODE | NPT_RO;
    lt[F_DATA >> 12] = F_DATA | NPT_RW | NX_BIT;
    lt[F_PT >> 12] = F_PT | NPT_RO | NX_BIT;
    /* F_DEAD intentionally has no L2 leaf (dead entry). */
}

static void expect_reject(const char *name, uint64_t guest_root, uint64_t l2_root,
                          uint64_t win_base, uint64_t win_len,
                          uint64_t exp_gva, uint64_t exp_code)
{
    struct sptm_pt_check c;
    int rc = sptm_validate_guest_pt_ex(guest_root, l2_root, 0, 0,
                                       win_base, win_len, &c);
    int ok = (rc != 0 && c.violations > 0 && c.err_gva == exp_gva &&
              c.err_code == exp_code);
    if (!ok) {
        printf("  detail: rc=%d violations=%llu gva=0x%llx code=%llu\n", rc,
               (unsigned long long)c.violations, (unsigned long long)c.err_gva,
               (unsigned long long)c.err_code);
    }
    check(name, ok);
}

static void test_validator(void)
{
    build_validator_fixture();
    struct sptm_pt_check c;
    int rc = sptm_validate_guest_pt_ex(G_ROOT, L2_ROOT, 0, 0,
                                       G_ROOT, 4 * 4096, &c);
    if (!(rc == 0 && c.violations == 0 && c.leaves == 4 && c.mapped == 3 &&
          c.dead == 1 && c.tables == 4)) {
        printf("  detail: rc=%d v=%llu leaves=%llu mapped=%llu dead=%llu tables=%llu\n",
               rc, (unsigned long long)c.violations, (unsigned long long)c.leaves,
               (unsigned long long)c.mapped, (unsigned long long)c.dead,
               (unsigned long long)c.tables);
    }
    check("validator accepts live fixture (leaves=4 mapped=3 dead=1 tables=4)",
          rc == 0 && c.violations == 0 && c.leaves == 4 && c.mapped == 3 &&
          c.dead == 1 && c.tables == 4);

    uint64_t *gd = (uint64_t *)host_pa(G_PD);
    uint64_t *gt = (uint64_t *)host_pa(G_PT);
    uint64_t *lr = (uint64_t *)host_pa(L2_ROOT);
    uint64_t *ld = (uint64_t *)host_pa(L2_PD);
    uint64_t *lt = (uint64_t *)host_pa(L2_PT);

    uint64_t o = gt[1];
    gt[1] = (o & ~0x000FFFFFFFFFF000ULL) | F_CODE; /* data leaf -> code frame */
    expect_reject("validator rejects retargeted data->code leaf",
                  G_ROOT, L2_ROOT, G_ROOT, 4 * 4096, GBASE + 0x1000, SPTM_VALIDATE_GUEST_PERM);
    gt[1] = o;

    o = gt[0];
    gt[0] = o | NX_BIT;
    expect_reject("validator rejects NX-marked code leaf",
                  G_ROOT, L2_ROOT, G_ROOT, 4 * 4096, GBASE, SPTM_VALIDATE_GUEST_PERM);
    gt[0] = o;

    o = gt[0];
    gt[0] = o & ~2ULL;
    expect_reject("validator rejects non-writable guest leaf",
                  G_ROOT, L2_ROOT, G_ROOT, 4 * 4096, GBASE, SPTM_VALIDATE_GUEST_LEAF);
    gt[0] = o;

    o = lt[F_CODE >> 12];
    lt[F_CODE >> 12] = F_CODE | NPT_RW; /* RW+exec on code frame in NPT */
    expect_reject("validator rejects NPT code leaf mapped writable",
                  G_ROOT, L2_ROOT, G_ROOT, 4 * 4096, GBASE, SPTM_VALIDATE_L2_PERM);
    lt[F_CODE >> 12] = o;

    o = lr[0];
    lr[0] = F_DATA | NPT_TABLE; /* L2 child table points at GUEST_DATA frame */
    expect_reject("validator rejects NPT child table not HV_PRIVATE",
                  G_ROOT, L2_ROOT, G_ROOT, 4 * 4096, GBASE, SPTM_VALIDATE_L2_TABLE_OWNER);
    lr[0] = o;

    expect_reject("validator rejects NPT root not HV_PRIVATE",
                  G_ROOT, F_DATA, G_ROOT, 4 * 4096, 0, SPTM_VALIDATE_L2_TABLE_OWNER);

    o = ld[0];
    ld[0] = o | (1ULL << 7);
    expect_reject("validator rejects PS huge page in NPT PD",
                  G_ROOT, L2_ROOT, G_ROOT, 4 * 4096, GBASE, SPTM_VALIDATE_L2_PS);
    ld[0] = o;

    o = gd[4];
    gd[4] = o | (1ULL << 7);
    expect_reject("validator rejects PS huge page in guest PD",
                  G_ROOT, L2_ROOT, G_ROOT, 4 * 4096, GBASE, SPTM_VALIDATE_GUEST_PS);
    gd[4] = o;

    o = gd[4];
    gd[4] = F_DATA | TABLE_PTE; /* child table frame is GUEST_DATA */
    expect_reject("validator rejects guest child table not GUEST_PT",
                  G_ROOT, L2_ROOT, G_ROOT, 4 * 4096, GBASE, SPTM_VALIDATE_TABLE_NOT_PT);
    gd[4] = o;

    o = gd[4];
    gd[4] = G_ROOT | TABLE_PTE; /* same table reachable twice */
    expect_reject("validator rejects cyclic/duplicate guest PT table",
                  G_ROOT, L2_ROOT, G_ROOT, 4 * 4096, GBASE, SPTM_VALIDATE_PT_CYCLE);
    gd[4] = o;

    rc = sptm_validate_guest_pt_ex(G_ROOT, L2_ROOT, 0, 0, G_ROOT + 1, 4 * 4096, &c);
    check("validator rejects misaligned PT window",
          rc != 0 && c.err_code == SPTM_VALIDATE_BAD_WINDOW);

    sptm_set_range(G_PTX, 4096, SPTM_GUEST_PT);
    rc = sptm_validate_guest_pt_ex(G_ROOT, L2_ROOT, 0, 0, G_ROOT, 5 * 4096, &c);
    check("validator detects orphan GUEST_PT metadata in window",
          rc != 0 && c.err_code == SPTM_VALIDATE_ORPHAN_PT && c.err_gva == 0);
    rc = sptm_validate_guest_pt_ex(G_ROOT, L2_ROOT, 0, 0, G_ROOT, 4 * 4096, &c);
    check("validator window excluding orphan still accepts reachable tree",
          rc == 0 && c.violations == 0 && c.tables == 4);

    /* Root not GUEST_PT. */
    sptm_init();
    check("validator rejects guest root not GUEST_PT", ({
        struct sptm_pt_check z;
        int r = sptm_validate_guest_pt_ex(F_DATA, L2_ROOT, 0, 0, 0, 0, &z);
        r != 0 && z.err_code == SPTM_VALIDATE_ROOT_NOT_PT;
    }));
}

int main(void)
{
    test_transitions_and_actors();
    test_guest_requests();
    test_dma();
    test_reclaim();
    /* Re-provision pages needed by later checks after test_access_checks reset. */
    test_access_checks();

    /* Rebuild state expected by test_validator (it resets SPTM itself). */
    test_validator();

    printf("SPTM host tests: %d passed, %d failed (%d total)\n",
           tests_run - tests_failed, tests_failed, tests_run);
    return tests_failed ? 1 : 0;
}
