#include "sptm.h"
#include <stddef.h>

static uint8_t frame_state[SPTM_FRAME_COUNT];
static uint64_t violation_count;

static int range_ok(uint64_t base, uint64_t len)
{
    if (len == 0) return 0;
    if (base >= SPTM_MAX_PHYS) return 0;
    if (base + len - 1 >= SPTM_MAX_PHYS) return 0;
    return 1;
}

static int locked_state(enum sptm_state s)
{
    return s == SPTM_HV_PRIVATE || s == SPTM_DOM1_BOT_PRIVATE || s == SPTM_DOM0_KERNEL_RX;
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
        if (cur == SPTM_DMA_ALLOWED && state != SPTM_DOM0_DATA) { violation_count++; return -1; }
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
        if (cur != SPTM_FREE && cur != SPTM_DOM0_DATA) { violation_count++; return -1; }
    }
    for (uint64_t f = first; f <= last; f++) frame_state[f] = SPTM_DMA_ALLOWED;
    return 0;
}

int sptm_dma_revoke(uint64_t base, uint64_t len)
{
    if (!range_ok(base, len)) { violation_count++; return -1; }
    uint64_t first = base >> 12, last = (base + len - 1) >> 12;
    for (uint64_t f = first; f <= last; f++)
        if (frame_state[f] == SPTM_DMA_ALLOWED) frame_state[f] = SPTM_DOM0_DATA;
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
        if (s == SPTM_HV_PRIVATE || s == SPTM_DOM1_BOT_PRIVATE || s == SPTM_DOM0_KERNEL_RX) bad = 1;
    }
    if (bad) violation_count++;
    return bad ? -1 : 0;
}

uint64_t sptm_violations(void) { return violation_count; }

const char *sptm_state_name(enum sptm_state s)
{
    switch (s) {
    case SPTM_FREE: return "FREE";
    case SPTM_DOM0_DATA: return "DOM0_DATA";
    case SPTM_DOM0_KERNEL_RX: return "DOM0_KERNEL_RX";
    case SPTM_DOM0_PT: return "DOM0_PT";
    case SPTM_DOM1_BOT_PRIVATE: return "DOM1_BOT_PRIVATE";
    case SPTM_DMA_ALLOWED: return "DMA_ALLOWED";
    case SPTM_HV_PRIVATE: return "HV_PRIVATE";
    }
    return "?";
}
