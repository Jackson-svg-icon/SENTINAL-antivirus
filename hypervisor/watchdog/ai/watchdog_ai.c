#include "watchdog_ai.h"
#include "watchdog_weights.h"

/* Freestanding, integer-only inference for the Dom1 watchdog model.
 * Linked into the Dom1 payload (see linker.ld .guest2_payload and the
 * x86_64 Makefile rule for watchdog_ai.o). No libc, no FPU/SSE, no writable
 * static data, no red zone: uses only registers and the Dom1 stack. */

static inline int64_t ai_rshift_round(int64_t v, int shift)
{
    int64_t half = (int64_t)1 << (shift - 1);
    if (v >= 0) return (v + half) >> shift;
    return -(((-v) + half) >> shift);
}

__attribute__((section(".guest2.text"), noinline))
int32_t watchdog_ai_logit_q12(const struct watchdog_features *f)
{
    int64_t x[WATCHDOG_AI_INPUTS];
    x[0] = (int64_t)f->npf_read_faults;
    x[1] = (int64_t)f->npf_write_faults;
    x[2] = (int64_t)f->lstar_msr_writes;
    x[3] = (int64_t)f->dma_faults;
    x[4] = (int64_t)f->device_class_mismatch;
    x[5] = (int64_t)f->burst_rate_us;

    int64_t h[WATCHDOG_AI_HIDDEN];
    for (int j = 0; j < WATCHDOG_AI_HIDDEN; j++) {
        int64_t acc = (int64_t)watchdog_ai_b1_q20[j]; /* Q20 */
        for (int i = 0; i < WATCHDOG_AI_INPUTS; i++)
            acc += (int64_t)watchdog_ai_w1_q20[j][i] * x[i];
        if (acc <= 0) {
            h[j] = 0;
        } else {
            /* ReLU + round-half-up Q20 -> Q12 */
            h[j] = (acc + ((int64_t)1 << (WATCHDOG_AI_Q1 - WATCHDOG_AI_Q - 1)))
                   >> (WATCHDOG_AI_Q1 - WATCHDOG_AI_Q);
        }
    }

    int64_t s = 0; /* Q24 */
    for (int j = 0; j < WATCHDOG_AI_HIDDEN; j++)
        s += (int64_t)watchdog_ai_w2_q12[j] * h[j];
    int64_t logit = ai_rshift_round(s, WATCHDOG_AI_Q) + (int64_t)watchdog_ai_b2_q12;
    if (logit > 0x7FFFFFFFLL) logit = 0x7FFFFFFFLL;
    if (logit < -0x80000000LL) logit = -0x80000000LL;
    return (int32_t)logit;
}

__attribute__((section(".guest2.text"), noinline))
uint32_t watchdog_ai_score(const struct watchdog_features *f)
{
    int64_t logit = (int64_t)watchdog_ai_logit_q12(f);
    int64_t lim = 8 * (int64_t)WATCHDOG_AI_SCALE;
    if (logit < -lim) logit = -lim;
    if (logit > lim) logit = lim;
    int64_t u = logit + lim; /* 0 .. 16*SCALE (65536) */
    int64_t idx = u >> 8;    /* 0 .. 256 */
    int64_t t = u & 0xFF;
    int64_t nxt = idx + 1;
    if (nxt >= WATCHDOG_AI_SIG_LUT_N) nxt = WATCHDOG_AI_SIG_LUT_N - 1;
    int64_t diff = (int64_t)watchdog_ai_sig_lut_q12[nxt] - (int64_t)watchdog_ai_sig_lut_q12[idx];
    int64_t p = (int64_t)watchdog_ai_sig_lut_q12[idx] + ((diff * t) >> 8); /* Q12 prob */
    int64_t score = (p * 1000 + 2048) >> 12;
    if (score < 0) score = 0;
    if (score > 1000) score = 1000;
    return (uint32_t)score;
}
