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

/* ReLU + round-half-up Q20 -> Q12 (used by both Q20 first layers). */
static inline int64_t ai_relu_q20_to_q12(int64_t acc_q20)
{
    if (acc_q20 <= 0) return 0;
    return (acc_q20 + ((int64_t)1 << (WATCHDOG_AI_Q1 - WATCHDOG_AI_Q - 1)))
           >> (WATCHDOG_AI_Q1 - WATCHDOG_AI_Q);
}

/* One Q12 linear layer: round(sum(w_q12 * h_q12) / 4096) + bias_q12, then
 * optional ReLU. Accumulator is int64 (Q24). */
static inline int64_t ai_linear_q12(int64_t acc_q24, int64_t bias_q12, int relu)
{
    int64_t pre = ai_rshift_round(acc_q24, WATCHDOG_AI_Q) + bias_q12;
    if (relu && pre < 0) return 0;
    return pre;
}

__attribute__((section(".guest2.text"), noinline))
uint32_t watchdog_ai_bucket_burst_us(uint32_t us)
{
    if (us == 0) return 0;
    if (us > (1u << 20)) us = 1u << 20;
    uint32_t v = 1u;
    while ((v << 1) <= us) v <<= 1;
    return v;
}

__attribute__((section(".guest2.text"), noinline))
void watchdog_ai_finalize_features(struct watchdog_features *f)
{
    f->alert_burst_rate_us = watchdog_ai_bucket_burst_us(f->alert_burst_rate_us);

    /* Entity anomaly score: 0..1000 deterministic projection of trap counters. */
    uint64_t s = 100ULL * (uint64_t)f->npf_read_faults
               + 100ULL * (uint64_t)f->npf_write_faults
               + 150ULL * (uint64_t)f->lstar_msr_writes
               + 200ULL * (uint64_t)f->dma_faults
               + 25ULL  * (uint64_t)f->device_class_mismatch
               + 100ULL * (uint64_t)f->tamper_flag_count;
    f->entity_anomaly_score = (uint32_t)(s > 1000ULL ? 1000ULL : s);

    /* MITRE-style tactic proxy bits 0..7 from the same live counters. */
    uint32_t m = 0;
    if (f->npf_read_faults > 0)       m |= 1u << 0;
    if (f->npf_write_faults > 0)      m |= 1u << 1;
    if (f->lstar_msr_writes > 0)      m |= 1u << 2;
    if (f->dma_faults > 0)            m |= 1u << 3;
    if (f->device_class_mismatch > 0) m |= 1u << 4;
    if (f->alert_burst_rate_us > 0)   m |= 1u << 5;
    if (f->tamper_flag_count > 0)     m |= 1u << 6;
    if (f->tamper_flag_count >= 2)    m |= 1u << 7;
    f->mitre_tactic_flags = m;

    /* Severity/grade proxy: weighted counter sum, burst bonus, clamped 0..1000. */
    uint64_t g = 20ULL * (uint64_t)f->npf_read_faults
               + 40ULL * (uint64_t)f->npf_write_faults
               + 50ULL * (uint64_t)f->lstar_msr_writes
               + 80ULL * (uint64_t)f->dma_faults
               + 10ULL * (uint64_t)f->device_class_mismatch
               + 50ULL * (uint64_t)f->tamper_flag_count
               + (f->alert_burst_rate_us > 0 ? 20ULL : 0ULL);
    f->severity_grade_score = (uint32_t)(g > 1000ULL ? 1000ULL : g);
}

__attribute__((section(".guest2.text"), noinline))
int32_t watchdog_ai_logit_q12(const struct watchdog_features *f)
{
    int64_t xa[WATCHDOG_AI_BRANCH_A_IN];
    xa[0] = (int64_t)f->npf_read_faults;
    xa[1] = (int64_t)f->npf_write_faults;
    xa[2] = (int64_t)f->lstar_msr_writes;
    xa[3] = (int64_t)f->dma_faults;

    int64_t xb[WATCHDOG_AI_BRANCH_B_IN];
    xb[0] = (int64_t)f->device_class_mismatch;
    xb[1] = (int64_t)f->alert_burst_rate_us;
    xb[2] = (int64_t)f->tamper_flag_count;
    xb[3] = (int64_t)f->entity_anomaly_score;
    xb[4] = (int64_t)f->mitre_tactic_flags;
    xb[5] = (int64_t)f->severity_grade_score;

    /* Branch A — hardware trap expert: 4 -> 28 -> 18 */
    int64_t ha1[WATCHDOG_AI_BRANCH_A_HIDDEN];
    for (int j = 0; j < WATCHDOG_AI_BRANCH_A_HIDDEN; j++) {
        int64_t acc = (int64_t)watchdog_ai_a1_b_q20[j];
        for (int i = 0; i < WATCHDOG_AI_BRANCH_A_IN; i++)
            acc += (int64_t)watchdog_ai_a1_w_q20[j][i] * xa[i];
        ha1[j] = ai_relu_q20_to_q12(acc);
    }
    int64_t ha2[WATCHDOG_AI_BRANCH_A_OUT];
    for (int k = 0; k < WATCHDOG_AI_BRANCH_A_OUT; k++) {
        int64_t acc = 0;
        for (int j = 0; j < WATCHDOG_AI_BRANCH_A_HIDDEN; j++)
            acc += (int64_t)watchdog_ai_a2_w_q12[k][j] * ha1[j];
        ha2[k] = ai_linear_q12(acc, (int64_t)watchdog_ai_a2_b_q12[k], 1);
    }

    /* Branch B — OS & Microsoft telemetry expert: 6 -> 40 -> 20 */
    int64_t hb1[WATCHDOG_AI_BRANCH_B_HIDDEN];
    for (int j = 0; j < WATCHDOG_AI_BRANCH_B_HIDDEN; j++) {
        int64_t acc = (int64_t)watchdog_ai_b1_b_q20[j];
        for (int i = 0; i < WATCHDOG_AI_BRANCH_B_IN; i++)
            acc += (int64_t)watchdog_ai_b1_w_q20[j][i] * xb[i];
        hb1[j] = ai_relu_q20_to_q12(acc);
    }
    int64_t hb2[WATCHDOG_AI_BRANCH_B_OUT];
    for (int k = 0; k < WATCHDOG_AI_BRANCH_B_OUT; k++) {
        int64_t acc = 0;
        for (int j = 0; j < WATCHDOG_AI_BRANCH_B_HIDDEN; j++)
            acc += (int64_t)watchdog_ai_b2_w_q12[k][j] * hb1[j];
        hb2[k] = ai_linear_q12(acc, (int64_t)watchdog_ai_b2_b_q12[k], 1);
    }

    /* Fusion head: concat(Branch A, Branch B) = 38 -> 24 -> ReLU -> 1 logit */
    int64_t hf[WATCHDOG_AI_FUSION_IN];
    for (int i = 0; i < WATCHDOG_AI_BRANCH_A_OUT; i++) hf[i] = ha2[i];
    for (int i = 0; i < WATCHDOG_AI_BRANCH_B_OUT; i++)
        hf[WATCHDOG_AI_BRANCH_A_OUT + i] = hb2[i];

    int64_t f1[WATCHDOG_AI_FUSION_HIDDEN];
    for (int m = 0; m < WATCHDOG_AI_FUSION_HIDDEN; m++) {
        int64_t acc = 0;
        for (int k = 0; k < WATCHDOG_AI_FUSION_IN; k++)
            acc += (int64_t)watchdog_ai_f1_w_q12[m][k] * hf[k];
        f1[m] = ai_linear_q12(acc, (int64_t)watchdog_ai_f1_b_q12[m], 1);
    }
    int64_t acc = 0;
    for (int m = 0; m < WATCHDOG_AI_FUSION_HIDDEN; m++)
        acc += (int64_t)watchdog_ai_f2_w_q12[m] * f1[m];
    int64_t logit = ai_linear_q12(acc, (int64_t)watchdog_ai_f2_b_q12, 0);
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

/* Exported threshold for the Dom1 serial line (Q12 logit). */
__attribute__((section(".guest2.ro"), used, aligned(4)))
const int32_t watchdog_ai_threshold_q12_ro = WATCHDOG_AI_THRESHOLD_Q12;

__attribute__((section(".guest2.text"), noinline))
int watchdog_ai_is_anomalous(int32_t logit_q12)
{
    return logit_q12 >= WATCHDOG_AI_THRESHOLD_Q12 ? 1 : 0;
}
