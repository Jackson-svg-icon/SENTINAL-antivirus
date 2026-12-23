#pragma once
#include <stdint.h>

/* SENTINEL Dom1 watchdog anomaly model — freestanding integer-only API.
 *
 * Spliced two-branch MLP (2,723 parameters) trained on a balanced 100,000-row
 * blend of a real Microsoft GUIDE adapter slice (64,132 rows), a pinned
 * Microsoft BIG 2015 PE telemetry shard (10,868 rows) and QEMU TCG Ring -1
 * hardware trap windows (25,000 bootstrapped rows):
 *
 *   Branch A — Hardware Trap Expert:
 *       [npf_read_faults, npf_write_faults, lstar_msr_writes, dma_faults]
 *       4 -> 28 (Q20, folded normalization) -> ReLU -> 18 (Q12) -> ReLU
 *       (112 + 504 + 28 + 18 = 662 parameters)
 *   Branch B — OS & Microsoft Telemetry Expert:
 *       [device_class_mismatch, alert_burst_rate_us, tamper_flag_count,
 *        entity_anomaly_score, mitre_tactic_flags, severity_grade_score]
 *       6 -> 40 (Q20, folded normalization) -> ReLU -> 20 (Q12) -> ReLU
 *       (240 + 800 + 40 + 20 = 1,100 parameters)
 *   Fusion head:
 *       concat(A, B) = 38 -> 24 (Q12) -> ReLU -> 1 logit (Q12)
 *       (912 + 24 + 24 + 1 = 961 parameters)
 *
 * Weights are exported to watchdog_weights.h (Q20 first layers, Q12 deeper
 * layers, int64_t accumulators, 257-entry Q12 sigmoid LUT, zero libc, no FPU).
 * The model is compiled into the Dom1 payload (.guest2.text / .guest2.ro)
 * and runs inside Dom1's own NPT domain with no access to hypervisor memory.
 *
 * Advisory only: Dom1's deterministic device-class policy and the
 * hypervisor's SPTM/IOMMU enforcement remain authoritative. The score is
 * reported to serial; it never changes a device verdict. NOT PROMOTED to
 * production policy; the >=95% real held-out accuracy target is unmet on the
 * real GUIDE split and is reported honestly in training-report.json. */

#define WATCHDOG_FEATURE_COUNT 10
#define WATCHDOG_AI_BRANCH_A_IN 4
#define WATCHDOG_AI_BRANCH_A_HIDDEN 28
#define WATCHDOG_AI_BRANCH_A_OUT 18
#define WATCHDOG_AI_BRANCH_B_IN 6
#define WATCHDOG_AI_BRANCH_B_HIDDEN 40
#define WATCHDOG_AI_BRANCH_B_OUT 20
#define WATCHDOG_AI_FUSION_IN (WATCHDOG_AI_BRANCH_A_OUT + WATCHDOG_AI_BRANCH_B_OUT)
#define WATCHDOG_AI_FUSION_HIDDEN 24
#define WATCHDOG_AI_PARAMS 2723

struct watchdog_features {
    /* Branch A — hardware trap expert */
    uint32_t npf_read_faults;       /* NPF/EPT read violations (guest -> hidden HV RAM) */
    uint32_t npf_write_faults;      /* NPF/EPT write violations (guest -> R+X code) */
    uint32_t lstar_msr_writes;      /* trapped WRMSR to IA32_LSTAR */
    uint32_t dma_faults;            /* VT-d/AMD-Vi DMA faults observed */
    /* Branch B — OS & Microsoft telemetry expert */
    uint32_t device_class_mismatch; /* probed PCI devices quarantined by policy */
    uint32_t alert_burst_rate_us;   /* log2-bucketed mean inter-trap gap (us) */
    uint32_t tamper_flag_count;     /* CR0/CR4 + EFER/LSTAR + AV .text write traps */
    uint32_t entity_anomaly_score;  /* deterministic 0..1000 telemetry anomaly score */
    uint32_t mitre_tactic_flags;    /* derived 8-bit tactic proxy flags */
    uint32_t severity_grade_score;  /* derived 0..1000 severity/grade proxy */
};

/* Log-bucket a high-variance burst counter: 0 stays 0, otherwise clamp to
 * [1, 2^20] and round down to the nearest power of two. Applied identically
 * in dataset construction (Python) and live Dom1 inference. */
uint32_t watchdog_ai_bucket_burst_us(uint32_t us);

/* Finalize raw Dom1 counters before inference: log-bucket alert_burst_rate_us
 * and derive entity_anomaly_score (0..1000), mitre_tactic_flags (bits 0..7)
 * and severity_grade_score (0..1000) deterministically from the trap and
 * telemetry counters. Bit-for-bit identical to build_dataset.py. Idempotent. */
void watchdog_ai_finalize_features(struct watchdog_features *f);

/* Raw model logit in Q12 (4096 = logit 1.0). */
int32_t watchdog_ai_logit_q12(const struct watchdog_features *f);

/* Anomaly score 0..1000 (sigmoid(logit) * 1000, piecewise-linear Q12 LUT). */
uint32_t watchdog_ai_score(const struct watchdog_features *f);

/* 1 if logit_q12 >= calibrated decision threshold, else 0 (advisory). */
int watchdog_ai_is_anomalous(int32_t logit_q12);
