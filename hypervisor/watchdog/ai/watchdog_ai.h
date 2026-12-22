#pragma once
#include <stdint.h>

/* SENTINEL Dom1 watchdog anomaly model — freestanding integer-only API.
 *
 * The model is a tiny MLP (6 -> hidden ReLU -> 1) trained on 200k rows of
 * synthetic telemetry (gen_telemetry.py / train_fast.py) and exported as Q12
 * int32 weights (watchdog_weights.h). It is compiled into the Dom1 payload
 * (.guest2.text / .guest2.ro) and runs inside Dom1's own NPT domain with no
 * access to hypervisor memory and no FPU/SSE/libc.
 *
 * Advisory only: Dom1's deterministic device-class policy and the
 * hypervisor's SPTM/VT-d enforcement remain authoritative. The score is
 * reported to serial; it never changes a device verdict. */

#define WATCHDOG_FEATURE_COUNT 6

struct watchdog_features {
    uint32_t npf_read_faults;       /* NPF read violations (guest -> hidden HV RAM) */
    uint32_t npf_write_faults;      /* NPF write violations (guest -> R+X code) */
    uint32_t lstar_msr_writes;      /* trapped WRMSR to IA32_LSTAR */
    uint32_t dma_faults;            /* VT-d DMA faults observed */
    uint32_t device_class_mismatch; /* probed PCI devices quarantined by policy */
    uint32_t burst_rate_us;         /* mean inter-trap gap in microseconds */
};

/* Raw model logit in Q12 (4096 = logit 1.0). */
int32_t watchdog_ai_logit_q12(const struct watchdog_features *f);

/* Anomaly score 0..1000 (sigmoid(logit) * 1000, piecewise-linear Q12 LUT).
 * score >= 500 corresponds to p(anomalous) >= 0.5. */
uint32_t watchdog_ai_score(const struct watchdog_features *f);
