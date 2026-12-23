/* Host parity + latency test for the freestanding Dom1 inference (watchdog_ai.c).
 *
 * 1. Reads test_vectors.txt (exported by train_fast.py) and checks that the C
 *    implementation returns exactly the same Q12 logit, 0..1000 score and
 *    anomaly decision as the Python integer reference (100% bit-exact) for
 *    the 10-feature / 2,723-parameter model.
 * 2. Checks watchdog_ai_bucket_burst_us() and watchdog_ai_finalize_features()
 *    against the rules used by build_dataset.py (full-trace raw vector
 *    [2,3,1,4,4,0x5a50,5] -> burst 16384, entity 1000, mitre 0xff, severity 840).
 * 3. Benchmarks single-inference latency (logit + score) and requires
 *    < 5 us/call.
 *
 * Build:
 *   gcc -O2 -Wall -Wextra -I. watchdog_ai.c test_watchdog_ai.c -o test_watchdog_ai
 * Run:
 *   ./test_watchdog_ai test_vectors.txt
 */
#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include "watchdog_ai.h"

static int check_bucket(void)
{
    static const struct { uint32_t in, out; } cases[] = {
        {0u, 0u}, {1u, 1u}, {2u, 2u}, {3u, 2u}, {4u, 4u}, {7u, 4u}, {8u, 8u},
        {255u, 128u}, {256u, 256u}, {512u, 512u}, {580u, 512u}, {1000u, 512u},
        {1024u, 1024u}, {4096u, 4096u}, {0x5a50u, 0x4000u},
        {524288u, 524288u}, {1048576u, 1048576u}, {1048577u, 1048576u},
        {0xFFFFFFFFu, 1048576u},
    };
    int bad = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint32_t got = watchdog_ai_bucket_burst_us(cases[i].in);
        if (got != cases[i].out) {
            printf("FAIL bucket(%u)=%u expected %u\n", cases[i].in, got, cases[i].out);
            bad++;
        }
    }
    if (bad) return 1;
    printf("PASS: bucket_burst_us %zu/%zu cases\n", sizeof(cases) / sizeof(cases[0]),
           sizeof(cases) / sizeof(cases[0]));
    return 0;
}

static int check_finalize(void)
{
    int bad = 0;
    /* Live full-USB raw vector: npf_read=2 npf_write=3 lstar=1 dma=4
       class_mm=4 raw burst=0x5a50 tamper=5; derived fields unset. */
    struct watchdog_features f = {2u, 3u, 1u, 4u, 4u, 0x5a50u, 5u, 0u, 0u, 0u};
    watchdog_ai_finalize_features(&f);
    if (f.npf_read_faults != 2u || f.npf_write_faults != 3u || f.lstar_msr_writes != 1u ||
        f.dma_faults != 4u || f.device_class_mismatch != 4u ||
        f.alert_burst_rate_us != 0x4000u || f.tamper_flag_count != 5u ||
        f.entity_anomaly_score != 1000u || f.mitre_tactic_flags != 0xFFu ||
        f.severity_grade_score != 840u) {
        printf("FAIL finalize live raw vector -> [%u,%u,%u,%u,%u,%u,%u,%u,%u,%u]\n",
               f.npf_read_faults, f.npf_write_faults, f.lstar_msr_writes, f.dma_faults,
               f.device_class_mismatch, f.alert_burst_rate_us, f.tamper_flag_count,
               f.entity_anomaly_score, f.mitre_tactic_flags, f.severity_grade_score);
        bad++;
    }
    /* Idempotent second call. */
    watchdog_ai_finalize_features(&f);
    if (f.alert_burst_rate_us != 0x4000u || f.entity_anomaly_score != 1000u ||
        f.mitre_tactic_flags != 0xFFu || f.severity_grade_score != 840u) {
        printf("FAIL finalize not idempotent -> burst=%u entity=%u mitre=%u severity=%u\n",
               f.alert_burst_rate_us, f.entity_anomaly_score,
               f.mitre_tactic_flags, f.severity_grade_score);
        bad++;
    }
    /* PVH raw vector: npf_read=2 npf_write=3 lstar=1 dma=0 class_mm=2
       burst=0 tamper=5 -> entity 1000, mitre 0xD7, severity 480. */
    struct watchdog_features p = {2u, 3u, 1u, 0u, 2u, 0u, 5u, 0u, 0u, 0u};
    watchdog_ai_finalize_features(&p);
    if (p.alert_burst_rate_us != 0u || p.entity_anomaly_score != 1000u ||
        p.mitre_tactic_flags != 0xD7u || p.severity_grade_score != 480u) {
        printf("FAIL finalize PVH raw vector -> burst=%u entity=%u mitre=%u severity=%u\n",
               p.alert_burst_rate_us, p.entity_anomaly_score,
               p.mitre_tactic_flags, p.severity_grade_score);
        bad++;
    }
    /* All-zero counters stay zero. */
    struct watchdog_features z = {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    watchdog_ai_finalize_features(&z);
    if (z.alert_burst_rate_us != 0u || z.entity_anomaly_score != 0u ||
        z.mitre_tactic_flags != 0u || z.severity_grade_score != 0u) {
        printf("FAIL finalize zero vector -> burst=%u entity=%u mitre=%u severity=%u\n",
               z.alert_burst_rate_us, z.entity_anomaly_score,
               z.mitre_tactic_flags, z.severity_grade_score);
        bad++;
    }
    /* Derived fields clamp at 1000 (entity and severity). */
    struct watchdog_features c = {10u, 10u, 10u, 10u, 10u, 0u, 10u, 0u, 0u, 0u};
    watchdog_ai_finalize_features(&c);
    if (c.entity_anomaly_score != 1000u || c.severity_grade_score != 1000u ||
        c.mitre_tactic_flags != 0xDFu) {
        printf("FAIL finalize clamp -> entity=%u severity=%u mitre=%u\n",
               c.entity_anomaly_score, c.severity_grade_score, c.mitre_tactic_flags);
        bad++;
    }
    if (bad) return 1;
    printf("PASS: finalize_features USB raw -> [2,3,1,4,4,0x4000,5,1000,0xff,840], "
           "PVH -> mitre=0xd7 severity=480, idempotent, clamped\n");
    return 0;
}

static int check_latency(void)
{
    struct watchdog_features live = {2u, 3u, 1u, 4u, 4u, 0x4000u, 5u, 1000u, 0xFFu, 840u};
    const int iters = 1000000;
    volatile int64_t sink = 0;
    struct timespec t0, t1;
    double ns_logit, ns_score;

    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < iters; i++) sink += (int64_t)watchdog_ai_logit_q12(&live);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    ns_logit = ((double)(t1.tv_sec - t0.tv_sec) * 1e9 + (double)(t1.tv_nsec - t0.tv_nsec)) / iters;

    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < iters; i++) sink += (int64_t)watchdog_ai_score(&live);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    ns_score = ((double)(t1.tv_sec - t0.tv_sec) * 1e9 + (double)(t1.tv_nsec - t0.tv_nsec)) / iters;

    printf("BENCH: watchdog_ai_logit_q12 %.1f ns/call (%.3f us/call) over %d calls\n",
           ns_logit, ns_logit / 1000.0, iters);
    printf("BENCH: watchdog_ai_score     %.1f ns/call (%.3f us/call) over %d calls\n",
           ns_score, ns_score / 1000.0, iters);
    if (ns_logit >= 5000.0 || ns_score >= 5000.0) {
        printf("FAIL: inference latency exceeds 5 us/call budget\n");
        return 1;
    }
    printf("PASS: single-inference latency < 5 us/call (logit %.3f us, score %.3f us)\n",
           ns_logit / 1000.0, ns_score / 1000.0);
    return 0;
}

int main(int argc, char **argv)
{
    const char *path = argc > 1 ? argv[1] : "test_vectors.txt";
    FILE *f = fopen(path, "r");
    if (!f) { perror(path); return 2; }
    char line[512];
    int n = 0, bad = 0;
    while (fgets(line, sizeof(line), f)) {
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        long long v[13];
        if (sscanf(line, "%lld %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld",
                   &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7],
                   &v[8], &v[9], &v[10], &v[11], &v[12]) != 13) {
            printf("FAIL parse line: %s", line);
            bad++;
            continue;
        }
        struct watchdog_features ft;
        ft.npf_read_faults = (uint32_t)v[0];
        ft.npf_write_faults = (uint32_t)v[1];
        ft.lstar_msr_writes = (uint32_t)v[2];
        ft.dma_faults = (uint32_t)v[3];
        ft.device_class_mismatch = (uint32_t)v[4];
        ft.alert_burst_rate_us = (uint32_t)v[5];
        ft.tamper_flag_count = (uint32_t)v[6];
        ft.entity_anomaly_score = (uint32_t)v[7];
        ft.mitre_tactic_flags = (uint32_t)v[8];
        ft.severity_grade_score = (uint32_t)v[9];
        int32_t logit = watchdog_ai_logit_q12(&ft);
        uint32_t score = watchdog_ai_score(&ft);
        int anom = watchdog_ai_is_anomalous(logit);
        if ((long long)logit != v[10] || (long long)score != v[11] || (long long)anom != v[12]) {
            printf("MISMATCH f=[%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld] "
                   "c=(logit=%d score=%u anom=%d) exp=(logit=%lld score=%lld anom=%lld)\n",
                   v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9],
                   logit, score, anom, v[10], v[11], v[12]);
            bad++;
        }
        n++;
    }
    fclose(f);
    if (n == 0) { printf("FAIL: no vectors\n"); return 2; }
    if (bad) { printf("FAIL: %d/%d mismatches\n", bad, n); return 1; }
    printf("PASS: %d/%d vectors exact match (C == Python quantized reference: logit, score, anomalous)\n",
           n, n);
    if (check_bucket()) return 1;
    if (check_finalize()) return 1;
    if (check_latency()) return 1;
    printf("ALL PASS: parity 100%% (%d vectors), feature helpers, latency < 5 us/call\n", n);
    return 0;
}
