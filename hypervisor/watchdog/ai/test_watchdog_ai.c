/* Host parity + latency test for the freestanding Dom1 inference (watchdog_ai.c).
 *
 * 1. Reads test_vectors.txt (exported by train_fast.py) and checks that the C
 *    implementation returns exactly the same Q12 logit, 0..1000 score and
 *    anomaly decision as the Python integer reference (100% bit-exact).
 * 2. Checks watchdog_ai_bucket_burst_us() and watchdog_ai_finalize_features()
 *    against the rules used by build_dataset.py (including the live QEMU
 *    full-trace raw vector 0x244 -> 512, entity 1000).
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
        {1024u, 1024u}, {4096u, 4096u}, {524288u, 524288u},
        {1048576u, 1048576u}, {1048577u, 1048576u}, {0xFFFFFFFFu, 1048576u},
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
    /* Live QEMU full-trace raw vector: npf_read=1 npf_write=1 lstar=1 dma=1
       class_mm=3 raw burst=0x244 tamper=4 entity unset. */
    struct watchdog_features f = {1u, 1u, 1u, 1u, 3u, 0x244u, 4u, 0u};
    watchdog_ai_finalize_features(&f);
    if (f.npf_read_faults != 1u || f.npf_write_faults != 1u || f.lstar_msr_writes != 1u ||
        f.dma_faults != 1u || f.device_class_mismatch != 3u ||
        f.alert_burst_rate_us != 512u || f.tamper_flag_count != 4u ||
        f.entity_anomaly_score != 1000u) {
        printf("FAIL finalize live raw vector -> [%u,%u,%u,%u,%u,%u,%u,%u]\n",
               f.npf_read_faults, f.npf_write_faults, f.lstar_msr_writes, f.dma_faults,
               f.device_class_mismatch, f.alert_burst_rate_us, f.tamper_flag_count,
               f.entity_anomaly_score);
        bad++;
    }
    /* Idempotent second call. */
    watchdog_ai_finalize_features(&f);
    if (f.alert_burst_rate_us != 512u || f.entity_anomaly_score != 1000u) {
        printf("FAIL finalize not idempotent -> burst=%u entity=%u\n",
               f.alert_burst_rate_us, f.entity_anomaly_score);
        bad++;
    }
    /* All-zero counters stay zero. */
    struct watchdog_features z = {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    watchdog_ai_finalize_features(&z);
    if (z.alert_burst_rate_us != 0u || z.entity_anomaly_score != 0u) {
        printf("FAIL finalize zero vector -> burst=%u entity=%u\n",
               z.alert_burst_rate_us, z.entity_anomaly_score);
        bad++;
    }
    /* Entity score clamps at 1000. */
    struct watchdog_features c = {10u, 10u, 10u, 10u, 10u, 0u, 10u, 0u};
    watchdog_ai_finalize_features(&c);
    if (c.entity_anomaly_score != 1000u) {
        printf("FAIL finalize clamp -> entity=%u\n", c.entity_anomaly_score);
        bad++;
    }
    if (bad) return 1;
    printf("PASS: finalize_features live raw vector -> [1,1,1,1,3,512,4,1000], idempotent, clamped\n");
    return 0;
}

static int check_latency(void)
{
    struct watchdog_features live = {1u, 1u, 1u, 1u, 3u, 512u, 4u, 1000u};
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
        long long v[11];
        if (sscanf(line, "%lld %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld",
                   &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7],
                   &v[8], &v[9], &v[10]) != 11) {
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
        int32_t logit = watchdog_ai_logit_q12(&ft);
        uint32_t score = watchdog_ai_score(&ft);
        int anom = watchdog_ai_is_anomalous(logit);
        if ((long long)logit != v[8] || (long long)score != v[9] || (long long)anom != v[10]) {
            printf("MISMATCH f=[%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld] "
                   "c=(logit=%d score=%u anom=%d) exp=(logit=%lld score=%lld anom=%lld)\n",
                   v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7],
                   logit, score, anom, v[8], v[9], v[10]);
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
