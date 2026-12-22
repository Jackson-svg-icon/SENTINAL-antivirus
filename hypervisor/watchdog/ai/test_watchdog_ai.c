/* Host parity test for the freestanding Dom1 inference (watchdog_ai.c).
 * Reads test_vectors.txt (exported by train_fast.py) and checks that the C
 * implementation returns exactly the same Q12 logit and 0..1000 score as the
 * Python integer reference. Build:
 *   gcc -O2 -Wall -Wextra -I. watchdog_ai.c test_watchdog_ai.c -o test_watchdog_ai
 * Run:
 *   ./test_watchdog_ai test_vectors.txt
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include "watchdog_ai.h"

int main(int argc, char **argv)
{
    const char *path = argc > 1 ? argv[1] : "test_vectors.txt";
    FILE *f = fopen(path, "r");
    if (!f) { perror(path); return 2; }
    char line[512];
    int n = 0, bad = 0;
    while (fgets(line, sizeof(line), f)) {
        if (line[0] == '#' || line[0] == '\n') continue;
        long long v[8];
        if (sscanf(line, "%lld %lld %lld %lld %lld %lld %lld %lld",
                   &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7]) != 8) {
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
        ft.burst_rate_us = (uint32_t)v[5];
        int32_t logit = watchdog_ai_logit_q12(&ft);
        uint32_t score = watchdog_ai_score(&ft);
        if ((long long)logit != v[6] || (long long)score != v[7]) {
            printf("MISMATCH f=[%lld,%lld,%lld,%lld,%lld,%lld] c_logit=%d exp_logit=%lld c_score=%u exp_score=%lld\n",
                   v[0], v[1], v[2], v[3], v[4], v[5], logit, v[6], score, v[7]);
            bad++;
        }
        n++;
    }
    fclose(f);
    if (n == 0) { printf("FAIL: no vectors\n"); return 2; }
    if (bad) { printf("FAIL: %d/%d mismatches\n", bad, n); return 1; }
    printf("PASS: %d/%d vectors exact match (C == Python quantized reference)\n", n, n);
    return 0;
}
