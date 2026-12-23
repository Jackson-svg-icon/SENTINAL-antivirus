#pragma once
#include <stdint.h>

/* Freestanding SHA-256 / SHA-512 / Ed25519 (strict S < L) used by CTRR.
 * All code is linked into the never-writable hypervisor .text and is covered
 * by the CTRR core image hash. No libc, no heap, no FPU/SSE. */

struct ctrr_sha256_ctx {
    uint32_t h[8];
    uint64_t len;
    uint8_t buf[64];
    uint32_t n;
};
struct ctrr_sha512_ctx {
    uint64_t h[8];
    uint64_t len;
    uint8_t buf[128];
    uint32_t n;
};

void ctrr_sha256_init(struct ctrr_sha256_ctx *c);
void ctrr_sha256_update(struct ctrr_sha256_ctx *c, const uint8_t *p, uint64_t n);
void ctrr_sha256_final(struct ctrr_sha256_ctx *c, uint8_t out[32]);
void ctrr_sha256(const uint8_t *p, uint64_t n, uint8_t out[32]);

void ctrr_sha512_init(struct ctrr_sha512_ctx *c);
void ctrr_sha512_update(struct ctrr_sha512_ctx *c, const uint8_t *p, uint64_t n);
void ctrr_sha512_final(struct ctrr_sha512_ctx *c, uint8_t out[64]);

/* Verify Ed25519 signature over message = a[0..alen) || b[0..blen).
 * Strict: S must be canonical (S < L). Returns 0 if valid, -1 otherwise. */
int ctrr_ed25519_verify2(const uint8_t sig[64], const uint8_t pk[32],
                         const uint8_t *a, uint64_t alen,
                         const uint8_t *b, uint64_t blen);
int ctrr_ed25519_verify(const uint8_t sig[64], const uint8_t pk[32],
                        const uint8_t *m, uint64_t mlen);
