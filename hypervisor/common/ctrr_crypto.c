#include "ctrr_crypto.h"

/* ---- SHA-256 ---- */
static const uint32_t sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};
static const uint32_t sha256_h0[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
};
static inline uint32_t ror32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha256_block(struct ctrr_sha256_ctx *c, const uint8_t *p)
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[4*i] << 24) | ((uint32_t)p[4*i+1] << 16) |
               ((uint32_t)p[4*i+2] << 8) | (uint32_t)p[4*i+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i-15], 7) ^ ror32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ror32(w[i-2], 17) ^ ror32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3];
    uint32_t e = c->h[4], f = c->h[5], g = c->h[6], h = c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + sha256_k[i] + w[i];
        uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

void ctrr_sha256_init(struct ctrr_sha256_ctx *c)
{
    for (int i = 0; i < 8; i++) c->h[i] = sha256_h0[i];
    c->len = 0; c->n = 0;
}

void ctrr_sha256_update(struct ctrr_sha256_ctx *c, const uint8_t *p, uint64_t n)
{
    c->len += n;
    while (n) {
        uint32_t take = 64u - c->n;
        if (take > n) take = (uint32_t)n;
        for (uint32_t i = 0; i < take; i++) c->buf[c->n + i] = p[i];
        c->n += take; p += take; n -= take;
        if (c->n == 64u) { sha256_block(c, c->buf); c->n = 0; }
    }
}

void ctrr_sha256_final(struct ctrr_sha256_ctx *c, uint8_t out[32])
{
    uint64_t bits = c->len << 3;
    c->buf[c->n++] = 0x80;
    if (c->n > 56u) {
        while (c->n < 64u) c->buf[c->n++] = 0;
        sha256_block(c, c->buf); c->n = 0;
    }
    while (c->n < 56u) c->buf[c->n++] = 0;
    for (int i = 0; i < 8; i++) c->buf[56 + i] = (uint8_t)(bits >> (56 - 8*i));
    sha256_block(c, c->buf);
    for (int i = 0; i < 8; i++) {
        out[4*i]   = (uint8_t)(c->h[i] >> 24);
        out[4*i+1] = (uint8_t)(c->h[i] >> 16);
        out[4*i+2] = (uint8_t)(c->h[i] >> 8);
        out[4*i+3] = (uint8_t)c->h[i];
    }
}

void ctrr_sha256(const uint8_t *p, uint64_t n, uint8_t out[32])
{
    struct ctrr_sha256_ctx c;
    ctrr_sha256_init(&c); ctrr_sha256_update(&c, p, n); ctrr_sha256_final(&c, out);
}

/* ---- SHA-512 ---- */
static const uint64_t sha512_k[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL,
    0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL,
    0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
    0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL,
    0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL,
    0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL,
    0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL,
    0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL,
    0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL,
    0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL,
    0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL,
    0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
    0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL,
    0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL,
    0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL,
    0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL,
    0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
    0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL,
    0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL,
    0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};
static const uint64_t sha512_h0[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
    0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
};
static inline uint64_t ror64(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

static void sha512_block(struct ctrr_sha512_ctx *c, const uint8_t *p)
{
    uint64_t w[80];
    for (int i = 0; i < 16; i++) {
        uint64_t v = 0;
        for (int j = 0; j < 8; j++) v = (v << 8) | p[8*i + j];
        w[i] = v;
    }
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = ror64(w[i-15], 1) ^ ror64(w[i-15], 8) ^ (w[i-15] >> 7);
        uint64_t s1 = ror64(w[i-2], 19) ^ ror64(w[i-2], 61) ^ (w[i-2] >> 6);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint64_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3];
    uint64_t e = c->h[4], f = c->h[5], g = c->h[6], h = c->h[7];
    for (int i = 0; i < 80; i++) {
        uint64_t S1 = ror64(e, 14) ^ ror64(e, 18) ^ ror64(e, 41);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t t1 = h + S1 + ch + sha512_k[i] + w[i];
        uint64_t S0 = ror64(a, 28) ^ ror64(a, 34) ^ ror64(a, 39);
        uint64_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint64_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

void ctrr_sha512_init(struct ctrr_sha512_ctx *c)
{
    for (int i = 0; i < 8; i++) c->h[i] = sha512_h0[i];
    c->len = 0; c->n = 0;
}

void ctrr_sha512_update(struct ctrr_sha512_ctx *c, const uint8_t *p, uint64_t n)
{
    c->len += n;
    while (n) {
        uint32_t take = 128u - c->n;
        if (take > n) take = (uint32_t)n;
        for (uint32_t i = 0; i < take; i++) c->buf[c->n + i] = p[i];
        c->n += take; p += take; n -= take;
        if (c->n == 128u) { sha512_block(c, c->buf); c->n = 0; }
    }
}

void ctrr_sha512_final(struct ctrr_sha512_ctx *c, uint8_t out[64])
{
    uint64_t bits_lo = c->len << 3;
    uint64_t bits_hi = c->len >> 61;
    c->buf[c->n++] = 0x80;
    if (c->n > 112u) {
        while (c->n < 128u) c->buf[c->n++] = 0;
        sha512_block(c, c->buf); c->n = 0;
    }
    while (c->n < 112u) c->buf[c->n++] = 0;
    for (int i = 0; i < 8; i++) c->buf[112 + i] = (uint8_t)(bits_hi >> (56 - 8*i));
    for (int i = 0; i < 8; i++) c->buf[120 + i] = (uint8_t)(bits_lo >> (56 - 8*i));
    sha512_block(c, c->buf);
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 8; j++)
            out[8*i + j] = (uint8_t)(c->h[i] >> (56 - 8*j));
}

/* ---- Ed25519 verification (16x16-bit field arithmetic, adapted from the
 * public-domain TweetNaCl reference; strict S < L check added). ---- */
typedef int64_t gf[16];
static const gf gf0 = {0};
static const gf gf1 = {1};
static const gf ed_D = {0x78a3,0x1359,0x4dca,0x75eb,0xd8ab,0x4141,0x0a4d,0x0070,
                        0xe898,0x7779,0x4079,0x8cc7,0xfe73,0x2b6f,0x6cee,0x5203};
static const gf ed_D2 = {0xf159,0x26b2,0x9b94,0xebd6,0xb156,0x8283,0x149a,0x00e0,
                         0xd130,0xeef3,0x80f2,0x198e,0xfce7,0x56df,0xd9dc,0x2406};
static const gf ed_X = {0xd51a,0x8f25,0x2d60,0xc956,0xa7b2,0x9525,0xc760,0x692c,
                        0xdc5c,0xfdd6,0xe231,0xc0a4,0x53fe,0xcd6e,0x36d3,0x2169};
static const gf ed_Y = {0x6658,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,
                        0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666};
static const gf ed_I = {0xa0b0,0x4a0e,0x1b27,0xc4ee,0xe478,0xad2f,0x1806,0x2f43,
                        0xd7a7,0x3dfb,0x0099,0x2b4d,0xdf0b,0x4fc1,0x2480,0x2b83};

static void gf_set(gf r, const gf a) { for (int i = 0; i < 16; i++) r[i] = a[i]; }
static void gf_car(gf o)
{
    for (int i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}
static void gf_sel(gf p, gf q, int b)
{
    int64_t c = ~(int64_t)(b - 1);
    for (int i = 0; i < 16; i++) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t; q[i] ^= t;
    }
}
static void gf_pack(uint8_t *o, const gf n)
{
    gf m, t;
    for (int i = 0; i < 16; i++) t[i] = n[i];
    gf_car(t); gf_car(t); gf_car(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i-1] >> 16) & 1);
            m[i-1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        gf_sel(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2*i] = (uint8_t)(t[i] & 0xff);
        o[2*i+1] = (uint8_t)(t[i] >> 8);
    }
}
static int vn32(const uint8_t *x, const uint8_t *y)
{
    uint32_t d = 0;
    for (int i = 0; i < 32; i++) d |= (uint32_t)(x[i] ^ y[i]);
    return (int)((1u & ((d - 1u) >> 8)) - 1u);
}
static int gf_neq(const gf a, const gf b)
{
    uint8_t c[32], d[32];
    gf_pack(c, a); gf_pack(d, b);
    return vn32(c, d);
}
static uint8_t gf_par(const gf a)
{
    uint8_t d[32];
    gf_pack(d, a);
    return d[0] & 1;
}
static void gf_unpack(gf o, const uint8_t *n)
{
    for (int i = 0; i < 16; i++) o[i] = n[2*i] + ((int64_t)n[2*i+1] << 8);
    o[15] &= 0x7fff;
}
static void gf_A(gf o, const gf a, const gf b) { for (int i = 0; i < 16; i++) o[i] = a[i] + b[i]; }
static void gf_Z(gf o, const gf a, const gf b) { for (int i = 0; i < 16; i++) o[i] = a[i] - b[i]; }
static void gf_M(gf o, const gf a, const gf b)
{
    int64_t t[31];
    for (int i = 0; i < 31; i++) t[i] = 0;
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++)
            t[i + j] += a[i] * b[j];
    for (int i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; i++) o[i] = t[i];
    gf_car(o); gf_car(o);
}
static void gf_S(gf o, const gf a) { gf_M(o, a, a); }
static void gf_inv(gf o, const gf i)
{
    gf c;
    for (int a = 0; a < 16; a++) c[a] = i[a];
    for (int a = 253; a >= 0; a--) {
        gf_S(c, c);
        if (a != 2 && a != 4) gf_M(c, c, i);
    }
    for (int a = 0; a < 16; a++) o[a] = c[a];
}
static void gf_pow2523(gf o, const gf i)
{
    gf c;
    for (int a = 0; a < 16; a++) c[a] = i[a];
    for (int a = 250; a >= 0; a--) {
        gf_S(c, c);
        if (a != 1) gf_M(c, c, i);
    }
    for (int a = 0; a < 16; a++) o[a] = c[a];
}
static void ed_add(gf p[4], gf q[4])
{
    gf a, b, c, d, t, e, f, g, h;
    gf_Z(a, p[1], p[0]); gf_Z(t, q[1], q[0]); gf_M(a, a, t);
    gf_A(b, p[0], p[1]); gf_A(t, q[0], q[1]); gf_M(b, b, t);
    gf_M(c, p[3], q[3]); gf_M(c, c, ed_D2);
    gf_M(d, p[2], q[2]); gf_A(d, d, d);
    gf_Z(e, b, a); gf_Z(f, d, c); gf_A(g, d, c); gf_A(h, b, a);
    gf_M(p[0], e, f); gf_M(p[1], h, g); gf_M(p[2], g, f); gf_M(p[3], e, h);
}
static void ed_cswap(gf p[4], gf q[4], uint8_t b)
{
    for (int i = 0; i < 4; i++) gf_sel(p[i], q[i], b);
}
static void ed_pack(uint8_t *r, gf p[4])
{
    gf tx, ty, zi;
    gf_inv(zi, p[2]);
    gf_M(tx, p[0], zi); gf_M(ty, p[1], zi);
    gf_pack(r, ty);
    r[31] ^= (uint8_t)(gf_par(tx) << 7);
}
static void ed_scalarmult(gf p[4], gf q[4], const uint8_t *s)
{
    gf_set(p[0], gf0); gf_set(p[1], gf1); gf_set(p[2], gf1); gf_set(p[3], gf0);
    for (int i = 255; i >= 0; i--) {
        uint8_t b = (uint8_t)((s[i / 8] >> (i & 7)) & 1);
        ed_cswap(p, q, b);
        ed_add(q, p);
        ed_add(p, p);
        ed_cswap(p, q, b);
    }
}
static void ed_scalarbase(gf p[4], const uint8_t *s)
{
    gf q[4];
    gf_set(q[0], ed_X); gf_set(q[1], ed_Y); gf_set(q[2], gf1); gf_M(q[3], ed_X, ed_Y);
    ed_scalarmult(p, q, s);
}
static const uint8_t ed_L[32] = {
    0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10
};
static int sc_is_canonical(const uint8_t s[32])
{
    for (int i = 31; i >= 0; i--) {
        if (s[i] < ed_L[i]) return 1;
        if (s[i] > ed_L[i]) return 0;
    }
    return 0; /* S == L is not canonical */
}
static void modL(uint8_t *r, int64_t x[64])
{
    int64_t carry;
    int i, j;
    for (i = 63; i >= 32; --i) {
        carry = 0;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * (int64_t)ed_L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[j] += carry;
        x[i] = 0;
    }
    carry = 0;
    for (j = 0; j < 32; j++) {
        x[j] += carry - (x[31] >> 4) * (int64_t)ed_L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (j = 0; j < 32; j++) x[j] -= carry * (int64_t)ed_L[j];
    for (i = 0; i < 32; i++) {
        x[i + 1] += x[i] >> 8;
        r[i] = (uint8_t)(x[i] & 255);
    }
}
static void sc_reduce(uint8_t r[64])
{
    int64_t x[64];
    for (int i = 0; i < 64; i++) x[i] = r[i];
    for (int i = 0; i < 64; i++) r[i] = 0;
    modL(r, x);
}
static int ed_unpackneg(gf r[4], const uint8_t p[32])
{
    gf t, chk, num, den, den2, den4, den6;
    gf_set(r[2], gf1);
    gf_unpack(r[1], p);
    gf_S(num, r[1]);
    gf_M(den, num, ed_D);
    gf_Z(num, num, r[2]);
    gf_A(den, r[2], den);
    gf_S(den2, den); gf_S(den4, den2); gf_M(den6, den4, den2);
    gf_M(t, den6, num); gf_M(t, t, den);
    gf_pow2523(t, t);
    gf_M(t, t, num); gf_M(t, t, den); gf_M(t, t, den);
    gf_M(r[0], t, den);
    gf_S(chk, r[0]); gf_M(chk, chk, den);
    if (gf_neq(chk, num)) gf_M(r[0], r[0], ed_I);
    gf_S(chk, r[0]); gf_M(chk, chk, den);
    if (gf_neq(chk, num)) return -1;
    if (gf_par(r[0]) == (p[31] >> 7)) gf_Z(r[0], gf0, r[0]);
    gf_M(r[3], r[0], r[1]);
    return 0;
}

int ctrr_ed25519_verify2(const uint8_t sig[64], const uint8_t pk[32],
                         const uint8_t *a, uint64_t alen,
                         const uint8_t *b, uint64_t blen)
{
    if (!sc_is_canonical(sig + 32)) return -1;
    gf p[4], q[4];
    if (ed_unpackneg(q, pk)) return -1;
    uint8_t h[64], t[32];
    struct ctrr_sha512_ctx hs;
    ctrr_sha512_init(&hs);
    ctrr_sha512_update(&hs, sig, 32);
    ctrr_sha512_update(&hs, pk, 32);
    if (a && alen) ctrr_sha512_update(&hs, a, alen);
    if (b && blen) ctrr_sha512_update(&hs, b, blen);
    ctrr_sha512_final(&hs, h);
    sc_reduce(h);
    ed_scalarmult(p, q, h);
    ed_scalarbase(q, sig + 32);
    ed_add(p, q);
    ed_pack(t, p);
    return vn32(sig, t) == 0 ? 0 : -1;
}

int ctrr_ed25519_verify(const uint8_t sig[64], const uint8_t pk[32],
                        const uint8_t *m, uint64_t mlen)
{
    return ctrr_ed25519_verify2(sig, pk, m, mlen, 0, 0);
}
