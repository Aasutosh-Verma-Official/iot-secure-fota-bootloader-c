/*
 * iot_ed25519.c - Pure C99 RFC 8032 Ed25519 (zero-heap, no external dependencies).
 * Field arithmetic uses 16-limb radix-2^16 signed 64-bit limbs over GF(2^255 - 19).
 * Author: Aasutosh Verma (MIT License)
 */
#include "iot_ed25519.h"
#include "iot_sha512.h"
#include "iot_common.h"
#include <string.h>

typedef int64_t gf[16];

static const gf GF0 = {0};
static const gf GF1 = {1};

/* d = -121665 / 121666 mod (2^255 - 19) */
static const gf ED_D = {
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
    0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
};
/* 2 * d mod (2^255 - 19) */
static const gf ED_D2 = {
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
};
/* Basepoint B = (X, Y) */
static const gf ED_X = {
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
};
static const gf ED_Y = {
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
};
/* sqrt(-1) mod (2^255 - 19) */
static const gf ED_I = {
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
    0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
};

/* Group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian bytes) */
static const uint8_t ED_L[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

static void set25519(gf r, const gf a) {
    for (int i = 0; i < 16; ++i) r[i] = a[i];
}

static void car25519(gf o) {
    for (int i = 0; i < 16; ++i) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

static void sel25519(gf p, gf q, int b) {
    int64_t c = ~(int64_t)(b - 1);
    for (int i = 0; i < 16; ++i) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void pack25519(uint8_t o[32], const gf n) {
    gf m, t;
    for (int i = 0; i < 16; ++i) t[i] = n[i];
    car25519(t);
    car25519(t);
    car25519(t);
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        o[2 * i]     = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
}

static int neq25519(const gf a, const gf b) {
    uint8_t c[32], d[32];
    pack25519(c, a);
    pack25519(d, b);
    return iot_ct_memcmp(c, d, 32u) != 0;
}

static uint8_t par25519(const gf a) {
    uint8_t d[32];
    pack25519(d, a);
    return (uint8_t)(d[0] & 1u);
}

static void unpack25519(gf o, const uint8_t n[32]) {
    for (int i = 0; i < 16; ++i) {
        o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    }
    o[15] &= 0x7fff;
}

static void gf_add(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}

static void gf_sub(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}

static void gf_mul(gf o, const gf a, const gf b) {
    int64_t t[31];
    for (int i = 0; i < 31; ++i) t[i] = 0;
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; ++i) {
        t[i] += 38 * t[i + 16];
    }
    for (int i = 0; i < 16; ++i) o[i] = t[i];
    car25519(o);
    car25519(o);
}

static void gf_sq(gf o, const gf a) {
    gf_mul(o, a, a);
}

static void inv25519(gf o, const gf i) {
    gf c;
    for (int a = 0; a < 16; ++a) c[a] = i[a];
    for (int a = 253; a >= 0; --a) {
        gf_sq(c, c);
        if (a != 2 && a != 4) gf_mul(c, c, i);
    }
    for (int a = 0; a < 16; ++a) o[a] = c[a];
}

static void pow2523(gf o, const gf i) {
    gf c;
    for (int a = 0; a < 16; ++a) c[a] = i[a];
    for (int a = 250; a >= 0; --a) {
        gf_sq(c, c);
        if (a != 1) gf_mul(c, c, i);
    }
    for (int a = 0; a < 16; ++a) o[a] = c[a];
}

static void pt_add(gf p[4], gf q[4]) {
    gf a, b, c, d, t, e, f, g, h;
    gf_sub(a, p[1], p[0]);
    gf_sub(t, q[1], q[0]);
    gf_mul(a, a, t);
    gf_add(b, p[0], p[1]);
    gf_add(t, q[0], q[1]);
    gf_mul(b, b, t);
    gf_mul(c, p[3], q[3]);
    gf_mul(c, c, ED_D2);
    gf_mul(d, p[2], q[2]);
    gf_add(d, d, d);
    gf_sub(e, b, a);
    gf_sub(f, d, c);
    gf_add(g, d, c);
    gf_add(h, b, a);

    gf_mul(p[0], e, f);
    gf_mul(p[1], h, g);
    gf_mul(p[2], g, f);
    gf_mul(p[3], e, h);
}

static void cswap(gf p[4], gf q[4], uint8_t b) {
    for (int i = 0; i < 4; ++i) {
        sel25519(p[i], q[i], (int)b);
    }
}

static void pack_point(uint8_t r[32], gf p[4]) {
    gf tx, ty, zi;
    inv25519(zi, p[2]);
    gf_mul(tx, p[0], zi);
    gf_mul(ty, p[1], zi);
    pack25519(r, ty);
    r[31] ^= (uint8_t)(par25519(tx) << 7);
}

static void scalarmult(gf p[4], gf q[4], const uint8_t s[32]) {
    set25519(p[0], GF0);
    set25519(p[1], GF1);
    set25519(p[2], GF1);
    set25519(p[3], GF0);
    for (int i = 255; i >= 0; --i) {
        uint8_t b = (uint8_t)((s[i / 8] >> (i & 7)) & 1u);
        cswap(p, q, b);
        pt_add(q, p);
        pt_add(p, p);
        cswap(p, q, b);
    }
}

static void scalarbase(gf p[4], const uint8_t s[32]) {
    gf q[4];
    set25519(q[0], ED_X);
    set25519(q[1], ED_Y);
    set25519(q[2], GF1);
    gf_mul(q[3], ED_X, ED_Y);
    scalarmult(p, q, s);
}

static void modL(uint8_t r[32], int64_t x[64]) {
    for (int i = 63; i >= 32; --i) {
        int64_t carry = 0;
        int j;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * (int64_t)ED_L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[j] += carry;
        x[i] = 0;
    }
    int64_t carry = 0;
    for (int j = 0; j < 32; ++j) {
        x[j] += carry - (x[31] >> 4) * (int64_t)ED_L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; ++j) {
        x[j] -= carry * (int64_t)ED_L[j];
    }
    for (int i = 0; i < 32; ++i) {
        x[i + 1] += x[i] >> 8;
        r[i] = (uint8_t)(x[i] & 255);
    }
}

static void reduce_scalar(uint8_t r[64]) {
    int64_t x[64];
    for (int i = 0; i < 64; ++i) x[i] = (int64_t)r[i];
    for (int i = 0; i < 64; ++i) r[i] = 0u;
    modL(r, x);
}

/* Check strictly S < L (little-endian 32-byte comparison) per RFC 8032. */
static int scalar_is_canonical(const uint8_t s[32]) {
    for (int i = 31; i >= 0; --i) {
        if (s[i] < ED_L[i]) return 1;
        if (s[i] > ED_L[i]) return 0;
    }
    return 0; /* equal to L is non-canonical */
}

static int unpackneg(gf r[4], const uint8_t p[32]) {
    gf t, chk, num, den, den2, den4, den6;
    set25519(r[2], GF1);
    unpack25519(r[1], p);
    gf_sq(num, r[1]);
    gf_mul(den, num, ED_D);
    gf_sub(num, num, r[2]);
    gf_add(den, r[2], den);

    gf_sq(den2, den);
    gf_sq(den4, den2);
    gf_mul(den6, den4, den2);
    gf_mul(t, den6, num);
    gf_mul(t, t, den);

    pow2523(t, t);
    gf_mul(t, t, num);
    gf_mul(t, t, den);
    gf_mul(t, t, den);
    gf_mul(r[0], t, den);

    gf_sq(chk, r[0]);
    gf_mul(chk, chk, den);
    if (neq25519(chk, num)) {
        gf_mul(r[0], r[0], ED_I);
    }

    gf_sq(chk, r[0]);
    gf_mul(chk, chk, den);
    if (neq25519(chk, num)) {
        return -1;
    }

    if (par25519(r[0]) == (uint8_t)(p[31] >> 7)) {
        gf_sub(r[0], GF0, r[0]);
    }
    gf_mul(r[3], r[0], r[1]);
    return 0;
}

void iot_ed25519_public_key(uint8_t pubkey[IOT_ED25519_PUBKEY_SIZE],
                            const uint8_t seed[IOT_ED25519_SEED_SIZE]) {
    uint8_t h[64];
    gf p[4];
    iot_sha512(seed, 32u, h);
    h[0]  &= 248u;
    h[31] &= 127u;
    h[31] |= 64u;
    scalarbase(p, h);
    pack_point(pubkey, p);
}

void iot_ed25519_sign(uint8_t sig[IOT_ED25519_SIG_SIZE],
                      const uint8_t *msg, size_t msg_len,
                      const uint8_t seed[IOT_ED25519_SEED_SIZE],
                      const uint8_t pubkey[IOT_ED25519_PUBKEY_SIZE]) {
    uint8_t az[64], r_hash[64], k_hash[64];
    gf p[4];
    iot_sha512_ctx_t ctx;

    iot_sha512(seed, 32u, az);
    az[0]  &= 248u;
    az[31] &= 127u;
    az[31] |= 64u;

    /* r = SHA512(prefix || msg) mod L */
    iot_sha512_init(&ctx);
    iot_sha512_update(&ctx, az + 32u, 32u);
    iot_sha512_update(&ctx, msg, msg_len);
    iot_sha512_final(&ctx, r_hash);
    reduce_scalar(r_hash);

    /* R = [r]B */
    scalarbase(p, r_hash);
    pack_point(sig, p);

    /* k = SHA512(R || pubkey || msg) mod L */
    iot_sha512_init(&ctx);
    iot_sha512_update(&ctx, sig, 32u);
    iot_sha512_update(&ctx, pubkey, 32u);
    iot_sha512_update(&ctx, msg, msg_len);
    iot_sha512_final(&ctx, k_hash);
    reduce_scalar(k_hash);

    /* S = (r + k * a) mod L */
    int64_t x[64];
    for (int i = 0; i < 64; ++i) x[i] = 0;
    for (int i = 0; i < 32; ++i) x[i] = (int64_t)r_hash[i];
    for (int i = 0; i < 32; ++i) {
        for (int j = 0; j < 32; ++j) {
            x[i + j] += (int64_t)k_hash[i] * (int64_t)az[j];
        }
    }
    modL(sig + 32u, x);
}

int iot_ed25519_verify(const uint8_t sig[IOT_ED25519_SIG_SIZE],
                       const uint8_t *msg, size_t msg_len,
                       const uint8_t pubkey[IOT_ED25519_PUBKEY_SIZE]) {
    uint8_t h[64], t[32];
    gf p[4], q[4];
    iot_sha512_ctx_t ctx;

    if (!scalar_is_canonical(sig + 32u)) {
        return -1;
    }
    if (unpackneg(q, pubkey) != 0) {
        return -1;
    }

    iot_sha512_init(&ctx);
    iot_sha512_update(&ctx, sig, 32u);
    iot_sha512_update(&ctx, pubkey, 32u);
    iot_sha512_update(&ctx, msg, msg_len);
    iot_sha512_final(&ctx, h);
    reduce_scalar(h);

    scalarmult(p, q, h);
    scalarbase(q, sig + 32u);
    pt_add(p, q);
    pack_point(t, p);

    return (iot_ct_memcmp(t, sig, 32u) == 0) ? 0 : -1;
}
