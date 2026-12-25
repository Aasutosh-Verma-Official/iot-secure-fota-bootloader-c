/*
 * iot_sha512.h - Pure C99 FIPS 180-4 SHA-512 (zero-heap, used by Ed25519).
 * Author: Aasutosh Verma (MIT License)
 */
#ifndef IOT_SHA512_H
#define IOT_SHA512_H

#include <stddef.h>
#include <stdint.h>

#define IOT_SHA512_DIGEST_SIZE 64u

typedef struct {
    uint64_t state[8];
    uint64_t total_bytes_lo;
    uint64_t total_bytes_hi;
    uint8_t  buf[128];
    size_t   buf_len;
} iot_sha512_ctx_t;

void iot_sha512_init(iot_sha512_ctx_t *ctx);
void iot_sha512_update(iot_sha512_ctx_t *ctx, const uint8_t *data, size_t len);
void iot_sha512_final(iot_sha512_ctx_t *ctx, uint8_t digest[IOT_SHA512_DIGEST_SIZE]);
void iot_sha512(const uint8_t *data, size_t len, uint8_t digest[IOT_SHA512_DIGEST_SIZE]);

#endif /* IOT_SHA512_H */
