/*
 * iot_sha256.h - Pure C99 FIPS 180-4 SHA-256 (zero-heap).
 * Author: Aasutosh Verma (MIT License)
 */
#ifndef IOT_SHA256_H
#define IOT_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define IOT_SHA256_DIGEST_SIZE 32u

typedef struct {
    uint32_t state[8];
    uint64_t total_bits;
    uint8_t  buf[64];
    size_t   buf_len;
} iot_sha256_ctx_t;

void iot_sha256_init(iot_sha256_ctx_t *ctx);
void iot_sha256_update(iot_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void iot_sha256_final(iot_sha256_ctx_t *ctx, uint8_t digest[IOT_SHA256_DIGEST_SIZE]);
void iot_sha256(const uint8_t *data, size_t len, uint8_t digest[IOT_SHA256_DIGEST_SIZE]);

#endif /* IOT_SHA256_H */
