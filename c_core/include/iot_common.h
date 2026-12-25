/*
 * iot_common.h - Shared types, status codes, and constant-time utilities.
 * Author: Aasutosh Verma (MIT License)
 */
#ifndef IOT_COMMON_H
#define IOT_COMMON_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    IOT_OK                  =  0,
    IOT_ERR_ARG             = -1,
    IOT_ERR_BOUNDS          = -2,
    IOT_ERR_FLASH_PROGRAM   = -3,
    IOT_ERR_POWER_LOSS      = -4,
    IOT_ERR_BAD_MAGIC       = -5,
    IOT_ERR_BAD_CRC         = -6,
    IOT_ERR_BAD_HASH        = -7,
    IOT_ERR_BAD_SIG         = -8,
    IOT_ERR_ROLLBACK        = -9,
    IOT_ERR_NO_BOOTABLE     = -10,
    IOT_ERR_BAD_STATE       = -11,
    IOT_ERR_BAD_SEQ         = -12
} iot_status_t;

static inline uint32_t iot_load_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void iot_store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline uint32_t iot_load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           ((uint32_t)p[3]);
}

static inline void iot_store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static inline uint64_t iot_load_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) |
           ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) |
           ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) |
           ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8) |
           ((uint64_t)p[7]);
}

static inline void iot_store_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)((v >> 56) & 0xFFu);
    p[1] = (uint8_t)((v >> 48) & 0xFFu);
    p[2] = (uint8_t)((v >> 40) & 0xFFu);
    p[3] = (uint8_t)((v >> 32) & 0xFFu);
    p[4] = (uint8_t)((v >> 24) & 0xFFu);
    p[5] = (uint8_t)((v >> 16) & 0xFFu);
    p[6] = (uint8_t)((v >> 8) & 0xFFu);
    p[7] = (uint8_t)(v & 0xFFu);
}

/* Constant-time byte comparison: returns 0 if equal, non-zero otherwise. */
static inline int iot_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0u;
    for (size_t i = 0; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (int)diff;
}

#endif /* IOT_COMMON_H */
