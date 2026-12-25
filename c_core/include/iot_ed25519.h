/*
 * iot_ed25519.h - Pure C99 RFC 8032 Ed25519 public-key signature verification and signing.
 * Zero heap allocation, zero external libraries.
 * Author: Aasutosh Verma (MIT License)
 */
#ifndef IOT_ED25519_H
#define IOT_ED25519_H

#include <stddef.h>
#include <stdint.h>

#define IOT_ED25519_SEED_SIZE   32u
#define IOT_ED25519_PUBKEY_SIZE 32u
#define IOT_ED25519_SIG_SIZE    64u

/* Derive 32-byte public key from 32-byte RFC 8032 private seed. */
void iot_ed25519_public_key(uint8_t pubkey[IOT_ED25519_PUBKEY_SIZE],
                            const uint8_t seed[IOT_ED25519_SEED_SIZE]);

/* Sign message using 32-byte seed and derived 32-byte public key (RFC 8032). */
void iot_ed25519_sign(uint8_t sig[IOT_ED25519_SIG_SIZE],
                      const uint8_t *msg, size_t msg_len,
                      const uint8_t seed[IOT_ED25519_SEED_SIZE],
                      const uint8_t pubkey[IOT_ED25519_PUBKEY_SIZE]);

/* Verify RFC 8032 Ed25519 signature. Returns 0 on valid signature, non-zero on failure. */
int iot_ed25519_verify(const uint8_t sig[IOT_ED25519_SIG_SIZE],
                       const uint8_t *msg, size_t msg_len,
                       const uint8_t pubkey[IOT_ED25519_PUBKEY_SIZE]);

#endif /* IOT_ED25519_H */
