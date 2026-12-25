/*
 * iot_boot.h - Secure Dual-Slot A/B Bootloader FSM with SHA-256, Ed25519,
 * OTP Anti-Rollback, and Watchdog Trial Auto-Rollback.
 * Author: Aasutosh Verma (MIT License)
 */
#ifndef IOT_BOOT_H
#define IOT_BOOT_H

#include <stddef.h>
#include <stdint.h>
#include "iot_common.h"
#include "iot_flash_ab.h"
#include "iot_sha256.h"
#include "iot_ed25519.h"

#define IOT_IMG_MAGIC            0x464F5441u /* "FOTA" */
#define IOT_IMG_HEADER_VERSION   1u
#define IOT_IMG_HEADER_SIZE      128u
#define IOT_IMG_SIGNED_PREFIX    56u
#define IOT_IMG_MAX_PAYLOAD      (IOT_SLOT_SIZE - IOT_IMG_HEADER_SIZE)

#define IOT_IMG_FLAG_SIM_CRASH   0x0001u

typedef struct {
    uint32_t magic;
    uint16_t header_version;
    uint16_t flags;
    uint32_t fw_version;
    uint32_t security_counter;
    uint32_t payload_size;
    uint32_t reserved;
    uint8_t  sha256[IOT_SHA256_DIGEST_SIZE];
    uint8_t  ed25519_sig[IOT_ED25519_SIG_SIZE];
    uint32_t header_crc32;
    uint32_t pad;
} iot_image_header_t;

typedef struct {
    iot_status_t status;
    uint8_t      booted_slot;
    uint8_t      is_trial;
    uint8_t      rolled_back;
    uint8_t      reserved;
    uint32_t     fw_version;
    uint32_t     security_counter;
    uint16_t     flags;
    uint16_t     pad;
} iot_boot_result_t;

typedef struct {
    iot_flash_ab_t *flash;
    uint8_t         root_pubkey[IOT_ED25519_PUBKEY_SIZE];
    iot_boot_meta_t meta;
    uint8_t         running_slot;
    uint8_t         running_is_trial;
    uint8_t         booted;
    uint8_t         reserved;
} iot_boot_ctx_t;

/* Header serialization & signing helpers */
void iot_header_encode(const iot_image_header_t *hdr, uint8_t out[IOT_IMG_HEADER_SIZE]);
void iot_header_decode(const uint8_t in[IOT_IMG_HEADER_SIZE], iot_image_header_t *hdr);
uint32_t iot_header_compute_crc32(const uint8_t raw_hdr[IOT_IMG_HEADER_SIZE]);

/* Build a complete signed firmware image into out_buf (header + payload). */
iot_status_t iot_build_signed_image(uint8_t *out_buf, size_t out_cap, size_t *out_len,
                                    uint32_t fw_version, uint32_t security_counter, uint16_t flags,
                                    const uint8_t *payload, uint32_t payload_size,
                                    const uint8_t seed[IOT_ED25519_SEED_SIZE],
                                    const uint8_t pubkey[IOT_ED25519_PUBKEY_SIZE]);

/* Bootloader lifecycle */
iot_status_t iot_boot_init(iot_boot_ctx_t *ctx, iot_flash_ab_t *flash,
                           const uint8_t root_pubkey[IOT_ED25519_PUBKEY_SIZE]);

/* Factory-provision Slot A with a verified initial image and advance OTP counter. */
iot_status_t iot_boot_provision_factory(iot_boot_ctx_t *ctx,
                                        const uint8_t *image, size_t image_len);

/* Cryptographically verify an image stored in slot (CRC32 + SHA-256 + Ed25519 + OTP). */
iot_status_t iot_boot_verify_slot(const iot_boot_ctx_t *ctx, uint8_t slot,
                                  iot_image_header_t *hdr_out);

/* Select bootable slot, handle watchdog trial rollback if prior trial was unconfirmed. */
iot_status_t iot_boot_select_and_boot(iot_boot_ctx_t *ctx, iot_boot_result_t *res_out);

/* Confirm the currently running PENDING_TEST slot and advance OTP anti-rollback counter. */
iot_status_t iot_boot_confirm(iot_boot_ctx_t *ctx);

/* Inspect static struct sizes for footprint reporting. */
uint32_t iot_boot_sizeof_ctx(void);
uint32_t iot_boot_sizeof_meta(void);
uint32_t iot_boot_sizeof_header(void);

#endif /* IOT_BOOT_H */
