/*
 * iot_boot.c - Dual-slot A/B secure bootloader FSM with SHA-256, Ed25519,
 * OTP anti-rollback, and watchdog-backed trial auto-rollback.
 * Author: Aasutosh Verma (MIT License)
 */
#include "iot_boot.h"
#include "iot_crc32.h"
#include <string.h>

void iot_header_encode(const iot_image_header_t *hdr, uint8_t out[IOT_IMG_HEADER_SIZE]) {
    memset(out, 0, IOT_IMG_HEADER_SIZE);
    iot_store_le32(out + 0u,  hdr->magic);
    out[4] = (uint8_t)(hdr->header_version & 0xFFu);
    out[5] = (uint8_t)((hdr->header_version >> 8) & 0xFFu);
    out[6] = (uint8_t)(hdr->flags & 0xFFu);
    out[7] = (uint8_t)((hdr->flags >> 8) & 0xFFu);
    iot_store_le32(out + 8u,  hdr->fw_version);
    iot_store_le32(out + 12u, hdr->security_counter);
    iot_store_le32(out + 16u, hdr->payload_size);
    iot_store_le32(out + 20u, hdr->reserved);
    memcpy(out + 24u, hdr->sha256, IOT_SHA256_DIGEST_SIZE);
    memcpy(out + 56u, hdr->ed25519_sig, IOT_ED25519_SIG_SIZE);
    uint32_t crc = iot_crc32(out, 120u);
    iot_store_le32(out + 120u, crc);
    iot_store_le32(out + 124u, hdr->pad);
}

void iot_header_decode(const uint8_t in[IOT_IMG_HEADER_SIZE], iot_image_header_t *hdr) {
    hdr->magic            = iot_load_le32(in + 0u);
    hdr->header_version   = (uint16_t)in[4] | ((uint16_t)in[5] << 8);
    hdr->flags            = (uint16_t)in[6] | ((uint16_t)in[7] << 8);
    hdr->fw_version       = iot_load_le32(in + 8u);
    hdr->security_counter = iot_load_le32(in + 12u);
    hdr->payload_size     = iot_load_le32(in + 16u);
    hdr->reserved         = iot_load_le32(in + 20u);
    memcpy(hdr->sha256, in + 24u, IOT_SHA256_DIGEST_SIZE);
    memcpy(hdr->ed25519_sig, in + 56u, IOT_ED25519_SIG_SIZE);
    hdr->header_crc32     = iot_load_le32(in + 120u);
    hdr->pad              = iot_load_le32(in + 124u);
}

uint32_t iot_header_compute_crc32(const uint8_t raw_hdr[IOT_IMG_HEADER_SIZE]) {
    return iot_crc32(raw_hdr, 120u);
}

iot_status_t iot_build_signed_image(uint8_t *out_buf, size_t out_cap, size_t *out_len,
                                    uint32_t fw_version, uint32_t security_counter, uint16_t flags,
                                    const uint8_t *payload, uint32_t payload_size,
                                    const uint8_t seed[IOT_ED25519_SEED_SIZE],
                                    const uint8_t pubkey[IOT_ED25519_PUBKEY_SIZE]) {
    if (!out_buf || !out_len || (!payload && payload_size > 0u) || !seed || !pubkey) {
        return IOT_ERR_ARG;
    }
    if (payload_size > IOT_IMG_MAX_PAYLOAD) {
        return IOT_ERR_BOUNDS;
    }
    size_t total = IOT_IMG_HEADER_SIZE + (size_t)payload_size;
    if (out_cap < total) {
        return IOT_ERR_BOUNDS;
    }

    iot_image_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic            = IOT_IMG_MAGIC;
    hdr.header_version   = IOT_IMG_HEADER_VERSION;
    hdr.flags            = flags;
    hdr.fw_version       = fw_version;
    hdr.security_counter = security_counter;
    hdr.payload_size     = payload_size;
    hdr.reserved         = 0u;

    iot_sha256(payload, payload_size, hdr.sha256);

    uint8_t raw_hdr[IOT_IMG_HEADER_SIZE];
    iot_header_encode(&hdr, raw_hdr);
    /* Sign the 56-byte header prefix (magic..sha256) with Ed25519 */
    iot_ed25519_sign(hdr.ed25519_sig, raw_hdr, IOT_IMG_SIGNED_PREFIX, seed, pubkey);
    iot_header_encode(&hdr, raw_hdr);

    memcpy(out_buf, raw_hdr, IOT_IMG_HEADER_SIZE);
    if (payload_size > 0u) {
        memcpy(out_buf + IOT_IMG_HEADER_SIZE, payload, payload_size);
    }
    *out_len = total;
    return IOT_OK;
}

iot_status_t iot_boot_init(iot_boot_ctx_t *ctx, iot_flash_ab_t *flash,
                           const uint8_t root_pubkey[IOT_ED25519_PUBKEY_SIZE]) {
    if (!ctx || !flash || !root_pubkey) return IOT_ERR_ARG;
    memset(ctx, 0, sizeof(*ctx));
    ctx->flash = flash;
    memcpy(ctx->root_pubkey, root_pubkey, IOT_ED25519_PUBKEY_SIZE);

    if (iot_flash_load_meta(flash, &ctx->meta, NULL) != IOT_OK) {
        memset(&ctx->meta, 0, sizeof(ctx->meta));
        ctx->meta.magic          = IOT_META_MAGIC;
        ctx->meta.seq            = 0u;
        ctx->meta.active_slot    = IOT_SLOT_A;
        ctx->meta.confirmed_slot = 0xFFu;
        ctx->meta.slot_state[0]  = IOT_SLOT_EMPTY;
        ctx->meta.slot_state[1]  = IOT_SLOT_EMPTY;
    }
    return IOT_OK;
}

iot_status_t iot_boot_verify_slot(const iot_boot_ctx_t *ctx, uint8_t slot,
                                  iot_image_header_t *hdr_out) {
    if (!ctx || !ctx->flash || slot >= IOT_NUM_SLOTS) return IOT_ERR_ARG;

    const uint8_t *slot_base = ctx->flash->slot_mem[slot];
    iot_image_header_t hdr;
    iot_header_decode(slot_base, &hdr);

    if (hdr.magic != IOT_IMG_MAGIC || hdr.header_version != IOT_IMG_HEADER_VERSION) {
        return IOT_ERR_BAD_MAGIC;
    }
    if (iot_header_compute_crc32(slot_base) != hdr.header_crc32) {
        return IOT_ERR_BAD_CRC;
    }
    if (hdr.payload_size == 0u || hdr.payload_size > IOT_IMG_MAX_PAYLOAD) {
        return IOT_ERR_BOUNDS;
    }

    /* 1. Anti-rollback check against monotonic OTP / eFuse counter */
    uint32_t otp_min = iot_flash_otp_get(ctx->flash);
    if (hdr.security_counter < otp_min) {
        return IOT_ERR_ROLLBACK;
    }

    /* 2. Payload integrity check (SHA-256) */
    uint8_t calc_hash[IOT_SHA256_DIGEST_SIZE];
    iot_sha256(slot_base + IOT_IMG_HEADER_SIZE, hdr.payload_size, calc_hash);
    if (iot_ct_memcmp(calc_hash, hdr.sha256, IOT_SHA256_DIGEST_SIZE) != 0) {
        return IOT_ERR_BAD_HASH;
    }

    /* 3. Authenticity check (Ed25519 signature over 56-byte signed prefix) */
    if (iot_ed25519_verify(hdr.ed25519_sig, slot_base, IOT_IMG_SIGNED_PREFIX, ctx->root_pubkey) != 0) {
        return IOT_ERR_BAD_SIG;
    }

    if (hdr_out) *hdr_out = hdr;
    return IOT_OK;
}

iot_status_t iot_boot_provision_factory(iot_boot_ctx_t *ctx,
                                        const uint8_t *image, size_t image_len) {
    if (!ctx || !ctx->flash || !image || image_len <= IOT_IMG_HEADER_SIZE || image_len > IOT_SLOT_SIZE) {
        return IOT_ERR_ARG;
    }
    iot_flash_erase_slot(ctx->flash, IOT_SLOT_A);
    iot_status_t st = iot_flash_write_slot(ctx->flash, IOT_SLOT_A, 0u, image, image_len, NULL);
    if (st != IOT_OK) return st;

    iot_image_header_t hdr;
    st = iot_boot_verify_slot(ctx, IOT_SLOT_A, &hdr);
    if (st != IOT_OK) return st;

    st = iot_flash_otp_advance(ctx->flash, hdr.security_counter);
    if (st != IOT_OK) return st;

    memset(&ctx->meta, 0, sizeof(ctx->meta));
    ctx->meta.magic               = IOT_META_MAGIC;
    ctx->meta.seq                 = 1u;
    ctx->meta.active_slot         = IOT_SLOT_A;
    ctx->meta.confirmed_slot      = IOT_SLOT_A;
    ctx->meta.slot_state[0]       = IOT_SLOT_CONFIRMED;
    ctx->meta.slot_state[1]       = IOT_SLOT_EMPTY;
    ctx->meta.trial_boots_left[0] = 0u;
    ctx->meta.trial_boots_left[1] = 0u;
    ctx->meta.slot_fw_version[0]  = hdr.fw_version;
    ctx->meta.slot_sec_counter[0] = hdr.security_counter;
    ctx->meta.total_boots         = 0u;
    ctx->meta.total_rollbacks     = 0u;

    return iot_flash_commit_meta(ctx->flash, &ctx->meta);
}

iot_status_t iot_boot_select_and_boot(iot_boot_ctx_t *ctx, iot_boot_result_t *res_out) {
    if (!ctx || !ctx->flash || !res_out) return IOT_ERR_ARG;
    memset(res_out, 0, sizeof(*res_out));

    iot_status_t mst = iot_flash_load_meta(ctx->flash, &ctx->meta, NULL);
    if (mst != IOT_OK) {
        res_out->status = IOT_ERR_NO_BOOTABLE;
        return IOT_ERR_NO_BOOTABLE;
    }

    uint8_t rolled_back = 0u;

    /* Check if any slot is in PENDING_TEST state */
    for (uint8_t s = 0; s < IOT_NUM_SLOTS; ++s) {
        if (ctx->meta.slot_state[s] == IOT_SLOT_PENDING_TEST) {
            if (ctx->meta.trial_boots_left[s] > 0u) {
                iot_image_header_t hdr;
                if (iot_boot_verify_slot(ctx, s, &hdr) == IOT_OK) {
                    /* Consume trial boot budget BEFORE jumping to new firmware */
                    ctx->meta.trial_boots_left[s] -= 1u;
                    ctx->meta.active_slot = s;
                    ctx->meta.total_boots += 1u;
                    ctx->meta.seq += 1u;
                    iot_status_t cst = iot_flash_commit_meta(ctx->flash, &ctx->meta);
                    if (cst == IOT_OK) {
                        ctx->running_slot     = s;
                        ctx->running_is_trial = 1u;
                        ctx->booted           = 1u;
                        res_out->status           = IOT_OK;
                        res_out->booted_slot      = s;
                        res_out->is_trial         = 1u;
                        res_out->rolled_back      = 0u;
                        res_out->fw_version       = hdr.fw_version;
                        res_out->security_counter = hdr.security_counter;
                        res_out->flags            = hdr.flags;
                        return IOT_OK;
                    }
                    /* If metadata commit suffered power loss, fall through to confirmed slot */
                    iot_flash_load_meta(ctx->flash, &ctx->meta, NULL);
                } else {
                    ctx->meta.slot_state[s] = IOT_SLOT_INVALID;
                    ctx->meta.trial_boots_left[s] = 0u;
                    ctx->meta.seq += 1u;
                    (void)iot_flash_commit_meta(ctx->flash, &ctx->meta);
                }
            } else {
                /* Previous trial boot crashed / watchdog reset before iot_boot_confirm()! */
                ctx->meta.slot_state[s] = IOT_SLOT_INVALID;
                ctx->meta.total_rollbacks += 1u;
                rolled_back = 1u;
                ctx->meta.seq += 1u;
                (void)iot_flash_commit_meta(ctx->flash, &ctx->meta);
            }
        }
    }

    /* Fall back to / boot the CONFIRMED slot */
    uint8_t conf = ctx->meta.confirmed_slot;
    if (conf < IOT_NUM_SLOTS && ctx->meta.slot_state[conf] == IOT_SLOT_CONFIRMED) {
        iot_image_header_t hdr;
        iot_status_t vst = iot_boot_verify_slot(ctx, conf, &hdr);
        if (vst == IOT_OK) {
            ctx->meta.active_slot = conf;
            ctx->meta.total_boots += 1u;
            ctx->meta.seq += 1u;
            (void)iot_flash_commit_meta(ctx->flash, &ctx->meta);
            ctx->running_slot     = conf;
            ctx->running_is_trial = 0u;
            ctx->booted           = 1u;
            res_out->status           = IOT_OK;
            res_out->booted_slot      = conf;
            res_out->is_trial         = 0u;
            res_out->rolled_back      = rolled_back;
            res_out->fw_version       = hdr.fw_version;
            res_out->security_counter = hdr.security_counter;
            res_out->flags            = hdr.flags;
            return IOT_OK;
        }
    }

    res_out->status = IOT_ERR_NO_BOOTABLE;
    return IOT_ERR_NO_BOOTABLE;
}

iot_status_t iot_boot_confirm(iot_boot_ctx_t *ctx) {
    if (!ctx || !ctx->flash || !ctx->booted) return IOT_ERR_BAD_STATE;

    iot_status_t mst = iot_flash_load_meta(ctx->flash, &ctx->meta, NULL);
    if (mst != IOT_OK) return mst;

    uint8_t s = ctx->running_slot;
    if (s >= IOT_NUM_SLOTS) return IOT_ERR_BOUNDS;
    if (ctx->meta.slot_state[s] == IOT_SLOT_CONFIRMED) {
        return IOT_OK;
    }
    if (ctx->meta.slot_state[s] != IOT_SLOT_PENDING_TEST) {
        return IOT_ERR_BAD_STATE;
    }

    iot_image_header_t hdr;
    iot_status_t vst = iot_boot_verify_slot(ctx, s, &hdr);
    if (vst != IOT_OK) return vst;

    iot_status_t ost = iot_flash_otp_advance(ctx->flash, hdr.security_counter);
    if (ost != IOT_OK) return ost;

    ctx->meta.slot_state[s]       = IOT_SLOT_CONFIRMED;
    ctx->meta.confirmed_slot      = s;
    ctx->meta.active_slot         = s;
    ctx->meta.trial_boots_left[s] = 0u;
    ctx->meta.slot_fw_version[s]  = hdr.fw_version;
    ctx->meta.slot_sec_counter[s] = hdr.security_counter;
    ctx->meta.seq += 1u;

    iot_status_t cst = iot_flash_commit_meta(ctx->flash, &ctx->meta);
    if (cst == IOT_OK) {
        ctx->running_is_trial = 0u;
    }
    return cst;
}

uint32_t iot_boot_sizeof_ctx(void)    { return (uint32_t)sizeof(iot_boot_ctx_t); }
uint32_t iot_boot_sizeof_meta(void)   { return (uint32_t)sizeof(iot_boot_meta_t); }
uint32_t iot_boot_sizeof_header(void) { return (uint32_t)sizeof(iot_image_header_t); }
