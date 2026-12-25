/*
 * iot_ota_rx.c - Resumable chunked OTA image receiver targeting the inactive flash slot.
 * Author: Aasutosh Verma (MIT License)
 */
#include "iot_ota_rx.h"
#include "iot_crc32.h"
#include <string.h>

iot_status_t iot_ota_rx_begin(iot_ota_rx_t *rx, iot_boot_ctx_t *boot, uint32_t total_size) {
    if (!rx || !boot || !boot->flash) return IOT_ERR_ARG;
    if (total_size <= IOT_IMG_HEADER_SIZE || total_size > IOT_SLOT_SIZE) {
        return IOT_ERR_BOUNDS;
    }

    iot_status_t mst = iot_flash_load_meta(boot->flash, &boot->meta, NULL);
    if (mst != IOT_OK) return mst;

    uint8_t confirmed = boot->meta.confirmed_slot;
    if (confirmed >= IOT_NUM_SLOTS) return IOT_ERR_BAD_STATE;
    uint8_t target = (uint8_t)(1u - confirmed);

    iot_flash_erase_slot(boot->flash, target);

    boot->meta.slot_state[target]       = IOT_SLOT_DOWNLOADING;
    boot->meta.trial_boots_left[target] = 0u;
    boot->meta.seq += 1u;
    iot_status_t cst = iot_flash_commit_meta(boot->flash, &boot->meta);
    if (cst != IOT_OK) return cst;

    memset(rx, 0, sizeof(*rx));
    rx->boot            = boot;
    rx->target_slot     = target;
    rx->active          = 1u;
    rx->total_size      = total_size;
    rx->bytes_written   = 0u;
    rx->expected_seq    = 0u;
    rx->chunks_accepted = 0u;
    rx->chunks_rejected = 0u;
    return IOT_OK;
}

iot_status_t iot_ota_rx_write_chunk(iot_ota_rx_t *rx, uint32_t seq,
                                    const uint8_t *data, uint32_t len, uint32_t chunk_crc32) {
    if (!rx || !rx->active || !rx->boot || !rx->boot->flash || (!data && len > 0u)) {
        return IOT_ERR_ARG;
    }
    if (iot_crc32(data, len) != chunk_crc32) {
        rx->chunks_rejected += 1u;
        return IOT_ERR_BAD_CRC;
    }
    /* Duplicate chunk retransmission during resume: acknowledge idempotently */
    if (seq < rx->expected_seq) {
        return IOT_OK;
    }
    if (seq != rx->expected_seq) {
        rx->chunks_rejected += 1u;
        return IOT_ERR_BAD_SEQ;
    }
    if (rx->bytes_written + len > rx->total_size) {
        rx->chunks_rejected += 1u;
        return IOT_ERR_BOUNDS;
    }

    size_t written = 0u;
    iot_status_t wst = iot_flash_write_slot(rx->boot->flash, rx->target_slot,
                                            rx->bytes_written, data, len, &written);
    rx->bytes_written += (uint32_t)written;
    if (wst != IOT_OK) {
        return wst;
    }

    rx->expected_seq    += 1u;
    rx->chunks_accepted += 1u;
    return IOT_OK;
}

uint32_t iot_ota_rx_resume_offset(const iot_ota_rx_t *rx) {
    return rx ? rx->bytes_written : 0u;
}

uint32_t iot_ota_rx_expected_seq(const iot_ota_rx_t *rx) {
    return rx ? rx->expected_seq : 0u;
}

iot_status_t iot_ota_rx_finalize(iot_ota_rx_t *rx) {
    if (!rx || !rx->active || !rx->boot || !rx->boot->flash) return IOT_ERR_ARG;

    iot_boot_ctx_t *boot = rx->boot;
    uint8_t target = rx->target_slot;

    iot_image_header_t hdr;
    iot_status_t vst = IOT_OK;
    if (rx->bytes_written != rx->total_size) {
        vst = IOT_ERR_BOUNDS;
    } else {
        vst = iot_boot_verify_slot(boot, target, &hdr);
    }

    (void)iot_flash_load_meta(boot->flash, &boot->meta, NULL);
    if (vst != IOT_OK) {
        boot->meta.slot_state[target]       = IOT_SLOT_INVALID;
        boot->meta.trial_boots_left[target] = 0u;
        boot->meta.seq += 1u;
        (void)iot_flash_commit_meta(boot->flash, &boot->meta);
        rx->active = 0u;
        return vst;
    }

    boot->meta.slot_state[target]       = IOT_SLOT_PENDING_TEST;
    boot->meta.trial_boots_left[target] = 1u;
    boot->meta.slot_fw_version[target]  = hdr.fw_version;
    boot->meta.slot_sec_counter[target] = hdr.security_counter;
    boot->meta.seq += 1u;

    iot_status_t cst = iot_flash_commit_meta(boot->flash, &boot->meta);
    if (cst != IOT_OK) {
        /* Metadata commit power cut: previous bank remains intact; keep rx active for retry or clean reboot */
        (void)iot_flash_load_meta(boot->flash, &boot->meta, NULL);
        return cst;
    }

    rx->active = 0u;
    return IOT_OK;
}

uint32_t iot_ota_rx_sizeof(void) {
    return (uint32_t)sizeof(iot_ota_rx_t);
}
