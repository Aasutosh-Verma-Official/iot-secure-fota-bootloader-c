/*
 * iot_ota_rx.h - Resumable chunked OTA image receiver targeting the inactive flash slot.
 * Author: Aasutosh Verma (MIT License)
 */
#ifndef IOT_OTA_RX_H
#define IOT_OTA_RX_H

#include <stddef.h>
#include <stdint.h>
#include "iot_common.h"
#include "iot_boot.h"

typedef struct {
    iot_boot_ctx_t *boot;
    uint8_t         target_slot;
    uint8_t         active;
    uint8_t         reserved[2];
    uint32_t        total_size;
    uint32_t        bytes_written;
    uint32_t        expected_seq;
    uint32_t        chunks_accepted;
    uint32_t        chunks_rejected;
} iot_ota_rx_t;

iot_status_t iot_ota_rx_begin(iot_ota_rx_t *rx, iot_boot_ctx_t *boot, uint32_t total_size);
iot_status_t iot_ota_rx_write_chunk(iot_ota_rx_t *rx, uint32_t seq,
                                    const uint8_t *data, uint32_t len, uint32_t chunk_crc32);
uint32_t     iot_ota_rx_resume_offset(const iot_ota_rx_t *rx);
uint32_t     iot_ota_rx_expected_seq(const iot_ota_rx_t *rx);
iot_status_t iot_ota_rx_finalize(iot_ota_rx_t *rx);
uint32_t     iot_ota_rx_sizeof(void);

#endif /* IOT_OTA_RX_H */
