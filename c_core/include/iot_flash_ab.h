/*
 * iot_flash_ab.h - Physically accurate dual-slot NOR flash + dual-bank metadata + OTP eFuse.
 * Author: Aasutosh Verma (MIT License)
 */
#ifndef IOT_FLASH_AB_H
#define IOT_FLASH_AB_H

#include <stddef.h>
#include <stdint.h>
#include "iot_common.h"

#define IOT_SECTOR_SIZE    4096u
#define IOT_SLOT_SECTORS   16u
#define IOT_SLOT_SIZE      (IOT_SECTOR_SIZE * IOT_SLOT_SECTORS) /* 65536 bytes (64 KiB) */
#define IOT_NUM_SLOTS      2u
#define IOT_SLOT_A         0u
#define IOT_SLOT_B         1u
#define IOT_META_BANKS     2u
#define IOT_META_MAGIC     0x4D455441u /* "META" */

typedef enum {
    IOT_SLOT_EMPTY        = 0,
    IOT_SLOT_DOWNLOADING  = 1,
    IOT_SLOT_PENDING_TEST = 2,
    IOT_SLOT_CONFIRMED    = 3,
    IOT_SLOT_INVALID      = 4
} iot_slot_state_t;

typedef struct {
    uint32_t magic;
    uint32_t seq;
    uint8_t  active_slot;
    uint8_t  confirmed_slot;
    uint8_t  slot_state[IOT_NUM_SLOTS];
    uint8_t  trial_boots_left[IOT_NUM_SLOTS];
    uint8_t  reserved[2];
    uint32_t slot_fw_version[IOT_NUM_SLOTS];
    uint32_t slot_sec_counter[IOT_NUM_SLOTS];
    uint32_t total_boots;
    uint32_t total_rollbacks;
    uint32_t crc32;
} iot_boot_meta_t;

typedef struct {
    uint8_t  slot_mem[IOT_NUM_SLOTS][IOT_SLOT_SIZE];
    uint8_t  meta_mem[IOT_META_BANKS][IOT_SECTOR_SIZE];
    uint32_t slot_erase_count[IOT_NUM_SLOTS][IOT_SLOT_SECTORS];
    uint32_t meta_erase_count[IOT_META_BANKS];
    uint32_t otp_min_sec_counter;
    int32_t  fault_countdown_bytes; /* -1 = disabled; >= 0 = bytes left before power cut */
    uint32_t power_loss_events;
} iot_flash_ab_t;

void iot_flash_init(iot_flash_ab_t *flash);
void iot_flash_arm_power_cut(iot_flash_ab_t *flash, int32_t countdown_bytes);
void iot_flash_disarm_power_cut(iot_flash_ab_t *flash);

iot_status_t iot_flash_erase_slot_sector(iot_flash_ab_t *flash, uint8_t slot, uint32_t sector_idx);
iot_status_t iot_flash_erase_slot(iot_flash_ab_t *flash, uint8_t slot);
iot_status_t iot_flash_write_slot(iot_flash_ab_t *flash, uint8_t slot, uint32_t offset,
                                  const uint8_t *data, size_t len, size_t *bytes_written_out);
iot_status_t iot_flash_read_slot(const iot_flash_ab_t *flash, uint8_t slot, uint32_t offset,
                                 uint8_t *out, size_t len);

/* Dual-bank atomic metadata commit & load */
iot_status_t iot_flash_load_meta(const iot_flash_ab_t *flash, iot_boot_meta_t *out_meta, uint8_t *bank_out);
iot_status_t iot_flash_commit_meta(iot_flash_ab_t *flash, const iot_boot_meta_t *meta);

/* Monotonic OTP/eFuse anti-rollback counter (can only advance, never decrease) */
uint32_t iot_flash_otp_get(const iot_flash_ab_t *flash);
iot_status_t iot_flash_otp_advance(iot_flash_ab_t *flash, uint32_t new_min_counter);

/* Direct fault injection helper for bit-flip / corruption testing */
iot_status_t iot_flash_corrupt_byte(iot_flash_ab_t *flash, uint8_t slot, uint32_t offset, uint8_t xor_mask);

#endif /* IOT_FLASH_AB_H */
