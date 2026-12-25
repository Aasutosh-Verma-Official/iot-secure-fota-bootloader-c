/*
 * iot_flash_ab.c - Dual-slot NOR flash + dual-bank atomic metadata + OTP eFuse simulator.
 * Author: Aasutosh Verma (MIT License)
 */
#include "iot_flash_ab.h"
#include "iot_crc32.h"
#include <string.h>

#define META_SERIALIZED_SIZE 48u

static void encode_meta(const iot_boot_meta_t *m, uint8_t out[META_SERIALIZED_SIZE]) {
    memset(out, 0, META_SERIALIZED_SIZE);
    iot_store_le32(out + 0u,  m->magic);
    iot_store_le32(out + 4u,  m->seq);
    out[8]  = m->active_slot;
    out[9]  = m->confirmed_slot;
    out[10] = m->slot_state[0];
    out[11] = m->slot_state[1];
    out[12] = m->trial_boots_left[0];
    out[13] = m->trial_boots_left[1];
    out[14] = m->reserved[0];
    out[15] = m->reserved[1];
    iot_store_le32(out + 16u, m->slot_fw_version[0]);
    iot_store_le32(out + 20u, m->slot_fw_version[1]);
    iot_store_le32(out + 24u, m->slot_sec_counter[0]);
    iot_store_le32(out + 28u, m->slot_sec_counter[1]);
    iot_store_le32(out + 32u, m->total_boots);
    iot_store_le32(out + 36u, m->total_rollbacks);
    uint32_t crc = iot_crc32(out, 44u);
    iot_store_le32(out + 44u, crc);
}

static int decode_meta(const uint8_t in[META_SERIALIZED_SIZE], iot_boot_meta_t *m) {
    uint32_t magic = iot_load_le32(in + 0u);
    if (magic != IOT_META_MAGIC) {
        return -1;
    }
    uint32_t stored_crc = iot_load_le32(in + 44u);
    uint32_t calc_crc   = iot_crc32(in, 44u);
    if (stored_crc != calc_crc) {
        return -1;
    }
    m->magic               = magic;
    m->seq                 = iot_load_le32(in + 4u);
    m->active_slot         = in[8];
    m->confirmed_slot      = in[9];
    m->slot_state[0]       = in[10];
    m->slot_state[1]       = in[11];
    m->trial_boots_left[0] = in[12];
    m->trial_boots_left[1] = in[13];
    m->reserved[0]         = in[14];
    m->reserved[1]         = in[15];
    m->slot_fw_version[0]  = iot_load_le32(in + 16u);
    m->slot_fw_version[1]  = iot_load_le32(in + 20u);
    m->slot_sec_counter[0] = iot_load_le32(in + 24u);
    m->slot_sec_counter[1] = iot_load_le32(in + 28u);
    m->total_boots         = iot_load_le32(in + 32u);
    m->total_rollbacks     = iot_load_le32(in + 36u);
    m->crc32               = stored_crc;
    return 0;
}

void iot_flash_init(iot_flash_ab_t *flash) {
    if (!flash) return;
    memset(flash->slot_mem, 0xFF, sizeof(flash->slot_mem));
    memset(flash->meta_mem, 0xFF, sizeof(flash->meta_mem));
    memset(flash->slot_erase_count, 0, sizeof(flash->slot_erase_count));
    memset(flash->meta_erase_count, 0, sizeof(flash->meta_erase_count));
    flash->otp_min_sec_counter = 0u;
    flash->fault_countdown_bytes = -1;
    flash->power_loss_events = 0u;
}

void iot_flash_arm_power_cut(iot_flash_ab_t *flash, int32_t countdown_bytes) {
    if (!flash) return;
    flash->fault_countdown_bytes = countdown_bytes;
}

void iot_flash_disarm_power_cut(iot_flash_ab_t *flash) {
    if (!flash) return;
    flash->fault_countdown_bytes = -1;
}

iot_status_t iot_flash_erase_slot_sector(iot_flash_ab_t *flash, uint8_t slot, uint32_t sector_idx) {
    if (!flash || slot >= IOT_NUM_SLOTS || sector_idx >= IOT_SLOT_SECTORS) {
        return IOT_ERR_BOUNDS;
    }
    memset(&flash->slot_mem[slot][sector_idx * IOT_SECTOR_SIZE], 0xFF, IOT_SECTOR_SIZE);
    flash->slot_erase_count[slot][sector_idx] += 1u;
    return IOT_OK;
}

iot_status_t iot_flash_erase_slot(iot_flash_ab_t *flash, uint8_t slot) {
    if (!flash || slot >= IOT_NUM_SLOTS) {
        return IOT_ERR_BOUNDS;
    }
    for (uint32_t s = 0; s < IOT_SLOT_SECTORS; ++s) {
        iot_flash_erase_slot_sector(flash, slot, s);
    }
    return IOT_OK;
}

iot_status_t iot_flash_write_slot(iot_flash_ab_t *flash, uint8_t slot, uint32_t offset,
                                  const uint8_t *data, size_t len, size_t *bytes_written_out) {
    if (bytes_written_out) *bytes_written_out = 0u;
    if (!flash || (!data && len > 0u)) return IOT_ERR_ARG;
    if (slot >= IOT_NUM_SLOTS || offset > IOT_SLOT_SIZE || len > (IOT_SLOT_SIZE - offset)) {
        return IOT_ERR_BOUNDS;
    }

    size_t written = 0u;
    for (size_t i = 0; i < len; ++i) {
        if (flash->fault_countdown_bytes == 0) {
            flash->fault_countdown_bytes = -1;
            flash->power_loss_events += 1u;
            if (bytes_written_out) *bytes_written_out = written;
            return IOT_ERR_POWER_LOSS;
        }
        uint8_t cur = flash->slot_mem[slot][offset + i];
        uint8_t val = data[i];
        /* Real NOR flash physics: bits can only transition 1 -> 0 without sector erase. */
        if ((cur & val) != val) {
            if (bytes_written_out) *bytes_written_out = written;
            return IOT_ERR_FLASH_PROGRAM;
        }
        flash->slot_mem[slot][offset + i] = (uint8_t)(cur & val);
        written += 1u;
        if (flash->fault_countdown_bytes > 0) {
            flash->fault_countdown_bytes -= 1;
        }
    }
    if (bytes_written_out) *bytes_written_out = written;
    return IOT_OK;
}

iot_status_t iot_flash_read_slot(const iot_flash_ab_t *flash, uint8_t slot, uint32_t offset,
                                 uint8_t *out, size_t len) {
    if (!flash || (!out && len > 0u)) return IOT_ERR_ARG;
    if (slot >= IOT_NUM_SLOTS || offset > IOT_SLOT_SIZE || len > (IOT_SLOT_SIZE - offset)) {
        return IOT_ERR_BOUNDS;
    }
    if (len > 0u) {
        memcpy(out, &flash->slot_mem[slot][offset], len);
    }
    return IOT_OK;
}

iot_status_t iot_flash_load_meta(const iot_flash_ab_t *flash, iot_boot_meta_t *out_meta, uint8_t *bank_out) {
    if (!flash || !out_meta) return IOT_ERR_ARG;

    iot_boot_meta_t m0, m1;
    int v0 = (decode_meta(flash->meta_mem[0], &m0) == 0);
    int v1 = (decode_meta(flash->meta_mem[1], &m1) == 0);

    if (!v0 && !v1) {
        return IOT_ERR_BAD_CRC;
    }
    if (v0 && (!v1 || m0.seq >= m1.seq)) {
        *out_meta = m0;
        if (bank_out) *bank_out = 0u;
        return IOT_OK;
    }
    *out_meta = m1;
    if (bank_out) *bank_out = 1u;
    return IOT_OK;
}

iot_status_t iot_flash_commit_meta(iot_flash_ab_t *flash, const iot_boot_meta_t *meta) {
    if (!flash || !meta) return IOT_ERR_ARG;

    iot_boot_meta_t cur;
    uint8_t active_bank = 1u;
    uint8_t target_bank = 0u;
    if (iot_flash_load_meta(flash, &cur, &active_bank) == IOT_OK) {
        target_bank = (uint8_t)(1u - active_bank);
    }

    uint8_t buf[META_SERIALIZED_SIZE];
    encode_meta(meta, buf);

    /* Erase target metadata bank first (other bank remains completely intact). */
    memset(flash->meta_mem[target_bank], 0xFF, IOT_SECTOR_SIZE);
    flash->meta_erase_count[target_bank] += 1u;

    for (size_t i = 0; i < META_SERIALIZED_SIZE; ++i) {
        if (flash->fault_countdown_bytes == 0) {
            flash->fault_countdown_bytes = -1;
            flash->power_loss_events += 1u;
            return IOT_ERR_POWER_LOSS;
        }
        flash->meta_mem[target_bank][i] = buf[i];
        if (flash->fault_countdown_bytes > 0) {
            flash->fault_countdown_bytes -= 1;
        }
    }
    return IOT_OK;
}

uint32_t iot_flash_otp_get(const iot_flash_ab_t *flash) {
    return flash ? flash->otp_min_sec_counter : 0u;
}

iot_status_t iot_flash_otp_advance(iot_flash_ab_t *flash, uint32_t new_min_counter) {
    if (!flash) return IOT_ERR_ARG;
    if (new_min_counter < flash->otp_min_sec_counter) {
        return IOT_ERR_ROLLBACK;
    }
    flash->otp_min_sec_counter = new_min_counter;
    return IOT_OK;
}

iot_status_t iot_flash_corrupt_byte(iot_flash_ab_t *flash, uint8_t slot, uint32_t offset, uint8_t xor_mask) {
    if (!flash || slot >= IOT_NUM_SLOTS || offset >= IOT_SLOT_SIZE) {
        return IOT_ERR_BOUNDS;
    }
    flash->slot_mem[slot][offset] ^= xor_mask;
    return IOT_OK;
}
