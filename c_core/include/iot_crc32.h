/*
 * iot_crc32.h - IEEE 802.3 CRC32 (table-free / compact bitwise or nibble-table C99).
 * Author: Aasutosh Verma (MIT License)
 */
#ifndef IOT_CRC32_H
#define IOT_CRC32_H

#include <stddef.h>
#include <stdint.h>

uint32_t iot_crc32_update(uint32_t crc, const uint8_t *data, size_t len);
uint32_t iot_crc32(const uint8_t *data, size_t len);

#endif /* IOT_CRC32_H */
