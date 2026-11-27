/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_INIT_H
#define MT7922_INIT_H

#ifdef __WATCOMC__
typedef unsigned char MT7922_INIT_U8;
typedef unsigned short MT7922_INIT_U16;
#else
#include <stdint.h>
typedef uint8_t MT7922_INIT_U8;
typedef uint16_t MT7922_INIT_U16;
#endif

#define MT7922_MCU_EXT_CMD_EFUSE_BUFFER_MODE 0x21U
#define MT7922_EE_MODE_EFUSE 0U
#define MT7922_EE_FORMAT_WHOLE 1U
#define MT7922_EEPROM_MODE_REQUEST_BYTES 4U

/* Linux mt7921_mcu_set_eeprom(): buffer_mode, format, le16 length (zero). */
int mt7922_init_build_eeprom_mode_request(MT7922_INIT_U8 *out,
                                          MT7922_INIT_U16 capacity);

#endif
