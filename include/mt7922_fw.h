/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_FW_H
#define MT7922_FW_H

/* Portable MT7922 firmware parser and download sequencer.
 * Wire-level transport is deliberately supplied by the platform backend.
 */
#ifdef __WATCOMC__
typedef unsigned char MT7922_FW_U8;
typedef unsigned short MT7922_FW_U16;
typedef unsigned long MT7922_FW_U32;
#else
#include <stdint.h>
typedef uint8_t MT7922_FW_U8;
typedef uint16_t MT7922_FW_U16;
typedef uint32_t MT7922_FW_U32;
#endif

#define MT7922_FW_MAX_REGIONS 16U
#define MT7922_FW_PATCH_HEADER_SIZE 96U
#define MT7922_FW_PATCH_SECTION_SIZE 64U
#define MT7922_FW_RAM_TRAILER_SIZE 36U
#define MT7922_FW_RAM_REGION_SIZE 40U
#define MT7922_FW_CHUNK_SIZE 4096U
#define MT7922_FW_PATCH_ALREADY_LOADED 1
#define MT7922_FW_MODE_NEED_RSP 0x80000000UL
#define MT7922_FW_MODE_ENCRYPT 0x00000001UL
#define MT7922_FW_MODE_KEY_MASK 0x00000006UL
#define MT7922_FW_MODE_RESET_SEC_IV 0x00000008UL
#define MT7922_FW_MODE_WORKING_PDA_CR4 0x00000010UL
#define MT7922_FW_MODE_ENCRY_MODE_SEL 0x00000040UL
#define MT7922_FW_START_OVERRIDE 0x00000001UL
#define MT7922_FW_START_WORKING_PDA_CR4 0x00000004UL
#define MT7922_FW_FEATURE_ENCRYPT 0x01U
#define MT7922_FW_FEATURE_KEY_MASK 0x06U
#define MT7922_FW_FEATURE_ENCRY_MODE 0x10U
#define MT7922_FW_FEATURE_OVERRIDE_ADDR 0x20U
#define MT7922_FW_FEATURE_NON_DL 0x40U

typedef struct _MT7922_FW_REGION {
    MT7922_FW_U32 offset;
    MT7922_FW_U32 length;
    MT7922_FW_U32 address;
    MT7922_FW_U32 mode;
    MT7922_FW_U8 feature;
} MT7922_FW_REGION;

typedef struct _MT7922_FW_IMAGE_INFO {
    MT7922_FW_U32 file_size;
    MT7922_FW_U32 region_count;
    MT7922_FW_U32 data_bytes;
    MT7922_FW_U32 transfer_bytes;
    MT7922_FW_U32 table_offset;
    MT7922_FW_U32 start_address;
    MT7922_FW_U32 start_option;
    MT7922_FW_U32 crc32;
    char version[17];
    char build_date[17];
    MT7922_FW_REGION region[MT7922_FW_MAX_REGIONS];
} MT7922_FW_IMAGE_INFO;

enum MT7922_FW_COMMAND {
    MT7922_FW_CMD_PATCH_SEMAPHORE = 1,
    MT7922_FW_CMD_PATCH_START,
    MT7922_FW_CMD_TARGET_ADDRESS_LENGTH,
    MT7922_FW_CMD_PATCH_FINISH,
    MT7922_FW_CMD_FIRMWARE_START,
    MT7922_FW_CMD_GET_NIC_CAPABILITY,
    MT7922_FW_CMD_EFUSE_BUFFER_MODE,
    MT7922_FW_CMD_EFUSE_ACCESS,
    MT7922_FW_CMD_RTS_THRESHOLD,
    MT7922_FW_CMD_MAC_ENABLE,
    MT7922_FW_CMD_SET_RX_PATH,
    MT7922_FW_CMD_CHANNEL_SWITCH,
    MT7922_FW_CMD_RX_FILTER,
    MT7922_FW_CMD_SNIFFER_ENABLE,
    MT7922_FW_CMD_SNIFFER_CONFIG,
    MT7922_FW_CMD_CHIP_CONFIG,
    MT7922_FW_CMD_START_HW_SCAN,
    MT7922_FW_CMD_CANCEL_HW_SCAN,
    /* R0.9.1.2: Linux __mt7921_start() -> mt76_connac_mcu_set_channel_domain(). */
    MT7922_FW_CMD_SET_CHAN_DOMAIN,
    /* R0.9.2.0 station path (Linux mt76_connac_mcu_uni_add_dev(),
     * mt7921_mcu_set_roc()/abort_roc()): UNI DEV_INFO, BSS_INFO, ROC. */
    MT7922_FW_CMD_UNI_DEV_INFO,
    MT7922_FW_CMD_UNI_BSS_INFO,
    MT7922_FW_CMD_UNI_ROC,
    /* R0.9.2.1 connect path: mt76_connac_mcu_sta_cmd()/add_key() */
    MT7922_FW_CMD_UNI_STA_REC,
    /* R0.9.8.0: Linux mt76_connac_mcu_set_vif_ps(): MCU_CE_CMD_SET_PS_PROFILE */
    MT7922_FW_CMD_SET_PS_PROFILE,
    /* R0.9.13.0: Linux mt7921_mcu_set_tx(): MCU_CE_CMD_SET_EDCA_PARMS */
    MT7922_FW_CMD_SET_EDCA_PARMS
};

/* send_command returns 0 on protocol success. For PATCH_SEMAPHORE GET only,
 * return MT7922_FW_PATCH_ALREADY_LOADED when the MCU reports PATCH_IS_DL.
 * Other nonzero values abort the sequence. The firmware callback must wrap
 * each data block as a Connac2 FW_SCATTER TX packet and validate its response.
 */
typedef struct _MT7922_FW_TRANSPORT {
    void *context;
    int (*send_command)(void *context, enum MT7922_FW_COMMAND command,
                        const MT7922_FW_U8 *payload, MT7922_FW_U32 length,
                        int wait_response);
    int (*send_firmware_chunk)(void *context, const MT7922_FW_U8 *data,
                               MT7922_FW_U32 length);
    int (*wait_firmware_ready)(void *context, MT7922_FW_U32 timeout_ms);
} MT7922_FW_TRANSPORT;

MT7922_FW_U32 mt7922_fw_crc32(const MT7922_FW_U8 *data, MT7922_FW_U32 length);
int mt7922_fw_parse_patch(const MT7922_FW_U8 *data, MT7922_FW_U32 length,
                          MT7922_FW_IMAGE_INFO *info);
int mt7922_fw_parse_ram(const MT7922_FW_U8 *data, MT7922_FW_U32 length,
                        MT7922_FW_IMAGE_INFO *info);
MT7922_FW_U32 mt7922_fw_count_chunks(MT7922_FW_U32 length);
int mt7922_fw_download(const MT7922_FW_U8 *patch, MT7922_FW_U32 patch_length,
                       const MT7922_FW_U8 *ram, MT7922_FW_U32 ram_length,
                       const MT7922_FW_TRANSPORT *transport);

#endif
