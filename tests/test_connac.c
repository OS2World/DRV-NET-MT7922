#include <stdio.h>
#include <string.h>
#include "mt7922_connac.h"

static int failures;
static void check(int ok, const char *name)
{
    if (!ok) { printf("FAIL: %s\n", name); ++failures; }
    else printf("PASS: %s\n", name);
}
static unsigned long le32(const MT7922_FW_U8 *p)
{
    return (unsigned long)p[0] | ((unsigned long)p[1] << 8) |
           ((unsigned long)p[2] << 16) | ((unsigned long)p[3] << 24);
}
int main(void)
{
    MT7922_FW_U8 frame[MT7922_CONNAC_MCU_FRAME_MAX];
    MT7922_FW_U8 payload[76];
    MT7922_FW_U8 response[MT7922_CONNAC_MCU_RXD_BYTES + 8U];
    MT7922_FW_U8 capdata[64];
    MT7922_FW_U8 scanRequest[MT7922_CONNAC_HW_SCAN_REQ_BYTES];
    MT7922_FW_U8 chipConfig[MT7922_CONNAC_CHIP_CONFIG_BYTES];
    MT7922_NIC_CAPABILITIES caps;
    MT7922_FW_U32 length;
    MT7922_FW_U32 scanLength;
    MT7922_FW_U8 code;
    int rc;
    memset(payload, 0, sizeof(payload));
    payload[0] = 0x00; payload[1] = 0xB0; payload[2] = 0x91;
    rc = mt7922_connac_build_mcu_frame(frame, sizeof(frame),
            MT7922_FW_CMD_TARGET_ADDRESS_LENGTH, 0x0A, payload, 12, &length);
    check(rc == 0 && length == 76, "build Connac2 64-byte TXD plus 12-byte command");
    check(le32(frame) == (76UL | (2UL << 23) | (0x20UL << 25)),
          "TXD0 encodes command packet and MCU RX queue");
    check(MT7922_CONNAC_MCU_UNI_TXD_BYTES == 48UL &&
          MT7922_CONNAC_MCU_FRAME_MAX ==
              MT7922_CONNAC_MCU_TXD_BYTES + MT7922_CONNAC_HW_SCAN_REQ_BYTES,
          "frame capacity includes the full Connac2 START_HW_SCAN request");
    check(le32(frame + 4) == 0x80010000UL, "TXD1 long command format");
    check(frame[32] == 44 && frame[33] == 0 && frame[34] == 0x00 &&
          frame[35] == 0x80, "length and MCU port/q0 fields");
    check(frame[36] == 0x01 && frame[37] == 0xA0 && frame[38] == 3 &&
          frame[39] == 0x0A && frame[42] == 0,
          "CID, packet type, queue selector, sequence and H2WM route");
    check(mt7922_connac_command_cid(MT7922_FW_CMD_PATCH_SEMAPHORE) == 0x10 &&
          mt7922_connac_command_cid(MT7922_FW_CMD_PATCH_START) == 0x05 &&
          mt7922_connac_command_cid(MT7922_FW_CMD_TARGET_ADDRESS_LENGTH) == 0x01 &&
          mt7922_connac_command_cid(MT7922_FW_CMD_PATCH_FINISH) == 0x07 &&
          mt7922_connac_command_cid(MT7922_FW_CMD_FIRMWARE_START) == 0x02 &&
          mt7922_connac_command_cid(MT7922_FW_CMD_GET_NIC_CAPABILITY) == 0x8A &&
          mt7922_connac_command_cid(MT7922_FW_CMD_RX_FILTER) == 0x0A &&
          mt7922_connac_command_cid(MT7922_FW_CMD_SNIFFER_CONFIG) == 0x24,
          "firmware, CE RX-filter and UNI sniffer command IDs");
    rc = mt7922_connac_build_mcu_frame(frame, sizeof(frame),
            MT7922_FW_CMD_GET_NIC_CAPABILITY, 2, 0, 0, &length);
    check(rc == 0 && length == 64 && frame[36] == 0x8A &&
          frame[38] == MT7922_CONNAC_MCU_Q_SET && frame[39] == 2,
          "GET_NIC_CAPAB uses CE-CMD CID 0x8a and MCU_Q_SET=1");
    rc = mt7922_connac_build_mcu_frame(frame, sizeof(frame),
            MT7922_FW_CMD_FIRMWARE_START, 3, payload, 8, &length);
    check(rc == 0 && frame[38] == MT7922_CONNAC_MCU_Q_NA,
          "FW-prefixed command retains MCU_Q_NA=3");
    payload[0] = 0; payload[1] = 1; payload[2] = 0; payload[3] = 0;
    rc = mt7922_connac_build_mcu_frame(frame, sizeof(frame),
            MT7922_FW_CMD_EFUSE_BUFFER_MODE, 4, payload, 4, &length);
    check(rc == 0 && length == 68 && frame[36] == 0xED &&
          frame[38] == MT7922_CONNAC_MCU_Q_SET && frame[39] == 4 &&
          frame[41] == 0x21 && frame[42] == 0 && frame[43] == 1,
          "EFUSE_BUFFER_MODE uses EXT_CID 0xed/ext-id 0x21, SET and ACK");
    payload[0] = payload[1] = payload[2] = payload[3] = 0;
    rc = mt7922_connac_build_mcu_frame(frame, sizeof(frame),
            MT7922_FW_CMD_EFUSE_ACCESS, 5, payload, 4, &length);
    check(rc == 0 && length == 68 && frame[36] == 0xED &&
          frame[38] == MT7922_CONNAC_MCU_Q_QUERY && frame[39] == 5 &&
          frame[41] == 0x01 && frame[42] == 0 && frame[43] == 1,
          "EFUSE_ACCESS uses EXT_CID 0xed/ext-id 0x01, QUERY and ACK");
    payload[0] = 1; payload[1] = 0; payload[2] = payload[3] = 0;
    payload[4] = 0x2B; payload[5] = 0x09; payload[6] = payload[7] = 0;
    payload[8] = 2; payload[9] = payload[10] = payload[11] = 0;
    rc = mt7922_connac_build_mcu_frame(frame, sizeof(frame),
            MT7922_FW_CMD_RTS_THRESHOLD, 6, payload, 12, &length);
    check(rc == 0 && length == 76 && frame[36] == 0xED &&
          frame[38] == MT7922_CONNAC_MCU_Q_SET && frame[41] == 0x3E &&
          frame[43] == 1 && frame[64] == 1 && frame[65] == 0 &&
          frame[68] == 0x2B && frame[69] == 0x09 && frame[72] == 2,
          "RTS PROTECT_CTRL request matches Linux payload and requires EXT ACK");
    payload[0] = 1U; payload[1] = payload[2] = payload[3] = 0U;
    rc = mt7922_connac_build_mcu_frame(frame, sizeof(frame),
            MT7922_FW_CMD_MAC_ENABLE, 7U, payload, 4U, &length);
    check(rc == 0 && length == 68UL && frame[36] == 0xEDU &&
          frame[38] == MT7922_CONNAC_MCU_Q_SET && frame[41] == 0x46U &&
          frame[43] == 1U,
          "MAC_INIT_CTRL uses EXT command 0x46 with ACK");
    memset(payload, 0, sizeof(payload));
    payload[0] = 6U; payload[1] = 6U; payload[2] = 0U;
    payload[3] = 2U; payload[4] = 3U; payload[10] = 0U;
    rc = mt7922_connac_build_mcu_frame(frame, sizeof(frame),
            MT7922_FW_CMD_SET_RX_PATH, 8U, payload, 76U, &length);
    check(rc == 0 && length == 140UL && frame[36] == 0xEDU &&
          frame[38] == MT7922_CONNAC_MCU_Q_SET && frame[41] == 0x4EU &&
          frame[43] == 1U && frame[64] == 6U && frame[68] == 3U,
          "SET_RX_PATH uses EXT command 0x4e and complete 76-byte channel payload");
    rc = mt7922_connac_build_mcu_frame(frame, sizeof(frame),
            MT7922_FW_CMD_CHANNEL_SWITCH, 9U, payload, 76U, &length);
    check(rc == 0 && frame[41] == 0x08U && frame[43] == 1U,
          "CHANNEL_SWITCH uses EXT command 0x08 with ACK");
    memset(payload, 0, sizeof(payload));
    payload[4] = 1U; payload[8] = 0x64U; payload[11] = 0x80U;
    rc = mt7922_connac_build_mcu_frame(frame, sizeof(frame),
            MT7922_FW_CMD_RX_FILTER, 10U, payload, 68U, &length);
    check(rc == 0 && length == 132UL && frame[36] == 0x0AU &&
          frame[38] == MT7922_CONNAC_MCU_Q_SET && frame[64 + 4] == 1U &&
          frame[64 + 8] == 0x64U,
          "RX_FILTER uses CE CID 0x0a and 68-byte SET filter payload");
    memset(payload, 0, sizeof(payload));
    payload[4] = 0U; payload[6] = 8U; payload[8] = 1U;
    rc = mt7922_connac_build_mcu_frame(frame, sizeof(frame),
            MT7922_FW_CMD_SNIFFER_ENABLE, 11U, payload, 12U, &length);
    check(rc == 0 && length == 60UL && frame[32] == 28U && frame[33] == 0U &&
          frame[34] == 0x24U && frame[35] == 0U && frame[37] == 0xA0U &&
          frame[39] == 11U && frame[42] == 0U && frame[43] == 7U &&
          frame[48 + 4] == 0U && frame[48 + 6] == 8U && frame[48 + 8] == 1U,
          "UNI SNIFFER enable uses Linux 48-byte TXD and payload at byte 48");
    memset(payload, 0, sizeof(payload));
    payload[4] = 1U; payload[6] = 16U; payload[10] = 1U;
    payload[12] = 6U; payload[14] = 6U; payload[16] = 1U;
    rc = mt7922_connac_build_mcu_frame(frame, sizeof(frame),
            MT7922_FW_CMD_SNIFFER_CONFIG, 12U, payload, 20U, &length);
    check(rc == 0 && length == 68UL && frame[32] == 36U &&
          frame[34] == 0x24U && frame[43] == 7U && frame[48 + 4] == 1U &&
          frame[48 + 10] == 1U && frame[48 + 12] == 6U,
          "UNI SNIFFER config uses Linux 48-byte TXD and 2.4-GHz payload");
    memset(chipConfig, 0, sizeof(chipConfig));
    memcpy(chipConfig + MT7922_CONNAC_CHIP_CONFIG_DATA_OFFSET, "KeepFullPwr 1",
           sizeof("KeepFullPwr 1"));
    rc = mt7922_connac_build_mcu_frame(frame, sizeof(frame),
            MT7922_FW_CMD_CHIP_CONFIG, 13U, chipConfig,
            MT7922_CONNAC_CHIP_CONFIG_BYTES, &length);
    check(rc == 0 && length == 392UL && frame[32] == 0x68U &&
          frame[33] == 0x01U && frame[36] == 0xCAU &&
          frame[37] == 0xA0U && frame[38] == MT7922_CONNAC_MCU_Q_SET &&
          frame[64] == 0U && frame[68] == 0U && frame[69] == 0U &&
          memcmp(frame + 72U, "KeepFullPwr 1", sizeof("KeepFullPwr 1")) == 0,
          "R0.9.1.4 CHIP_CONFIG 0xca: 328-byte mt76_connac_config, data_size 0, KeepFullPwr 1 at data[]");
    memset(payload, 0, sizeof(payload));
    payload[4] = 1U; payload[6] = 16U; payload[10] = 2U;
    payload[12] = 100U; payload[14] = 100U; payload[16] = 1U;
    rc = mt7922_connac_build_mcu_frame(frame, sizeof(frame),
            MT7922_FW_CMD_SNIFFER_CONFIG, 13U, payload, 20U, &length);
    check(rc == 0 && length == 68UL && frame[34] == 0x24U &&
          frame[43] == 7U && frame[48 + 4] == 1U &&
          frame[48 + 10] == 2U && frame[48 + 12] == 100U &&
          frame[48 + 14] == 100U,
          "UNI SNIFFER config carries 5-GHz band 2/channel 100 at Linux offset 48");
    check(MT7922_CONNAC_MCU_Q_QUERY == 0 &&
          MT7922_CONNAC_MCU_Q_SET == 1 &&
          MT7922_CONNAC_MCU_Q_RESERVED == 2 &&
          MT7922_CONNAC_MCU_Q_NA == 3,
          "Connac2 set_query selector values match Linux enumeration");
    memset(response, 0, sizeof(response));
    response[29] = 0x0A; response[32] = MT7922_CONNAC_PATCH_NOT_DL_OK;
    rc = mt7922_connac_parse_response(response, sizeof(response), 0x0A,
                                      MT7922_FW_CMD_PATCH_SEMAPHORE, &code);
    check(rc == 0 && code == MT7922_CONNAC_PATCH_NOT_DL_OK,
          "parse RXD sequence and patch semaphore response code");
    check(mt7922_connac_parse_response(response, MT7922_CONNAC_MCU_RXD_BYTES, 0x0B,
          MT7922_FW_CMD_PATCH_SEMAPHORE, &code) == -2,
          "reject response with a different sequence");
    memset(response, 0, sizeof(response));
    response[29] = 13U;
    rc = mt7922_connac_parse_response(response, MT7922_CONNAC_MCU_RXD_BYTES,
                                      13U, MT7922_FW_CMD_SNIFFER_ENABLE, &code);
    check(rc == 0 && code == 0U,
          "Linux-compatible UNI SNIFFER ACK accepts the 36-byte RXD-only response");
    response[36] = 0x23U; response[40] = 1U;
    rc = mt7922_connac_parse_response(response, sizeof(response), 13U,
                                      MT7922_FW_CMD_SNIFFER_CONFIG, &code);
    check(rc == 0 && code == 0U,
          "UNI SNIFFER response parser follows Linux generic RXD/sequence handling");
    check(mt7922_connac_parse_response(response, MT7922_CONNAC_MCU_RXD_BYTES,
          12U, MT7922_FW_CMD_SNIFFER_ENABLE, &code) == -2,
          "UNI SNIFFER response still rejects a different RXD sequence");
    payload[0] = 1; payload[1] = payload[2] = payload[3] = 0;
    check(mt7922_connac_map_response(MT7922_FW_CMD_PATCH_SEMAPHORE,
          payload, 4, MT7922_CONNAC_PATCH_NOT_DL_OK) == 0,
          "PATCH_SEM_GET success response");
    check(mt7922_connac_map_response(MT7922_FW_CMD_PATCH_SEMAPHORE,
          payload, 4, MT7922_CONNAC_PATCH_IS_DL) == MT7922_FW_PATCH_ALREADY_LOADED,
          "PATCH_SEM_GET already-loaded response");
    payload[0] = payload[1] = payload[2] = payload[3] = 0;
    check(mt7922_connac_map_response(MT7922_FW_CMD_PATCH_SEMAPHORE,
          payload, 4, MT7922_CONNAC_PATCH_REL_OK) == 0,
          "PATCH_SEM_RELEASE success response uses operation zero");
    check(mt7922_connac_map_response(MT7922_FW_CMD_PATCH_FINISH,
          payload, 4, 0) == 0, "PATCH_FINISH success response");
    memset(capdata, 0, sizeof(capdata));
    capdata[0] = 3; /* three TLVs */
    capdata[4] = 7; capdata[8] = 6;
    capdata[12] = 0x02; capdata[13] = 0x11; capdata[14] = 0x22;
    capdata[15] = 0x33; capdata[16] = 0x44; capdata[17] = 0x55;
    capdata[18] = 8; capdata[22] = 12;
    capdata[26] = 1; capdata[27] = 1; capdata[28] = 1;
    capdata[29] = 2; capdata[30] = 2; capdata[31] = 0;
    capdata[32] = 1; capdata[33] = 1; capdata[34] = 1;
    capdata[35] = 1; capdata[36] = 3; capdata[37] = 1;
    capdata[38] = 0x20; capdata[42] = 8;
    capdata[46] = 0x78; capdata[47] = 0x56; capdata[48] = 0x34; capdata[49] = 0x12;
    capdata[50] = 0xEF; capdata[51] = 0xCD; capdata[52] = 0xAB; capdata[53] = 0x90;
    rc = mt7922_connac_parse_nic_capability(capdata, 54, &caps);
    check(rc == 0 && caps.element_count == 3 && caps.parsed_count == 3 &&
          caps.valid_mask == (MT7922_NIC_CAP_VALID_MAC | MT7922_NIC_CAP_VALID_PHY |
                              MT7922_NIC_CAP_VALID_CHIP) &&
          caps.mac[0] == 0x02 && caps.mac[5] == 0x55 && caps.phy_nss == 2 &&
          caps.phy_he == 1 && caps.chip_cap_low == 0x12345678UL,
          "bounded NIC capability TLV parser decodes MAC, PHY and chip capability");
    check(mt7922_connac_parse_nic_capability(capdata, 53, &caps) == -4,
          "reject truncated NIC capability TLV payload");
    capdata[0] = 1; capdata[4] = 7; capdata[8] = 5;
    check(mt7922_connac_parse_nic_capability(capdata, 17, &caps) == -5,
          "reject undersized MAC capability TLV");
    capdata[0] = 0xFF; capdata[1] = 0xFF;
    check(mt7922_connac_parse_nic_capability(capdata, 4, &caps) == -2,
          "reject unreasonable NIC capability element count");
    memset(capdata, 0, sizeof(capdata));
    capdata[0] = 1; capdata[4] = 0xFE; capdata[5] = 0xCA;
    capdata[8] = 2; capdata[12] = 0xAA; capdata[13] = 0x55;
    check(mt7922_connac_parse_nic_capability(capdata, 14, &caps) == 0 &&
          caps.parsed_count == 1 && caps.valid_mask == 0,
          "unknown capability TLV is safely skipped by declared length");
    check(mt7922_connac_command_cid(MT7922_FW_CMD_START_HW_SCAN) == 0x03 &&
          mt7922_connac_command_cid(MT7922_FW_CMD_CANCEL_HW_SCAN) == 0x1B,
          "START_HW_SCAN and CANCEL_HW_SCAN use Connac2 CE command IDs");
    rc = mt7922_connac_build_passive_scan_request(scanRequest,
            sizeof(scanRequest), 5U, &scanLength);
    check(rc == 0 && scanLength == 1186UL && scanRequest[0] == 5U &&
          scanRequest[2] == 0U && scanRequest[3] == 1U &&
          scanRequest[5] == 0U && scanRequest[6] == 0x20U &&
          scanRequest[7] == 1U,
          "build 1186-byte passive wildcard split-scan request");
    check(scanRequest[158] == 4U && scanRequest[159] == 32U &&
          scanRequest[160] == 2U && scanRequest[161] == 36U &&
          scanRequest[168] == 1U && scanRequest[169] == 1U &&
          scanRequest[222] == 2U && scanRequest[223] == 124U,
          "scan request contains exact 32-channel 2.4/5-GHz plan and band IDs");
    rc = mt7922_connac_build_mcu_frame(frame, sizeof(frame),
            MT7922_FW_CMD_START_HW_SCAN, 5U, scanRequest, scanLength, &length);
    check(rc == 0 && length == 1250UL && frame[36] == 0x03U &&
          frame[38] == MT7922_CONNAC_MCU_Q_SET && frame[39] == 5U &&
          memcmp(frame + MT7922_CONNAC_MCU_TXD_BYTES, scanRequest, scanLength) == 0,
          "START_HW_SCAN is a full-size asynchronous CE SET command on q17");
    payload[0] = 5U; payload[1] = payload[2] = payload[3] = 0U;
    rc = mt7922_connac_build_mcu_frame(frame, sizeof(frame),
            MT7922_FW_CMD_CANCEL_HW_SCAN, 0x16U, payload, 4U, &length);
    check(rc == 0 && length == 68UL && frame[36] == 0x1BU &&
          frame[38] == MT7922_CONNAC_MCU_Q_SET && frame[39] == 6U &&
          frame[64] == 5U && frame[65] == 0U,
          "CANCEL_HW_SCAN carries original scan sequence in its 4-byte payload");
    check(mt7922_connac_build_passive_scan_request(scanRequest,
            sizeof(scanRequest) - 1UL, 1U, &scanLength) != 0,
          "reject truncated START_HW_SCAN request storage");
    /* R0.9.2.0 station path builders. */
    {
        static const MT7922_FW_U8 mac[6] = {0xE8,0x65,0x38,0x70,0x7A,0x6F};
        static const MT7922_FW_U8 bc[6] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
        MT7922_FW_U8 p2[64];
        MT7922_FW_U8 pr[128];
        MT7922_FW_U8 txwi[64];
        MT7922_FW_U32 n, prLen;
        rc = mt7922_connac_build_uni_dev_info(p2, sizeof(p2), 0U, 0U, mac, 1, &n);
        check(rc == 0 && n == 16UL && p2[0] == 0U && p2[4] == 0U && p2[6] == 12U &&
              p2[8] == 1U && memcmp(p2 + 10, mac, 6U) == 0,
              "UNI DEV_INFO_ACTIVE: 4-byte hdr + 12-byte TLV with active and omac_addr");
        rc = mt7922_connac_build_mcu_frame(frame, sizeof(frame),
                MT7922_FW_CMD_UNI_DEV_INFO, 3U, p2, n, &length);
        check(rc == 0 && length == 64UL && frame[34] == 0x01U && frame[35] == 0U &&
              frame[36] == 0U && frame[37] == 0xA0U && frame[39] == 3U &&
              frame[43] == 7U && frame[48] == 0U && frame[52] == 0U && frame[54] == 12U,
              "DEV_INFO_UPDATE travels as UNI cid 0x01 with the 48-byte UNI TXD");
        rc = mt7922_connac_build_uni_bss_basic(p2, sizeof(p2), 0U, 0U, 0U, 0U,
                MT7922_CONNAC_CONNECTION_INFRA_STA, 19U, 1, &n);
        check(rc == 0 && n == 36UL && p2[6] == 32U && p2[8] == 1U && p2[9] == 0U &&
              p2[10] == 0U && p2[12] == 1U && p2[13] == 0U && p2[14] == 1U &&
              p2[16] == 1U && p2[24] == 19U && p2[25] == 0U && p2[30] == 19U &&
              p2[18] == 0U && p2[23] == 0U,
              "UNI BSS_INFO basic TLV (32 B): active, INFRA_STA 0x10001, conn_state 1, bmc/sta wcid");
        rc = mt7922_connac_build_mcu_frame(frame, sizeof(frame),
                MT7922_FW_CMD_UNI_BSS_INFO, 4U, p2, n, &length);
        check(rc == 0 && length == 84UL && frame[34] == 0x02U && frame[43] == 7U,
              "BSS_INFO_UPDATE travels as UNI cid 0x02");
        rc = mt7922_connac_set_uni_bss_basic_bssid(p2, n, mac, 100U, 1U, 1);
        check(rc == 0 && p2[16] == 0U && memcmp(p2 + 18, mac, 6U) == 0 &&
              p2[26] == 100U && p2[27] == 0U && p2[28] == 1U,
              "uni_add_bss BSS basic: conn_state !enable = 0, bssid, beacon interval 100, DTIM 1");
        rc = mt7922_connac_build_uni_bss_rlm(p2, sizeof(p2), 0U, 36U, 1, 2U, 3U, &n);
        check(rc == 0 && n == 20UL && p2[4] == 2U && p2[6] == 16U && p2[8] == 36U &&
              p2[9] == 36U && p2[17] == 2U && p2[15] == 4U,
              "BSS_INFO RLM TLV for 5 GHz channel 36 (band 2)");
        rc = mt7922_connac_build_uni_roc_acquire(p2, sizeof(p2), 0U, 1U, 100U, 1,
                3000UL, MT7922_CONNAC_ROC_REQ_JOIN, &n);
        check(rc == 0 && n == 28UL && p2[4] == 0U && p2[6] == 24U && p2[8] == 0U &&
              p2[9] == 1U && p2[10] == 100U && p2[11] == 0U && p2[12] == 2U &&
              p2[13] == 0U && p2[14] == 100U && p2[17] == 100U && p2[19] == 0U &&
              p2[20] == 0xB8U && p2[21] == 0x0BU && p2[24] == 0xFFU,
              "UNI ROC acquire: ch 100 band 2 (5 GHz), 20 MHz, JOIN, maxinterval 3000 ms, dbdc 0xff");
        rc = mt7922_connac_build_mcu_frame(frame, sizeof(frame),
                MT7922_FW_CMD_UNI_ROC, 5U, p2, n, &length);
        check(rc == 0 && length == 76UL && frame[34] == 0x27U && frame[43] == 7U,
              "ROC travels as UNI cid 0x27");
        rc = mt7922_connac_build_uni_roc_abort(p2, sizeof(p2), 0U, 1U, &n);
        check(rc == 0 && n == 16UL && p2[4] == 1U && p2[6] == 12U && p2[9] == 1U &&
              p2[10] == 0xFFU,
              "UNI ROC abort: tag 1 len 12, token, dbdc 0xff");
        rc = mt7922_connac_build_probe_request(pr, sizeof(pr), mac, bc,
                (const MT7922_FW_U8 *)"AndroidAPD947", 13UL, 0, &prLen);
        check(rc == 0 && prLen == 24UL + 15UL + 10UL + 6UL && pr[0] == 0x40U &&
              pr[1] == 0U && memcmp(pr + 4, bc, 6U) == 0 &&
              memcmp(pr + 10, mac, 6U) == 0 && memcmp(pr + 16, bc, 6U) == 0 &&
              pr[24] == 0U && pr[25] == 13U && memcmp(pr + 26, "AndroidAPD947", 13U) == 0 &&
              pr[39] == 1U && pr[40] == 8U && pr[41] == 0x82U && pr[49] == 50U,
              "2.4-GHz Probe Request: FC 0x0040, DA/BSSID broadcast, SSID, rates, ext rates");
        rc = mt7922_connac_build_mgmt_txwi(txwi, pr, prLen, 19U, 0U, 0, 3U, 1U, 0x12345040UL);
        check(rc == 0 &&
              txwi[0] == (MT7922_FW_U8)(prLen + 32UL) && txwi[3] == 0x20U &&
              txwi[4] == 19U && txwi[5] == 0x60U && txwi[6] == 0x02U && txwi[7] == 0x80U &&
              txwi[8] == 0x04U && txwi[9] == 0x24U && txwi[11] == 0x80U &&
              txwi[13] == 0x78U && txwi[15] == 0x10U &&
              txwi[20] == 3U && txwi[21] == 0x04U &&
              txwi[24] == 0x04U && txwi[26] == 0U && txwi[27] == 0U &&
              txwi[30] == 0x04U && txwi[31] == 0U &&
              txwi[32] == 1U && txwi[33] == 0x80U &&
              txwi[40] == 0x40U && txwi[41] == 0x50U && txwi[42] == 0x34U && txwi[43] == 0x12U &&
              txwi[44] == (MT7922_FW_U8)prLen && txwi[45] == 0x80U,
              "mgmt TXWI = Linux connac2 TXD (ALTX0, wcid 19, hdr 802.11/12, bcast, CCK 1M) + hw_txp");
        rc = mt7922_connac_build_mgmt_txwi(txwi, pr, prLen, 19U, 0U, 1, 2U, 1U, 0x12345040UL);
        check(rc == 0 && txwi[26] == 0x4BU && txwi[21] == 0U && txwi[20] == 2U,
              "5-GHz mgmt TXWI uses OFDM 6M (mode 1, idx 11); pid < FIRST requests no TXS");
        {
            MT7922_FW_U8 rec[MT7922_CONNAC_STA_REC_MAX_BYTES];
            MT7922_CONNAC_STA_REC r;
            memset(&r, 0, sizeof(r));
            r.wcid = 1U; r.enable = 1; r.newly = 1; r.with_basic = 1; r.with_sta_tlv = 1;
            r.conn_type = MT7922_CONNAC_CONNECTION_INFRA_AP; memcpy(r.peer, bc, 6U);
            r.phy_type = 3U; r.basic_rate = 0x0FU; r.legacy = 0x0FFFU; r.rcpi = 158U;
            rc = mt7922_connac_build_sta_rec(rec, sizeof(rec), &r, &n);
            check(rc == 0 && n == 120UL && rec[1] == 1U && rec[2] == 5U && rec[4] == 1U &&
                  rec[8] == 0U && rec[10] == 20U && rec[12] == 0x02U && rec[14] == 0x01U &&
                  rec[16] == 1U && rec[26] == 3U &&
                  rec[28] == 0x15U && rec[30] == 12U && rec[32] == 0x0FU && rec[34] == 3U && rec[37] == 158U &&
                  rec[40] == 0x01U && rec[42] == 16U && rec[44] == 0xFFU && rec[45] == 0x0FU &&
                  rec[56] == 0x07U && rec[58] == 12U && rec[64] == 0U &&
                  rec[68] == 0x0DU && rec[70] == 52U && rec[72] == 1U && rec[73] == 1U && rec[74] == 3U &&
                  rec[80] == 0U && rec[82] == 20U && rec[100] == 1U && rec[102] == 12U &&
                  rec[105] == 1U && rec[112] == 6U && rec[116] == 1U && rec[118] == 1U,
                  "STA_REC(AP): BASIC(INFRA_AP, connect, VER|NEW) PHY RA STATE + WTBL{GENERIC,RX,HDR_TRANS}");
            r.ht = 1; r.ht_cap = 0x012CU; r.rx_mcs[0] = 0xFFU; r.rx_mcs[1] = 0xFFU;   /* R0.9.9.2 */
            rc = mt7922_connac_build_sta_rec(rec, sizeof(rec), &r, &n);
            check(rc == 0 && n == 128UL && rec[2] == 6U &&
                  rec[28] == 0x09U && rec[30] == 8U && rec[32] == 0x2CU && rec[33] == 0x01U &&
                  rec[36] == 0x15U && rec[42] == 0x13U && rec[43] == 0x17U &&
                  rec[48] == 0x01U && rec[50] == 16U && rec[54] == 0xFFU && rec[55] == 0xFFU,
                  "R0.9.9.2 STA_REC with HT: STA_REC_HT(cap 0x012C), PHY type |HT, A-MPDU 0x17, RA MCS 0-15");
            r.ht = 0;
            r.enable = 0; r.newly = 0; r.with_sta_tlv = 0;
            rc = mt7922_connac_build_sta_rec(rec, sizeof(rec), &r, &n);
            check(rc == 0 && n == 40UL && rec[2] == 2U && rec[16] == 0U && rec[26] == 1U &&
                  rec[28] == 0x0DU && rec[30] == 12U && rec[34] == 0U,
                  "STA_REC removal: BASIC(disconnect) + empty WTBL RESET_AND_SET");
            rc = mt7922_connac_build_auth(pr, sizeof(pr), mac, bc, &prLen);
            check(rc == 0 && prLen == 30UL && pr[0] == 0xB0U && pr[26] == 1U && pr[24] == 0U,
                  "Auth frame: Open System, transaction 1");
            rc = mt7922_connac_build_eapol_data(pr, sizeof(pr), mac, bc, rec, 10UL, &prLen);
            check(rc == 0 && prLen == 42UL && pr[0] == 0x08U && pr[1] == 0x01U && pr[24] == 0xAAU &&
                  pr[30] == 0x88U && pr[31] == 0x8EU, "EAPOL data frame: ToDS, LLC/SNAP 888E");
            mt7922_connac_build_probe_request(pr, sizeof(pr), mac, bc,
                (const MT7922_FW_U8 *)"AndroidAPD947", 13UL, 0, &prLen);
        }
        pr[0] = 0x08U;
        check(mt7922_connac_build_mgmt_txwi(txwi, pr, prLen, 19U, 0U, 0, 3U, 1U, 0x1000UL) != 0,
              "data frames are refused by the management TXWI builder");
    }
    {   /* R0.9.6.0: opt-in rate adaptation for unicast data */
        MT7922_FW_U8 f[64], tw[64];
        MT7922_FW_U32 w2, w6;
        memset(f, 0, sizeof(f));
        f[0] = 0x08U; f[1] = 0x41U;                      /* data, ToDS, protected */
        f[4] = 0x4AU; f[5] = 0xCAU;                      /* A1 = BSSID (unicast) */
        f[24] = 0xAAU; f[25] = 0xAAU; f[26] = 0x03U; f[30] = 0x08U; f[31] = 0x00U;   /* IPv4 */
        check(mt7922_connac_build_txwi_80211_ex(tw, f, 60UL, 1U, 0U, 1, 3U, 0x100U, 0x1000UL, 1UL,
                  MT7922_CONNAC_TXWI_AUTORATE) == 0, "R0.9.6.0 auto-rate TXWI builds");
        w2 = (MT7922_FW_U32)tw[8] | ((MT7922_FW_U32)tw[9] << 8) | ((MT7922_FW_U32)tw[10] << 16) | ((MT7922_FW_U32)tw[11] << 24);
        w6 = (MT7922_FW_U32)tw[24] | ((MT7922_FW_U32)tw[25] << 8) | ((MT7922_FW_U32)tw[26] << 16) | ((MT7922_FW_U32)tw[27] << 24);
        check((w2 & 0x80000000UL) == 0UL && w6 == 0UL && (w2 & 0x2000UL) != 0UL,
              "R0.9.6.0 unicast IPv4 data: no FIX_RATE, no fixed TX_RATE/BW");
        (void)mt7922_connac_build_txwi_80211_ex(tw, f, 60UL, 1U, 0U, 1, 3U, 0x100U, 0x1000UL, 1UL, 0UL);
        w2 = (MT7922_FW_U32)tw[11] << 24;
        w6 = (MT7922_FW_U32)tw[24] | ((MT7922_FW_U32)tw[25] << 8) | ((MT7922_FW_U32)tw[26] << 16);
        check((w2 & 0x80000000UL) != 0UL && w6 == (0x4UL | (((1UL << 6) | 11UL) << 16)),
              "R0.9.6.0 without the flag: fixed OFDM 6M as before");
        f[30] = 0x88U; f[31] = 0x8EU;                    /* EAPOL stays fixed */
        (void)mt7922_connac_build_txwi_80211_ex(tw, f, 60UL, 1U, 0U, 1, 3U, 0x100U, 0x1000UL, 1UL,
                  MT7922_CONNAC_TXWI_AUTORATE);
        check((tw[11] & 0x80U) != 0U, "R0.9.6.0 EAPOL keeps the fixed lowest rate");
        f[30] = 0x08U; f[31] = 0x00U; f[4] = 0x01U;      /* multicast stays fixed */
        (void)mt7922_connac_build_txwi_80211_ex(tw, f, 60UL, 1U, 0U, 1, 3U, 0x100U, 0x1000UL, 1UL,
                  MT7922_CONNAC_TXWI_AUTORATE);
        check((tw[11] & 0x80U) != 0U, "R0.9.6.0 multicast data keeps the fixed rate");
        f[4] = 0x4AU; f[0] = 0xB0U;                      /* management (auth) stays fixed */
        (void)mt7922_connac_build_txwi_80211_ex(tw, f, 60UL, 1U, 0U, 1, 3U, 0x100U, 0x1000UL, 0x10UL,
                  MT7922_CONNAC_TXWI_AUTORATE);
        check((tw[11] & 0x80U) != 0U, "R0.9.6.0 management frames keep the fixed rate");
    }
    {   /* R0.9.9.7: speed builders */
        static const MT7922_FW_U8 sa[6] = {2,0,0,0,0,1}, bs[6] = {2,0,0,0,0,2};
        static const MT7922_FW_U8 rsn[25] = {0x30,0x14,0x01,0x00,0x00,0x0F,0xAC,0x04,0x01,0x00,
            0x00,0x0F,0xAC,0x04,0x01,0x00,0x00,0x0F,0xAC,0x08,0xC0,0x00, 244,1,0x20};
        static MT7922_FW_U8 ie[MT7922_CONNAC_RATE_IES_MAX], fr[MT7922_CONNAC_MGMT_FRAME_MAX], ba[32], rl[64], tw[32];
        static const MT7922_FW_U8 apie[] = { 45,26, 0x6F,0x00,0x1B,0xFF,0x00,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,0, 0,0,0,0, 0,
            61,22, 100,0x07,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
            191,12, 0x91,0x01,0x80,0x03, 0xFE,0xFF,0,0, 0xFE,0xFF,0,0, 192,5, 1,106,0,0,0,
            0xDD,7, 0x00,0x50,0xF2,0x02,0x01,0x01,0x80 };
        MT7922_CONNAC_PEER_CAPS pc;
        MT7922_FW_U32 n = 0, fl = 0, bl = 0, rlen = 0;
        rc = mt7922_connac_build_rate_ies(ie, sizeof(ie), rsn, 25UL,
                MT7922_CONNAC_IE_HT | MT7922_CONNAC_IE_HT40 | MT7922_CONNAC_IE_VHT | MT7922_CONNAC_IE_WMM, &n);
        check(rc == 0 && n == 25UL + 28UL + 14UL + 9UL && ie[0] == 0x30U && ie[22] == 45U && ie[24] == 0x6FU &&
              ie[25] == 0x01U && ie[26] == 0x17U && ie[27] == 0xFFU && ie[28] == 0xFFU && ie[50] == 191U &&
              le32(ie + 52) == MT7922_CONNAC_VHT_CAP_OWN && ie[64] == 244U && ie[67] == 0xDDU && ie[72] == 0x02U,
              "R0.9.9.7 rate IEs: RSN, HT (LDPC/40/SGI), VHT before RSNXE, WMM last");
        rc = mt7922_connac_build_rate_ies(ie, sizeof(ie), ie, 50UL, MT7922_CONNAC_IE_HT, &n);
        check(rc == 0 && n == 50UL, "R0.9.9.7 rate IEs: an HT element from MT7922FWLOAD is not added twice");
        check(mt7922_connac_build_rate_ies(ie, sizeof(ie), rsn, 21UL, MT7922_CONNAC_IE_WMM, &n) != 0,
              "R0.9.9.7 rate IEs: truncated element refused");
        rc = mt7922_connac_build_assoc_req_ex(fr, sizeof(fr), sa, bs, (const MT7922_FW_U8 *)"AP", 2UL, 1,
                ie, 50UL, &fl);
        check(rc == 0 && fr[0] == 0x00U && fl >= 50UL && memcmp(fr + fl - 50UL, ie, 50U) == 0,
              "R0.9.9.7 Assoc Request carries the elements at the end");
        rc = mt7922_connac_parse_peer_caps(apie, sizeof(apie), &pc);
        check(rc == 0 && pc.ht && pc.ht_cap == 0x006FU && pc.ht_ampdu == 0x1BU && pc.ht_mcs[0] == 0xFFU &&
              pc.ht_mcs[1] == 0U && pc.ht_op && pc.ht_primary == 100U && pc.ht_sco == 3U && pc.ht_any_width &&
              pc.vht && pc.vht_cap == 0x03800191UL && pc.vht_rx_map == 0xFFFEU && pc.vht_op &&
              pc.vht_width == 1U && pc.vht_seg0 == 106U && pc.wmm,
              "R0.9.9.7 peer caps: HT (1 stream), HT op SCB, VHT 80 MHz center 106, WMM parameter element");
        rc = mt7922_connac_build_sta_ba(ba, sizeof(ba), 0U, 0U, 1U, 5U, MT7922_CONNAC_BA_RECIPIENT, 1, 0x123U, 32U, &bl);
        check(rc == 0 && bl == 20UL && ba[1] == 1U && ba[4] == 1U && ba[8] == 0x06U && ba[10] == 12U &&
              ba[12] == 5U && ba[13] == 2U && ba[14] == 0U && ba[15] == 0x20U && ba[16] == 0x23U && ba[17] == 0x01U &&
              ba[18] == 32U, "R0.9.9.7 STA_REC_BA recipient: tid 5, ba_en 1<<5, SSN 0x123, window 32");
        check(mt7922_connac_build_sta_ba(ba, sizeof(ba), 0U, 0U, 1U, 8U, 1U, 1, 0U, 64U, &bl) != 0 &&
              mt7922_connac_build_sta_ba(ba, sizeof(ba), 0U, 0U, 1U, 0U, 3U, 1, 0U, 64U, &bl) != 0,
              "R0.9.9.7 STA_REC_BA refuses tid 8 and an unknown type");
        rc = mt7922_connac_build_addba_resp(fr, sizeof(fr), sa, bs, 7U, 0U, 0x0802U, 0U, &fl);
        check(rc == 0 && fl == 33UL && fr[0] == 0xD0U && fr[24] == 3U && fr[25] == 1U && fr[26] == 7U &&
              fr[27] == 0U && fr[29] == 0x02U && fr[30] == 0x08U, "R0.9.9.7 ADDBA Response");
        rc = mt7922_connac_build_addba_req(fr, sizeof(fr), sa, bs, 3U, 0x1002U, 0U, 0x456U, &fl);
        check(rc == 0 && fl == 33UL && fr[25] == 0U && fr[26] == 3U && fr[31] == 0x60U && fr[32] == 0x45U,
              "R0.9.9.7 ADDBA Request (SSN in the starting sequence control)");
        rc = mt7922_connac_build_uni_bss_rlm(rl, sizeof(rl), 0U, 36U, 1, 2U, 3U, &rlen);
        check(rc == 0 && mt7922_connac_set_uni_bss_rlm_width(rl, rlen, 2U, 42U) == 0 &&
              rl[8] == 36U && rl[9] == 42U && rl[11] == 2U && rl[16] == 1U,
              "R0.9.9.7 RLM 80 MHz: center 42, CMD_CBW_80MHZ, SCA");
        check(mt7922_connac_set_uni_bss_rlm_width(rl, rlen, 1U, 34U) == 0 && rl[9] == 34U && rl[11] == 1U && rl[16] == 3U &&
              mt7922_connac_set_uni_bss_rlm_width(rl, rlen, 1U, 40U) != 0 &&
              mt7922_connac_set_uni_bss_rlm_width(rl, rlen, 0U, 0U) == 0 && rl[9] == 36U && rl[11] == 0U && rl[16] == 0U,
              "R0.9.9.7 RLM 40 MHz below (SCB), wrong center refused, back to 20 MHz");
        memset(fr, 0, 80);
        fr[0] = 0x88U; fr[1] = 0x41U; fr[4] = 0x4AU; fr[24] = 0x00U;
        (void)mt7922_connac_build_txwi_80211_ex(tw, fr, 80UL, 1U, 0U, 0, 1U, 0x100U, 0x1000UL, 1UL,
                  MT7922_CONNAC_TXWI_BA | MT7922_CONNAC_TXWI_SN | (0x0ABUL << MT7922_CONNAC_TXWI_SN_SHIFT));
        check((le32(tw + 12) & 0x10000000UL) == 0UL && (le32(tw + 12) & 0x80000000UL) != 0UL &&
              ((le32(tw + 12) >> 16) & 0xFFFUL) == 0x0ABUL && ((le32(tw + 4) >> 11) & 0x1FUL) == 13UL,
              "R0.9.9.7 TXWI: QoS data in a BA session - no BA_DISABLE, SN_VALID 0x0AB, 26-byte header");
        fr[24] = 0x05U;
        (void)mt7922_connac_build_txwi_80211_ex(tw, fr, 80UL, 1U, 0U, 0, 1U, 0x100U, 0x1000UL, 1UL, 0UL);
        check((le32(tw + 12) & 0x10000000UL) != 0UL && ((le32(tw + 4) >> 20) & 0xFUL) == 5UL,
              "R0.9.9.7 TXWI: without session BA_DISABLE stays, TID 5 in TXD1");
    }
    {   /* R0.9.13.0: Linux parity - EDCA, phymode, QBSS */
        MT7922_FW_U8 e[48], bb[48];
        MT7922_FW_U32 el = 0, bl = 0;
        check(mt7922_connac_build_edca(e, sizeof(e), 0U, 1, 0U, &el) == 0 && el == 44UL &&
              e[0] == 7U && e[2] == 15U && e[4] == 94U && e[6] == 2U &&          /* slot 0 VI */
              e[10] == 3U && e[12] == 7U && e[14] == 47U && e[16] == 2U &&       /* slot 1 VO */
              e[20] == 15U && e[22] == 0xFFU && e[23] == 0x03U && e[26] == 3U && /* slot 2 BE */
              e[36] == 7U && e[40] == 0U && e[41] == 1U && e[42] == 0U &&        /* slot 3 BK aifs, qos */
              mt7922_connac_command_cid(MT7922_FW_CMD_SET_EDCA_PARMS) == 0x1D,
              "R0.9.13.0 SET_EDCA_PARMS (CE 0x1D): 44 bytes, to_aci order VI/VO/BE/BK, standard STA EDCA, qos 1");
        check(mt7922_connac_build_uni_bss_basic(bb, sizeof(bb), 0U, 0U, 0U, 0U,
                  MT7922_CONNAC_CONNECTION_INFRA_STA, 1U, 1, &bl) == 0 &&
              mt7922_connac_set_uni_bss_basic_phymode(bb, bl, 1, 0) == 0 && bb[29] == 0x31U &&
              mt7922_connac_set_uni_bss_basic_phymode(bb, bl, 1, 1) == 0 && bb[29] == 0xB1U &&
              mt7922_connac_set_uni_bss_basic_phymode(bb, bl, 0, 1) == 0 && bb[29] == 0x4EU &&
              mt7922_connac_set_uni_bss_basic_phymode(bb, bl, 0, 0) == 0 && bb[29] == 0x0EU &&
              mt7922_connac_append_uni_bss_qbss(bb, sizeof(bb), &bl, 1) == 0 && bl == 44UL &&
              bb[36] == 15U && bb[37] == 0U && bb[38] == 8U && bb[40] == 1U &&
              mt7922_connac_append_uni_bss_qbss(bb, sizeof(bb), &bl, 1) != 0,
              "R0.9.13.0 BSS_INFO: phymode 0x31 (5 GHz) / 0x0E (2.4 GHz), UNI_BSS_INFO_QBSS appended once");
    }
    {   /* R0.9.13.0: WLAN 6 (802.11ax) */
        MT7922_FW_U8 ie[160], hb[32], sr[MT7922_CONNAC_STA_REC_MAX_BYTES];
        MT7922_FW_U32 il = 0, hl = 0, sl = 0, k, pos, found14 = 0, found25 = 0, phy = 0;
        MT7922_CONNAC_PEER_CAPS pc;
        MT7922_CONNAC_STA_REC r;
        static const MT7922_FW_U8 apie[] = {
            255, 26, 35, 0x09, 0x00, 0x08, 0x02, 0x00, 0x00,                 /* MAC: HTC, BSR, OM */
            0x04, 0x60, 0x0E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* PHY */
            0xAA, 0xFF, 0xAA, 0xFF, 0x00, 0x00, 0x00, 0x00,                    /* MCS 0-11 4SS + pad */
            255, 7, 36, 0x24, 0xF4, 0x01, 0x05, 0xFC, 0xFF };                 /* HE Operation, color 5 */
        check(mt7922_connac_build_rate_ies(ie, sizeof(ie), 0, 0UL,
                  MT7922_CONNAC_IE_HT | MT7922_CONNAC_IE_VHT | MT7922_CONNAC_IE_HE | MT7922_CONNAC_IE_HE5G |
                  MT7922_CONNAC_IE_WMM, &il) == 0 && il == 28UL + 14UL + 24UL + 9UL &&
              ie[42] == 255U && ie[43] == 22U && ie[44] == 35U && ie[51] == 0x04U && ie[52] == 0x60U &&
              ie[60] == 0x80U && ie[62] == 0xFAU && ie[63] == 0xFFU && ie[64] == 0xFAU && ie[66] == 0xDDU,
              "R0.9.13.0 Assoc IEs: HE Capabilities (255/35, len 22) after VHT, before WMM: 40/80 MHz 5 GHz, LDPC, MCS 0-11 2SS, 16 us padding");
        check(mt7922_connac_parse_peer_caps(apie, sizeof(apie), &pc) == 0 && pc.he && pc.he_op &&
              pc.he_mac[0] == 0x09U && pc.he_phy[0] == 0x04U && pc.he_rx80 == 0xFFAAU &&
              pc.he_params == 0x01F424UL && pc.he_color == 0x05U &&
              mt7922_connac_he_mcs_min(pc.he_rx80, MT7922_CONNAC_HE_MAP_2SS) == 0xFFFAU &&
              mt7922_connac_he_mcs_min(0xFFF5U, MT7922_CONNAC_HE_MAP_2SS) == 0xFFF5U,
              "R0.9.13.0 AP HE Capabilities/Operation parsed, HE-MCS map limited to 2 streams");
        check(mt7922_connac_build_uni_bss_he(hb, sizeof(hb), 0U, (MT7922_FW_U16)((pc.he_params >> 4) & 0x3FFUL),
                  (MT7922_FW_U8)(pc.he_params & 7UL), 0xFFFAU, 1, 5U, &hl) == 0 && hl == 28UL &&
              hb[4] == 5U && hb[6] == 16U && hb[8] == 0x42U && hb[9] == 0x03U && hb[10] == 4U &&
              hb[12] == 0xFAU && hb[14] == 0xFFU && hb[20] == 4U && hb[22] == 8U && hb[24] == 1U && hb[25] == 5U,
              "R0.9.13.0 BSS_INFO HE_BASIC (5): RTS threshold 0x342, PE 4, MCS map; BSS_COLOR (4) enabled, color 5");
        memset(&r, 0, sizeof(r));
        r.wcid = 1U; r.enable = 1; r.with_basic = 1; r.with_sta_tlv = 1; r.ht = 1; r.vht = 1; r.he = 1;
        r.phy_type = 0x08U;
        for (k = 0; k < 6UL; ++k) r.he_mac[k] = pc.he_mac[k];
        for (k = 0; k < 11UL; ++k) r.he_phy[k] = pc.he_phy[k];
        r.he_mcs80 = 0xFFFAU;
        check(mt7922_connac_build_sta_rec(sr, sizeof(sr), &r, &sl) == 0, "R0.9.13.0 STA_REC with HE builds");
        for (pos = 8UL; pos + 4UL <= sl; ) {
            MT7922_FW_U32 t = (MT7922_FW_U32)sr[pos + 2] | ((MT7922_FW_U32)sr[pos + 3] << 8);
            if (sr[pos] == 0x0DU) break;
            if (sr[pos] == 0x0EU && t == 28UL && le32(sr + pos + 4) == 0x0002264DUL &&
                sr[pos + 10] == 2U && sr[pos + 18] == 2U && sr[pos + 20] == 0xFAU) found14 = 1UL;
            if (sr[pos] == 0x19U && t == 28UL && sr[pos + 4] == 0x09U && sr[pos + 10] == 0x04U &&
                sr[pos + 21] == 2U && sr[pos + 22] == 0xFAU) found25 = 1UL;
            if (sr[pos] == 0x15U) phy = sr[pos + 6];
            if (t == 0UL) break;
            pos += t;
        }
        check(found14 && found25 && phy == 0x78UL && sl <= MT7922_CONNAC_STA_REC_MAX_BYTES,
              "R0.9.13.0 STA_REC_HE (14, he_cap HTC/BSR/OM/LDPC/STBC/1LTF/NDP, bw_set, pkt_ext 2) + STA_REC_HE_V2 (25), PHY type 0x78");
    }
    if (failures) return 1;
    printf("All Connac2 transport tests passed.\n");
    return 0;
}
