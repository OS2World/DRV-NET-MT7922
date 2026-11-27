/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include "mt7922_fw.h"

static MT7922_FW_U32 get_be32(const MT7922_FW_U8 *p)
{
    return ((MT7922_FW_U32)p[0] << 24) | ((MT7922_FW_U32)p[1] << 16) |
           ((MT7922_FW_U32)p[2] << 8) | (MT7922_FW_U32)p[3];
}

static MT7922_FW_U32 get_le32(const MT7922_FW_U8 *p)
{
    return (MT7922_FW_U32)p[0] | ((MT7922_FW_U32)p[1] << 8) |
           ((MT7922_FW_U32)p[2] << 16) | ((MT7922_FW_U32)p[3] << 24);
}

static void put_le32(MT7922_FW_U8 *p, MT7922_FW_U32 v)
{
    p[0] = (MT7922_FW_U8)v;
    p[1] = (MT7922_FW_U8)(v >> 8);
    p[2] = (MT7922_FW_U8)(v >> 16);
    p[3] = (MT7922_FW_U8)(v >> 24);
}

static MT7922_FW_U32 min_u32(MT7922_FW_U32 a, MT7922_FW_U32 b)
{
    return a < b ? a : b;
}

MT7922_FW_U32 mt7922_fw_crc32(const MT7922_FW_U8 *data, MT7922_FW_U32 length)
{
    MT7922_FW_U32 crc = 0xFFFFFFFFUL;
    MT7922_FW_U32 i;
    unsigned int bit;
    if (data == 0) return 0;
    for (i = 0; i < length; ++i) {
        crc ^= data[i];
        for (bit = 0; bit < 8U; ++bit)
            crc = (crc >> 1) ^ ((crc & 1UL) ? 0xEDB88320UL : 0UL);
    }
    return crc ^ 0xFFFFFFFFUL;
}

MT7922_FW_U32 mt7922_fw_count_chunks(MT7922_FW_U32 length)
{
    if (length == 0) return 0;
    return (length + MT7922_FW_CHUNK_SIZE - 1UL) / MT7922_FW_CHUNK_SIZE;
}

int mt7922_fw_parse_patch(const MT7922_FW_U8 *data, MT7922_FW_U32 length,
                          MT7922_FW_IMAGE_INFO *info)
{
    MT7922_FW_U32 count, i;
    MT7922_FW_U32 table_end;
    if (data == 0 || info == 0 || length < MT7922_FW_PATCH_HEADER_SIZE)
        return -1;
    if (data[16] != 'A' || data[17] != 'L' || data[18] != 'P' || data[19] != 'S')
        return -2;
    count = get_be32(data + 44);
    if (count == 0 || count > MT7922_FW_MAX_REGIONS)
        return -3;
    if (count > (0xFFFFFFFFUL - MT7922_FW_PATCH_HEADER_SIZE) / MT7922_FW_PATCH_SECTION_SIZE)
        return -4;
    table_end = MT7922_FW_PATCH_HEADER_SIZE + count * MT7922_FW_PATCH_SECTION_SIZE;
    if (table_end > length) return -5;

    info->file_size = length;
    info->region_count = count;
    info->data_bytes = 0;
    info->transfer_bytes = 0;
    info->table_offset = MT7922_FW_PATCH_HEADER_SIZE;
    info->start_address = 0;
    info->start_option = 0;
    info->crc32 = mt7922_fw_crc32(data, length);
    for (i = 0; i < 16U; ++i) info->version[i] = (char)data[i];
    info->version[16] = 0;
    info->build_date[0] = 0;

    for (i = 0; i < count; ++i) {
        const MT7922_FW_U8 *sec = data + MT7922_FW_PATCH_HEADER_SIZE + i * MT7922_FW_PATCH_SECTION_SIZE;
        MT7922_FW_U32 type = get_be32(sec);
        MT7922_FW_U32 offset = get_be32(sec + 4);
        MT7922_FW_U32 section_size = get_be32(sec + 8);
        MT7922_FW_U32 address = get_be32(sec + 12);
        MT7922_FW_U32 data_length = get_be32(sec + 16);
        MT7922_FW_U32 sec_info = get_be32(sec + 20);
        MT7922_FW_U32 mode = MT7922_FW_MODE_NEED_RSP;
        MT7922_FW_U32 enc_type = (sec_info >> 24) & 0xFFUL;
        if ((type & 0xFFFFUL) != 2UL || data_length == 0 || section_size < data_length)
            return -6;
        if (offset < table_end || offset > length || section_size > length - offset ||
            data_length > section_size)
            return -7;
        if (address > 0xFFFFFFFFUL - data_length)
            return -8;
        if (sec_info == 0xFFFFFFFFUL || enc_type == 0UL) {
            /* PATCH_SEC_NOT_SUPPORT and explicit plain sections need no crypto flags. */
        } else if (enc_type == 1UL) {
            mode |= MT7922_FW_MODE_ENCRYPT | MT7922_FW_MODE_RESET_SEC_IV;
            mode |= sec_info & 0x00000006UL;
        } else if (enc_type == 2UL) {
            mode |= MT7922_FW_MODE_ENCRYPT | MT7922_FW_MODE_RESET_SEC_IV |
                    MT7922_FW_MODE_ENCRY_MODE_SEL;
        } else if (enc_type != 0UL) {
            return -9;
        }
        info->region[i].offset = offset;
        info->region[i].length = data_length;
        info->region[i].address = address;
        info->region[i].feature = 0;
        info->region[i].mode = mode;
        info->data_bytes += data_length;
        info->transfer_bytes += data_length;
        if (i == 0) info->start_address = address;
    }
    return 0;
}

int mt7922_fw_parse_ram(const MT7922_FW_U8 *data, MT7922_FW_U32 length,
                        MT7922_FW_IMAGE_INFO *info)
{
    const MT7922_FW_U8 *trailer;
    MT7922_FW_U32 count, table_offset, data_offset, i;
    if (data == 0 || info == 0 || length < MT7922_FW_RAM_TRAILER_SIZE)
        return -1;
    trailer = data + length - MT7922_FW_RAM_TRAILER_SIZE;
    count = trailer[2];
    if (count == 0 || count > MT7922_FW_MAX_REGIONS)
        return -2;
    if (count > (length - MT7922_FW_RAM_TRAILER_SIZE) / MT7922_FW_RAM_REGION_SIZE)
        return -3;
    table_offset = length - MT7922_FW_RAM_TRAILER_SIZE - count * MT7922_FW_RAM_REGION_SIZE;
    data_offset = 0;
    info->file_size = length;
    info->region_count = count;
    info->data_bytes = 0;
    info->transfer_bytes = 0;
    info->table_offset = table_offset;
    info->start_address = 0;
    info->start_option = 0;
    info->crc32 = mt7922_fw_crc32(data, length);
    for (i = 0; i < 10U; ++i) info->version[i] = (char)trailer[7U + i];
    info->version[10] = 0;
    for (i = 0; i < 15U; ++i) info->build_date[i] = (char)trailer[17U + i];
    info->build_date[15] = 0;

    for (i = 0; i < count; ++i) {
        const MT7922_FW_U8 *region = data + table_offset + i * MT7922_FW_RAM_REGION_SIZE;
        MT7922_FW_U32 address = get_le32(region + 16);
        MT7922_FW_U32 region_length = get_le32(region + 20);
        MT7922_FW_U8 feature = region[24];
        MT7922_FW_U32 mode = MT7922_FW_MODE_NEED_RSP;
        if (region_length == 0 || data_offset > table_offset || region_length > table_offset - data_offset)
            return -4;
        if (address > 0xFFFFFFFFUL - region_length)
            return -5;
        if (feature & MT7922_FW_FEATURE_ENCRYPT)
            mode |= MT7922_FW_MODE_ENCRYPT | MT7922_FW_MODE_RESET_SEC_IV;
        mode |= (MT7922_FW_U32)(feature & MT7922_FW_FEATURE_KEY_MASK);
        if (feature & MT7922_FW_FEATURE_ENCRY_MODE)
            mode |= MT7922_FW_MODE_ENCRY_MODE_SEL;
        info->region[i].offset = data_offset;
        info->region[i].length = region_length;
        info->region[i].address = address;
        info->region[i].feature = feature;
        info->region[i].mode = mode;
        if ((feature & MT7922_FW_FEATURE_NON_DL) == 0)
            info->transfer_bytes += region_length;
        if (feature & MT7922_FW_FEATURE_OVERRIDE_ADDR) {
            info->start_address = address;
            info->start_option |= MT7922_FW_START_OVERRIDE;
        }
        data_offset += region_length;
    }
    info->data_bytes = data_offset;
    return 0;
}

static int send_u32x3(const MT7922_FW_TRANSPORT *t, enum MT7922_FW_COMMAND cmd,
                      MT7922_FW_U32 a, MT7922_FW_U32 b, MT7922_FW_U32 c)
{
    MT7922_FW_U8 payload[12];
    put_le32(payload, a);
    put_le32(payload + 4, b);
    put_le32(payload + 8, c);
    return t->send_command(t->context, cmd, payload, 12UL, 1);
}

static int send_firmware_region(const MT7922_FW_U8 *image,
                                const MT7922_FW_REGION *region,
                                const MT7922_FW_TRANSPORT *transport)
{
    MT7922_FW_U32 offset = 0;
    while (offset < region->length) {
        MT7922_FW_U32 n = min_u32(MT7922_FW_CHUNK_SIZE, region->length - offset);
        int rc = transport->send_firmware_chunk(transport->context,
                                                image + region->offset + offset, n);
        if (rc != 0) return rc;
        offset += n;
    }
    return 0;
}

int mt7922_fw_download(const MT7922_FW_U8 *patch, MT7922_FW_U32 patch_length,
                       const MT7922_FW_U8 *ram, MT7922_FW_U32 ram_length,
                       const MT7922_FW_TRANSPORT *transport)
{
    MT7922_FW_IMAGE_INFO patch_info, ram_info;
    MT7922_FW_U8 payload[4];
    MT7922_FW_U32 i;
    int rc, sem_acquired = 0;
    if (transport == 0 || transport->send_command == 0 ||
        transport->send_firmware_chunk == 0 || transport->wait_firmware_ready == 0)
        return -1;
    rc = mt7922_fw_parse_patch(patch, patch_length, &patch_info);
    if (rc != 0) return -10 + rc;
    rc = mt7922_fw_parse_ram(ram, ram_length, &ram_info);
    if (rc != 0) return -20 + rc;

    /* PATCH_SEM_GET is represented by operation 1 in the mt76 Connac protocol. */
    put_le32(payload, 1UL);
    rc = transport->send_command(transport->context, MT7922_FW_CMD_PATCH_SEMAPHORE,
                                 payload, 4UL, 1);
    if (rc == MT7922_FW_PATCH_ALREADY_LOADED) {
        /* The transport decoded PATCH_IS_DL: no upload and no semaphore release. */
        sem_acquired = 0;
        goto download_ram;
    }
    if (rc != 0) return -30;
    sem_acquired = 1;

    for (i = 0; i < patch_info.region_count; ++i) {
        const MT7922_FW_REGION *r = &patch_info.region[i];
        enum MT7922_FW_COMMAND cmd = (r->address == 0x00900000UL) ?
            MT7922_FW_CMD_PATCH_START : MT7922_FW_CMD_TARGET_ADDRESS_LENGTH;
        rc = send_u32x3(transport, cmd, r->address, r->length, r->mode);
        if (rc != 0) goto out;
        rc = send_firmware_region(patch, r, transport);
        if (rc != 0) goto out;
    }
    payload[0] = 0; payload[1] = 0; payload[2] = 0; payload[3] = 0;
    rc = transport->send_command(transport->context, MT7922_FW_CMD_PATCH_FINISH,
                                 payload, 4UL, 1);
    if (rc != 0) goto out;

    /* Linux mt76 releases the ROM-patch semaphore before loading WM RAM. */
    put_le32(payload, 0UL); /* PATCH_SEM_RELEASE */
    rc = transport->send_command(transport->context, MT7922_FW_CMD_PATCH_SEMAPHORE,
                                 payload, 4UL, 1);
    if (rc != 0) goto out;
    sem_acquired = 0;

download_ram:
    for (i = 0; i < ram_info.region_count; ++i) {
        const MT7922_FW_REGION *r = &ram_info.region[i];
        if (r->feature & MT7922_FW_FEATURE_NON_DL)
            continue;
        rc = send_u32x3(transport, (r->address == 0x00900000UL) ?
                        MT7922_FW_CMD_PATCH_START : MT7922_FW_CMD_TARGET_ADDRESS_LENGTH,
                        r->address, r->length, r->mode);
        if (rc != 0) goto out;
        rc = send_firmware_region(ram, r, transport);
        if (rc != 0) goto out;
    }
    if (ram_info.start_option & MT7922_FW_START_OVERRIDE) {
        MT7922_FW_U8 start_payload[8];
        put_le32(start_payload, ram_info.start_option);
        put_le32(start_payload + 4, ram_info.start_address);
        rc = transport->send_command(transport->context, MT7922_FW_CMD_FIRMWARE_START,
                                     start_payload, 8UL, 1);
    } else {
        MT7922_FW_U8 start_payload[8];
        put_le32(start_payload, ram_info.start_option);
        put_le32(start_payload + 4, 0UL);
        rc = transport->send_command(transport->context, MT7922_FW_CMD_FIRMWARE_START,
                                     start_payload, 8UL, 1);
    }
    if (rc != 0) goto out;
    rc = transport->wait_firmware_ready(transport->context, 1500UL);

out:
    if (sem_acquired) {
        put_le32(payload, 0UL); /* PATCH_SEM_RELEASE */
        if (transport->send_command(transport->context, MT7922_FW_CMD_PATCH_SEMAPHORE,
                                    payload, 4UL, 1) != 0 && rc == 0)
            rc = -40;
    }
    return rc;
}
