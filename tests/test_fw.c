#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mt7922_fw.h"

static int failures = 0;
static int commands[8];
static MT7922_FW_U32 chunk_count = 0;
static MT7922_FW_U32 chunk_bytes = 0;
static int ready_count = 0;
static int sem_get_count = 0;
static int sem_release_count = 0;
static int sem_bad_value = 0;

static int check(int ok, const char *name)
{
    if (!ok) { printf("FAIL: %s\n", name); ++failures; }
    else printf("PASS: %s\n", name);
    return ok ? 0 : 1;
}

static MT7922_FW_U8 *read_file(const char *path, MT7922_FW_U32 *length)
{
    FILE *f = fopen(path, "rb");
    long n;
    MT7922_FW_U8 *p;
    size_t got;
    if (!f) return 0;
    fseek(f, 0L, SEEK_END); n = ftell(f); fseek(f, 0L, SEEK_SET);
    if (n <= 0) { fclose(f); return 0; }
    p = (MT7922_FW_U8 *)malloc((size_t)n);
    if (!p) { fclose(f); return 0; }
    got = fread(p, 1, (size_t)n, f); fclose(f);
    if (got != (size_t)n) { free(p); return 0; }
    *length = (MT7922_FW_U32)n;
    return p;
}

static int mock_command(void *ctx, enum MT7922_FW_COMMAND cmd,
                        const MT7922_FW_U8 *payload, MT7922_FW_U32 len,
                        int wait_response)
{
    unsigned long op;
    (void)ctx; (void)wait_response;
    if ((unsigned int)cmd < 8U) commands[(unsigned int)cmd]++;
    if (cmd == MT7922_FW_CMD_PATCH_SEMAPHORE) {
        if (payload == 0 || len != 4UL) return -1;
        op = (unsigned long)payload[0] | ((unsigned long)payload[1] << 8) |
             ((unsigned long)payload[2] << 16) | ((unsigned long)payload[3] << 24);
        if (op == 1UL) ++sem_get_count;
        else if (op == 0UL) ++sem_release_count;
        else sem_bad_value = 1;
    }
    return 0;
}

static int mock_chunk(void *ctx, const MT7922_FW_U8 *data, MT7922_FW_U32 len)
{
    (void)ctx;
    if (data == 0 || len == 0 || len > MT7922_FW_CHUNK_SIZE) return -1;
    ++chunk_count; chunk_bytes += len;
    return 0;
}

static int mock_ready(void *ctx, MT7922_FW_U32 timeout)
{
    (void)ctx;
    if (timeout != 1500UL) return -1;
    ++ready_count;
    return 0;
}

int main(void)
{
    MT7922_FW_U8 *patch, *ram;
    MT7922_FW_U32 patch_len, ram_len;
    MT7922_FW_IMAGE_INFO p, r;
    MT7922_FW_TRANSPORT t;
    int rc;
    patch = read_file("firmware/mediatek/WIFI_MT7922_patch_mcu_1_1_hdr.bin", &patch_len);
    ram = read_file("firmware/mediatek/WIFI_RAM_CODE_MT7922_1.bin", &ram_len);
    if (!patch || !ram) { printf("Firmware test files missing\n"); return 2; }
    check(mt7922_fw_parse_patch(patch, patch_len, &p) == 0, "patch header parses");
    check(p.region_count == 1UL && p.region[0].address == 0x00900000UL &&
          p.region[0].offset == 0xA0UL && p.region[0].length == 0x21900UL,
          "patch section address/offset/length match actual file");
    check(p.region[0].mode == 0x80000009UL,
          "ROM patch AES mode and reset-IV flag decoded from sec_key_idx");
    check(mt7922_fw_parse_ram(ram, ram_len, &r) == 0, "WM trailer and region table parse");
    check(r.region_count == 6UL && r.data_bytes == 0xF8A20UL,
          "six WM regions and concatenated payload length match");
    check(r.transfer_bytes == 0xBC3D0UL &&
          (r.region[5].feature & MT7922_FW_FEATURE_NON_DL) != 0,
          "NON_DL sixth region excluded from device transfer");
    check(r.start_address == 0x0091B000UL && r.start_option == MT7922_FW_START_OVERRIDE,
          "WM override start address derived from feature flag");
    check(mt7922_fw_crc32(patch, patch_len) == 0x4593F5A5UL,
          "patch CRC32 matches known uploaded binary");
    check(mt7922_fw_crc32(ram, ram_len) == 0x2144DF1CUL,
          "WM CRC32 matches known uploaded binary");

    memset(commands, 0, sizeof(commands));
    chunk_count = 0; chunk_bytes = 0; ready_count = 0;
    sem_get_count = sem_release_count = sem_bad_value = 0;
    t.context = 0; t.send_command = mock_command;
    t.send_firmware_chunk = mock_chunk; t.wait_firmware_ready = mock_ready;
    rc = mt7922_fw_download(patch, patch_len, ram, ram_len, &t);
    check(rc == 0, "firmware state machine completes against mock transport");
    check(commands[MT7922_FW_CMD_PATCH_SEMAPHORE] == 2 &&
          sem_get_count == 1 && sem_release_count == 1 && !sem_bad_value,
          "patch semaphore uses GET=1 and RELEASE=0 exactly once each");
    check(commands[MT7922_FW_CMD_PATCH_START] == 1 &&
          commands[MT7922_FW_CMD_PATCH_FINISH] == 1,
          "ROM patch start and finish commands sequenced");
    check(commands[MT7922_FW_CMD_TARGET_ADDRESS_LENGTH] == 5,
          "five downloadable WM target-address/length commands sequenced");
    check(commands[MT7922_FW_CMD_FIRMWARE_START] == 1 && ready_count == 1,
          "WM start and readiness poll sequenced");
    check(chunk_bytes == p.transfer_bytes + r.transfer_bytes,
          "only downloadable patch and WM payload bytes passed to chunk transport");
    free(patch); free(ram);
    if (failures) return 1;
    printf("All MT7922 R0.5 firmware-core tests passed.\n");
    return 0;
}
