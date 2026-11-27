/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>
#include "mt7922_fw.h"

#define MT7922_LOG_FILE "MT7922FWCHK.LOG"

static FILE *gLogFile = 0;

/* Duplicate the complete console output into a run-specific log file. */
static void LogPrintf(const char *format, ...)
{
    char buffer[1024];
    va_list args;

    va_start(args, format);
    vsprintf(buffer, format, args);
    va_end(args);

    fputs(buffer, stdout);
    fflush(stdout);
    if (gLogFile != 0) {
        fputs(buffer, gLogFile);
        fflush(gLogFile);
    }
}

static void LogStart(void)
{
    time_t now;
    struct tm *local;

    gLogFile = fopen(MT7922_LOG_FILE, "w");
    if (gLogFile == 0) {
        fprintf(stderr, "WARN: %s konnte nicht angelegt werden.\n", MT7922_LOG_FILE);
        return;
    }

    fprintf(gLogFile, "============================================================\n");
    fprintf(gLogFile, "MT7922FWCHK R0.5 - Firmware-Pruefprotokoll\n");
    now = time(0);
    local = localtime(&now);
    if (local != 0) {
        fprintf(gLogFile, "Start: %04d-%02d-%02d %02d:%02d:%02d\n",
                local->tm_year + 1900, local->tm_mon + 1, local->tm_mday,
                local->tm_hour, local->tm_min, local->tm_sec);
    }
    fprintf(gLogFile, "Ausgabe wird parallel auf dem Bildschirm angezeigt.\n");
    fprintf(gLogFile, "============================================================\n\n");
    fflush(gLogFile);
}

static int FinishProgram(int result)
{
    LogPrintf("\nErgebnis: %s (Exitcode %d)\n",
              result == 0 ? "ERFOLGREICH" : "FEHLER", result);
    if (gLogFile != 0) {
        LogPrintf("Protokolldatei: %s\n", MT7922_LOG_FILE);
        fclose(gLogFile);
        gLogFile = 0;
    } else {
        LogPrintf("WARNUNG: Es wurde keine Protokolldatei erstellt.\n");
    }
    return result;
}

#define printf LogPrintf

static MT7922_FW_U8 *ReadFile(const char *path, MT7922_FW_U32 *length)
{
    FILE *f;
    long size;
    MT7922_FW_U8 *data;
    size_t got;
    f = fopen(path, "rb");
    if (f == 0) return 0;
    if (fseek(f, 0L, SEEK_END) != 0) { fclose(f); return 0; }
    size = ftell(f);
    if (size <= 0 || fseek(f, 0L, SEEK_SET) != 0) {
        fclose(f); return 0;
    }
    data = (MT7922_FW_U8 *)malloc((size_t)size);
    if (data == 0) { fclose(f); return 0; }
    got = fread(data, 1, (size_t)size, f);
    if (got != (size_t)size || ferror(f)) {
        free(data); fclose(f); return 0;
    }
    fclose(f);
    *length = (MT7922_FW_U32)size;
    return data;
}

static void PrintImage(const char *name, const MT7922_FW_IMAGE_INFO *info)
{
    MT7922_FW_U32 i;
    printf("%s: size=%lu CRC32=%08lX regions=%lu data=%lu transfer=%lu\n",
           name, (unsigned long)info->file_size, (unsigned long)info->crc32,
           (unsigned long)info->region_count, (unsigned long)info->data_bytes,
           (unsigned long)info->transfer_bytes);
    printf("  version=%s build=%s table-offset=0x%08lX\n",
           info->version, info->build_date, (unsigned long)info->table_offset);
    for (i = 0; i < info->region_count; ++i) {
        const MT7922_FW_REGION *r = &info->region[i];
        printf("  region %lu: file+0x%08lX len=0x%08lX addr=0x%08lX feature=0x%02X mode=0x%08lX chunks=%lu\n",
               (unsigned long)i, (unsigned long)r->offset,
               (unsigned long)r->length, (unsigned long)r->address,
               (unsigned int)r->feature, (unsigned long)r->mode,
               (unsigned long)mt7922_fw_count_chunks(r->length));
        if (r->feature & MT7922_FW_FEATURE_NON_DL)
            printf("    NON_DL: metadata/payload region is skipped by the device downloader.\n");
    }
    printf("  NOTE: parsed and planned only; no PCI/DMA/MMIO access.\n");
}

int main(int argc, char **argv)
{
    const char *patch_path;
    const char *ram_path;
    MT7922_FW_U8 *patch, *ram;
    MT7922_FW_U32 patch_length, ram_length;
    MT7922_FW_IMAGE_INFO patch_info, ram_info;
    int rc;
    LogStart();
    printf("Protokoll: %s (wird bei jedem Start neu angelegt)\n", MT7922_LOG_FILE);
    patch_path = argc > 1 ? argv[1] : "..\\firmware\\mediatek\\WIFI_MT7922_patch_mcu_1_1_hdr.bin";
    ram_path = argc > 2 ? argv[2] : "..\\firmware\\mediatek\\WIFI_RAM_CODE_MT7922_1.bin";
    printf("Patch-Datei: %s\n", patch_path);
    printf("RAM-Datei:   %s\n", ram_path);
    patch = ReadFile(patch_path, &patch_length);
    if (patch == 0) { printf("Cannot read patch file: %s\n", patch_path); return FinishProgram(2); }
    ram = ReadFile(ram_path, &ram_length);
    if (ram == 0) { printf("Cannot read RAM file: %s\n", ram_path); free(patch); return FinishProgram(3); }
    rc = mt7922_fw_parse_patch(patch, patch_length, &patch_info);
    if (rc != 0) { printf("Patch format rejected: %d\n", rc); free(patch); free(ram); return FinishProgram(4); }
    rc = mt7922_fw_parse_ram(ram, ram_length, &ram_info);
    if (rc != 0) { printf("RAM format rejected: %d\n", rc); free(patch); free(ram); return FinishProgram(5); }
    printf("MT7922 firmware parser R0.5\n");
    PrintImage("ROM patch", &patch_info);
    PrintImage("WM RAM", &ram_info);
    printf("WM start: option=0x%08lX override-address=0x%08lX\n",
           (unsigned long)ram_info.start_option, (unsigned long)ram_info.start_address);
    printf("Parser-only check: no PCI/DMA/MMIO access and no firmware is loaded by this utility. Use MT7922FWLOAD.EXE for the hardware transport.\n");
    free(patch);
    free(ram);
    return FinishProgram(0);
}
