/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_IDS_H
#define MT7922_IDS_H

/* ASUS ROG Zephyrus G14 GA403UI adapter, as reported by the user. */
#define MT7922_VENDOR_ID          0x14C3u
#define MT7922_DEVICE_ID          0x0616u
#define MT7922_SUBVENDOR_ID       0x105Bu
#define MT7922_SUBDEVICE_ID       0xE0DFu
#define MT7922_REVISION           0x00u

/* Firmware names used by the Linux mt7921e driver family.
 * Firmware payloads are intentionally not bundled in this project. */
#define MT7922_ROM_PATCH_FILE     "WIFI_MT7922_patch_mcu_1_1_hdr.bin"
#define MT7922_WM_FIRMWARE_FILE   "WIFI_RAM_CODE_MT7922_1.bin"

#endif /* MT7922_IDS_H */
