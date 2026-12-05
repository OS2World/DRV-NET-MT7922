/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_IDS_H
#define MT7922_IDS_H

/* ASUS ROG Zephyrus G14 GA403UI adapter, as reported by the user. */
#define MT7922_VENDOR_ID          0x14C3u
#define MT7922_DEVICE_ID          0x0616u
#define MT7922_SUBVENDOR_ID       0x105Bu
#define MT7922_SUBDEVICE_ID       0xE0DFu
#define MT7922_REVISION           0x00u

/* 1.2 GA: every PCI ID that the public databases list for the MT7922 chip (same silicon, same firmware).
 * Only 14C3:0616 with subsystem 105B:E0DF (ASUS ROG Zephyrus G14 GA403UI) was tested - every other
 * board is accepted on its own risk (the licence page of the setup says so). Subsystem IDs are not checked:
 * OEM, AMD RZ616 and AzureWave modules carry their own subsystem IDs.
 * Sources: pci-ids.ucw.cz (14C3:0616, 14C3:7922), Linux mt76 mt7921/pci.c (14C3:0616, 14C3:7922,
 * 0B48:7922 = vendor ITTIM, Redmi Book Pro 15 2023, acked on linux-wireless 11/2023).
 * NOT in the list on purpose: 14C3:7961 and 14C3:0608 (MT7921 / MT7921K = RZ608, other firmware),
 * 14C3:7920 (MT7920), 14C3:7925 and 14C3:0717 (MT7925, Wi-Fi 7) - other chips. */
#define MT7922_ALT_VENDOR_ITTIM   0x0B48u
#define MT7922_DEVICE_ID_ALT      0x7922u
#define MT7922_PCI_ID_COUNT       3
#define MT7922_PCI_ID_TABLE_INIT  { { 0x14C3u, 0x0616u }, { 0x14C3u, 0x7922u }, { 0x0B48u, 0x7922u } }
#define MT7922_HW_CHIPID_MT7922   0x7922u

typedef struct { unsigned short vendor; unsigned short device; } MT7922_PCI_ID_ENTRY;

/* Firmware names used by the Linux mt7921e driver family.
 * Firmware payloads are intentionally not bundled in this project. */
#define MT7922_ROM_PATCH_FILE     "WIFI_MT7922_patch_mcu_1_1_hdr.bin"
#define MT7922_WM_FIRMWARE_FILE   "WIFI_RAM_CODE_MT7922_1.bin"

#endif /* MT7922_IDS_H */
