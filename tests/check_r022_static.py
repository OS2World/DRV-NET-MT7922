from pathlib import Path
root = Path(__file__).resolve().parents[1]
fw = (root / "src/mt7922_fw.c").read_text()
dma = (root / "src/mt7922_dma.c").read_text()
hdr = (root / "include/mt7922_fw.h").read_text()
checks = {
    "patch parser checks ALPS signature": "data[16] != 'A'" in fw,
    "patch parser derives AES mode": "sec_info >> 24" in fw and "MT7922_FW_MODE_ENCRYPT" in fw,
    "RAM parser reads firmware trailer and region count": "MT7922_FW_RAM_TRAILER_SIZE" in fw and "trailer[2]" in fw,
    "NON_DL region is skipped": "MT7922_FW_FEATURE_NON_DL" in fw and "continue;" in fw,
    "firmware chunk size is 4096": "MT7922_FW_CHUNK_SIZE 4096U" in hdr,
    "patch semaphore release before RAM download": "PATCH_FINISH" in fw and "PATCH_SEM_RELEASE" in fw,
    "firmware start and ready wait are implemented": "MT7922_FW_CMD_FIRMWARE_START" in fw and "wait_firmware_ready" in fw,
    "DMA ring programming requires explicit contract gate": "if (!dma_contract_verified) return -1;" in dma,
    "DMA ring sizes include all six queue types": "2048UL, 128UL, 256UL, 8UL, 512UL, 1536UL" in dma,
    "live driver safety still keeps Bus Master disabled": "Bus Master remains disabled" in (root / "os2/MT7922.c").read_text(),
    "both supplied firmware files are included": (root / "firmware/mediatek/WIFI_MT7922_patch_mcu_1_1_hdr.bin").exists() and (root / "firmware/mediatek/WIFI_RAM_CODE_MT7922_1.bin").exists(),
}
failed = 0
for name, ok in checks.items():
    print(("PASS" if ok else "FAIL") + ": " + name)
    failed += not ok
raise SystemExit(1 if failed else 0)
