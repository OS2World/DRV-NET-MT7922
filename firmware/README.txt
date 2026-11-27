MT7922 firmware - not included / nicht enthalten
(c) Sigurd Fastenrath - 2026

EN: Put these two files from MediaTek unchanged into firmware\mediatek\
    (next to the os2 folder, MT7922FWLOAD looks for ..\firmware\mediatek\):

DE: Diese zwei Dateien von MediaTek unveraendert nach firmware\mediatek\
    legen (neben dem Ordner os2; MT7922FWLOAD sucht ..\firmware\mediatek\):

  WIFI_MT7922_patch_mcu_1_1_hdr.bin   tested/getestet: 137632 bytes,
                                      CRC32 4593F5A5, version 20250523103150a
  WIFI_RAM_CODE_MT7922_1.bin          tested/getestet: 1018820 bytes,
                                      CRC32 2144DF1C, build 20250523103234

Source / Quelle: linux-firmware, folder "mediatek"
  https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git

Licence / Lizenz: LICENCE.mediatek (top folder of linux-firmware). It allows
use and redistribution for devices with MediaTek chipsets. Keep an unchanged
copy of LICENCE.mediatek next to the files when you pass them on.
Erlaubt Nutzung und Weitergabe fuer Geraete mit MediaTek-Chipsatz; bei
Weitergabe LICENCE.mediatek unveraendert beilegen.

Other firmware versions may work but are untested.
Andere Firmwareversionen koennen funktionieren, sind aber nicht getestet.
MT7922FWCHK.EXE checks the files without touching the hardware.
