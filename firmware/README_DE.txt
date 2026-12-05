MT7922 Firmwaredateien - NICHT in diesem Paket
(c) Sigurd Fastenrath - 2026

Die beiden MediaTek-Firmwaredateien liegen aus Lizenzgruenden nicht im Quellpaket.
Sie stammen aus linux-firmware (Verzeichnis mediatek/) und muessen unveraendert
hier abgelegt werden, wenn die Host-Tests test_fw / check_r0912 / check_r0898 /
check_r027 laufen oder MT7922FWLOAD sie laden soll:

  firmware\mediatek\WIFI_MT7922_patch_mcu_1_1_hdr.bin
    Groesse: 137632 Bytes   CRC32: 4593F5A5   Patch-Version: 20250523103150a

  firmware\mediatek\WIFI_RAM_CODE_MT7922_1.bin
    Groesse: 1018820 Bytes  CRC32: 2144DF1C   WM-Build: 20250523103234

Pruefung vor dem Laden (laedt nichts): MT7922FWCHK.EXE.
Neuere Firmwarestaende aus linux-firmware koennen andere Groessen/CRC haben und sind
mit diesem Treiber nicht getestet.

Lizenz: LICENCE.mediatek aus linux-firmware. Den Originaltext lesen, bevor die Dateien
weitergegeben werden; er liegt diesem Paket nicht bei und wurde fuer dieses Paket
nicht ausgewertet. [UNGEPRUEFT]

Ohne diese Dateien laufen alle uebrigen Host-Tests; die firmwareabhaengigen werden
uebersprungen und als SKIPPED ausgewiesen.
