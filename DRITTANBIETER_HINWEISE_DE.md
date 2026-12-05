# Drittanbieter-Hinweise – MT7922 OS/2-WLAN-Treiber (Open-Source-Paket 1.2 GA)

(c) Sigurd Fastenrath - 2026

Treiber (`os2/`, `src/`, `include/`), Werkzeuge (`tools/`), Tests und Dokumentation sind eigene Arbeit und stehen unter der BSD-2-Clause-Lizenz (`LICENSE`). Diese Datei nennt alle fremden Bestandteile und Quellen, die im Paket liegen oder bei der Entwicklung als Vorlage dienten, mit ihren Lizenzbedingungen. Einzelheiten zur Prüfung stehen in `docs/LIZENZ_UND_RECHTEPRUEFUNG_DE.md`.

## 1. Linux mt76 (Referenz für Register, Befehle und Abläufe)

Für die Hardware-Schnittstelle des MT7922 (Registeradressen, MCU-Befehlsnummern, TLV- und Descriptor-Formate, Reihenfolge von Reset, Firmware-Start und DMA-Initialisierung) diente der Linux-Treiber mt76 (`drivers/net/wireless/mediatek/mt76/`, Teile mt76, mt76_connac, mt792x, mt7921) als Referenz. Der Treiber ist eine eigenständige C89-Neuschreibung für OS/2 und DRV32. Es wurde kein Linux-Quelltext kopiert. Weil Registerkarte und Abläufe aber diesem Vorbild folgen, wird der Hinweis der ISC-Lizenz vorsorglich wiedergegeben:

```
Copyright (C) 2016 Felix Fietkau <nbd@nbd.name>
Copyright (C) 2019-2021 MediaTek Inc.
and the other contributors to the Linux mt76 driver

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

## 2. MediaTek-Firmware (nicht im Paket)

`WIFI_MT7922_patch_mcu_1_1_hdr.bin` und `WIFI_RAM_CODE_MT7922_1.bin` stammen aus linux-firmware und gehören MediaTek Inc. Sie liegen diesem Paket **nicht** bei (Größen und CRC32 stehen in `firmware/README_DE.txt`). Wer sie weitergibt, muss den Originaltext `LICENCE.mediatek` aus linux-firmware lesen und beachten; er wurde für dieses Paket nicht ausgewertet. [UNGEPRÜFT] Die Dateien werden nicht verändert; der Treiber lädt sie nur in den MT7922.

## 3. DRV32-Kit (nicht im Paket)

Der native Build nutzt das DRV32-Kit von David Azarewicz (`Drv32.lib`, `Dev32*.h`, `pci_regs.h`). Das Kit liegt nur in der lokalen Installation des Entwicklers (`%DRV32KIT%`) und wird nie ins Paket kopiert. Laut Kit-Lizenz darf ein damit gebauter OS/2-Gerätetreiber im Objektcode weitergegeben werden. Gebaut wird mit dem MiniDDK von David Azarewicz; dessen Nutzung hat der Entwickler vom Autor erlaubt bekommen (Angabe des Entwicklers, kein Dokument im Paket). Eine IBM-DDK-Lizenz wird dafür nicht verwendet. Der Kit-Autor bleibt für Kit und MiniDDK maßgeblich (IBM-DDK-Lizenz nur, falls statt des MiniDDK das IBM DDK benutzt wird). Die Dateien in `host_stubs/` sind eigene, minimale Ersatzdeklarationen für die gcc-Hosttests.

## 4. Testvektoren und Spezifikationen (nur Zahlenwerte)

- IEEE Std 802.11-2020, Anhang J.10 (SAE) und der IEEE-802.11-H2E-Vektor, übernommen über die BSD-lizenzierten hostapd-Tests. Nur Zahlenwerte, kein Code.
- RFC 9380 (Hash-to-Curve), RFC 4231 (HMAC-SHA256), RFC 4493 (AES-CMAC): Prüfwerte aus den RFCs.
- Eigene Vektoren, erzeugt mit Python (`hashlib`, `hmac`, `cryptography`).
- Kryptografie (SHA-1/256, HMAC, PBKDF2, AES, AES-CMAC, P-256, SAE, H2E) ist eigene Implementierung nach den Normen.

## 5. Referenzprojekte (nicht im Paket)

Der Quelltext des OS2World-RTL-USB-WLAN-Treibers (GPL-2.0-only) und weitere Quellen dienten nur als Lesereferenz bei der Entwicklung. Es ist kein Code daraus im Paket, und diese Projekte liegen dem Paket nicht bei.

## 6. Nicht Teil dieses Pakets

Der SF MT7922 WLAN Manager, das Statusfenster, der Tempotest und der Installer sind eigene, geschlossene Programme und liegen nicht bei. Der Treiber und die Werkzeuge in `tools/` laufen ohne sie. `MT7922AUTO` prüft lediglich, ob der Manager läuft (Ereignis-Semaphor `\SEM32\SFWIFIM\RUNNING`); fehlt er, arbeitet es wie ohne Manager.

## 7. Marken

OS/2 ist eine Marke der IBM Corporation. ArcaOS ist eine Marke von Arca Noae, LLC. MediaTek ist eine Marke von MediaTek Inc. ASUS und ROG sind Marken der ASUSTeK Computer Inc. Wi-Fi, WPA2 und WPA3 sind Marken der Wi-Fi Alliance. Die Namen werden nur zur Beschreibung von Hardware, Betriebssystem und Normen verwendet. Der Treiber ist nicht von der Wi-Fi Alliance zertifiziert und steht mit keinem dieser Unternehmen in Verbindung.
