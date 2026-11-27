# Third-party notices – MT7922 WLAN driver for OS/2 / ArcaOS

(c) Sigurd Fastenrath - 2026

The driver, MT7922FWLOAD, MT7922AUTO, the helper tools and all files in this
package are original work of Sigurd Fastenrath and are licensed under the
BSD 2-Clause License (see `LICENSE`). This file lists everything from third
parties that the project refers to, depends on or was modelled after.

## 1. Linux mt76 driver (reference for the hardware interface)

The register map, MCU command numbers, TLV and descriptor formats and the
order of reset, firmware start and DMA setup follow the Linux driver mt76
(`drivers/net/wireless/mediatek/mt76/`, parts mt76, mt76_connac, mt792x,
mt7921) as a reference. This driver is an independent C89 rewrite for OS/2;
no Linux source code was copied. Because the register map and the procedures
follow that model, the ISC licence notice of mt76 is reproduced as a
precaution:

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

## 2. MediaTek firmware (NOT included)

The chip needs two firmware files from MediaTek Inc.:
`WIFI_MT7922_patch_mcu_1_1_hdr.bin` and `WIFI_RAM_CODE_MT7922_1.bin`.
They are **not part of this package**. They are distributed in the
linux-firmware repository under MediaTek's own licence (`LICENCE.mediatek`),
which allows use and redistribution for devices with MediaTek chipsets, but
not as part of the Linux kernel and not in a form that would place the files
under the GPL/LGPL; without warranty. If you redistribute the firmware files,
put an unchanged copy of `LICENCE.mediatek` next to them. See
`firmware/README.txt`.

## 3. DRV32 Kit and Mini-DDK by David Azarewicz (NOT included)

The native build uses the DRV32 Kit (`Drv32.lib`, `Dev32*.h`, `pci_regs.h`)
and the Mini-DDK (headers and import libraries, e.g. `kee.lib`,
`os2386p.lib`) by David Azarewicz, available at
<https://88watts.net/software.html>. Both are **external build
dependencies**: they are not part of this package, and no source code from
them or based on their functionality is contained here. The source files only
call the documented kit interface; the strategy routine has the form the kit
prescribes. Their own licence terms apply to the kits and to the parts of
them that the linker puts into `MT7922.SYS`. The kit author has confirmed
(November 2026) that developing and distributing drivers built with his kits
is permitted and encouraged, and that releasing the source code that uses
the kits is fine as long as no kit source code is released.

## 4. Open Watcom (build tool, NOT included)

The build uses the Open Watcom C/C++ compiler and linker (tested with 1.9).
Open Watcom is licensed under the Sybase Open Watcom Public License. Its
runtime libraries are linked into the helper programs (EXE files) as usual
for that compiler.

## 5. Standards and test values

The cryptography (SHA-1, SHA-256, HMAC, PBKDF2, AES, AES-CMAC, NIST P-256,
WPA3-SAE and Hash-to-Element) is an original implementation written from the
published standards: IEEE Std 802.11-2020, FIPS 180-4, FIPS 197, RFC 2104,
RFC 4231, RFC 4493, RFC 8018 and RFC 9380. It has not been audited by a third
party.

## 6. Trademarks

OS/2 is a trademark of IBM Corporation. ArcaOS is a trademark of Arca Noae,
LLC. MediaTek is a trademark of MediaTek Inc. ASUS, ROG and Zephyrus are
trademarks of ASUSTeK Computer Inc. Wi-Fi, WPA2 and WPA3 are trademarks of the
Wi-Fi Alliance. The names are used only to describe hardware, operating system
and standards. The driver is not certified by the Wi-Fi Alliance, and the
project is not affiliated with or endorsed by any of these companies.
