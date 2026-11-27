# MT7922 WLAN driver for OS/2 / ArcaOS – version 1.0 Test 3

Copyright (c) 2026 Sigurd Fastenrath – licensed under the BSD 2-Clause License (`LICENSE`).
German version: `LIESMICH.md`.

A native 32-bit OS/2 driver for the MediaTek MT7922 Wi-Fi 6 chip (PCI 14C3:0616, also sold as AMD RZ616), with an NDIS 2 connection to OS/2 TCP/IP (`lan0`), WPA2-Personal and WPA3-Personal (SAE, H2E, PMF), 802.11ax HE80 with 2 streams, 2.4 and 5 GHz.

## Status – please read

- **Test version, not a release.** Only tested on an **ASUS ROG Zephyrus G14 (2024)** (subsystem 105B:E0DF) with ArcaOS. Other machines with an MT7922 may work, but nobody has tried yet.
- Measured on the G14: up to 242 Mbit/s with four connections next to the router, 142 Mbit/s with one.
- **Known open points:** long-run stability (1.0 Test 3 adds a fix for a receive stall after about 20 minutes, not yet confirmed), ping to the router about 30 ms, WarpIN installer.
- The driver programs DMA and interrupts of the hardware. Errors can stop the whole system. Keep a backup and use it at your own risk (see the disclaimer in `LICENSE`).

## Contents

| Path | Content |
|---|---|
| `os2/MT7922.c`, `src/`, `include/` | the driver `MT7922.SYS` |
| `tools/MT7922FWLOAD.C` | loads the firmware, scans, connects (WPA2/WPA3 handshake) and hands the connection to the driver |
| `tools/MT7922AUTO.C` | connects at system start and watches the connection (RUN= in CONFIG.SYS) |
| `tools/MT7922FWCHK.C`, `MT7922LXCHK.C`, `MT7922TEST.C` | firmware file check, driver image check (16:16 data object < 64 KiB), PCI diagnosis |
| `os2/makefile`, `os2/BUILD.CMD` | build with Open Watcom |
| `os2/WLAN.CMD`, `os2/WLANAUTO.CMD` | simple scripts for connecting |
| `network/ndis_naps/` | `MT7922.NIF`, examples for CONFIG.SYS and PROTOCOL.INI, NDIS notes |
| `firmware/README.txt` | which firmware files are needed and where to get them |
| `LICENSE`, `THIRD_PARTY_NOTICES.md` | licence and all third-party notices |

**Not included:** the MediaTek firmware, the DRV32 Kit and the Mini-DDK (external, see below), Open Watcom, the graphical SF WLAN Manager (not released yet) and the project's internal test suite.

## Building

You need:
1. **Open Watcom C/C++** (tested with 1.9; David Azarewicz recommends his Watcom tools 2.0.1, not yet tested with this project).
2. **DRV32 Kit** and **Mini-DDK** by David Azarewicz: <https://88watts.net/software.html>.

```
SET WATCOM=C:\WATCOM
SET DDK=C:\MINIDDK
SET DRV32KIT=C:\DRV32\KIT
CD os2
BUILD.CMD
```

The result is `MT7922.SYS`, `MT7922FWLOAD.EXE`, `MT7922AUTO.EXE`, `MT7922FWCHK.EXE`, `MT7922LXCHK.EXE` and `MT7922TEST.EXE` in `os2`, the log is `BUILD_V10T3.LOG`. The build ends with `BUILD OK` only if the driver image check passes.

## Installation

1. Put the firmware files into `firmware\mediatek\` (see `firmware/README.txt`).
2. Copy `MT7922.SYS` and `network\ndis_naps\MT7922.NIF` to `C:\IBMCOM\MACS`.
3. CONFIG.SYS: `DEVICE=C:\IBMCOM\MACS\MT7922.SYS` after `PROTMAN.OS2` (see `CONFIG.SYS.example`).
4. Add the section `[MT7922_nif]` to PROTOCOL.INI and bind it to TCP/IP (see `PROTOCOL.INI.example`; `NETADDRESS` = the MAC of your chip, shown by `MT7922FWLOAD /LINKUP`). Alternatively use MPTS.
5. Reboot.

## Use

Passwords: create `MT7922WPA.CFG` next to `MT7922FWLOAD.EXE` with one line per network, `SSID=Passphrase`. The file stays on your computer; the programs never show, log or send it. After the first successful WPA2 connection the passphrase is replaced by the derived key. **Never pass this file on.**

```
MT7922FWLOAD /YES /CONNECT:MyNetwork /LINKUP     connect and hand over to the driver
DHCPSTRT -i lan0                                   get an address (if lan0 is not set to DHCP)
MT7922FWLOAD /LINKSTAT                             state and counters
MT7922FWLOAD /LINKDOWN                             disconnect and stop the hardware
```

Useful options: `/CONNECT:*` (strongest known network), `/TXBAND:2` or `/TXBAND:5`, `/WPA3`, `/HE:0` (no 802.11ax), `/VOLLSCAN` (no quick connect), `/KANAL:n`, `/DIAG` (detailed log), `/WAKERX:0`, `/RXWACHE:0`, `/L1:0` (test switches of 1.0 Test 3). `MT7922FWLOAD /?` lists all options (German texts).

At system start: `RUN=C:\MT7922\OS2\MT7922AUTO.EXE [/NETZ:SSID] [/DHCP] [/EINMAL] [/WARTEN:s]` after the MT7922.SYS line.

## Licence and attribution

The whole package is licensed under the **BSD 2-Clause License**. You may use, change and pass on the code freely, also commercially. In return:
- every copy of the source code must keep the copyright notice `Copyright (c) 2026, Sigurd Fastenrath`, the licence conditions and the disclaimer;
- whoever passes on a built version (for example only `MT7922.SYS`) must reproduce the same notice in the documentation.

So the author must always be named as the source. As with every such licence, purely private use without passing anything on does not trigger these duties. Every source file carries the copyright line and `SPDX-License-Identifier: BSD-2-Clause`.

Suggested credit line: *"Based on the MT7922 WLAN driver for OS/2 by Sigurd Fastenrath."*

Third-party notices (Linux mt76 as reference, MediaTek firmware, DRV32 Kit and Mini-DDK, Open Watcom, standards, trademarks): see `THIRD_PARTY_NOTICES.md`.

## Trademarks and disclaimer

OS/2 is a trademark of IBM Corporation, ArcaOS of Arca Noae, LLC, MediaTek of MediaTek Inc., ASUS, ROG and Zephyrus of ASUSTeK Computer Inc., Wi-Fi, WPA2 and WPA3 of the Wi-Fi Alliance. This is an independent project, not affiliated with or endorsed by these companies, and not certified by the Wi-Fi Alliance. The software is provided "as is", without any warranty (see `LICENSE`).
