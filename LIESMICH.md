# MT7922-WLAN-Treiber für OS/2 / ArcaOS – Version 1.0 Test 3

Copyright (c) 2026 Sigurd Fastenrath – lizenziert unter der BSD-2-Clause-Lizenz (`LICENSE`).
English version: `README.md`.

Ein nativer 32-Bit-OS/2-Treiber für den MediaTek MT7922 (Wi-Fi 6, PCI 14C3:0616, auch als AMD RZ616 verkauft). Er bindet sich per NDIS 2 an OS/2 TCP/IP an (`lan0`) und unterstützt:
- WPA2-Personal und WPA3-Personal (SAE, H2E, PMF),
- 802.11ax HE80 mit 2 Streams,
- 2,4 und 5 GHz.

## Stand – bitte lesen

- **Testversion, kein Release.** Getestet nur auf einem **ASUS ROG Zephyrus G14 (2024)** (Subsystem 105B:E0DF) unter ArcaOS. Andere Geräte mit MT7922 können funktionieren, sind aber nicht erprobt.
- Gemessen auf dem G14: bis 242 Mbit/s mit vier Verbindungen direkt am Router, 142 Mbit/s mit einer.
- **Bekannte offene Punkte:**
  - Langzeitstabilität: 1.0 Test 3 enthält eine Korrektur für einen Empfangsstillstand nach etwa 20 Minuten, sie ist noch nicht bestätigt.
  - Ping zum Router um 30 ms.
  - WarpIN-Installation fehlt noch.
- Der Treiber steuert DMA und Interrupts der Hardware. Fehler können das ganze System anhalten. Datensicherung anlegen, Nutzung auf eigenes Risiko (siehe Haftungsausschluss in `LICENSE`).

## Inhalt

| Pfad | Inhalt |
|---|---|
| `os2/MT7922.c`, `src/`, `include/` | der Treiber `MT7922.SYS` |
| `tools/MT7922FWLOAD.C` | lädt die Firmware, sucht Netze, verbindet (WPA2/WPA3-Handshake) und übergibt die Verbindung an den Treiber |
| `tools/MT7922AUTO.C` | verbindet beim Systemstart und überwacht die Verbindung (RUN= in der CONFIG.SYS) |
| `tools/MT7922FWCHK.C`, `MT7922LXCHK.C`, `MT7922TEST.C` | Prüfung der Firmwaredateien, Prüfung des Treiberabbilds (16:16-Datenobjekt < 64 KiB), PCI-Diagnose |
| `os2/makefile`, `os2/BUILD.CMD` | Build mit Open Watcom |
| `os2/WLAN.CMD`, `os2/WLANAUTO.CMD` | einfache Skripte zum Verbinden |
| `network/ndis_naps/` | `MT7922.NIF`, Beispiele für CONFIG.SYS und PROTOCOL.INI, NDIS-Hinweise |
| `firmware/README.txt` | welche Firmwaredateien nötig sind und woher man sie bekommt |
| `LICENSE`, `THIRD_PARTY_NOTICES.md` | Lizenz und alle Hinweise zu Fremdbestandteilen |

**Nicht enthalten:**
- die MediaTek-Firmware,
- DRV32-Kit und Mini-DDK (extern, siehe unten),
- Open Watcom,
- der grafische SF WLAN Manager (noch nicht freigegeben),
- die interne Testsammlung des Projekts.

## Bauen

Du brauchst:
1. **Open Watcom C/C++**. Getestet ist 1.9. David Azarewicz empfiehlt seine Watcom-Werkzeuge 2.0.1, die mit diesem Projekt noch nicht erprobt sind.
2. **DRV32-Kit** und **Mini-DDK** von David Azarewicz: <https://88watts.net/software.html>.

```
SET WATCOM=C:\WATCOM
SET DDK=C:\MINIDDK
SET DRV32KIT=C:\DRV32\KIT
CD os2
BUILD.CMD
```

Ergebnis im Ordner `os2`:
- `MT7922.SYS`
- `MT7922FWLOAD.EXE`
- `MT7922AUTO.EXE`
- `MT7922FWCHK.EXE`
- `MT7922LXCHK.EXE`
- `MT7922TEST.EXE`

Das Protokoll heißt `BUILD_V10T3.LOG`. `BUILD OK` erscheint nur, wenn die Prüfung des Treiberabbilds bestanden ist.

## Installation

1. Firmwaredateien nach `firmware\mediatek\` legen (siehe `firmware/README.txt`).
2. `MT7922.SYS` und `network\ndis_naps\MT7922.NIF` nach `C:\IBMCOM\MACS` kopieren.
3. In die CONFIG.SYS nach `PROTMAN.OS2` eintragen: `DEVICE=C:\IBMCOM\MACS\MT7922.SYS` (siehe `CONFIG.SYS.example`).
4. In der PROTOCOL.INI den Abschnitt `[MT7922_nif]` ergänzen und an TCP/IP binden (siehe `PROTOCOL.INI.example`). `NETADDRESS` ist die MAC deines Chips, sie wird von `MT7922FWLOAD /LINKUP` angezeigt. Alternativ geht das über MPTS.
5. Neu starten.

## Benutzung

**Kennwörter:**
- Lege neben `MT7922FWLOAD.EXE` eine Datei `MT7922WPA.CFG` an, je Netz eine Zeile `SSID=Passphrase`.
- Die Datei bleibt auf deinem Rechner. Die Programme zeigen, protokollieren und versenden sie nie.
- Nach der ersten erfolgreichen WPA2-Verbindung wird die Passphrase durch den daraus berechneten Schlüssel ersetzt.
- **Die Datei nie weitergeben.**

```
MT7922FWLOAD /YES /CONNECT:MeinNetz /LINKUP     verbinden und an den Treiber übergeben
DHCPSTRT -i lan0                                 Adresse holen (falls lan0 nicht auf DHCP steht)
MT7922FWLOAD /LINKSTAT                           Zustand und Zähler
MT7922FWLOAD /LINKDOWN                           trennen und Hardware anhalten
```

**Nützliche Schalter:**
- `/CONNECT:*`: stärkstes bekanntes Netz
- `/TXBAND:2` bzw. `/TXBAND:5`: nur dieses Band
- `/WPA3`: WPA3 bevorzugen
- `/HE:0`: kein 802.11ax
- `/VOLLSCAN`: kein Schnellverbinden
- `/KANAL:n`: Kanal für das Schnellverbinden vorgeben
- `/DIAG`: ausführliches Protokoll
- `/WAKERX:0`, `/RXWACHE:0`, `/L1:0`: Testschalter von 1.0 Test 3

`MT7922FWLOAD /?` zeigt alle Schalter.

**Beim Systemstart verbinden:** nach der MT7922.SYS-Zeile `RUN=C:\MT7922\OS2\MT7922AUTO.EXE [/NETZ:SSID] [/DHCP] [/EINMAL] [/WARTEN:s]` eintragen.

## Lizenz und Namensnennung

Das ganze Paket steht unter der **BSD-2-Clause-Lizenz**. Du darfst den Code frei nutzen, ändern und weitergeben, auch kommerziell. Dafür gilt:
- Jede Kopie des Quelltexts muss den Vermerk `Copyright (c) 2026, Sigurd Fastenrath`, die Lizenzbedingungen und den Haftungsausschluss behalten.
- Wer eine übersetzte Fassung weitergibt (zum Beispiel nur `MT7922.SYS`), muss denselben Vermerk in der Dokumentation wiedergeben.

Damit muss der Urheber immer als Quelle genannt werden. Wie bei jeder solchen Lizenz entstehen diese Pflichten nicht bei rein privater Nutzung ohne Weitergabe. Jede Quelldatei trägt die Copyright-Zeile und `SPDX-License-Identifier: BSD-2-Clause`.

Vorschlag für die Nennung: *„Beruht auf dem MT7922-WLAN-Treiber für OS/2 von Sigurd Fastenrath.“*

Hinweise zu Fremdbestandteilen stehen in `THIRD_PARTY_NOTICES.md`. Dazu gehören Linux mt76 als Vorlage, die MediaTek-Firmware, DRV32-Kit und Mini-DDK, Open Watcom, die verwendeten Normen und die Marken.

## Marken und Haftung

- OS/2 ist eine Marke der IBM Corporation.
- ArcaOS ist eine Marke der Arca Noae, LLC.
- MediaTek ist eine Marke der MediaTek Inc.
- ASUS, ROG und Zephyrus sind Marken der ASUSTeK Computer Inc.
- Wi-Fi, WPA2 und WPA3 sind Marken der Wi-Fi Alliance.

Dies ist ein unabhängiges Projekt ohne Verbindung zu diesen Firmen und ohne deren Billigung. Es ist nicht von der Wi-Fi Alliance zertifiziert. Die Software wird ohne jede Gewährleistung bereitgestellt (siehe `LICENSE`).
