# MT7922 OS/2-WLAN-Treiber (ArcaOS) – 1.2 GA, Open-Source-Paket

(c) 2026 Sigurd Fastenrath – Lizenz: BSD-2-Clause (`LICENSE`)

Quelltext eines nativen 32-Bit-Treibers für den MediaTek MT7922 (PCI 14C3:0616; entwickelt und getestet auf ASUS ROG Zephyrus G14 2024, ArcaOS 5.1.1). Der Treiber akzeptiert auch die MT7922-IDs 14C3:7922 und 0B48:7922 mit beliebigem Subsystem (OEM-Karten, AMD RZ616, M.2-Module, PCIe-x1-Steckkarten); diese sind ungetestet und werden auf eigenes Risiko benutzt. Die Tabelle steht in `include/mt7922_ids.h` mit NDIS-Anbindung an OS/2 TCP/IP, WPA2 und WPA3 (SAE/H2E).

## Inhalt

| Ordner/Datei | Inhalt |
|---|---|
| `os2/MT7922.c`, `os2/makefile`, `os2/BUILD.CMD` | Gerätetreiber `MT7922.SYS` und Build (Open Watcom 1.9) |
| `src/`, `include/` | portable Module: Hardware (DMA, Queues, Connac2, Firmware-Transport), WPA/SAE-Krypto, IP-Hilfen, NDIS-/Netz-Schicht |
| `tools/MT7922FWLOAD.C` | Loader: lädt die Firmware, verbindet, übergibt die Verbindung an den Treiber (`/CONNECT`, `/LINKUP`, `/LINKSTAT`, `/LINKDOWN`) |
| `tools/MT7922AUTO.C` | WLAN beim Systemstart ohne Manager |
| `tools/MT7922FWCHK.C`, `MT7922LXCHK.C`, `MT7922TEST.C` | Prüfwerkzeuge (Firmware-Parser, Linux-Abgleich, Treibertest) |
| `os2/*.CMD` | Test- und Hilfsskripte (`TESTALLES.CMD`, `WLAN.CMD`, `WLANAUTO.CMD`) |
| `network/ndis_naps/` | `MT7922.NIF`, Beispiele für `CONFIG.SYS` und `PROTOCOL.INI` |
| `tests/`, `host_stubs/`, `Makefile.host` | Host-Tests (gcc, Linux), mit Ersatzdeklarationen statt DRV32-Kit |
| `docs/` | Bauanleitung, Linux-Vergleich, NDIS-/DRV32-Analysen, Lizenzprüfung |
| `DRITTANBIETER_HINWEISE_DE.md` | fremde Quellen, Lizenzhinweise (u. a. Linux mt76, ISC) |

## Nicht enthalten

- **MediaTek-Firmware** (`firmware/README_DE.txt`: Dateinamen, Größen, CRC32, Bezugsquelle linux-firmware).
- **DRV32-Kit** und **MiniDDK** (beide von David Azarewicz) sowie **Open Watcom**: für den Build nötig, selbst beschaffen.
- **SF MT7922 WLAN Manager**, Statusfenster, Tempotest, Installer/WarpIN: eigene geschlossene Programme.
- Eigene Konfiguration `MT7922WPA.CFG` (Passphrasen), Hardware-Belege, Coredumps, GPL-Referenzprojekte.

## Bauen und testen

Siehe `docs/BUILD_ARCAOS_DE.md`. Kurz: Umgebung in `os2\BUILD.CMD` anpassen (`WATCOM`, `DDK`, `DRV32KIT`), `os2\BUILD.CMD` ausführen. Host-Tests unter Linux: `make -f Makefile.host check` (benötigt gcc und Python 3; ohne Firmware im Baum werden 3 Prüfskripte und `test_fw` übersprungen).

## Vor einer Weitergabe beachten [UNGEPRÜFT]

- Der Quelltext enthält keinen DRV32-Kit-Code, nur Aufrufe der Kit-Schnittstelle (Einzelheiten `docs/LIZENZ_UND_RECHTEPRUEFUNG_DE.md`, Abschnitt B). Die Kit-Lizenz spricht nur von Objektcode. Der Entwickler hat vom Kit-Autor die Erlaubnis zur Nutzung des MiniDDK erhalten; ob sie auch die Veröffentlichung des Quelltexts abdeckt, ist hier nicht belegt (Bestätigung empfohlen).
- Die Firmwarelizenz (`LICENCE.mediatek`) gilt für jeden, der die Firmware weitergibt; sie ist hier nicht beigelegt.
- Der Treiber ist nicht Wi-Fi-zertifiziert und darf nicht als „WPA3-zertifiziert“ bezeichnet werden.

## Stand

Auf dem G14 belegt: Verbindung mit WPA2 und WPA3 (SAE mit PMF), 5 GHz (VHT 80 MHz) und 2,4 GHz, DHCP und Verkehr über OS/2 TCP/IP; die Belege liegen dem Paket nicht bei (Einzelnachweise je Version in der Projektdokumentation des Vollpakets). Offene Punkte: seltener Empfangsstillstand (Umgehung: Neuaufbau durch `MT7922AUTO`), Herunterfahren mit FAT32-Treiber (Verdacht, ungeprüft). Andere Hardware als der MT7922 im G14 ist nicht getestet. Chronik: `VERSION.txt`.
