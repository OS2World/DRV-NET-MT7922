# MT7922 1.2 GA (Open-Source-Paket) unter ArcaOS bauen

(c) 2026 Sigurd Fastenrath – BSD-2-Clause

## Voraussetzungen

- ArcaOS 5.1.x, Open Watcom 1.9 (OS/2-Version), MiniDDK und DRV32-Kit (beide von David Azarewicz). Keines davon liegt im Paket.
- Standardpfade in `os2\BUILD.CMD`: `WATCOM=C:\WATCOM`, `DDK=C:\MINIDDK`, `DRV32KIT=C:\DRV32\KIT`. Abweichende Pfade in den drei `SET`-Zeilen am Anfang der Datei eintragen.
- `BUILD.CMD` prüft vor dem Bauen, ob `WCC386.EXE`, `WLINK.EXE`, `WMAKE.EXE`, `DEV32LIB.H`, `DEV32NDIS.H`, `DRV32.LIB`, `STRATEGY.H` und `KEE.LIB` vorhanden sind, und bricht sonst mit einer Meldung ab.

## Bauen

1. Paket entpacken, z. B. nach `C:\MT7922_V12GA_OS`.
2. In `os2` eine OS/2-Kommandozeile öffnen und `BUILD.CMD` ausführen.
3. Ergebnis (Ordner `os2`): `MT7922.SYS`, `MT7922FWLOAD.EXE`, `MT7922AUTO.EXE`, `MT7922FWCHK.EXE`, `MT7922LXCHK.EXE`, `MT7922TEST.EXE`. Log: `BUILD_V12GA.LOG`. Treiber und alle Werkzeuge müssen aus demselben Quellstand stammen (gemeinsame IOCTL-Struktur).
4. Bei Fehlern das Log und die `.ERR`-Dateien beilegen. Wichtig: WMAKE-Ziele und WLINK-Namen sind groß geschrieben.

## Firmware bereitstellen

Die zwei Firmwaredateien aus linux-firmware (`mediatek/`) unverändert in `firmware\mediatek\` legen (Namen, Größen, CRC32: `firmware\README_DE.txt`). Vor dem ersten Laden `MT7922FWCHK.EXE` ausführen; er lädt nichts.

## Installieren

1. `MT7922.SYS` und `network\ndis_naps\MT7922.NIF` nach `C:\IBMCOM\MACS` kopieren.
2. `CONFIG.SYS` sichern (Kopie, z. B. `CONFIG.BAK`), dann die Zeile `DEVICE=C:\IBMCOM\MACS\MT7922.SYS /NDIS` **nach** der `PROTMAN.OS2`-Zeile ergänzen (Beispiel: `network\ndis_naps\CONFIG.SYS.example`).
3. `PROTOCOL.INI` sichern und nach `network\ndis_naps\PROTOCOL.INI.example` ergänzen; `NETADDRESS` ist die MAC-Adresse der eigenen Karte (Beispielwert im Paket ist ein Platzhalter). Alternativ Adapter und Protokoll über MPTS eintragen.
4. Neustart. Rückweg bei Problemen: Alt-F1 beim Start, Wiederherstellungsoptionen, oder die gesicherte `CONFIG.SYS` zurückkopieren.
5. Verbinden: `MT7922FWLOAD /CONNECT:SSID /LINKUP` (Passphrase wird abgefragt oder steht lokal in `MT7922WPA.CFG`, Zeile `SSID=Passphrase`; diese Datei nie weitergeben). Zustand: `MT7922FWLOAD /LINKSTAT`, trennen: `/LINKDOWN`.
6. Optional WLAN beim Systemstart: `RUN=...\MT7922AUTO.EXE` in `CONFIG.SYS` nach der `MT7922.SYS`-Zeile (Optionen im Kopfkommentar von `tools\MT7922AUTO.C`).

## Startbanner

In `CONFIG.SYS` kann `DEVICE=C:\IBMCOM\MACS\MT7922.SYS /V` stehen (mit `/NDIS`, wenn NDIS genutzt wird). `/V` zeigt beim Start Banner und ausführliche PCI-/Hardwareausgabe; `/V:n` hält die Anzeige zusätzlich n Sekunden an (höchstens 30). Ohne `/V` bleibt der Treiberstart still. Optional.

## Host-Tests (Linux, gcc und Python 3)

```
make -f Makefile.host check
make -f Makefile.host clean
```

Ohne Firmware im Baum werden `test_fw` und drei Prüfskripte (`check_r0898`, `check_r027`, `check_r0912`) als SKIPPED ausgewiesen. Die Host-Tests übersetzen mit `host_stubs/` (eigene, minimale Ersatzdeklarationen statt DRV32-Kit) und beweisen nur Logik, nicht das Verhalten auf der Hardware.

## Linux-Vergleich

Registerkarte, Befehle und Abläufe folgen dem Linux-Treiber mt76 (mt792x/mt7921; Hinweis in `DRITTANBIETER_HINWEISE_DE.md`). Der OS/2-Treiber ist eine eigenständige C89-Neuschreibung ohne übernommenen Linux-Code; Einzelheiten `docs/LINUX_PORT_REFERENZEN_DE.md` und `docs/LINUX_GESAMTABLAUF_UND_OS2_ZIELARCHITEKTUR.md`.
