> **Hinweis 1.2 GA:** Die XWLAN-/GenMAC-Schnittstelle (Gerät `WRND32$`, Kategorie 0x99) wurde aus dem Projekt entfernt. Abschnitte dazu sind nur noch Archiv und beschreiben nicht den ausgelieferten Stand.

# DRV32 NDIS API – Analyse des Originalkits

(c) Sigurd Fastenrath - 2026

Stand: 17.11.2026  
Eingang: `Drv32-20260227(2).zip`

## 1. Archivprüfung und Provenienz

Das vom Nutzer bereitgestellte ZIP wurde erfolgreich geöffnet und vollständig auf CRC-Fehler geprüft.

- 23 Archiveinträge; CRC-Prüfung ohne Fehler.
- `Kit/Dev32ndis.h`: 22.786 Bytes, SHA-256 `cdfa72575af1bbe30c8d81e114346104a6e34eb3eb0eb13f05b0c6c37268ed6b`.
- `Kit/Dev32Help.h`: 6.880 Bytes, SHA-256 `7fb07174475a29a104131472dd46110960c3e67eaa82ba8be296c7ccbd5c0d48`.
- `Kit/Dev32lib.h`: 27.123 Bytes, SHA-256 `0915e680f3b0feaab757187f3cd9b77b2877e56b85200f17921b83f872e9a89b`.
- `Kit/Drv32.lib`: 95.232 Bytes, SHA-256 `4196470f5613cd1cb6e6372aaa09a5d3e60d1fa1a54529088908772420eeccab`.
- Archiv-SHA-256: `6f82f78964fc39339775135d35133737336ba5dbb5c5ac0b981ef7c18d54f495`.

Neben den vier Dateien enthält das Kit unter anderem `Dev32iorb.h`, `Dev32rmbase.h`, `Dev32rmcalls.h`, `pci_regs.h`, die erforderlichen Beispieltreiber `Required/Driver.c` und `Required/BaseDev.c`, sowie einen PCI-Beispieltreiber. Ein vollständiges NDIS-Beispielprojekt mit einer fertigen MTM-/WLAN-Implementierung ist im Archiv nicht enthalten.

## 2. Lizenz- und Paketierungsgrenze

Die `ReadMe.txt` beschreibt die Lizenz des DRV32-Kits:

- Das Kit ist für Entwicklung und Test eigener OS/2-Gerätetreiber vorgesehen.
- Die daraus abgeleiteten Treiber dürfen als Objektcode verteilt werden.
- DRV32-Quellcode darf nicht weitergegeben oder in fremde Medien hochgeladen werden.
- `Tools and Lib Code` dürfen nur als Objektcode und nur intern für Entwicklung/Test verwendet werden; Kopieren, Ändern, Reverse Engineering und Weitergabe sind untersagt.
- Das Kit ist ein Derivat des IBM DDK; Stand der Analyse: IBM-DDK-Lizenz verlangt; inzwischen wird das MiniDDK von David Azarewicz mit seiner Erlaubnis benutzt (siehe DRITTANBIETER_HINWEISE_DE.md).

Daher werden `Dev32ndis.h`, weitere DRV32-Header und `Drv32.lib` **nicht** in das MT7922-Projekt-ZIP kopiert. Sie bleiben im vom Nutzer installierten DRV32KIT-Verzeichnis. Diese Analyse enthält nur API-Namen, Rollen, Hashes und eigene Portierungsentscheidungen; keine Header- oder Library-Kopie.

## 3. Der entscheidende Befund: DRV32 enthält eine eigene NDIS-32-Bit-Schnittstelle

Die Kit-README listet `Dev32ndis.h` ausdrücklich als „header file for NDIS support for 32 bit drivers“. Das ist nicht nur ein allgemeiner NDIS-2.0-Header.

`Dev32ndis.h` enthält drei Gruppen:

### 3.1 Vom NDIS-Modul aufzurufende Treiber-Callbacks

Der Header deklariert folgende vom Treiber bereitzustellende Funktionen:

| Callback | Aufgabe laut Header |
|---|---|
| `NdisDriverInitAdapter()` | Adapter initialisieren |
| `NdisDriverStartIrq()` | Interrupt für den Treiber einrichten |
| `NdisDriverOpen()` | Treiberbetrieb starten |
| `NdisDriverProcessParms(struct ModCfg *)` | PROTOCOL.INI-/Modulparameter verarbeiten |
| `NdisDriverSetMcast(ULONG)` | Multicast-Flags setzen |
| `NdisDriverGetHwStats()` | Hardwarestatistik abrufen |
| `NdisDriverSetMac(UCHAR *, ULONG)` | MAC-Adresse setzen |
| `NdisDriverStartXmit(struct TxBufDesc *, ULONG)` | TX mit Descriptor und Protocol-ID/Request-Handle |
| `NdisDriverXferRx(USHORT *, USHORT, struct TDBufDesc *)` | RX-Datenübertragung in Protokollpuffer |
| `NdisDriverReleaseRx(USHORT)` | RX-Pufferfreigabe |

Diese Signaturen sind im Header mit `__syscall` deklariert. Sie bilden damit den vom DRV32-NDIS-Modul erwarteten 32-Bit-Treibereinstieg. Der Treiber muss diese Callback-Symbole bereitstellen.

### 3.2 Vom Treiber aufzurufende NDIS-Dienste

Der Header deklariert als vom Treiber nutzbare Dienste:

- `NdisInit(char *pArgMsgFile)`
- `NdisRegisterDriver()`
- `NdisIndicationsOn()`, `NdisIndicationsOff()`, `NdisIndicationsTestAndOff()`
- `NdisRcvChain()` und `NdisRcvLkAhead()`
- `NdisIndicationsComplete()`
- `NdisIndicateStatus()`
- `NdisTransmitConfirm()`
- `NdisGetInfo()`
- `NdisLogMsg()`

`NdisRcvChain`, `NdisRcvLkAhead`, `NdisIndicateStatus` und `NdisTransmitConfirm` sind als `__stdcall` deklariert; andere Dienste verwenden `__syscall`. Die Konventionen dürfen nicht vereinheitlicht oder durch selbst erfundene Wrapper ersetzt werden.

Der Header bezeichnet diese Funktionen ausdrücklich als Dienste des NDIS-Moduls. Die konkrete Initialisierungsreihenfolge und Fehlersemantik von `NdisInit()`/`NdisRegisterDriver()` ist im gelieferten Archiv nicht durch ein vollständiges NDIS-Beispiel erläutert. Deshalb wird diese Reihenfolge nicht geraten.

### 3.3 NDIS-Deskriptoren und Kontrollstrukturen

Der Header definiert unter anderem:

- `struct CommChar` – Common Characteristics Table
- `struct MACSpecChar` und `struct MACSpecStat`
- `struct MACUprDisp` – MAC-Dispatch zum Protokoll
- `struct ProtLwrDisp` – Dispatch vom Protokoll zum MAC
- `struct TxBufDesc`, `struct TxDataBlock`
- `struct TDBufDesc`, `struct TDDataBlock`
- `struct RxBufDesc`, `struct RxDataBlock`
- `struct ModCfg`, `struct KeywordEntry`, `struct ProIni`
- `struct RqBlk`, `struct BindingsList`

Die Protokoll-/MAC-Operationen umfassen Bind/UnBind, GeneralRequest, TransmitChain, TransferData, ReceiveRelease und IndicationOn/Off. Die Konstanten umfassen unter anderem `SUCCESS`, `WAIT_FOR_RELEASE`, `OUT_OF_RESOURCE`, `INVALID_PARAMETER`, `NOT_SUPPORTED`, `HARDWARE_NOT_FOUND` und `INITIALIZATION_FAILED`.

## 4. ABI-Folgerung – keine selbst gebaute RTL8821-16-Bit-Stub-Schicht übernehmen

Der Header definiert:

- `#define ndiscall far pascal`
- `#define FAR16NDISCALL` als leer
- `FAR16DATA` wird aus `Dev32lib.h` übernommen und kennzeichnet 16-Bit-FAR-Datenpointer.

Damit ist die Schnittstelle nicht einfach ein 16-Bit-NE-MAC mit den RTL8821-Assembler-Stubs. Die vom NDIS-Modul aufgerufenen Treiber-Callbacks sind als DRV32-`__syscall`-Funktionen vorgesehen. Die NDIS-Servicefunktionen haben die jeweils explizit deklarierten `__syscall`-/`__stdcall`-Konventionen.

**Wichtig:** Das beseitigt nicht sämtliche 16:16-/32-Bit-Fragen. In den NDIS-Tabellen und Deskriptoren gibt es weiterhin `FAR16DATA`-Pointer, z. B. für `MscMCp`, `CcSCp`, `CcUDp`, `TxDataPtr`, `TDDataPtr`, `RxDataPtr` und die PROTOCOL.INI-Strukturen. Diese Pointer müssen gemäß DRV32-Regeln konvertiert/validiert werden. Sie dürfen nicht als gewöhnliche Flat-Pointer behandelt werden.

Die richtige Schlussfolgerung lautet daher:

1. Die bisher geplante handgeschriebene RTL8821-Assembler-Pascal-Stubs-Schicht ist **nicht** die bevorzugte Integrationsroute für MT7922.
2. Zuerst ist ein natives DRV32-NDIS-Frontend zu implementieren, das die vom Header geforderten Callbacks bereitstellt und die DRV32-NDIS-Dienste verwendet.
3. Die `FAR16DATA`-Felder in den NDIS-Deskriptoren bleiben ein eigener Pointer-Validierungs-/Konvertierungsbereich.
4. Der Offset-/Token-Bridge-Vertrag kann als interne Schutzgrenze bestehen bleiben, ist aber nicht mehr der Ersatz für die eigentliche NDIS-Schnittstelle.

## 5. Konkrete MT7922-Zuordnung

| DRV32-NDIS-Callback/Dienst | MT7922-Gegenstück bzw. notwendige Arbeit |
|---|---|
| `NdisDriverInitAdapter` | PCI 14C3:0616 / Subsystem 105B:E0DF erkennen, Adapterkontext und Hardwarezustand validieren; keine DMA-Freigabe ohne bestehende DMA-Sicherheitsprüfungen |
| `NdisDriverProcessParms` | PROTOCOL.INI-Modulkonfiguration lesen; NIF-/Binding-Name und Parameter validieren |
| `NdisDriverStartIrq` | erst nach eigener IRQ-Registrierung, Interrupthandler und Worker-/DPC-Pfad; derzeit nicht implementiert |
| `NdisDriverOpen` | nur öffnen, wenn Firmware, DMA-Ringe, RX-Replenishment und TX/RX-Lifecycle bereit sind |
| `NdisDriverStartXmit` | `TxBufDesc`/`TxDataBlock` validieren, FAR16DATA-Datenblöcke sicher lesen, in MT7922-TX-Slots kopieren, q16/q17 einreichen; Completion über `NdisTransmitConfirm` |
| `NdisDriverXferRx` | Descriptor- und Zielpuffer validieren, Daten sicher kopieren; noch kein normaler RX-Data-Pfad |
| `NdisDriverReleaseRx` | NDIS-Pufferownership an den MT7922-RX-Pool zurückgeben; erst nach erfolgreichem Release recyceln |
| `NdisRcvChain` | empfangene Ethernet-Frames in Protokollstack indizieren; erst im zulässigen NDIS-Kontext, nicht aus Hardware-IRQ |
| `NdisIndicationsOn/Off` | SMP-sichere Indication-Sperre mit Reentranz-/Owner-Regeln implementieren |
| `NdisGetInfo` / Stats | MT7922-Link-, Frame-, Byte-, Fehler- und Hardwarezustand abbilden |

## 6. Build- und Integrationsanforderungen aus dem Kit

Die Beispiel-Makefiles bestätigen folgende native Buildparameter:

- `wcc386` mit DRV32-spezifischen Compilerflags.
- `wlink` mit `format os2 lx phys`.
- Linkoptionen `mixed1632,nostub,align=4`.
- Zuerst `$(DRV32KIT)\Drv32.lib(header)`.
- Danach Objektdateien, `$(DRV32KIT)\Drv32.lib`, `$(DDK)\base32\lib\kee.lib` und `$(DDK)\base\lib\os2386p.lib`.
- `Drv32.lib` ist bereits Bestandteil der bestehenden MT7922-Linkzeile.

Das aktuelle `os2/makefile` entspricht bereits weitgehend diesem Linkaufbau. `BUILD.CMD` prüft bisher `DEV32LIB.H` und `DRV32.LIB`, aber nicht `DEV32NDIS.H`. Diese Prüfung wird ergänzt, damit ein unvollständiges DRV32-Kit früh und eindeutig erkannt wird.

## 7. Grenzen der aktuellen Verifikation

- `Dev32ndis.h` ist jetzt tatsächlich vorhanden und ausgewertet.
- `Drv32.lib` ist im gelieferten Kit enthalten und wird im aktuellen nativen Link bereits eingebunden.
- Das Archiv enthält kein vollständiges NDIS-WLAN-Beispiel, das Initialisierungsreihenfolge, Binding und Callback-Aufrufkontext demonstriert.
- `wcc386`, `wlink` und `wmake` sind in der aktuellen Erstellungsumgebung nicht verfügbar.
- Daher ist noch kein nativer Build mit `Dev32ndis.h` erfolgt.
- Es ist noch keine NDIS-Registrierung auf ArcaOS nachgewiesen.
- Kein G14-Daten-TX/RX- oder XWLAN-Test ist erfolgt.

## 8. Nächster Umsetzungsschritt

Ein separates Modul `mt7922_ndis_drv32.c/.h` entwerfen, das ausschließlich die von `Dev32ndis.h` geforderten Callback-Symbole exportiert und die MT7922-internen Netzwerkdienste aufruft. Zunächst müssen alle Callback-Funktionen fail-closed bleiben, solange der echte Hardwaredatenpfad fehlt. `NdisInit()`/`NdisRegisterDriver()` erst nach Klärung ihrer Laufzeitreihenfolge und Fehlersemantik aufrufen; keine spekulative Initialisierung in `StrategyInit()`.

Danach:
1. FAR16DATA-Deskriptorzugriffe und Längenprüfung isoliert testen.
2. `NdisDriverProcessParms` und BindingsList/NIF-Zuordnung umsetzen.
3. TX/RX-Pufferownership mit `mt7922_ndis.c` verbinden.
4. NDIS-Indication-/Completion-Kontext und SMP-Locks implementieren.
5. Open Watcom-Nativbuild und ArcaOS-Registrierung testen.
6. Erst danach die vorhandene GenMAC/XWLAN-Schnittstelle mit Scan/Join/EAPOL/WPA verknüpfen.

