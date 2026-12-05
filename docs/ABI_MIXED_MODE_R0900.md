# Mixed-Mode-ABI-Prüfung: NDIS 2.0.1 / DRV32 / MiniDDK

(c) Sigurd Fastenrath - 2026

Stand: 17.11.2026 – Analyse auf Basis der tatsächlich vorhandenen RTLUSB-Quellen und der zuvor bereitgestellten MiniDDK-/DRV32-Header. Diese Datei ist eine abgeleitete Schnittstellenanalyse; die Originalheader mit eigenen Lizenzbedingungen werden nicht in das Release kopiert.

## 1. Verwendete Primärquellen

- `references/DRV-NET-RTLUSBWifi-main/rtl8821au/src/rt_ndis.h`
- `references/DRV-NET-RTLUSBWifi-main/rtl8821au/src/rt_ndis.c`
- `references/DRV-NET-RTLUSBWifi-main/rtl8821au/src/rt_ndisx.asm`
- `references/DRV-NET-RTLUSBWifi-main/rtl8821au/src/rt_lib.asm`
- Vom Nutzer zuvor bereitgestelltes MiniDDK `strategy.h` (6.159 Bytes; `REQPACKET`, `FAR16DATA`, `init_in.szArgs`)
- Vom Nutzer zuvor bereitgestelltes DRV32 `Dev32Help.h` (6.880 Bytes)
- Vom Nutzer zuvor bereitgestelltes DRV32 `Dev32lib.h` (27.123 Bytes)

Die beiden DRV32-Header und `strategy.h` waren in der persönlichen Dateiablage vorhanden und wurden für diese Analyse erneut eingelesen. Der vollständige `MiniDDK-20260227.7z`-Container liegt nicht im aktuellen R0.9.0-Arbeitsbaum; die drei relevanten Headerdateien waren jedoch verfügbar. `Dev32lib.h` enthält eine restriktive Weitergabeklausel und wird deshalb nicht in den Projekt-ZIP kopiert.

## 2. Bestätigte ABI-Eigenschaften

| Bereich | Bestätigter Vertrag | Konsequenz |
|---|---|---|
| NDIS MAC callbacks | RTLUSB `rt_ndisx.asm` ist `bits 16`, OMF, `use16`; FAR-Pascal-Einstiege, callee-cleanup via `RETF n` | NDIS-Entry-Stubs müssen als echte 16-Bit-Code-Einstiege erhalten bleiben |
| Register/Segment | Jeder Stub sichert DS, lädt MAC-DS aus dem letzten Pascal-Parameter, stellt DS wieder her; SI/DI/BP erhalten; DF ist beim Eintritt/Austritt gelöscht | Ein 32-Bit-C-Einstieg kann diese ABI nicht einfach direkt übernehmen |
| C-Aufruf im RTLUSB-Stub | Der ASM-Stub ordnet Argumente neu und ruft 16-Bit-`__cdecl`-C-Funktionen; der Caller bereinigt deren Stack | Pascal-ABI und interne C-ABI sind zwei getrennte Ebenen |
| NDIS Tabellen | CCT/SCT/SST/UDT und zugehörige Strukturen sind in `rt_ndis.h` unter `#pragma pack(push,1)` definiert; Zeiger sind 16:16-FAR-Zeiger | Keine 32-Bit-Pointer in die NDIS-Tabellen schreiben |
| Protocol Manager | RTLUSB `ndis_init()` ruft 16-Bit `DosOpen("\DEV\PROTMAN$")`, anschließend `DosDevIOCtl`, Kategorie `0x81`, Funktion `0x58`, Opcode `PM_OP_REGISTER_MODULE=2` | Das ist ein 16-Bit-DOSCALLS-/NDIS-Initialisierungspfad; kein bereits vorhandener DRV32-CCT-Einstieg |
| OS/2 Strategy Request | MiniDDK `REQPACKET` ist gepackt; `init_in.szArgs` ist `char FAR16DATA *` | Request-Paket und FAR16-Mitglieder müssen feldweise korrekt behandelt werden |
| FAR16 zu flat | DRV32 `Far16ToFlat(void __far16 *)` konvertiert einen FAR16-Datenzeiger in einen Flat-Zeiger | Für Strategy-Paketfelder ist diese explizite Konvertierung vorgesehen |
| flat zu FAR16 | DRV32 `FlatToFar16(void *)` kann Daten-/Stackzeiger konvertieren; die Headerdokumentation warnt vor Trap 3 bei nicht konvertierbaren Zeigern und verlangt `D32ThunkStackTo32()` statt `KernThunkStackTo32()` für Stackvariablen | Keine blinden Pointer-Casts; Gültigkeit und Stackkontext müssen geprüft werden |
| FAR16-Validierung | `ValidateFar16Adr()` prüft Selector und Offsetbereich | Vor dem Zugriff auf eingehende FAR16-Puffer verwenden, soweit im konkreten Kontext zulässig |
| 32->16 Driver call | `Dev32Help_CallStrategy()` und `Dev32Help_CallIdc()` sind 32-Bit-`__syscall`-Helfer; sie führen einen FAR16-Aufruf mit Request-Paket in ES:BX aus | Dokumentierter Aufrufweg von 32-Bit-DRV32-Code zu einem 16-Bit-PDD |
| 32->16 Callback | `Dev32Help_CallFar16()` nimmt einen `PFNFAR16`-Funktionszeiger entgegen | Dokumentierter FAR16-Aufruf aus dem 32-Bit-Kontext; kein Beleg für den umgekehrten Aufruf |
| 16->32 | `D32ThunkStackTo32()` ist deklariert und muss mit einem 16-Bit-Stack aufgerufen werden; die Header warnen, dass Ergebnisse bei 32-Bit-Stack undefiniert sind | Allein die Deklaration beweist noch keinen vollständigen NDIS-Callback-Übergang oder die erforderliche Code-Selector-/Return-Konvention |

## 3. RTLUSB-NDIS-Aufrufkonvention im Detail

`rt_ndisx.asm` definiert sieben exportierte NDIS-Einstiege: SystemRequest, GeneralRequest, TransmitChain, TransferData, ReceiveRelease, IndicationOn und IndicationOff. Die NDIS-Seite ruft FAR-Pascal mit dem MAC-Datensegment als letztem Parameter. Die ASM-Einstiege laden dieses DS, sichern das aufrufende DS, übergeben die Parameter in C-`__cdecl`-Reihenfolge und kehren mit `RETF n` zurück.

Die Tabellen `gCCT`, `gSCT`, `gSST` und `gUDT` sind echte 16-Bit-ABI-Strukturen. `ndis_init()` füllt `gCCT.moduleDS`, die MAC-Adresse und GDT-/Context-Hook-Ressourcen und registriert die CCT über `PROTMAN$`. Der Bind-Pfad speichert die Protocol-Lower-Dispatch-Tabelle mit FAR-Pascal-Callbacks. ReceiveChain/TransmitChain und die Confirm-/Indication-Callbacks bleiben deshalb in einem 16-Bit-Segment-/Stackvertrag verankert.

## 4. Was die vorhandenen DRV32-Helfer nicht automatisch lösen

- `Dev32Help_CallStrategy`/`CallIdc` sind ausdrücklich 32-Bit-zu-16-Bit-Aufrufe.
- `Dev32Help_CallFar16` ist ebenfalls ein 32-Bit-zu-16-Bit-Aufruf.
- `Far16ToFlat` konvertiert einen Datenzeiger; daraus folgt nicht, dass ein beliebiger 16-Bit-Callback direkt als 32-Bit-C-Funktion aufgerufen werden darf.
- `D32ThunkStackTo32` belegt, dass ein Stack-Thunk existiert, aber ohne Implementierung/Beispiel und ohne echten Watcom-Linktest sind Code-Selector, Rückkehr, Parameterübergabe, Reentranz und SMP-Verhalten noch nicht vollständig nachgewiesen.
- Die in RTLUSB verwendeten `rt_dh_*`-Funktionen rufen den klassischen 16-Bit-DevHelp-Einstieg per FAR-CALL und Registerkonvention auf. Sie sind nicht automatisch austauschbar mit DRV32-`__syscall`-Helfern.

## 5. ABI-Entscheidung für MT7922

**Noch keine direkte CCT-/NDIS-Integration in `MT7922.SYS` freigeben.** Vorher ist ein isolierter Mixed-Mode-Proof erforderlich, der unter Open Watcom 1.9 und auf ArcaOS folgende Punkte nachweist:

1. Ein 16-Bit-FAR-Pascal-Testentry kann aus dem echten NDIS-/PDD-Aufrufkontext korrekt erreicht werden.
2. Der Eintritt in den 32-Bit-Core erfolgt über einen dokumentierten DRV32-Thunksprung; Stackbreite, Code-Selector, DS/ES, DF und Registererhaltung werden protokolliert.
3. 16:16-Request- und Datenpuffer werden validiert und ohne Pointer-Cast in Flat-Adressen umgesetzt.
4. Der Rückweg stellt den ursprünglichen 16-Bit-Stack und die NDIS-Pascal-`RETF n`-Semantik wieder her.
5. Zwei CPUs und verschachtelte IndicationOff/On-Aufrufe können keinen gleichzeitigen Zugriff auf denselben Übergabepuffer verursachen.
6. Ein Timeout oder fehlerhafter Request kann weder den NDIS-Protokollstack blockieren noch DMA-Puffer freigeben, die noch der Hardware gehören.

Erst nach bestandenem Proof wird festgelegt, ob ein 16-Bit-MAC-Shim als separates PDD, als 16-Bit-Segment im gemischten Treiberobjekt oder über einen anderen dokumentierten DRV32-Mechanismus eingebunden wird. Die Architektur wird nicht vor dem Nachweis festgelegt.

## 6. Nächster Schritt

Aus dem tatsächlichen `D32ThunkStackTo32`-/DRV32-Linkmechanismus einen minimalen, hardwarefreien Mixed-Mode-Proof bauen. Dafür müssen Open Watcom 1.9, `DRV32.LIB`, MiniDDK-Libraries und ein ArcaOS-Testsystem verfügbar sein. Bis dahin bleibt die bestehende 32-Bit-Netzwerkframework-Initialisierung passiv und die echte NDIS-CCT als offen markiert.

## 7. Zusätzlicher Prüfpunkt: native DRV32-NDIS-API

Die öffentliche Paketbeschreibung des DRV32-Kits nennt neben `Dev32lib.h` und `Dev32Help.h` auch `Dev32ndis.h` als Bestandteil des Kits. Diese Datei ist im aktuellen Arbeitsbaum nicht vorhanden; auch `DRV32.LIB`/`KEE.LIB` liegen nicht als nutzbare Buildartefakte vor. Es ist deshalb noch nicht abschließend geklärt, ob das Kit einen nativen 32-Bit-NDIS-Pfad bereitstellt, der die bisherige Mixed-Mode-Hypothese ersetzt oder ergänzt.

Quelle zur Paketstruktur: https://www.ecsoft2.org/device-driver-development-kit-32-bit-drivers

**Neue Priorität vor einem 16-Bit-Thunksprung-Proof:** `Dev32ndis.h`, zugehörige NDIS-Import-/Thunk-Schnittstellen und die Kit-Beispiele anhand des originalen `Drv32-20260227.zip` prüfen. Erst danach entscheiden, ob ein 32-Bit-NDIS-MAC-Frontend direkt möglich ist. Bis dahin ist die Architekturentscheidung ausdrücklich offen. Die drei vorhandenen Header `strategy.h`, `Dev32Help.h` und `Dev32lib.h` reichen nicht aus, um eine NDIS-MAC-Registrierung oder den callback-ABI-Weg zu belegen.


## 8. Korrektur nach Eingang des vollständigen DRV32-Kits (17.11.2026)

Die frühere Annahme, dass `Dev32ndis.h` und die DRV32-NDIS-API fehlen, ist durch den Upload `Drv32-20260227(2).zip` überholt. Die vollständige API-Analyse steht in `DRV32_NDIS_API_ANALYSE_R0900.md`.

**Neue Architekturentscheidung:** Für die NDIS-MAC-Integration ist zuerst das native DRV32-NDIS-Modul aus `Dev32ndis.h` zu verwenden. Die dort deklarierten `NdisDriver*`-Callbacks sind `__syscall`-Einstiege; die NDIS-Dienste haben die jeweils angegebenen `__syscall`-/`__stdcall`-Konventionen. Die RTL8821-16-Bit-Assembler-Stubs sind deshalb nicht als MT7922-Frontend zu übernehmen.

Nicht aufgehoben sind die Pointeranforderungen: NDIS-Tabellen und TX-/TD-/RX-Deskriptoren enthalten weiterhin `FAR16DATA`-Felder. Diese müssen einzeln validiert und nach DRV32-Regeln konvertiert werden. Der bisherige Offset-/Token-Bridge-Vertrag bleibt eine interne Schutzgrenze, ersetzt aber nicht die nativen NDIS-Callbacks.

`NdisInit()` und `NdisRegisterDriver()` sind im Header als NDIS-Modul-Dienste aufgeführt. Da das Kit kein vollständiges NDIS-Treibersample enthält, werden ihre Aufrufreihenfolge und Fehlersemantik nicht geraten. Sie bleiben bis zum isolierten Open-Watcom-/ArcaOS-Proof unaufgerufen.

Das DRV32-Kit wird aus Lizenzgründen nicht in das MT7922-Release-ZIP kopiert. Die Header-/Library-Hashes und Lizenzgrenzen stehen in `DRV32_NDIS_API_ANALYSE_R0900.md`.
