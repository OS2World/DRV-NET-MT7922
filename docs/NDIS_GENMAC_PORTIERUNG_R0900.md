> **Hinweis 1.2 GA:** Die XWLAN-/GenMAC-Schnittstelle (Gerät `WRND32$`, Kategorie 0x99) wurde aus dem Projekt entfernt. Abschnitte dazu sind nur noch Archiv und beschreiben nicht den ausgelieferten Stand.

# NDIS / GenMAC / XWLAN-Portierung – R0.9.0

(c) Sigurd Fastenrath - 2026

## Referenzbasis

Das vollständige Quellarchiv `DRV-NET-RTLUSBWifi-main.zip` wurde am
17.11.2026 neu bereitgestellt und liegt unverändert unter
`references/DRV-NET-RTLUSBWifi-main.zip`; der entpackte Quellbaum liegt
daneben. Die detaillierte Quellcodeanalyse steht in
`RTLUSB_SOURCE_ANALYSE_R0900.md`. Der separate Upload `rtl8821au-20261117b.zip`
enthielt zusätzlich nur die fertig gebaute `RTL8821AU.OS2`-NE-Datei.

Der OS/2-Referenztreiber hat zwei getrennte Schnittstellen:

1. NDIS 2.0.1 MAC über den Protocol Manager.
2. GenMAC-/XWLAN-Steuerung über `WRND32$`, `DosDevIOCtl`, Kategorie `0x99`,
   GET `0x40` und SET `0x41`.

Diese Trennung ist verbindlich. Ein NDIS-Bind macht einen Adapter zu einem
TCP/IP-fähigen MAC, aber stellt nicht automatisch WLAN-Scan, Join, EAPOL,
Key-Install oder WPA bereit.

## NDIS-2.0.1-Übertragung

| RTL8821AU-Referenz | R0.9.0-Gegenstück | Noch fehlend |
|---|---|---|
| CCT und MACSpecChars | `network/ndis/` Contract- und Statusbeschreibung | echte 16-Bit-CCT und Protocol-Manager-Registrierung |
| `ndis_init()` öffnet `PROTMAN$`, IOCTL 0x81/0x58, RegisterModule opcode 2 | Bridge-/NDIS-Contract-Dokumentation | echte 16-Bit-PDD-Einstiegsroutine und CCT-Pointer |
| `SystemRequest(Bind)` | `MTBR_OP_QUERY`/bridge packet ABI | echte Bind-/Unbind-Dispatch-Routine |
| `GeneralRequest` Open/Close, Filter, Station Address, Statistics | `mt7922_ndis.c`, `mt7922_genmac.c` | vollständige GeneralRequest-OID-Tabelle und Hardwarehandler |
| `TransmitChain` mit Scatter/Gather | `mtndis_tx_chain()` | NDIS-Descriptor-ABI, 16-Bit-Far-Pointer-Lesezugriff und Daten-DMA-Ring |
| `ReceiveChain` und `NDIS_WAIT_FOR_RELEASE` | `mtndis_rx_indicate()` / `mtndis_rx_release()` | tatsächliche Protocol-Manager-Callbacks |
| `IndicationOn/Off` | `mt7922_worker.c` als deferred event queue | SMP-sichere Owner-/Counter-Sperre und NDIS upcall context hook |
| `rt_ndisx.asm` 16-Bit FAR/PASCAL-Stubs | `mt7922_bridge.h` pointerfreies Offset-/Token-Format | echter ArcaOS-16:16-/0:32-ABI-Proof |

Die neue NDIS-Modellschicht implementiert die entscheidende Pufferlebensdauer:
`ReceiveRelease` gibt einen `WAIT_FOR_RELEASE`-Puffer erst frei; TX wird erst
nach expliziter Completion freigegeben. Generation-Tokens erkennen doppelte
oder veraltete Freigaben. Sie ist noch nicht die NDIS-CCT.

## GenMAC-/XWLAN-OIDs

Die Referenz verwendet:
- Kategorie `0x99`
- GET `0x40`
- SET `0x41`
- private OIDs `0xFFFFFF00`, `0xFFFFFF01`, `0xFFFFFF02`,
  `0xFFFFFF08`, `0xFFFFFF09`, `0xFFFFFF0B` bis `0xFFFFFF0E`
- ausgewählte `OID_802_11_*` für BSSID, SSID, RSSI, Scanliste,
  Infrastrukturmodus, Authentifizierung, Cipher und Key-Management.

R0.9.0 implementiert die private OID-Grundmenge für Interface-Nummer,
WLAN-Kennung, Linkstatus, NIF-Name, GenMAC-Version und EAPOL-Status.
EAPOL-Send liefert absichtlich `NOT_READY`, solange kein echter
Management-/Daten-TX-Pfad angeschlossen ist. Die Implementierung verwirft
EAPOL nicht stillschweigend.

Noch erforderlich:
- `OID_802_11_BSSID`, `SSID`, `BSSID_LIST`, `RSSI`, `CONFIGURATION`,
  `NETWORK_TYPE_IN_USE`, `AUTHENTICATION_MODE`, `ENCRYPTION_STATUS`.
- `ADD_KEY`, `REMOVE_KEY`, `DISASSOCIATE`, `SCAN`, `ASSOCIATE`.
- XWLAN-/wpa_supplicant-spezifische EAPOL-Puffer- und Eventübergabe.
- `lanN` muss aus der tatsächlichen PROTOCOL.INI-Bindings-Reihenfolge
  ermittelt werden; keine feste `lan1`-Annahme.

## Übertragbare RTL8821AU-Technik

1. RX-Indikation in Task-Kontext statt aus USB-/Hardware-Completion heraus.
2. `WAIT_FOR_RELEASE`-Besitzregel.
3. Getrennte TX-Queue-Lock-/Indication-Lock-Synchronisierung für SMP.
4. Eigener TX-Slot je Frame; kein gemeinsamer Gather-Puffer, der parallel
   überschrieben werden kann.
5. Watchdog: bei dauerhaft blockiertem TX neue Frames kontrolliert ablehnen;
   Abbruch/Cancel nur im Task-Kontext und erst nach Ownership-Prüfung.
6. Scan-Tabelle nicht stillschweigend abschneiden: stärkere APs können
   schwächere ersetzen, bevorzugte SSID-Einträge bleiben erhalten.
7. 5-GHz-Kanal/Frequenz in Scan- und Join-Status korrekt ausgeben.
8. DHCP bleibt im normalen ArcaOS-TCP/IP-Stack; das private RTL-DHCP-
   Readout-Protokoll wird nicht übernommen.

## Nicht übertragbare RTL8821AU-Technik

- USB control/bulk endpoint, USB toggle, USB completion, USB DMA bounce buffer.
- Realtek RTL8811AU/RTL8821AU MAC/BB/RF register tables und eFuse offsets.
- Realtek H2C/C2H command IDs, Firmware, IQ calibration command `0x45`.
- Realtek TX power table, GPIO/LED, USB3 quirks.
- RTL8821AU USB TX/RX descriptor formats.

Für MT7922 müssen stattdessen die bereits ermittelten PCIe-/Connac2-/WFDMA-
Register, MCU-Kommandos, q16/q17 und RX rings verwendet werden.

## ABI-Entscheidung

Die Referenz ist ein 16-Bit NE-PDD; der aktuelle MT7922-Hardwarekern ist ein
32-Bit DRV32-PDD. Die CCT, Pascal-FAR-Aufrufkonvention, Segmentregister,
Near/Far-Pointer und NASM-Stubs dürfen nicht in den 32-Bit-Kern kopiert werden.

R0.9.0 führt deshalb ein pointerfreies Bridge-Paketformat ein:
- versionierte feste Header
- geprüfte Offset-/Längenfelder
- opaque Paket-Slot-Tokens
- keine über Modellgrenzen weitergereichten C-Pointer.

Das ist ein hostgetesteter Vertrag, aber noch kein nachgewiesener OS/2-
Thunksprung. Erst ein eigener ArcaOS-PoC darf `MT7922MAC$`/NIF aktivieren.

## Lizenz

Die vorherige RTLUSB-Quellpaketanalyse dokumentiert GPL-2.0-only für das
Referenzrepository. R0.9.0 übernimmt die Schnittstellen-/Verhaltensidee und
implementiert eigene portable Verträge; GPL-Quelltext wird nicht in den
MT7922-Treiber kopiert. Die Original-NE-Datei bleibt nur ein vom Nutzer
geliefertes Referenzartefakt.


## DRV32-NDIS-API (Originalkit am 17.11.2026 eingegangen)

`Dev32ndis.h` aus dem vollständigen DRV32-Kit stellt eine native NDIS-Schnittstelle für 32-Bit-DRV32-Treiber bereit. Die API-Analyse und Lizenz-/Provenienzgrenzen stehen in `DRV32_NDIS_API_ANALYSE_R0900.md`.

Die MT7922-Portierung soll die DRV32-Callbacks `NdisDriverInitAdapter`, `NdisDriverStartIrq`, `NdisDriverOpen`, `NdisDriverProcessParms`, `NdisDriverSetMcast`, `NdisDriverGetHwStats`, `NdisDriverSetMac`, `NdisDriverStartXmit`, `NdisDriverXferRx` und `NdisDriverReleaseRx` implementieren. Für RX-Indikation und TX-Completion sind die NDIS-Dienste `NdisRcvChain` und `NdisTransmitConfirm` vorgesehen.

Das ist nicht gleichbedeutend mit einer vollständig pointerfreien 32-Bit-Schnittstelle: Die Deskriptoren enthalten `FAR16DATA`-Pointer, die vor Zugriff geprüft und korrekt konvertiert werden müssen. Die klassische RTL8821-Assembler-Stubs-Schicht ist nicht der bevorzugte Integrationsweg.

Noch nicht implementiert oder nachgewiesen sind die Callback-Implementierungen, `NdisInit`-/`NdisRegisterDriver`-Aufrufreihenfolge, PROTOCOL.INI-Binding, echte TX/RX-Datenpfade, IRQ-Kontext und ArcaOS-Registrierung. Keine NDIS-Initialisierung aktivieren, bevor diese Punkte geklärt sind.
