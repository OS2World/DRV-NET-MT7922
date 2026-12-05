> **Hinweis 1.2 GA:** Die XWLAN-/GenMAC-Schnittstelle (Gerät `WRND32$`, Kategorie 0x99) wurde aus dem Projekt entfernt. Abschnitte dazu sind nur noch Archiv und beschreiben nicht den ausgelieferten Stand.

# Linux-Gesamtablauf und OS/2-Zielarchitektur

(c) Sigurd Fastenrath - 2026

Stand: 16.11.2026 – Arbeitsgrundlage für R0.8.9.14 und alle folgenden Revisionen.

## 1. Unverrückbare Ausgangsbasis

Die G14-Hardwareergebnisse aus R0.8.9.12 sind die geschützte Referenz. R0.8.9.14 übernimmt die erfolgreiche MAC-Timing-/Arbiter-Folge aus R0.8.9.12 byte-/ablaufgleich. Die abweichende R0.8.9.13-Änderung an diesem Erfolgsweg wird wegen der dort beobachteten q5-RX-Regression nicht weitergeführt. R0.8.9.13-q17-Forensik bleibt erhalten.

Geschützt sind PCI-Erkennung, Firmwaretransfer und `N9_READY`, NIC-Capability 22/22, MCU-WA-RX-Ring 4, EFUSE 224/224, MAC_INIT 35/35, Beacon-RX auf Kanal 36 und der q5-Test mit 164 Completions/164 Recycles auf Kanal 40. q17 bleibt fail-closed: kein erzwungenes Freigeben eines Deskriptors, solange `DMA_IDX` keinen Hardwarefortschritt bestätigt.

## 2. Linux-Referenzmodell

Referenzfamilie: `mt7921` / `mt792x` / `mt76`, Connac2. Übernommen werden die relevanten Lebenszyklen und Datenformate, nicht Linux/mac80211 als Ganzes.

| Linux-Bereich | Referenzfunktionen/-dateien | OS/2-Ziel |
|---|---|---|
| PCI/Probe/Power | `pci.c`, `mt7921_pci_probe`, `mt792x_wfsys_reset` | `MT7922.SYS`: PCI-ID/Subsystem, BAR, PM, Ownership, Reset |
| Firmware/MCU | `mcu.c`, `mt76_connac_mcu.c` | Connac2-TXD, q17/q16, q0/q4 RX, ACK/Sequenz |
| DMA/Ringe | `dma.c`, `mt792x_dma.c`, `mt76` queue helpers | q16/q17 TX, q0/q4/q5 RX, eindeutige Buffer-Ownership |
| MAC/PHY/EFUSE | `mac.c`, `mt792x_mac.c`, EFUSE helpers | Capability, EFUSE, MAC_INIT, Kalibrierung, Regulatory |
| Kanal/Monitor | `main.c`, `mt7921_change_chanctx`, `mt7921_set_channel` | Monitor-Kontext, `SNIFFER_CONFIG`, `CHANNEL_SWITCH`, MAC timing/MIB |
| Scan | `hw_scan` / BSS-Beacon-Verarbeitung | Treiber-eigener passiver Dual-Band-Scan, BSS-Ergebnisliste |
| Association/Keys | `mcu.c`, `set_key`, station state | Auth/Association, RSN, EAPOL, Pairwise/Group-Key-Install |
| TX/RX | `mac.c`, `dma.c`, `mt76` TX/RX | Ethernet/802.11-Datenpfad, Completion, Refill, RX-Release |
| Netzwerk-API | mac80211/cfg80211 | OS/2 NDIS-MAC plus getrennte GenMAC/XWLAN-OID-Steuerung |
| Recovery/PM | watchdog, reset, suspend/resume | Worker, Timeout, WFSYS-Recovery, Power-/Unload-Lifecycle |

## 3. Kanal- und Monitor-Kontext

`SET_RX_PATH` ist sitzungsbezogen. `SNIFFER_CONFIG` gehört zum Monitor-Kanal-Kontext und wird nicht für jeden Kanalwechsel wiederholt. Ein Wechsel innerhalb desselben Band-Kontexts sendet `CHANNEL_SWITCH`; beim Wechsel 2,4 ↔ 5 GHz wird ein neuer Sniffer-Kontext mit passendem `ch_band` eingerichtet. R0.8.9.14 bildet diesen Kontextwechsel explizit über `rx_monitor_context_valid` und `rx_monitor_context_band` ab.

Nach erfolgreichem `CHANNEL_SWITCH` folgen die Linux-abgeleitete MAC-Timing-Sequenz und der MIB-/Airtime-Counter-Reset. Die erfolgreiche Timing-Folge bleibt exakt auf dem R0.8.9.12-Referenzweg. Ein fehlgeschlagener Channel-Switch darf keine nachgelagerte Timing-/Counter-Sequenz ausführen.

## 4. Scan-Vertrag R0.8.9.14

- Operation 7 bleibt der alte Einzel-Beacon-Scan.
- Operation 8 sammelt mehrere Beacon-/Probe-Response-Rahmen während eines Kanal-Dwells. Die Payload enthält wiederholte `U16-Länge + Rohrahmen`-Einträge.
- Operation 9 führt den vollständigen passiven Kanalplan im Treiber aus und gibt eine gemeinsame strukturierte BSS-Liste zurück. Der IOCTL-Paketrahmen bleibt ABI v17 / 7460 Byte; die neue Ergebnisdarstellung liegt innerhalb des vorhandenen Payload-Felds.
- Pro BSS werden SSID, BSSID, Kanal, Band, Signal/RSSI und RSN-/Sicherheitsinformationen aus den tatsächlich empfangenen Frames abgeleitet. Ein fehlender Kanal wird nicht aus dem angeforderten Kanal ergänzt.
- Deduplizierung erfolgt nach BSSID **und Kanal**, damit ein BSS auf verschiedenen Bändern nicht zusammenfällt.
- Der erste gültige Rohrahmen bleibt als `MT7922_RX_FIRST_RAW.BIN` erhalten; die gesamte strukturierte Ergebnis-Payload wird als `MT7922_BSS_LIST.BIN` gesichert.
- Der Treiber scannt passiv; es werden keine Probe-Requests gesendet.
- Reihenfolge: 5-GHz-Grundkanäle 36/40/44/48, danach 2,4 GHz 1–13, danach übrige 5-GHz-Kanäle. Der bekannte q17-Problemkanal 124 wird zuletzt versucht. Er wird nicht als behoben ausgegeben.
- Ein leerer Dwell ist ein stiller Kanal, kein automatisch angenommener DMA-Fehler. Ein echter MCU-/TX-/Ownership-Fehler beendet den Scan und liefert bereits gefundene BSS-Datensätze als Teilergebnis zurück.

## 5. Zentrale OS/2-Datenverträge

### 5.1 Device-/MCU-/Scan-Zustand

Ein zentraler `MT7922_DEVICE`-Zustand soll langfristig mindestens Hardware-ID/BDF, BAR/PM/Ownership, Firmwarestatus, NIC-Capabilities, MAC-Adresse, RF-/Regulatory-Zustand, Ringstatus, Monitor-Kontext, Scanstatus, Stations-/Key-Zustand, Worker-/Recoverystatus enthalten.

MCU-Kommandos erhalten einen gemeinsamen Vertrag: Command-ID, Queue, Sequenz, erwartete Antwort, Timeout, Status, Diagnose-Snapshot. Scan-Ergebnisse werden vom Roh-RXD entkoppelt und als BSS-Records mit expliziter Version/Länge gespeichert.

### 5.2 DMA-Ownership

- Jeder TX-Deskriptor besitzt einen eigenen Buffer-Slot.
- Payload und Descriptor werden vor dem Doorbell synchronisiert.
- `DMA_IDX` ist die maßgebliche Reclaim-Grenze entsprechend mt76.
- RX-Daten werden vollständig kopiert/geparst, bevor ein Descriptor recycelt wird.
- NDIS-RX-Buffer bleiben bis `ReceiveRelease` im Besitz des Protocol Managers.
- Bei unklarer Bus-/IOMMU-/DMA-Ownership werden Ressourcen behalten und nicht freigegeben.

### 5.3 Worker und Interrupts

Hard-IRQ-Top-Half nur für minimale Status-/Maskierungsarbeit. RX-Parsing, Scan-Verarbeitung, MCU-Eventrouting und Protocol-Callbacks laufen in einem synchronisierten Deferred-Worker. Niemals 16-Bit-NDIS-Callbacks aus dem 32-Bit-Hard-IRQ.

## 6. 16-/32-Bit-Bridge – Architekturentscheidung bleibt offen

Die RTLUSB-Referenz ist ein 16-Bit-PDD mit segmentierten Near-/Far-Pointern und NDIS-Dispatch; der MT7922-Hardwarekern ist 32-Bit-DRV32 mit flachen Adressen. Diese Modelle dürfen nicht durch direkte Pointer-Casts vermischt werden.

Der OS/2-Artikel „A Flat Model Base Device Driver for OS/2“ beschreibt Kernel-/Request-Paket-Thunks und Grenzen der automatischen Pointer-Konvertierung. Der Adapter-Device-Driver-Ansatz zeigt außerdem, dass eine 16-Bit-Manager-Schnittstelle mit 32-Bit-interner Verarbeitung und asynchroner Completion grundsätzlich ein historischer OS/2-Ansatz ist. Das ist noch kein Nachweis, dass ArcaOS eine beliebige NDIS-MAC-Bridge bereitstellt.

Bevorzugter Prüfpfad:
1. Installiertes DRV32-/MiniDDK-Kit und ArcaOS-Header/Libraries auf dokumentierte 16:16↔0:32-Übergänge untersuchen.
2. Kleinen POC mit 16-Bit-Aufrufer, 32-Bit-Backend, Request/Completion, gemeinsamem Buffer und Fehler-/Unload-Pfad bauen.
3. Nur wenn der POC stabil ist, NDIS-MAC-Frontend und 32-Bit-Hardwarebackend verbinden.
4. Falls nicht, passenden MAC-Entrypoint im erwarteten Modell neu bewerten.

Ein mögliches Ziel ist `MT7922MAC.OS2` (16-Bit-NDIS-MAC) plus `MT7922.SYS` (32-Bit-PCIe/DMA/MCU). Das bleibt eine Architekturhypothese, kein vorhandenes Feature. Handles und feste, versionierte Request-Strukturen statt fremder Pointer; keine gemeinsamen dynamischen C-Strukturen ohne explizites Layout.

## 7. Vollständige noch fehlende Treiberphasen

1. Scan/BSS-Liste stabilisieren und beide Bänder hardwarebestätigen.
2. Regulatory-/Country-/CLC- und Kanal-/Power-Limits ergänzen.
3. Station-/BSS-Zustandsmaschine und Authentication/Association implementieren.
4. RSN/EAPOL-Handshake, WPA2-Key-Install und später WPA3/PMF implementieren.
5. Normalen RX-Datenpfad mit RXD-Auswertung, Decapsulation, Refill und NDIS-Buffer-Ownership implementieren.
6. TX-Datenpfad mit Ethernet-to-802.11, Queue-Mapping, mehreren ausstehenden Deskriptoren, Completion/Retry implementieren.
7. Management-/Control-Frame-Events und Link-/Signalstatus an GenMAC/XWLAN liefern.
8. NDIS-MAC für TCP/IP und getrennte GenMAC-OIDs für Scan/Profile/Auth/Keys integrieren.
9. IRQ-Worker, SMP-Synchronisierung, Watchdog und kontrollierte Recovery ergänzen.
10. Suspend/Resume, Power-Saving, unload und Fehlerwiederherstellung ergänzen.

## 8. GPL-/Provenienzgrenze

Linux `mt76`- und RTLUSB-Referenzcode sind nicht automatisch frei kopierbare Vorlagen für einen anders lizenzierten Treiber. Lizenz, Copyright und Provenienz jedes übernommenen Quellblocks müssen dokumentiert werden. Der Projekt-Copyright-Hinweis bleibt exakt `(c) Sigurd Fastenrath - 2026`.
