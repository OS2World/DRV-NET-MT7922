# Linux-Referenzen für die MT7922-ArcaOS-Portierung

## Aktueller Audit-Stand R0.5.5

Analysiert wurde der Upstream-Quellbaum `torvalds/linux` unter `drivers/net/wireless/mediatek/mt76/`. Der MT7922-PCIe-Pfad verwendet die MT7921E-PCI-Schicht plus gemeinsame mt792x-/mt76-Komponenten.

| Linux-Datei | Relevanter Inhalt |
|---|---|
| `mt7921/pci.c` | PCI-ID-Tabelle, Probe, PCI Command, IRQ, ASIC CHIPID/BOUND/REV, WFSYS-Reset, DMA-Init, Registrierung, Remove, Suspend/Resume |
| `mt7921/pci_mcu.c` | PCIe-spezifische MCU-/Ownership-/Power-Control-Funktionen |
| `mt7921/pci_mac.c` | PCIe-spezifische MAC- und Resetfunktionen |
| `mt7921/init.c` | MAC-/PHY-Initialisierung und Startablauf |
| `mt7921/mcu.c` | MCU-Protokoll, NIC capability, CLC, Firmwarestart und FW-Logging |
| `mt7921/mac.c` | TX/RX-, Station-, Channel- und MAC-Operationen |
| `mt7921/main.c` | mac80211-Geräteoperationen und Registrierung |
| `mt7921/regd.c` | Regulatory-/CLC-Integration |
| `mt792x_dma.c` | WFSYS/WPDMA Reset, DMA Enable/Disable, IRQ/NAPI-Polling |
| `mt76/dma.c` | generische mt76 TX/RX Descriptor-, Queue-, Token- und DMA-Mapping-Logik |
| `mt76/mcu.c` | generische MCU Message-/Response-/Event-Verwaltung |
| `mt76_connac2_mac.c` und Header | Connac2 TX/RX Descriptor- und Firmware-Formatdefinitionen |

## Primäre Upstream-URLs

- PCIe Probe: https://github.com/torvalds/linux/blob/master/drivers/net/wireless/mediatek/mt76/mt7921/pci.c
- PCIe MCU: https://github.com/torvalds/linux/blob/master/drivers/net/wireless/mediatek/mt76/mt7921/pci_mcu.c
- PCIe MAC: https://github.com/torvalds/linux/blob/master/drivers/net/wireless/mediatek/mt76/mt7921/pci_mac.c
- MT7921 Init: https://github.com/torvalds/linux/blob/master/drivers/net/wireless/mediatek/mt76/mt7921/init.c
- MT7921 MCU: https://github.com/torvalds/linux/blob/master/drivers/net/wireless/mediatek/mt76/mt7921/mcu.c
- MT7921 MAC: https://github.com/torvalds/linux/blob/master/drivers/net/wireless/mediatek/mt76/mt7921/mac.c
- MT7921 main: https://github.com/torvalds/linux/blob/master/drivers/net/wireless/mediatek/mt76/mt7921/main.c
- MT792x DMA: https://github.com/torvalds/linux/blob/master/drivers/net/wireless/mediatek/mt76/mt792x_dma.c
- mt76 DMA: https://github.com/torvalds/linux/blob/master/drivers/net/wireless/mediatek/mt76/dma.c
- mt76 MCU: https://github.com/torvalds/linux/blob/master/drivers/net/wireless/mediatek/mt76/mcu.c
- MT7921 Makefile (Objekt-/Schichtenliste): https://github.com/torvalds/linux/blob/master/drivers/net/wireless/mediatek/mt76/mt7921/Makefile

Die Linux-Objektliste zeigt die Aufteilung `mt7921-common` (`mac`, `mcu`, `regd`, `main`, `init`, `debugfs`) sowie PCI-spezifisch `pci`, `pci_mac`, `pci_mcu`. Das ist eine wichtige Leitlinie für die modulare OS/2-Portierung.

## Ältere R0.4-Portnotizen

Der frühere R0.4-Portnotizblock zu Ringverwaltung und Registerabbildung bleibt als historische Beschreibung erhalten:
- `mt76_dma_queue_reset()` -> ArcaOS-Ringinitialisierung
- `mt76_dma_sync_idx()` -> Synchronisieren der Softwarequeue mit DMA_IDX
- `mt76_dma_add_buf()` -> Descriptor befüllen
- `mt76_dma_kick_queue()` -> CPU_IDX Doorbell
- `mt76_dma_tx_cleanup()` -> DMA_IDX/DMA_DONE-gesteuertes Reclaim

Diese Zuordnung ist nur für die damalige TX-/Ring-Teilmenge gültig und bedeutet nicht, dass RX/NAPI oder normaler WLAN-Datenverkehr portiert wären.

## Lizenz-/Portierungshinweis

Es wird eine eigenständige C89-/DRV32-Implementierung erstellt. Der Linux-Code wird als algorithmische Referenz verwendet; kein umfangreicher Linux-Quelltext wurde in den ArcaOS-Treiber kopiert. Bei späterer Übernahme konkreter Codeabschnitte sind SPDX, Copyright und Lizenzpflichten der jeweiligen Linux-Datei einzuhalten.
