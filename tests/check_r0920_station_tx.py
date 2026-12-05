#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.2.0 regression: station path step 1. Operation 12 (opt-in) sends
802.11 management frames over TX ring 0 with the Linux connac2 TXD + hw_txp,
after UNI SNIFFER off, uni_add_dev (DEV_INFO + BSS_INFO) and ROC JOIN; ring-4
packets are dispatched by RXD PKT_TYPE as in Linux mt7921_queue_rx_skb()."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")
con = (root / "src/mt7922_connac.c").read_text(encoding="latin1")
conh = (root / "include/mt7922_connac.h").read_text(encoding="latin1")
ioh = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")
dmah = (root / "include/mt7922_dma.h").read_text(encoding="latin1")
fwl = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")


def body(src, start, end):
    a = src.index(start)
    return src[a:src.index(end, a)]


run = body(drv, "static int DmaRunTxProbe(", "static int DmaRunRxProbe(")
sub = body(drv, "static int DmaSubmitTx0Mgmt(", "static int DmaTxProbeSendUni(")
cons = body(drv, "static int DmaConsumeMcuEvent(", "/* Drain up to maxEntries")

checks = [
    ("ring-4 packets that are not RX_EVENT go to the TXS/TX-free/frame path",
     "DmaRxIsMcuEvent" in cons and "DmaTxProbeAux(ringIndex, eventData, length)" in cons and
     "MT7922_CONNAC_PKT_TYPE_RX_EVENT &&" in drv and "(data[2] & 0x0FU) != 0x01U" in drv),
    ("MCU reply wait never matches a non-event packet",
     "/* R0.9.2.0: never match a TXS/TX-free/normal packet. */" in drv),
    ("UNI command ids DEV_INFO 0x01, BSS_INFO 0x02, ROC 0x27 in the 48-byte UNI TXD",
     "MT7922_CONNAC_UNI_DEV_INFO          0x01U" in conh and
     "MT7922_CONNAC_UNI_BSS_INFO          0x02U" in conh and
     "MT7922_CONNAC_UNI_ROC               0x27U" in conh and
     "put_le16(frame + 34, (MT7922_FW_U16)cid);" in con and
     "isUni = mt7922_connac_is_uni_command(command);" in con),
    ("station order: SNIFFER off, DEV_INFO, BSS_INFO, ROC JOIN, TX, then ROC abort, BSS_INFO, DEV_INFO",
     run.index("MT7922_FW_CMD_SNIFFER_ENABLE") < run.index("MT7922_FW_CMD_UNI_DEV_INFO, payload, len, 1)") <
     run.index("MT7922_FW_CMD_UNI_BSS_INFO, payload, len, 1)") <
     run.index("MT7922_CONNAC_ROC_REQ_JOIN") < run.index("DmaSubmitTx0Mgmt(") <
     run.index("mt7922_connac_build_uni_roc_abort") <
     run.rindex("MT7922_FW_CMD_UNI_BSS_INFO") < run.rindex("MT7922_FW_CMD_UNI_DEV_INFO")),
    ("ROC is fire-and-forget as in Linux (wait_resp=false)",
     "MT7922_FW_CMD_UNI_ROC, payload, len, 0)" in run),
    ("operation 12 requires a monitor context, firmware alive and free TX0 slots",
     "!gDmaRuntime.rx_monitor_context_valid || gDmaRuntime.firmware_asserted" in run and
     "DmaTx0FreeSlots() < req.ulCount" in run),
    ("TX0 slots are separate, counted and never reused within a DMA session",
     "MT7922_DMA_TX_TX0_SLOT_COUNT 128UL" in dmah and
     "if (slot >= MT7922_DMA_TX_TX0_SLOT_COUNT) return -3; /* all slots still HW-owned */" in drv and
     "gDmaRuntime.tx0_slot_busy[slot >> 5] |= (1UL << (slot & 31UL));" in drv and "DmaTx0TokenFreed((w >> 16) & 0x7FFFUL);" in drv),
    ("descriptor covers only the 64-byte TXWI; TXP points at the frame",
     "mt7922_mt76_tx_desc_control(MT7922_CONNAC_TXWI_BYTES, &control)" in sub and
     "bus + MT7922_CONNAC_TXWI_BYTES" in sub and "MT7922_TX_BAND0_RING_BASE + MT7922_RING_REG_CPU_IDX" in sub),
    ("TXD: ALTX0, long format, 802.11 header, FIX_RATE (except opt-in auto-rate data, R0.9.6.0)+HTC_VLD, BA_DISABLE, REM_TX_COUNT 15",
     "(lmac_queue << 25)" in con and "MT7922_CONNAC_LMAC_ALTX0);" in con and "(autorate ? 0UL : 0x80000000UL) | 0x00002000UL" in con and
     "0x10000000UL | (15UL << 11)" in con and "(2UL << 16)" in con),
    ("IOCTL ABI unchanged (version 17, 7460 bytes) with new operation 12",
     "MT7922_FW_IOCTL_OP_TX_PROBE            12UL" in ioh and
     "MT7922_FW_IOCTL_VERSION                17UL" in ioh and
     "sizeof(MT7922_FW_IOCTL_PACKET) == 7460" in ioh),
    ("FWLOAD: /TXPROBE is opt-in and runs only after the scan",
     'OptionPrefix(a + 1, "TXPROBE")' in fwl and "if (gOptTxSsidLen != 0UL" in fwl and
     "static MT7922_U32 gOptTxSsidLen = 0UL;" in fwl),
    ("R0.9.2.1: TX-free token from bits 30:16 (G14 0x00018001), BSSID/RLM step, raw RX capture",
     "((w >> 16) & 0x7FFFUL) == gTxProbe.tokens[k]" in drv and
     "MT7922_TX_PROBE_FLAG_SET_BSSID" in run and "mt7922_connac_build_uni_bss_rlm" in run and
     "DmaTxProbeOther(" in drv and "ulOwnMacElsewhereOffset = o - 4UL" in drv),
    ("5-GHz fallback never broadcasts on DFS channels", "nur auf Kanal 36 (kein DFS-Kanal)" in fwl),
    ("driver identity R0.9.2.1", 'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in drv),
]
fail = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    fail += 0 if ok else 1
print("R0.9.2.0 station TX regression: %s (%d checks)" % ("PASS" if not fail else "FAIL", len(checks)))
raise SystemExit(1 if fail else 0)
