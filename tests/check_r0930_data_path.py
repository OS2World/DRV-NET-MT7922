#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.3.0 encrypted data path: hardware CCMP on TX (PROTECT_FRAME), RX
security status checks, NDIS model carries real frames, ROC release, /DHCP
test in MT7922FWLOAD, build integration, NDIS-preparation invariants."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")
fwl = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
mk = (root / "os2/makefile").read_text(encoding="latin1")
ioh = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")
con = (root / "src/mt7922_connac.c").read_text(encoding="latin1")
pkt = (root / "src/mt7922_packet.c").read_text(encoding="latin1")


def body(src, start, end):
    a = src.index(start)
    return src[a:src.index(end, a)]


tx = body(drv, "static int DmaStaDataTx(", "static int DmaStaRocRelease(")
rx = body(drv, "static void DmaStaData(", "/* Frame addressed to us")
ip = body(fwl, "static int RunIpTest(", "static int RunConnect(")
checks = [
    ("sub-operations DATA_TX 7, DATA_RX 8, ROC_RELEASE 9, STATUS 10; ABI v17 packet unchanged",
     "MT7922_STA_OP_DATA_TX                  7UL" in ioh and "MT7922_STA_OP_STATUS                   10UL" in ioh and
     "sizeof(MT7922_FW_IOCTL_PACKET) == 7460" in ioh and "MT7922_STA_RESULT_must_be_1316_bytes" in ioh),
    ("TXD3 PROTECT_FRAME only for frames with the Protected bit (mgmt/EAPOL unchanged)",
     "if ((fc & 0x4000UL) != 0UL) w |= MT7922_CONNAC_TXD3_PROTECT_FRAME;" in con),
    ("DATA_TX: NDIS TransmitChain -> 802.11 Protected ToDS -> AC_BE queue -> TransmitConfirm",
     "mtndis_tx_chain(&gNetworkContext.ndis" in tx and ("MTPKT_TXF_PROTECT" in tx or
     ("DmaSpeedTxFlags()" in tx and "ULONG txf = MTPKT_TXF_PROTECT, sn;" in drv)) and   # R0.9.9.7 helper
     "DmaStaSubmit(gStaDataFrame, flen, 1UL" in tx and "mtndis_tx_confirm(&gNetworkContext.ndis, token)" in tx and
     tx.index("mtndis_tx_chain") < tx.index("DmaStaSubmit") < tx.index("mtndis_tx_confirm")),
    ("DATA_TX only with PTK+GTK installed (link UP)", "gSta.linkState != MT7922_STA_LINK_UP" in tx),
    ("RX drops FCS/ICV/MIC errors and undecrypted protected frames before conversion",
     "MT7922_RXD1_FCS_ERR | MT7922_RXD1_ICV_ERR | MT7922_RXD1_TKIP_MIC_ERR" in rx and
     "MT7922_RXD1_CM | MT7922_RXD1_CLM" in rx and rx.index("ulRxSecError") < rx.index("mtpkt_rx_80211_to_eth")),
    ("RX queue bounded (8) with drop counter; ReceiveChain WAIT_FOR_RELEASE + ReceiveRelease on delivery",
     "gSta.rxCount >= MT7922_LINK_RX_FIFO" in rx and "ulRxDropFull" in rx and
     "mtndis_rx_indicate(&gNetworkContext.ndis, token, MTNDIS_WAIT_FOR_RELEASE)" in drv and "mtndis_rx_release(&gNetworkContext.ndis, token)" in drv),
    ("group frames from our BSSID (data, deauth, disassoc) reach the session",
     "group-addressed frames from our AP" in drv),
    ("cleanup flushes the RX queue and closes the NDIS model",
     "DmaLinkFlush();" in body(drv, "static int DmaStaCleanup(", "static void DmaStaStage(")),
    ("ROC release uses the UNI ROC abort and keeps the session",
     "mt7922_connac_build_uni_roc_abort" in body(drv, "static int DmaStaRocRelease(", "static int DmaRunSta(")),
    ("RX framing accepts a CCMP header left in place (ExtIV) and an unstripped MIC",
     "MTPKT_RXF_CCMP_HDR" in pkt and "tolerate an unstripped 8-byte MIC" in pkt),
    ("FWLOAD /DHCP: DORA, gateway ARP, 4 pings, ROC release, 4 pings, hold with ARP/ping answers, RELEASE",
     all(x in ip for x in ["MT7922_DHCP_DISCOVER", "MT7922_DHCP_REQUEST", "ArpResolve(", "\"mit ROC\"",
                           "MT7922_STA_OP_ROC_RELEASE", "\"ohne ROC\"", "MT7922_DHCP_RELEASE"]) and
     ip.index("\"mit ROC\"") < ip.index("MT7922_STA_OP_ROC_RELEASE") < ip.index("\"ohne ROC\"")),
    ("/DHCP is opt-in and the result maps to exit code 3", "static int gOptDhcp = 0;" in fwl and "result = 3;" in fwl),
    ("Open Watcom build links mt7922_ip.c into MT7922FWLOAD.EXE",
     "MT7922FWLOAD_IP.obj" in mk and "..\\src\\mt7922_ip.c" in mk),
    ("driver identifies R0.9.4.0", 'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in drv),
]
fail = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    fail += 0 if ok else 1
raise SystemExit(1 if fail else 0)
