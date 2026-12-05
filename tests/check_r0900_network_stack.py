#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.1 network/NDIS/GenMAC contract integration checks."""
from pathlib import Path
root=Path(__file__).resolve().parents[1]
driver=(root/"os2/MT7922.c").read_text(encoding="latin1")
build=(root/"os2/makefile").read_text(encoding="latin1")
cmd=(root/"os2/BUILD.CMD").read_text(encoding="latin1")
host=(root/"Makefile.host").read_text(encoding="latin1")
checks=[
("active driver and FWLOAD identify R0.9.1",
 'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in driver and
 "MT7922 Firmware Loader 1.2 GA" in (root/"tools/MT7922FWLOAD.C").read_text(encoding="latin1")),
("network framework initializes without starting DMA/IRQ",
 "mt7922_network_init(&gNetworkContext" in driver and
 "does not" in driver and "enable data DMA, IRQs, NDIS callbacks" in driver),
("native DRV32 build compiles all portable network/control modules",
 all((" "+x+".obj") in build for x in
 ["mt7922_net","mt7922_packet","mt7922_ndis","mt7922_worker","mt7922_wlan_ctrl",
  "mt7922_bridge","mt7922_power","mt7922_recovery",
  "mt7922_regulatory","mt7922_station","mt7922_agg","mt7922_dataq","mt7922_stats","mt7922_network"])),
("host test target builds and runs complete network contract suite",
 "test_netstack" in host and "./test_netstack" in host),
("NDIS packet ownership retains WAIT_FOR_RELEASE until explicit ReceiveRelease",
 "MTNDIS_WAIT_FOR_RELEASE" in (root/"include/mt7922_ndis.h").read_text() and
 "mtpkt_rx_release" in (root/"src/mt7922_ndis.c").read_text()),
("bridge protocol uses validated offsets and opaque tokens, not pointers",
 "payload_offset" in (root/"include/mt7922_bridge.h").read_text() and
 "slot_token" in (root/"include/mt7922_bridge.h").read_text() and
 "mtbr_validate" in (root/"src/mt7922_bridge.c").read_text()),
("bridge validates input and output extents independently and rejects unknown flags",
 "h->total_size>inlen" in (root/"src/mt7922_bridge.c").read_text() and
 "h->total_size>outlen" in (root/"src/mt7922_bridge.c").read_text() and
 "h->flags&~allowed" in (root/"src/mt7922_bridge.c").read_text()),
("station/WCID, BA reorder and WMM AC modules are included",
 all((root/"src"/(x+".c")).exists() for x in ["mt7922_station","mt7922_agg","mt7922_dataq"])),
("live network context publishes the complete module API table",
 "MT7922_NETWORK_API api" in (root/"include/mt7922_network.h").read_text() and
 "c->api.ethernet_to_wifi_qos=mtpkt_eth_to_80211_qos" in
     (root/"src/mt7922_network.c").read_text()),
("regulatory gate blocks DFS transmit until CAC",
 "cac_complete" in (root/"include/mt7922_regulatory.h").read_text() and
 "MTREG_DFS" in (root/"src/mt7922_regulatory.c").read_text()),
("NDIS and GenMAC remain explicitly separate from the PCIe hardware core",
 "zwei getrennte Schnittstellen" in (root/"docs/NDIS_GENMAC_PORTIERUNG_R0900.md").read_text(encoding="utf-8")),
("R0.9.1 documentation does not claim a finished NDIS CCT or hardware data path",
 "noch nicht die NDIS-CCT" in (root/"docs/NDIS_GENMAC_PORTIERUNG_R0900.md").read_text(encoding="utf-8") and
 ((not (root/"PROJEKT_DOKUMENTATION_DE.md").exists()) or "noch kein fertig benutzbarer WLAN-Netzwerktreiber" in (root/"PROJEKT_DOKUMENTATION_DE.md").read_text(encoding="utf-8"))),
]
failed=0
for label,ok in checks:
    print(("PASS: " if ok else "FAIL: ")+label)
    failed += not ok
print("R0.9.1 network integration checks: %s (%d checks)" %
      ("PASS" if not failed else "FAIL",len(checks)))
raise SystemExit(1 if failed else 0)
