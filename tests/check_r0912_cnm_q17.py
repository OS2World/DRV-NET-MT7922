#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.1.2 regression: Linux CNM monitor retune, optional EFUSE block read,
MCU event-ring hygiene, off-channel Beacon attribution, scan statistics and
q17 telemetry / opt-in idle rebase."""
from pathlib import Path
import struct

root = Path(__file__).resolve().parents[1]
driver = (root / "os2/MT7922.c").read_text(encoding="latin1")
loader = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
ioctl = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")
connac = (root / "src/mt7922_connac.c").read_text(encoding="latin1")
fwh = (root / "include/mt7922_fw.h").read_text(encoding="latin1")
build = (root / "os2/BUILD.CMD").read_text(encoding="latin1")
host = (root / "tests/test_driver_probe_host.c").read_text(encoding="latin1")
ram = (root / "firmware/mediatek/WIFI_RAM_CODE_MT7922_1.bin").read_bytes()


def body(src, start, end):
    a = src.index(start)
    return src[a:src.index(end, a)]


def ram_feature_byte(data):
    """Linux mt792x_get_offload_capability(): connac2 trailer, region lengths,
    release-info TLVs, tag 4 = features (data byte)."""
    trailer = data[-36:]
    n_region = trailer[2]
    hdr = len(data) - 36
    offset = 0
    for i in range(n_region):
        region = data[hdr - (n_region - i) * 40: hdr - (n_region - i) * 40 + 40]
        offset += struct.unpack("<I", region[20:24])[0]
    p = offset + 16
    length = struct.unpack("<H", data[p:p + 2])[0]
    q = p + 4
    end = q + length
    while q < end:
        ln, pad, tag = struct.unpack("<HBB", data[q:q + 4])
        q += 4
        if tag == 4:
            return data[q + 1]
        q += ln + pad
    return None


probe = body(driver, "static int DmaRunRxProbe(", "static void DmaSweepFillSummary")
scan = body(driver, "static int DmaRunDualBandScan(", "#ifdef MT7922_HOST_TEST")
poll = body(driver, "static int DmaPollRxDataEx(", "/* Return the Linux nl80211 band value")
wait = body(driver, "static int DmaWaitMcuResponse(", "static int DmaSendMcuCommand(")
rebase = body(driver, "static int DmaRebaseQ17IfIdle(", "static int DmaSubmitTx(")
submit = body(driver, "static int DmaSubmitTx(", "static int DmaRecycleRxRing(")
efuse = body(loader, "static int InitializeAndReadEfuse(", "static int IsValidRxProbeChannel(")
feature = ram_feature_byte(ram)

checks = [
    ("RAM firmware feature byte advertises MT792x_FW_CAP_CNM (BIT 7)",
     feature is not None and (feature & 0x80) != 0),
    ("identity R0.9.3.0 in driver, loader and build (R0.9.1.2 features retained)",
     'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in driver and
     "MT7922 Firmware Loader 1.2 GA" in loader and
     "SET MT7922_BUILD_LOG=BUILD_V12GA.LOG" in build),
    ("SET_CHAN_DOMAIN is CE 0x0F, appended to the command enum and SET-flagged",
     "MT7922_FW_CMD_SET_CHAN_DOMAIN" in fwh and
     fwh.index("MT7922_FW_CMD_CANCEL_HW_SCAN") < fwh.index("MT7922_FW_CMD_SET_CHAN_DOMAIN") and
     "case MT7922_FW_CMD_SET_CHAN_DOMAIN: return MT7922_CONNAC_CE_SET_CHAN_DOMAIN;" in connac and
     "command == MT7922_FW_CMD_SET_CHAN_DOMAIN) ?" in connac),
    ("monitor start order: MAC_ENABLE < SET_CHAN_DOMAIN < SET_RX_PATH < SNIFFER_ENABLE < KeepFullPwr < SNIFFER_CONFIG",
     probe.index("MT7922_FW_CMD_MAC_ENABLE") < probe.index("MT7922_FW_CMD_SET_CHAN_DOMAIN") <
     probe.index("MT7922_FW_CMD_SET_RX_PATH") < probe.index("DmaRxProbeSnifferEnable(diag)") <
     probe.index("KeepFullPwr 1") < probe.index("DmaRxProbeConfigureSnifferContext")),
    ("later retune = SNIFFER_ENABLE re-assert + SNIFFER_CONFIG (Linux change_chanctx)",
     "MT7922_SCAN_FLAG_NO_SNIFFER_REASSERT" in probe and
     probe.count("DmaRxProbeSnifferEnable(diag)") == 2 and
     probe.count("DmaRxProbeConfigureSnifferContext(diag, channel, channelBand") == 2),
    ("CHANNEL_SWITCH only behind the legacy flag, after SNIFFER_CONFIG",
     "MT7922_FW_CMD_CHANNEL_SWITCH" not in probe and
     "MT7922_SCAN_FLAG_LEGACY_CHANNEL_SWITCH" in probe and
     probe.rindex("DmaRxProbeConfigureSnifferContext") < probe.index("DmaRxProbeSendChannelSwitch")),
    ("scan flags validated; 2.4 GHz first by default, 5GFIRST optional, 124 last",
     "(flags & ~MT7922_SCAN_FLAG_VALID_MASK) != 0UL" in scan and
     "MT7922_SCAN_FLAG_5GHZ_FIRST" in scan and
     "128UL, 132UL, 136UL, 140UL, 124UL" in scan),
    ("sweep records every valid Beacon under its own channel and counts off-channel hits",
     "if (gDmaSweepActive && beaconOnly)" in poll and
     "DmaDualBandRecordBeacon(&sweepInfo, rxData, length)" in poll and
     "++stats->ulBeaconsOffChannel;" in poll and "stats->ulLastOffChannel" in poll),
    ("quiet dwell is success; a setup/MCU error stops the sweep but keeps results",
     "rc = 0; /* R0.9.1.2: a completed dwell is success, even when quiet */" in poll and
     "gDmaSweepSummary.ulFailedChannel = plan[channelIndex];" in scan and
     "DmaDualBandPackResults(diag, gDualBandScanCount);" in scan),
    ("event rings 3/4 drained during the dwell; ring-3 reply accepted only for body-less commands",
     "DmaDrainMcuEventRing(3UL, 8UL)" in poll and "DmaDrainMcuEventRing(4UL, 32UL)" in poll and
     "DmaConsumeMcuEvent(3UL, sequence," in wait and
     "command == MT7922_FW_CMD_GET_NIC_CAPABILITY ||" in wait),
    ("statistics tail: STAT magic, version, 80-byte summary, 48-byte channel records (v2)",
     "MT7922_SCAN_STATS_MAGIC                0x54415453UL" in ioctl and
     "MT7922_SCAN_SUMMARY_must_be_80_bytes" in ioctl and
     "MT7922_SCAN_CHANNEL_STATS_must_be_48_bytes" in ioctl and
     "MT7922_Q17_TELEMETRY_must_be_96_bytes" in ioctl),
    ("firmware IOCTL ABI unchanged (v17 / 7460 bytes)",
     "MT7922_FW_IOCTL_VERSION                17UL" in ioctl and
     "sizeof(MT7922_FW_IOCTL_PACKET) == 7460" in ioctl),
    ("q17 submissions counted at the doorbell",
     "if (queue == 17UL) ++gDmaRuntime.q17_submitted;" in submit and
     submit.index("++gDmaRuntime.q17_submitted") <
     submit.index("ringBase + MT7922_RING_REG_CPU_IDX, queueState->head")),
    ("q17 rebase: opt-in, idle-only, TX DMA paused, ring reset to 0, fail-closed on refusal",
     "if (gDmaRuntime.q17_rebase_threshold == 0UL) return 0;" in rebase and
     "q->queued != 0UL || dmaIndex != q->head || cpuIndex != q->head" in rebase and
     "glo & ~MT7922_WFDMA0_GLO_CFG_TX_DMA_EN" in rebase and
     "MT7922_WFDMA0_RST_DTX_PTR" in rebase and
     "(1UL << 17)" in rebase and
     "mt7922_mt76_txq_init(q, count, 0UL)" in rebase and
     "return -2; /* indices unknown after a refused reset: fail closed */" in submit),
    ("operation 10 validates threshold range 16..250 and returns telemetry",
     "MT7922_FW_IOCTL_OP_Q17_POLICY          10UL" in ioctl and
     "p->ulFwCommand < MT7922_Q17_REBASE_MIN_THRESHOLD" in driver and
     "memcpy(p->payload, &telemetry, sizeof(telemetry));" in driver),
    ("FWLOAD: EFUSE block read is opt-in; default sends one EFUSE_BUFFER_MODE",
     "if (gOptReadEfuse) {" in efuse and "ReadEfuseImage(hfile)" in efuse and
     efuse.index("if (gOptReadEfuse)") < efuse.index("ReadEfuseImage(hfile)") and
     "InitializeEfuseBufferForMac(hfile)" in efuse),
    ("FWLOAD options /EFUSE /CHSW /NOREASSERT /5GFIRST /NODOMAIN /Q17TEST /Q17REBASE",
     all(('"%s"' % o) in loader for o in
         ["EFUSE", "CHSW", "NOREASSERT", "5GFIRST", "NODOMAIN", "Q17TEST", "Q17REBASE"])),
    ("FWLOAD prints channel statistics and q17 telemetry; endurance runs after the scan",
     "KANAL-STATISTIK" in loader and "Q17-TELEMETRIE" in loader and
     "RunQ17EnduranceTest(hfile, gOptQ17TestCount)" in loader and
     loader.index("scanRc = RunHotspotBeaconScan(hfile, foundOut);") <
     loader.index("testRc = RunQ17EnduranceTest(hfile, gOptQ17TestCount);")),
    ("host regression covers sweep, chan domain, off-channel, telemetry and rebase",
     all(x in host for x in [
         "R0.9.9.4 operation 9 completes all 37 channels",
         "SET_CHAN_DOMAIN payload: DE",
         "off-channel Beacon heard on 40 is kept as a channel-36 BSS",
         "operation 10 query returns q17/ring telemetry",
         "idle q17 rebase resets ring 17 to index 0"])),
    ("BUILD.CMD stays pipe-safe (no raw | < & in ECHO text)",
     not any(("|" in line or "&" in line or ("<" in line and "<<" not in line))
             for line in build.splitlines() if line.startswith("ECHO R0.9.1.2") or line.startswith("ECHO R0.9.1.3") or line.startswith("ECHO R0.9.1.4") or line.startswith("ECHO R0.9.2.0") or line.startswith("ECHO R0.9.2.1") or line.startswith("ECHO R0.9.3.0") or line.startswith("ECHO R0.9.3.1") or line.startswith("ECHO R0.9.4.0"))),
]
failed = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    failed += not ok
print("R0.9.1.2 CNM/q17 regression: %s (%d checks)" % ("PASS" if not failed else "FAIL", len(checks)))
raise SystemExit(1 if failed else 0)
