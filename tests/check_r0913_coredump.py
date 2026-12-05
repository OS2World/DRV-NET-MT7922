#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.1.3 regression: firmware coredump (MCU_EVENT_COREDUMP 0xF0) detection,
event journal, capture via operation 11, no MCU traffic after an assert,
SCANTEST.CMD series for OS/2 CMD.EXE and FWLOAD log fixes."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
driver = (root / "os2/MT7922.c").read_text(encoding="latin1")
loader = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
ioctl = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")
host = (root / "tests/test_driver_probe_host.c").read_text(encoding="latin1")


def body(src, start, end):
    a = src.index(start)
    return src[a:src.index(end, a)]


record = body(driver, "static int DmaRecordUnsolicitedEvent(", "/* R0.9.1.2: inspect one completed MCU event")
consume = body(driver, "static int DmaConsumeMcuEvent(", "/* Drain up to maxEntries")
wait = body(driver, "static int DmaWaitMcuResponse(", "static int DmaSendMcuCommand(")
send = body(driver, "static int DmaSendMcuCommand(", "static int DmaRxProbeSend(")
op11 = body(driver, "if (p->ulOperation == MT7922_FW_IOCTL_OP_EVENT_CAPTURE)",
            "if (p->ulOperation == MT7922_FW_IOCTL_OP_RX_PROBE")

checks = [
    ("0xF0 is defined as mt76 MCU_EVENT_COREDUMP",
     "#define MT7922_MCU_EVENT_COREDUMP              0xF0UL" in ioctl),
    ("journal keeps 16 events with ring/eid/seq/len/pkt-type/channel/q17 and 64 raw bytes",
     "MT7922_EVENT_JOURNAL_ENTRY_must_be_96_bytes" in ioctl and
     "gDmaRuntime.journal_count < MT7922_EVENT_JOURNAL_ENTRIES" in record and
     "entry->ulPktTypeId" in record and "entry->ulRaw[i >> 2]" in record),
    ("coredump payload is captured without the 36-byte RXD (Linux coredump_event)",
     "data + MT7922_CONNAC_MCU_RXD_BYTES, copy" in record and
     "MT7922_COREDUMP_CAPTURE_BYTES" in record and
     "gDmaRuntime.firmware_asserted = 1;" in record),
    ("a coredump fragment can never be taken as a command reply",
     "(ULONG)eventData[28] != MT7922_MCU_EVENT_COREDUMP" in consume and
     "(ULONG)response[28] == MT7922_MCU_EVENT_COREDUMP" in wait and "rc = -50;" in wait),
    ("no MCU command is submitted after an assert",
     "if (gDmaRuntime.firmware_asserted) return -50;" in send and
     send.index("firmware_asserted") < send.index("DmaSubmitTx(17UL")),
    ("dwell aborts immediately with stage FIRMWARE_ASSERT",
     "diag->ulRxProbeStage = MT7922_RX_PROBE_STAGE_FIRMWARE_ASSERT;" in driver and
     "#define MT7922_RX_PROBE_STAGE_FIRMWARE_ASSERT  12UL" in ioctl),
    ("operation 11 returns journal or paged coredump chunks with a 48-byte header",
     "MT7922_FW_IOCTL_OP_EVENT_CAPTURE       11UL" in ioctl and
     "MT7922_EVENT_CAPTURE_HEADER_must_be_48_bytes" in ioctl and
     "p->ulFwCommand == MT7922_EVENT_CAPTURE_JOURNAL" in op11 and
     "gCoredumpCapture + p->ulFwCommand" in op11),
    ("channel statistics v2 carry unsolicited/coredump counters",
     "#define MT7922_SCAN_STATS_VERSION              2UL" in ioctl and
     "ulCoredumpEvents;" in ioctl and "++stats->ulCoredumpEvents;" in record),
    ("FWLOAD saves MT7922_COREDUMP.BIN, prints coredump text and the journal",
     "MT7922_COREDUMP.BIN" in loader and "COREDUMP-TEXT" in loader and
     "EVENT-JOURNAL" in loader and "PrintEventCapture(hfile);" in loader),
    ("host regression covers coredump abort, journal, capture text and MCU lockout",
     all(x in host for x in ["coredump during channel-3 dwell aborts the sweep",
                             "operation 11 journal records the coredump event",
                             "operation 11 returns the captured coredump text",
                             "after a firmware assert no further MCU command"])),
]
failed = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    failed += not ok
print("R0.9.1.3 coredump regression: %s (%d checks)" % ("PASS" if not failed else "FAIL", len(checks)))
raise SystemExit(1 if failed else 0)
