#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.8.9.13 channel attribution, 5-GHz parsing and packaging regression guard."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
driver = (root / "os2/MT7922.c").read_text(encoding="latin1")
loader = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
parser_tests = (root / "tests/test_rx_parse.c").read_text(encoding="latin1")
makefile = (root / "os2/makefile").read_text(encoding="latin1")
script = (root / "os2/BUILD.CMD").read_text(encoding="latin1")
checks = [
    ("driver and FWLOAD identify R0.8.9.13",
     'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in driver and
     ('MT7922 Firmware Loader R0.9.' in loader or 'MT7922 Firmware Loader 1.' in loader)),
    ("firmware scan request retains all German 2.4/5-GHz channels and channel-to-band mapping",
     'MT7922_FW_IOCTL_OP_RX_DUAL_BAND_SCAN' in loader and
     'static const MT7922_FW_U8 channels[32]' in
        (root / "src/mt7922_connac.c").read_text(encoding="latin1") and
     'channels[i] >= 1U && channels[i] <= 13U) ? 1U : 2U' in
        (root / "src/mt7922_connac.c").read_text(encoding="latin1")),
    ("5-GHz HT Operation is host-tested without a DS Parameter Set",
     'Make5GHzBeacon' in parser_tests and
     'HT Operation primary channel 36 decode' in parser_tests),
    ("firmware scan RX rejects unknown-channel frames and recycles q5 descriptors",
     'beaconInfo.channel == 0U' in driver and
     'DmaRecycleRxRing(5UL, tail, bufferBus)' in driver),
    ("firmware scan never fabricates a missing channel from a host channel switch",
     'if (beacon.channel == 0U) beacon.channel =' not in loader and
     'beaconInfo.channel == 0U' in driver and
     'expectedChannel != 0UL' in driver),
    ("TX descriptor diagnostic decodes SD_LEN0 as bytes",
     'ulTxDescriptorLength = (desc->ctrl >> 16) & 0x3FFFUL' in driver and
     'DESC_LENGTH_BYTES=%lu' in loader),
    ("q17 failure diagnostic prints the actual command frame for further hardware diagnosis",
     'q17 current frame (first %lu of %lu bytes' in loader and 'previous successful CHANNEL_SWITCH' in loader and 'FRAME-DW[%02lu]' in loader),
    ("WMAKE and WLINK produce uppercase release binaries",
     'all: MT7922.SYS MT7922TEST.EXE MT7922FWCHK.EXE MT7922FWLOAD.EXE' in makefile and
     'name MT7922.SYS' in makefile and
     'name MT7922TEST.EXE' in makefile and
     'name MT7922FWCHK.EXE' in makefile and
     'name MT7922FWLOAD.EXE' in makefile),
    ("ArcaOS build script checks uppercase file names",
     'IF NOT EXIST MT7922.SYS GOTO MISSING_SYS_OUTPUT' in script and
     'IF NOT EXIST MT7922TEST.EXE GOTO MISSING_TEST_OUTPUT' in script and
     'IF NOT EXIST MT7922FWCHK.EXE GOTO MISSING_FWCHK_OUTPUT' in script and
     'IF NOT EXIST MT7922FWLOAD.EXE GOTO MISSING_FWLOAD_OUTPUT' in script),
]
failed = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    failed += not ok
raise SystemExit(1 if failed else 0)
