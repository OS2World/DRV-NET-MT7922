#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.3.1: driver image guard. MT7922LXCHK must reject the R0.9.3.0
MT7922.SYS that OS/2 refused with SYS1719 (16:16 data object 79,896 bytes)
and accept an image whose alias data object fits in 64 KiB; large buffers are
no longer static in the driver data object."""
import struct, subprocess, tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")
dmah = (root / "include/mt7922_dma.h").read_text(encoding="latin1")
mk = (root / "os2/makefile").read_text(encoding="latin1")
bc = (root / "os2/BUILD.CMD").read_text(encoding="latin1")


def objects(data):
    lx = 0 if data[:2] == b"LX" else struct.unpack_from("<I", data, 0x3C)[0]
    tab, cnt = struct.unpack_from("<II", data, lx + 0x40)
    return [struct.unpack_from("<III", data, lx + tab + i * 24) for i in range(cnt)]


def synthetic(datasize):
    d = bytearray(0x400)
    d[0:2] = b"MZ"
    struct.pack_into("<I", d, 0x3C, 0x80)
    d[0x80:0x82] = b"LX"
    struct.pack_into("<II", d, 0x80 + 0x40, 0x100, 3)
    for i, (vs, fl) in enumerate([(datasize, 0x1023), (266, 0x1005), (80000, 0xA045)]):
        struct.pack_into("<III", d, 0x80 + 0x100 + i * 24, vs, 0x10000 * (i + 1), fl)
    return bytes(d)


with tempfile.TemporaryDirectory() as t:
    exe = Path(t) / "lxchk"
    subprocess.run(["cc", "-x", "c", "-std=c89", "-Wall", "-Wextra", "-Werror", "-o", str(exe),
                    str(root / "tools/MT7922LXCHK.C")], check=True)
    bad = Path(t) / "bad.sys"; bad.write_bytes(synthetic(79896))   # R0.9.10.0: synthetic instead of the archived R0.9.3.0 image
    rbad = subprocess.run([str(exe), str(bad)], stdout=subprocess.PIPE, universal_newlines=True)
    good = Path(t) / "good.sys"; good.write_bytes(synthetic(58000))
    rgood = subprocess.run([str(exe), str(good)], stdout=subprocess.PIPE, universal_newlines=True)
    warn = Path(t) / "warn.sys"; warn.write_bytes(synthetic(63000))
    rwarn = subprocess.run([str(exe), str(warn)], stdout=subprocess.PIPE, universal_newlines=True)
    junk = Path(t) / "junk.sys"; junk.write_bytes(b"not a driver")
    rjunk = subprocess.run([str(exe), str(junk)], stdout=subprocess.PIPE, universal_newlines=True)

checks = [
    ("MT7922LXCHK rejects a 79,896-byte alias data object like the SYS1719 driver (exit 1, names the object)",
     rbad.returncode == 1 and "Objekt 1 ist 79896 Bytes" in rbad.stdout),
    ("MT7922LXCHK accepts a 58,000-byte alias data object (exit 0)",
     rgood.returncode == 0 and "OK - Datensegment passt" in rgood.stdout),
    ("MT7922LXCHK warns when less than 4 KiB headroom remains", rwarn.returncode == 0 and "WARNUNG" in rwarn.stdout),
    ("MT7922LXCHK refuses a non-LX file (exit 2)", rjunk.returncode == 2),
    ("BUILD.CMD runs the image check and fails the build on error",
     "MT7922LXCHK MT7922.SYS" in bc and "IF ERRORLEVEL 1 GOTO LXCHK_FAILED" in bc and
     "MT7922LXCHK.EXE" in mk),
    ("link pool, data frame, STA request and RX capture live in the host pages of the TX pool",
     "static UCHAR gStaDataFrame[" not in drv and "static MT7922_STA_REQUEST req;" not in drv and
     "static UCHAR gTxProbeCapture[" not in drv and
     "static MTPKT_SLOT gNetworkPacketSlots[MT7922_NETWORK_STATIC_SLOTS];" in drv and
     "#define MT7922_NETWORK_STATIC_SLOTS 4UL" in drv and
     "MT7922_DMA_TX_HOST_PAGES 96UL" in dmah and "MT7922_HOST_AREA_fits" in drv),
    ("host pages are never handed to the device (device slot bound unchanged)",
     "txBufferSlot >= MT7922_DMA_TX_BUFFER_COUNT" in drv and
     "#define MT7922_DMA_TX_HOST_FIRST_SLOT MT7922_DMA_TX_BUFFER_COUNT" in dmah),
    ("DMA stop releases an open link pool before the TX pool is freed",
     drv.index("DmaLinkFlush();\n    }\n    if (gDmaRuntime.rx_buffer_pool != 0)") > drv.index("static ULONG DmaStopHardware(")),
]
fail = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    fail += 0 if ok else 1
raise SystemExit(1 if fail else 0)
