#!/usr/bin/env python3
"""Compile and exercise both logger front ends on safe early-error paths."""
from pathlib import Path
import os
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CC = os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc")
if not CC:
    raise SystemExit("FAIL: no C compiler found for runtime logging smoke test")

with tempfile.TemporaryDirectory(prefix="mt7922-r027-log-") as tmp_name:
    tmp = Path(tmp_name)
    fwchk_exe = tmp / "MT7922FWCHK"
    fwload_exe = tmp / "MT7922FWLOAD"

    common = [CC, "-x", "c", "-std=c89", "-Wall", "-Wextra", "-Werror",
              "-I" + str(ROOT / "include")]
    subprocess.run(common + ["-o", str(fwchk_exe),
                             str(ROOT / "tools/MT7922FWCHK.C"),
                             str(ROOT / "src/mt7922_fw.c")], check=True)
    subprocess.run(common + ["-I" + str(ROOT / "host_stubs"),
                             "-o", str(fwload_exe),
                             str(ROOT / "tools/MT7922FWLOAD.C"),
                             str(ROOT / "src/mt7922_fw.c"),
                             str(ROOT / "src/mt7922_connac.c"),
                             str(ROOT / "src/mt7922_rx_parse.c"), str(ROOT / "src/mt7922_wpa.c"), str(ROOT / "src/mt7922_ip.c"), str(ROOT / "src/mt7922_sae.c"),
                             str(ROOT / "host_stubs/os2_runtime.c")], check=True)

    missing = ["missing-patch.bin", "missing-ram.bin"]
    cases = [
        (fwchk_exe, "MT7922FWCHK.LOG", "Cannot read patch file:"),
        (fwload_exe, "MT7922FWLOAD.LOG", "Patchdatei nicht lesbar:"),
    ]
    for exe, log_name, expected in cases:
        completed = subprocess.run([str(exe)] + missing, cwd=str(tmp),
                                   stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True)
        log_path = tmp / log_name
        if completed.returncode != 2:
            raise SystemExit("FAIL: %s returned %d, expected 2" %
                             (exe.name, completed.returncode))
        if not log_path.exists():
            raise SystemExit("FAIL: %s did not create %s" %
                             (exe.name, log_name))
        content = log_path.read_text(errors="replace")
        if expected not in completed.stdout or expected not in content:
            raise SystemExit("FAIL: console/log output mismatch for %s" % exe.name)
        if "Exitcode 2" not in content:
            raise SystemExit("FAIL: exit code missing from %s" % log_name)
        if not re.search(r"Start: \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", content):
            raise SystemExit("FAIL: timestamp missing from %s" % log_name)
        print("PASS: %s creates %s, duplicates error output and records timestamp/exit code" %
              (exe.name, log_name))

    patch = ROOT / "firmware/mediatek/WIFI_MT7922_patch_mcu_1_1_hdr.bin"
    ram = ROOT / "firmware/mediatek/WIFI_RAM_CODE_MT7922_1.bin"
    completed = subprocess.run([str(fwchk_exe), str(patch), str(ram)], cwd=str(tmp),
                               stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True)
    content = (tmp / "MT7922FWCHK.LOG").read_text(errors="replace")
    if completed.returncode != 0 or "Exitcode 0" not in content or \
            "Parser-only check:" not in content or "CRC32=4593F5A5" not in content:
        raise SystemExit("FAIL: FWCHK success result was not fully written to its log")
    print("PASS: MT7922FWCHK records a successful firmware parse and exit code 0")

print("R0.4 logging runtime smoke tests passed (FWLOAD stops at missing-file guard; no hardware IO).")
