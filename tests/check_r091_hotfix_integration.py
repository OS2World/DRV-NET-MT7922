#!/usr/bin/env python3
from pathlib import Path
import zipfile

root = Path(__file__).resolve().parents[1]
build = (root / "os2" / "BUILD.CMD").read_text(errors="replace")
make = (root / "os2" / "makefile").read_text(errors="replace")
mem = (root / "src" / "mt7922_mem.c").read_text(errors="replace")
assert "SET MT7922_BUILD_LOG=BUILD_V12GA.LOG" in build
assert 'WMAKE >>"%MT7922_BUILD_LOG%" 2>&1' in build
assert "GOTO WMAKE_FAILED" in build
assert "GOTO MISSING_SYS_OUTPUT" in build
assert "TYPE \"%MT7922_BUILD_LOG%\"" in build
assert "mt7922_mem.obj" in make.splitlines()[22]
assert "mt7922_mem.obj: ..\\src\\mt7922_mem.c" in make
assert "-fo=mt7922_mem.obj ..\\src\\mt7922_mem.c" in make
assert "@%append MT7922.lrf file mt7922_mem.obj" in make
assert "void *memset(void *destination, int value, size_t count)" in mem
assert "volatile unsigned char *out" in mem
print("PASS: R0.9.3.0 build-log hotfix, memset source, compile rule and linker inclusion")
