#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""1.0 Test 5: group key renewals need the worker thread (driver operation 15). The Test 4
long run showed EAPOL after handshake=4, renewed=0, then DEAUTH: nobody answered the
group key message. FWLOAD now starts the worker detached after every handover."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
fwl = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")

def body(text, start, end):
    a = text.index(start)
    return text[a:text.index(end, a + len(start))]

daemon = body(fwl, "static int RunRekeyDaemon(void)", "/* 1.0 Test 5: start")
start = body(fwl, "static void StartRekeyDaemon(void)\n{", "/* R0.9.4.0: /LINKSTAT and /LINKDOWN")
handover = body(fwl, "VERBINDUNG AN DEN TREIBER UEBERGEBEN", "Uebergabe an den Treiber fehlgeschlagen")
checks = [
    ("the only caller of the group key reply is the worker (operation 15)",
     drv.count("RekeyStep()") == 1 and "if (RekeyStep()) p->ulResult = 3UL;" in drv),
    ("FWLOAD starts the worker after the handover to the driver",
     "StartRekeyDaemon();" in handover),
    ("worker starts detached (EXEC_BACKGROUND) from its own path with /REKEYD",
     "EXEC_BACKGROUND" in start and "DosQueryModuleName" in start and '"/REKEYD"' in start),
    ("only one worker: named event semaphore, a second start ends quietly",
     'DosCreateEventSem((PSZ)"\\\\SEM32\\\\MT7922\\\\REKEYD"' in daemon and "if (rc != 0) return 0;" in daemon),
    ("worker polls every 100 ms (AP repeats the group key message after about 1 s)",
     "DosSleep(100UL)" in daemon),
    ("/NOREKEYD switches the service off", "gNoRekeyD" in start and 'OptionIs(argv[k] + 1, "NOREKEYD")' in fwl),
]
fail = 0
for n, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + "1.0 Test 5: " + n)
    fail += 0 if ok else 1
sys.exit(1 if fail else 0)
