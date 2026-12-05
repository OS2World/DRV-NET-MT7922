from pathlib import Path

root = Path(__file__).resolve().parents[1]
fwchk = (root / "tools/MT7922FWCHK.C").read_text()
fwload = (root / "tools/MT7922FWLOAD.C").read_text()
checks = {
    "FWCHK has a separate automatic log file": '"MT7922FWCHK.LOG"' in fwchk,
    "FWLOAD has a separate automatic log file": '"MT7922FWLOAD.LOG"' in fwload,
    "both programs open logs in write mode at startup": 'fopen(MT7922_LOG_FILE, "w")' in fwchk and 'fopen(MT7922_LOG_FILE, "w")' in fwload and fwchk.index("LogStart();") < fwchk.index("patch = ReadFile") and fwload.index("LogStart();") < fwload.index("patch = ReadFile"),
    "all standard output is duplicated and flushed to console and file": fwchk.count("fputs(buffer, stdout)") == 1 and fwchk.count("fputs(buffer, gLogFile)") == 1 and fwload.count("fputs(buffer, stdout)") == 1 and fwload.count("fputs(buffer, gLogFile)") == 1,
    "both logs contain a run timestamp": "local->tm_year + 1900" in fwchk and "local->tm_year + 1900" in fwload,
    "both logs record final exit status and are closed": "static int FinishProgram(int result)" in fwchk and "fclose(gLogFile)" in fwchk and "static int FinishProgram(int result)" in fwload and "fclose(gLogFile)" in fwload,
    "FWLOAD records both operator confirmations": "Bediener bestaetigte IOMMU-DIRECT" in fwload and "Bediener bestaetigte FWLOAD" in fwload,
    "FWCHK routes failure exits through log finalizer": "return FinishProgram(2);" in fwchk and "return FinishProgram(5);" in fwchk,
    "FWLOAD routes normal and failure exits through log finalizer": "return FinishProgram(0);" in fwload and "return FinishProgram(11);" in fwload,
}
failed = 0
for name, ok in checks.items():
    print(("PASS: " if ok else "FAIL: ") + name)
    failed += not ok
raise SystemExit(1 if failed else 0)
