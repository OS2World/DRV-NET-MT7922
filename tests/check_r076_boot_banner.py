from pathlib import Path

root = Path(__file__).resolve().parents[1]
drv = (root / "os2" / "MT7922.c").read_text(encoding="utf-8")
build = (root / "docs/BUILD_ARCAOS_DE.md").read_text(encoding="utf-8")

report_start = drv.index("static void ReportVerboseHardware")
report_end = drv.index("static void StrategyInit", report_start)
report = drv[report_start:report_end]
init_start = drv.index("static void StrategyInit")
init_end = drv.index("static void StrategyDeinstall", init_start)
init = drv[init_start:init_end]

checks = {
    "boot banner prints requested copyright notice":
        '(c) Sigurd Fastenrath - 2026' in report,
    "banner prints driver version and build date":
        "MT7922_DRIVER_REVISION_TEXT" in report and
        "MT7922_DRIVER_BUILD_DATE" in report,
    "CONFIG.SYS /V is documented":
        "MT7922.SYS /V" in build,
    "R0.9.8.0: pause only with /V:n, n seconds as 32 OS/2 ticks each":
        "if (gBootPauseSec != 0UL)" in init and
        "DmaWaitTimerTicksLimit(gBootPauseSec * 32UL," in init,
    "banner and Hardware-Manager status are printed before the optional pause":
        init.index("ReportVerboseHardware();") <
        init.index("Hardware Manager:") <
        init.index("if (gBootPauseSec != 0UL)"),
    "display hold remains explicitly enabled by /V":
        "gVerboseInit = ParseVerboseOption(flatArgs);" in init and
        "if (gVerboseInit) {" in init,
}

failed = [name for name, ok in checks.items() if not ok]
for name, ok in checks.items():
    print(("PASS: " if ok else "FAIL: ") + name)
if failed:
    raise SystemExit(1)
print("Boot banner regression result: 0 failure(s)")
