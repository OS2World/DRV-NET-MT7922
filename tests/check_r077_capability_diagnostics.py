from pathlib import Path

loader = Path("tools/MT7922FWLOAD.C").read_text(encoding="latin1")
start = loader.index("static int QueryNicCapabilities(")
end = loader.index("static ", start + 20)
body = loader[start:end]
checks = [
    ("R0.8.9 loader banner", "MT7922 Firmware Loader 1.2 GA" in loader),
    ("capability error path emits extended q17 diagnostics", "PrintExtendedTxDiagnostics(&packet);" in body),
    ("diagnostics include TX frame bytes", "Q17-FRAME" in loader and "ulTxFrameWords" in loader),
    ("diagnostics include TX DMA completion samples", "Q17-SAMPLE" in loader and "ulTxDmaIndexSamples" in loader),
    ("diagnostics include eight descriptors from selected MCU RX ring", "RX-MCU-WA-DESC" in loader and "ulTxRxEventDescControlAll" in loader),
]
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
if not all(ok for _, ok in checks):
    raise SystemExit(1)
