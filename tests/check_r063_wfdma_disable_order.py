#!/usr/bin/env python3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
driver = (ROOT / "os2/MT7922.c").read_text()
fn = driver[driver.index("static int DmaPrepareWfdma("):driver.index("static int DmaWrite32Callback")]
checks = [
    ("WFDMA TX/RX enable bits are cleared before the idle poll", fn.index("glo & ~disableMask") < fn.index("if (!DmaWaitMmio(bar0Linear, MT7922_WFDMA0_GLO_CFG")),
    ("idle poll covers both TX_DMA_BUSY and RX_DMA_BUSY", "MT7922_WFDMA0_GLO_CFG_TX_DMA_BUSY |\n                     MT7922_WFDMA0_GLO_CFG_RX_DMA_BUSY" in fn),
    ("DMASHDL TX disable happens after WFDMA idle poll", fn.index("if (!DmaWaitMmio(bar0Linear, MT7922_WFDMA0_GLO_CFG") < fn.index("ext0Value & ~MT7922_WFDMA0_CSR_TX_DMASHDL_ENABLE")),
    ("DMASHDL bypass is enabled before WFDMA reset", fn.index("DmaSetDmashdlBypassDirect") < fn.index("resetValue & ~MT7922_WFDMA0_RST_DMA_PREP_MASK")),
    ("WFDMA reset is clear-then-set RMW after bypass", fn.index("resetValue & ~MT7922_WFDMA0_RST_DMA_PREP_MASK") < fn.index("resetValue | MT7922_WFDMA0_RST_DMA_PREP_MASK")),
    ("R0.9.4.0: hardware-manager version/date come from the build (DriverIdentityInit)", "((v[1] * 10UL + v[2] > 99UL) ? 99UL : v[1] * 10UL + v[2]));" in driver and "gDriverStruct.MinorVer = (UCHAR)(v[0] >= 1UL" in driver and "__DATE__" in driver),
]
failed = 0
for name, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + name)
    failed += not ok
raise SystemExit(1 if failed else 0)
