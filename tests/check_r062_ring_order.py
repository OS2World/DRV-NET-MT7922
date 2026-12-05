#!/usr/bin/env python3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
dma = (ROOT / "src/mt7922_dma.c").read_text()
test = (ROOT / "tests/test_dma.c").read_text()
build = (ROOT / "os2/BUILD.CMD").read_text()
checks = [
    ("ring indices are reset before ring configuration", dma.index("REG_CPU_IDX, 0UL") < dma.index("REG_DMA_IDX, 0UL") < dma.index("REG_SIZE,") < dma.index("REG_BASE,")),
    ("ring_size is written before desc_base in the production implementation", dma.index("r->register_base + REG_SIZE") < dma.index("r->register_base + REG_BASE")),
    ("host DMA test expects ring_size then desc_base", "write_offset[2] != 0x000D4304UL" in test and "write_offset[3] != 0x000D4300UL" in test),
    ("q17 ring expects size at D4414 before base at D4410", "write_offset[7] != 0x000D4414UL" in test and "write_offset[8] != 0x000D4410UL" in test),
    ("ArcaOS build notes document Linux ring setup order", "writes ring_size then descriptor_base" in build),
]
failed = 0
for name, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + name)
    failed += not ok
raise SystemExit(1 if failed else 0)
