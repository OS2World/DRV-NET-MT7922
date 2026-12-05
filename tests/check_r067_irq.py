#!/usr/bin/env python3
"""R0.6.7 shared DRV32 IRQ registration/top-half/service regression."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
drv = (root / "os2/MT7922.c").read_text()
regs = (root / "include/mt7922_regs_R005_reference.h").read_text()
hdr = (root / "include/mt7922_ioctl.h").read_text()
host = (root / "tests/test_driver_probe_host.c").read_text()
help_hdr = (root.parent.parent / "Dev32Help(1).h").read_text() if (root.parent.parent / "Dev32Help(1).h").exists() else ""

checks = [
    ("DRV32 callback uses documented EAX ULONG parameter thunk",
     "#pragma aux Mt7922IrqHandler parm [eax]" in drv),
    ("shared IRQ is registered through Dev32Help_SetIRQ with interrupt data",
     "Dev32Help_SetIRQ((void *)Mt7922IrqHandler, (USHORT)irq, 1U, irq)" in drv),
    ("interrupt handler rejects unrelated shared IRQs without EOI",
     "if (irqData != (ULONG)gIrqLine)" in drv and
     "if (pending == 0UL)" in drv and
     "return 0;" in drv),
    ("top-half atomically publishes active-handler state before BAR access",
     "LockXchg(&gIrqInHandler, 1UL)" in drv),
    ("top-half masks device host interrupts before EOI",
     drv.index("DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_HOST_INT_ENA, 0UL);", drv.index("static int Mt7922IrqHandler")) <
     drv.index("Dev32Help_EOI(irqData)", drv.index("static int Mt7922IrqHandler"))),
    ("only q0 MCU, TX q16/q17 and MCU command sources are enabled",
     "MT7922_HOST_INT_RX_EVENT0 |" in regs and
     "MT7922_HOST_INT_TX_FWDL |" in regs and
     "MT7922_HOST_INT_TX_MCU_WM |" in regs and
     "MT7922_HOST_INT_MCU_CMD)" in regs),
    ("main RX data and RX-WA are explicitly excluded from interrupt mask",
     "RX data (bit 2) and post-FW RX-WA (bit 22) stay masked" in regs),
    ("registration occurs after WFSYS reset; interrupts remain masked at idle and arm only inside synchronous TX sessions",
     drv.index("DmaResetWfsys(gDmaRuntime.bar0_linear)", drv.index("static ULONG DmaInitializeHardware")) <
     drv.index("DmaRegisterInterruptHandler(p->ulInterruptLine)", drv.index("static ULONG DmaInitializeHardware")) <
     drv.index("gDmaRuntime.running = 1;", drv.index("static ULONG DmaInitializeHardware")) and
     "DmaEnableHardwareInterrupts()" not in drv[drv.index("static ULONG DmaInitializeHardware"):drv.index("fail:", drv.index("static ULONG DmaInitializeHardware"))] and
     "irqSession = DmaEnableHardwareInterrupts();" in drv[drv.index("static int DmaSendMcuCommand"):drv.index("static int DmaWaitFirmwareReady")] and
     "gDmaRuntime.running = 1;\n    /* A resident DRV32 top-half is installed" in drv),
    ("task-context service W1C-clears host and MCU software interrupt status before rearming",
     "MT7922_WFDMA0_HOST_INT_STA, pending)" in drv and
     "MT7922_HOST_INT_MCU_CMD" in drv and
     "MT7922_MCU_CMD, mcuStatus" in drv and
     "gDmaRuntime.irq_mask);" in drv and
     "gIrqArmed = 1;" in drv),
    ("shutdown masks device interrupt gates and fails closed if an ISR is still active",
     "if (!DmaDisableHardwareInterrupts())" in drv and
     drv.index("if (!DmaDisableHardwareInterrupts())", drv.index("static ULONG DmaStopHardware")) <
     drv.index("MT7922_WFDMA0_GLO_CFG", drv.index("static ULONG DmaStopHardware"))),
    ("DEINSTALL refuses removal because supplied DRV32 interface has no UnSetIRQ",
     "if (gIrqRegistered)" in drv and
     "DEINSTALL refused; shared IRQ" in drv and
     "no verified" in drv and "UnSetIRQ" in drv),
    ("firmware diagnostic ABI v17 exports all nine IRQ runtime fields",
     "MT7922_FW_IOCTL_VERSION                17UL" in hdr and
     "sizeof(MT7922_FW_IOCTL_PACKET) == 7460" in hdr and
     all(x in hdr for x in ["ulIrqRegistered", "ulIrqArmed", "ulIrqLine", "ulIrqMask",
                             "ulIrqPending", "ulIrqCount", "ulIrqSpuriousCount",
                             "ulIrqLastStatus", "ulIrqSetStatus"])),
    ("host integration covers idle masking, bounded IRQ sessions, claims, EOI, W1C service, unowned IRQ and polling fallback",
     all(x in host for x in ["DMA init registers a shared DRV32 IRQ handler",
                             "registered IRQ remains masked at idle without an async worker",
                             "synchronous service window arms only the supported IRQ sources",
                             "IRQ callback claims a pending enabled WFDMA source",
                             "task-context IRQ service W1C-acks",
                             "MCU software interrupt is claimed on the shared IRQ",
                             "task-context service separately W1C-acks MCU_CMD",
                             "unrelated shared IRQ is declined without EOI",
                             "IRQ service window masks device sources again at idle",
                             "IRQ registration failure keeps DMA usable with polling fallback"])),
]

failed = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    failed += not ok
raise SystemExit(1 if failed else 0)
