from pathlib import Path
src = Path('os2/MT7922.c').read_text(encoding='latin1')
loader = Path('tools/MT7922FWLOAD.C').read_text(encoding='latin1')
checks = [
    ('all post-firmware MCU commands select MCU-WA ring 4',
     'ringIndex = (command >= MT7922_FW_CMD_GET_NIC_CAPABILITY) ? 4UL : 3UL;' in src),
    ('firmware-start commands retain WM event ring 3',
     'ringIndex = (command >= MT7922_FW_CMD_GET_NIC_CAPABILITY) ? 4UL : 3UL;' in src and ': 3UL;' in src),
    ('MCU-WA ring uses its own software head and tail',
     'ULONG rx_wa_head;' in src and 'ULONG rx_wa_tail;' in src and
     '&gDmaRuntime.rx_wa_head' in src and '&gDmaRuntime.rx_wa_tail' in src),
    ('RX descriptor recycling uses selected ring base and buffer pool',
     'DmaRecycleRxRing(ringIndex, tail, bufferBus)' in src and
     'gDmaRuntime.layout.ring[ringIndex].register_base' in src and
     'gDmaRuntime.layout.rx_wa_bus' in src),
    ('timeout snapshot captures selected MCU RX ring',
     'ringIndex = gDmaRuntime.rx_wait_ring;' in src),
    ('FWLOAD labels MCU-WA diagnostics explicitly',
     'MCU-RX-WA ring=4 (post-firmware)' in loader and
     'RX-MCU-WA-DESC' in loader),
]
for label, ok in checks:
    print(('PASS: ' if ok else 'FAIL: ') + label)
if not all(ok for _, ok in checks):
    raise SystemExit(1)
