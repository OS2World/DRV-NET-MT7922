# MT7922 16:16 / 0:32 bridge contract

(c) Sigurd Fastenrath - 2026

IOCTL category `0xA7`, function `0x50`, version 1. Request header is
fixed-width and contains no pointers. Payloads use validated offsets into the
IOCTL packet; asynchronous packet ownership uses opaque slot tokens. The
contract is host-tested for bounds, version and operation validation.

This is a wire contract, not proof that a 16-bit PDD can safely call the
current DRV32 backend on every ArcaOS build. The next target-specific POC
must test DosOpen/DosDevIOCtl, request copy-in/copy-out, request completion,
driver unload, and SMP. No 16-bit callback may run from the 32-bit hard IRQ.
