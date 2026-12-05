# NDIS 2.0.1 MAC path

(c) Sigurd Fastenrath - 2026

`src/mt7922_ndis.c` provides a portable NDIS ownership model:
- TX TransmitChain scatter/gather is copied into a bounded owned slot.
- TX ownership is returned only by explicit completion.
- RX ReceiveChain can return WAIT_FOR_RELEASE; the slot remains held until
  ReceiveRelease. It is not recycled on return from the indication.
- Pool tokens contain a generation, so stale releases/completions are rejected.

This is the MAC contract and host model, not yet the actual 16-bit NDIS
Common Characteristics Table / dispatch entrypoint. It is linked into the
32-bit driver core as a portable service model; the 16-bit NDIS frontend still
requires the ArcaOS ABI POC documented under `network/mac16/`.
