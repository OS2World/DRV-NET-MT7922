# MT7922MAC$ – NDIS-2.0.1 Frontend (R0.9.0)

(c) Sigurd Fastenrath - 2026

The R0.9.0 tree now contains the complete NDIS/MAC contract model and the
versioned 16:16-to-0:32 bridge packet ABI in `include/mt7922_ndis.h` and
`include/mt7922_bridge.h`.

The uploaded `RTL8821AU.OS2` is a compiled OS/2 NE DLL, not source. It proves
the reference binary is a 16-bit OS/2 PDD and imports DOSCALLS; its strings
identify WRND32$/USBD$ service names and NDIS/GenMAC diagnostics. It does not
provide the NDIS CCT, dispatch tables, or bridge implementation in source.

The previously analysed RTLUSB source archive (snapshot
`44726c38494451f2830e9437cb50e887d8ca13ce`) documented NDIS 2.0.1 registration,
Bind, GeneralRequest, TransmitChain, ReceiveChain, ReceiveRelease and
IndicationOn/Off. That source archive is not part of the new binary upload;
the analysis is retained in `NDIS_QUELLCODE_ANALYSE_RTLUSB_2026-11-12.md`.

**Not yet installable:** no real 16-bit NDIS CCT/dispatch PDD is linked to the
32-bit backend. The 16:16/0:32 call, shared-buffer and completion mechanism
must pass the ArcaOS DRV32 ABI proof-of-concept before CONFIG.SYS or MPTS
installation. The bridge header deliberately carries offsets/tokens, never
cross-model C pointers.
