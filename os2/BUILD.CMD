REM (c) Sigurd Fastenrath - 2026
REM SPDX-License-Identifier: BSD-2-Clause
REM MT7922 1.0 Test 3: interrupts (MSI) with the Linux WAKE_RX_PCIE path.
REM MT7922 R0.9.6.2: RX back-pressure (no drops while TCP/IP is busy), up to 4 drain rounds per tick, 32 TX slots.
REM MT7922 R0.9.6.1: opt-in RX filter and unicast priority, /SCHNELL, /TEMPO:s throughput measurement; see TEST0961.CMD.
REM MT7922 R0.9.6.0: throughput (64-slot RX pool, bigger per-tick budgets), opt-in /AUTORATE, /CONNECT:* and WLANAUTO.CMD; see TEST0960.CMD.
REM MT7922 R0.9.5.6: GenMAC version also as 2 bytes, NUL-padded SSID is a connect, refused XWLAN requests logged; see TEST0956.CMD.
REM MT7922 R0.9.5.5: full monitor setup after a session, empty XWLAN sweeps keep the list; see TEST0955.CMD.
REM MT7922 R0.9.5.4: no persistent XWLAN clock timer (it blocked every wait of the join), timer refusals counted; see TEST0954.CMD.
REM MT7922 R0.9.5.3: join diagnostics (LAST_JOIN), ROC retry, short ring-4 records to the TX status path, control run; see TEST0953.CMD.
REM MT7922 R0.9.5.2: robust RX ring, long-term operation (group rekey, AP loss), data object relief.
REM MT7922 R0.9.2.0: station path step 1 - opt-in management TX on ring 0 (MT7922FWLOAD /TXPROBE:SSID), see TEST0920.CMD.
REM MT7922 R0.9.1.4: CHIP_CONFIG KeepFullPwr layout fixed (firmware assert wsys_cfg_chip.c #2318 data_size 0x4670).
REM MT7922 R0.9.1.3: firmware coredump detection/capture, event journal, SCANTEST.CMD series.
REM MT7922 R0.9.1.2: Linux CNM monitor retune, optional EFUSE block read, q17 telemetry.
REM MT7922 R0.9.1.1: R0.8.9.15 hardware baseline plus staged station, packet, NDIS ownership,
REM worker, GenMAC OID, regulatory, power, recovery and 16:16/0:32 bridge contracts.
REM R0.8.9.5 pipe-safe BUILD.CMD hotfix retained; R0.9.0 build-log/error-capture hotfix ported to R0.9.1.1.
REM R0.9.0 memset linker hotfix integrated: src\mt7922_mem.c compiled and linked into MT7922.SYS.
REM R0.8.9.4 hardware receive path remains the baseline.
REM MT7922 R0.8.9.4: passive Beacon/Probe-Response parsing on 2.4-GHz channels 1-13.
SET WATCOM=C:\WATCOM
SET DDK=C:\MINIDDK
SET DRV32KIT=C:\DRV32\KIT
SET PATH=%WATCOM%\BINP;%WATCOM%\BINW;%DDK%\BASE\TOOLS;%DRV32KIT%;%PATH%
SET BEGINLIBPATH=%WATCOM%\BINP\DLL;%BEGINLIBPATH%
SET MT7922_BUILD_LOG=BUILD_V10T3.LOG
ECHO ============================================================ >"%MT7922_BUILD_LOG%"
ECHO MT7922 1.0 Test 3 ArcaOS build log >>"%MT7922_BUILD_LOG%"
ECHO Start directory: >>"%MT7922_BUILD_LOG%"
CD >>"%MT7922_BUILD_LOG%"
ECHO WATCOM=%WATCOM% >>"%MT7922_BUILD_LOG%"
ECHO DDK=%DDK% >>"%MT7922_BUILD_LOG%"
ECHO DRV32KIT=%DRV32KIT% >>"%MT7922_BUILD_LOG%"
ECHO PATH=%PATH% >>"%MT7922_BUILD_LOG%"
ECHO. >>"%MT7922_BUILD_LOG%"
IF NOT EXIST "%WATCOM%\BINP\WCC386.EXE" GOTO MISSING_WATCOM
IF NOT EXIST "%WATCOM%\BINP\WLINK.EXE" GOTO MISSING_WATCOM
IF NOT EXIST "%WATCOM%\BINP\WMAKE.EXE" GOTO MISSING_WATCOM
IF NOT EXIST "%DRV32KIT%\DEV32LIB.H" GOTO MISSING_DRV32
IF NOT EXIST "%DRV32KIT%\DEV32NDIS.H" GOTO MISSING_DRV32
IF NOT EXIST "%DRV32KIT%\DRV32.LIB" GOTO MISSING_DRV32
IF NOT EXIST "%DDK%\BASE\H\STRATEGY.H" GOTO MISSING_DDK
IF NOT EXIST "%DDK%\BASE32\LIB\KEE.LIB" GOTO MISSING_DDK
ECHO Building MT7922 Linux MT7921/MT7922 R0.9.9.4; R0.9.0 build-log and memset linker hotfixes integrated; R0.8.9.5 pipe-safe behavior retained.
ECHO R0.6.6: invalidate q0 RX descriptors before every status read; sync response buffers before parsing; use 96 OS/2 timer ticks (~3.07 s) for MCU responses; log RX
ECHO sequence/EID/descriptor diagnostics.
ECHO INIT remains quiet; DMA starts only through explicit diagnostic/firmware loader IOCTLs.
ECHO DMA_PREP follows current Linux: clear TX/RX DMA enable and format bits, wait TX/RX BUSY clear, disable DMASHDL TX, set bypass, then reset WFDMA. DMA_INITIALIZE follows
ECHO Queue setup follows Linux: clears CPU_IDX/DMA_IDX, writes ring_size then descriptor_base, samples DMA_IDX, then publishes RX buffers.
ECHO WFDMA preparation disables TX/RX DMA and waits for BUSY bits before WFDMA reset.
ECHO PCI Command is logged for MT7922 BDF 03:00.0: original, active Memory/Bus Master bits; DMA_STOP restores and verifies the original word.
ECHO PCI Bus Master is enabled only after ring programming/readback and memory barriers. DMA_STOP disables WFDMA, waits idle, clears ring registers, disables Bus Master and
ECHO releases memory.
ECHO DMA preflight checks every CPU-physical page and reads the live AMD-Vi PCI capability/MMIO status.
ECHO AMD-IOMMU PCI functions are found by class 08/06/00; Control.IommuEn is read at MMIO+0x18.
ECHO An active or unreadable AMD-Vi state blocks DMA. The status is checked again immediately before PCI Bus Master.
ECHO No IOMMU registers are written; no manual direct-DMA override is accepted.
ECHO TX queue ownership follows Linux mt76 head/tail/queued accounting and hardware DMA_IDX reclamation; DMA_DONE is diagnostic only after DMA_IDX consumes the descriptor.
ECHO WFDMA logic and DMASHDL are reset; TX DMASHDL is disabled and scheduler bypass is enabled before ring setup.
ECHO PCIe LPCTL requests firmware-own then driver-own before WFSYS reset. TOP_LPCR driver-own is deferred until after WFSYS reset, complete DMA ring setup and DMA enable,
ECHO immediately before the first MCU/FWDL command.
ECHO TOP ownership completion follows Linux mt7921e_driver_own(): write DRV_OWN request, poll FW_OWN=0; DRV_OWN need not remain latched. Failures stop before q17/q16.
ECHO PCIe L0s is disabled only after successful TOP driver-own and restored by DMA_STOP.
ECHO On q17/q16 TX timeout FWLOAD logs eight DMA_IDX/descriptor samples, all 24 ring words, all 14 ring extension registers, RX-event descriptors, PCI/PCIe before/after and
ECHO the 68-byte command frame.
ECHO R0.6.1 retains the persistent Resource Manager adapter at INIT; OPEN/CLOSE do not release it; DEINSTALL releases it after DMA cleanup.
ECHO The node is a Resource Manager adapter record with PCI BAR/IRQ claims, not a native RMCreateDevice child node.
ECHO MT7922FWLOAD.EXE transfers Connac2 MCU commands on q17, raw FW_SCATTER chunks on q16, polls q0 before firmware and MCU-WA RX ring 4 afterwards.
ECHO FWLOAD R0.8.9.x issues CE GET_NIC_CAPAB (CID 0x8A), then EXT EFUSE_BUFFER_MODE (0x21, SET) and 224 EXT EFUSE_ACCESS (0x01, QUERY) reads over MCU-WA RX ring 4 at 0xD4540.
ECHO Each 16-byte response address is checked; 3584 bytes are saved as MT7922_EEPROM.BIN. Then Linux reissues EFUSE_BUFFER_MODE after the EEPROM read, and MAC_INIT executes
ECHO all 35 checks in sequence: MDP DCR1/DCR0, WTBL[0..19], six registers per band, then RTS PROTECT_CTRL with ACK. Optional post-write samples are PASS only when they match;
ECHO otherwise WRITE_ONLY, never a false PASS or fatal Linux error.
ECHO R0.9.1.2: the MT7922 RAM firmware advertises MT792x_FW_CAP_CNM (feature byte 0xC0). Linux therefore retunes a monitor interface in
ECHO mt7921_change_chanctx with SNIFFER_ENABLE re-assert plus SNIFFER_CONFIG; CHANNEL_SWITCH is not used for CNM channel changes.
ECHO KeepFullPwr, SNIFFER_CONFIG, beacon filter off. Afterwards every retune sends SNIFFER_ENABLE + SNIFFER_CONFIG for the new channel.
ECHO Initial SNIFFER_ENABLE precedes initial SNIFFER_CONFIG. With FWLOAD /CHSW the legacy path is added: SNIFFER_CONFIG is sent before CHANNEL_SWITCH.
ECHO Each channel has a bounded 1-second passive dwell. Every valid Beacon is kept under its own DS/HT channel; neighbour-channel Beacons are counted separately.
ECHO No Probe Requests or WLAN data frames are transmitted. Per-channel statistics (frames, on/off-channel Beacons, new BSS, q17 count) follow the BSS list.
ECHO R0.9.1.2: all G14 scan runs stalled q17 at the 260th MCU command (ring index 3 after the first wrap). FWLOAD no longer reads the EFUSE image block by block
ECHO by default (225 commands, not done by Linux); /EFUSE re-enables it. MCU event rings 3 and 4 are drained during dwells; op 10 reports q17/ring telemetry.
ECHO R0.9.9.4: /IRQ registers an MSI (or INTx) handler; the timer stays as the safety net.
ECHO R0.9.6.2: frames wait in the hardware ring instead of being dropped when the receive FIFO is full.
ECHO R0.9.6.1: /SCHNELL = rate adaptation + RX filter + unicast priority; /TEMPO:s measures throughput.
ECHO R0.9.6.0: more RX buffers and per-tick budgets; /AUTORATE lets the firmware choose the data rate.
ECHO R0.9.5.6: GenMAC version query with a 2-byte buffer is answered (2.00); a NUL-padded SSID connects.
ECHO R0.9.5.5: after a station session the next scan sets the monitor up again; a sweep that hears nothing keeps the XWLAN list (rc -20).
ECHO R0.9.5.4: XWLAN registers no timer of its own; the clock comes from the worker. G14 R0.9.5.3: with that timer every wait of the join returned at once.
ECHO R0.9.5.3: the driver keeps the details of every join (auth, ROC grant, AP frames, records) for /GMCONNECT and /LINKSTAT.
ECHO R0.9.5.3: ROC JOIN is requested once more without a grant; XWLAN joins repeat START once after an unanswered auth.
ECHO R0.9.5.3: short ring-4 records (TX-free, TXS) go to the TX status path instead of being dropped.
ECHO R0.9.5.2: unusable RX descriptors are skipped (the R0.9.5.1 receive stall), XWLAN scans with the proven 1-s dwell.
ECHO R0.9.5.2: group key renewal (driver or wpa_supplicant), AP loss detection, OID statistics, scan workspace in host pages.
ECHO R0.9.5.1: XWLAN connect - SET SSID joins in the driver, EAPOL for wpa_supplicant (OIDs 0C/0D/0E), ADD_KEY, real RSN IEs.
ECHO R0.9.5.0: XWLAN stage 1 - GenMAC-compatible OID layer (IOCTL category 0x99; R0.9.9.4: device name MT7922$ also with /XWLAN).
ECHO R0.9.4.0-R0.9.4.4: NDIS frontend, persistent link, timer service, ReceiveLookahead order; G14: DHCP lease and ping over OS/2 TCP/IP.
ECHO R0.9.3.0/R0.9.3.1: G14 confirmed encrypted data path; data object below 64 KiB, checked by MT7922LXCHK.
ECHO R0.9.2.0: opt-in TX ring 0 management frames (TXD+TXP), UNI DEV_INFO/BSS_INFO/ROC, TXS and TX-free capture; default scan unchanged.
ECHO R0.9.1.4: the R0.9.1.3 coredump text showed the cause - CHIP_CONFIG KeepFullPwr started at payload offset 1, so data_size read 0x4670
ECHO and the firmware asserted. The payload is now the 328-byte Linux mt76_connac_config with the text at data[] (offset 8) and data_size 0.
ECHO R0.9.1.3: the first R0.9.1.2 G14 run crashed the WLAN firmware after the channel-2 retune (1366 MCU_EVENT_COREDUMP 0xF0 events).
ECHO R0.9.1.3 journals the first 16 unsolicited MCU events, aborts the sweep on the first coredump fragment, captures 16 KiB of the coredump
ECHO (operation 11, FWLOAD writes MT7922_COREDUMP.BIN and prints its text) and sends no further MCU command to the crashed firmware.
ECHO R0.9.1.3: SCANTEST.CMD runs five variants without reboot (NOREASSERT/NODOMAIN combinations, default, legacy CHSW). FWLOAD /YES skips the prompt.
ECHO R0.9.1.2: /Q17TEST runs an RTS PROTECT_CTRL endurance test after the scan; /Q17REBASE enables an opt-in idle ring-17 reset. The q17 stall is NOT declared fixed.
ECHO RX probe performs MAC_INIT_CTRL, RX path/channel, RX filter and UNI sniffer, then DMA_DONE/length/bus-address validation, buffer copy and ring recycle.
ECHO MT7922_RX_FIRST_RAW.BIN contains hardware RXD followed by raw 802.11 bytes, not an Ethernet frame. No host IRQ or NDIS indication is claimed.
ECHO R0.8.9.4 uses an OS/2 timer deadline (20 s = 625 ticks) for RX_DATA0 polling; timer-arm failure, timer expiry, emergency spin guard and timer-reset failure are reported
ECHO separately.
ECHO RX probe reports command stage, last MCU command/ACK, TX q17 independently from RX q5, eight q5 samples scheduled by OS/2 timer ticks (not CPU spin count), including elapsed tick, DMA_IDX/CPU_IDX/SW head-tail/descriptor/GLO_CFG/HIF_MISC, RX_DATA0 ring DESC_BASE/SIZE/CPU_IDX/DMA_IDX before/after, descriptor
ECHO index/control/buffer, DMA_DONE count and poll samples.
ECHO MCU-WA RX-ring 4 response diagnostics remain preserved separately and are not overwritten by RX_DATA0/q5 polling.
ECHO R0.8.9.4: PCIe LPCTL firmware-own SET and driver-own CLR each use up to three timer-bounded retries (2 OS/2 ticks per attempt); TOP_LPCR remains a separate ownership
ECHO domain.
ECHO R0.8.9.4: MCU response wait uses 96 OS/2 timer ticks (~3.07 s); the emergency spin guard cannot expire before the armed timer deadline.
ECHO R0.8.9.4 UNI SNIFFER transport uses the Linux mt76_connac2_mcu_uni_txd layout: 48-byte TX descriptor, 16-bit CID at byte 34, sequence at byte 39, ACK, UNI and SET
ECHO option at byte 43, and payload starts at byte 48. CE/legacy MCU commands retain their 64-byte TXD and byte-64 payload.
ECHO R0.9.1.1: Host regression verifies actual UNI frame lengths and byte offsets for SNIFFER_ENABLE and SNIFFER_CONFIG; the 5-GHz config TLV carries ch_band=2, channel and
ECHO center channel independently.
ECHO R0.9.1.1: monitor setup follows Linux context lifetime: RX_FILTER FIF, SNIFFER_ENABLE with ACK, asynchronous CHIP_CONFIG KeepFullPwr 1, SNIFFER_CONFIG with drop_err=1 per band context; RX_FILTER clears DROP_OTHER_BEACON. RX_FILTER and CHIP_CONFIG do not wait for acknowledgements.
ECHO R0.9.1.1: after post-firmware errors and after a successful capture, FWLOAD issues DMA_STOP; WFDMA must be idle before WFSYS reset, ring clearing or DMA-pool release. If
ECHO WFSYS reset fails, resources are retained fail-closed.
ECHO Host regression simulates SNIFFER timeout, DMA_STOP, warm reinitialization and a synthetic 96-byte q5 receive. This is not G14 RF evidence.
ECHO The primary user test uses the Android hotspot AndroidAPD947 (2.4 GHz, visible SSID, WPA2-Personal); 5-GHz APs are scanned as well.
ECHO German DFS channels 52..64 and 100..140 are receive-only in this diagnostic; no probe requests or data frames are transmitted.
ECHO Linux DMA cache/mapping behavior is represented by DRV32 D32AllocMem physical checks plus WBINVD/MFENCE sync wrappers; this is not an IOMMU dma_map API equivalent.
ECHO Continuous NDIS RX, probe-request scheduling, association, WPA2/WPA3 key installation and the ArcaOS network interface remain unimplemented. START_HW_SCAN remains a defined firmware command but is not used by operation 9.
ECHO WPA2/WPA3 labels are identification from the RSN AKM and PMF advertisement only; SAE authentication, association and key installation remain unimplemented.
ECHO Linux mt792x ring profile (five RX plus nine TX ring EXT registers) is programmed before DMA enable.
ECHO Host IRQ/NAPI emulation, continuous RX/refill, asynchronous workers and the normal WLAN interface remain unimplemented.
ECHO RX_BEACON_SCAN remains the legacy single-frame operation; RX_BEACON_SCAN_BATCH (operation 8) returns length-prefixed raw frames per dwell; RX_DUAL_BAND_SCAN (operation 9) runs the host-managed passive dual-band plan and returns structured BSS records. IOCTL ABI v17 / 7460 bytes is unchanged.
ECHO The legacy raw RX_PROBE still captures one arbitrary frame; both scan operations validate embedded channel attribution, recycle every consumed descriptor and preserve q5 DMA ownership. The FWLOAD utility displays and saves MT7922_BSS_LIST.BIN.
ECHO Historical R0.9.1.1 lifecycle (replaced in R0.9.1.2): SNIFFER_CONFIG only on 2.4/5-GHz context changes, CHANNEL_SWITCH for same-band retunes. DMA_STOP resets session/context state.
ECHO q17 captures eight DMA samples, a two-tick grace window and complete 140-byte current/previous successful CHANNEL_SWITCH frames. A stalled DMA_IDX remains fail-closed; no forced reclaim.
ECHO Firmware IOCTL ABI for R0.9.1.1 remains version 17 / 7460 bytes; build driver, utilities and all portable network/control modules together from this tree.
ECHO R0.8.9.13 q5 sampling uses eight timer-spaced observations at the elapsed OS/2 ticks; it no longer divides an unreachable 0xFFFFFFFF spin guard.
ECHO R0.8.9.13 tests preserve a completed RX frame even if timer reset reports failure, then report the timer cleanup error separately.
ECHO R0.8.9.13 stores the last successful 140-byte CHANNEL_SWITCH frame and reports it beside the next failed frame for byte-level comparison.
ECHO Historical R0.8.9.13 removed repeated SNIFFER_CONFIG from channel retunes; R0.9.1.2 restores it per Linux CNM change_chanctx. q17 still refuses reclaim unless DMA_IDX reaches queue head; no ownership bypass is added.
ECHO R0.8.9.13: after successful CHANNEL_SWITCH, apply Linux mt792x MAC timing (TMAC CDTR/ODTR/ICR0, AGG CFEND) and reset MIB/airtime counters.
ECHO R0.8.9.13: q16/q17 each use a persistent 4-KiB TX payload slot per descriptor (128 q16 + 256 q17); DMA_IDX remains the reuse boundary.
ECHO R0.8.9.13 TX pool is 1,572,864 bytes and is verified page-by-page before Bus Master; q17 failure diagnostics now print descriptor index, payload slot, pool base and exact payload/descriptor bus addresses.
ECHO Historical R0.8.9.13 tried a MAC timing failure-path restore. It is not used in R0.9.1.1; the successful R0.8.9.12 MAC timing path is preserved exactly because R0.8.9.13 regressed q5 RX on the G14.
ECHO ------------------------------------------------------------ >>"%MT7922_BUILD_LOG%"
ECHO Invoking WMAKE (1.0 Test 3; R0.9.0 build-log hotfix integrated)... >>"%MT7922_BUILD_LOG%"
ECHO. >>"%MT7922_BUILD_LOG%"
WMAKE >>"%MT7922_BUILD_LOG%" 2>&1
IF ERRORLEVEL 1 GOTO WMAKE_FAILED
IF NOT EXIST MT7922.SYS GOTO MISSING_SYS_OUTPUT
IF NOT EXIST MT7922TEST.EXE GOTO MISSING_TEST_OUTPUT
IF NOT EXIST MT7922FWCHK.EXE GOTO MISSING_FWCHK_OUTPUT
IF NOT EXIST MT7922FWLOAD.EXE GOTO MISSING_FWLOAD_OUTPUT
IF NOT EXIST MT7922LXCHK.EXE GOTO MISSING_LXCHK_OUTPUT
IF NOT EXIST MT7922AUTO.EXE GOTO MISSING_LXCHK_OUTPUT
ECHO. >>"%MT7922_BUILD_LOG%"
ECHO R0.9.3.1 driver image check (16:16 data object must stay below 64 KiB): >>"%MT7922_BUILD_LOG%"
MT7922LXCHK MT7922.SYS >>"%MT7922_BUILD_LOG%" 2>&1
IF ERRORLEVEL 1 GOTO LXCHK_FAILED
ECHO BUILD OK: MT7922.SYS, MT7922TEST.EXE, MT7922FWCHK.EXE and MT7922FWLOAD.EXE created.
ECHO. >>"%MT7922_BUILD_LOG%"
ECHO BUILD OK - all output files exist and the driver image check passed. >>"%MT7922_BUILD_LOG%"
DIR MT7922.SYS >>"%MT7922_BUILD_LOG%"
DIR MT7922TEST.EXE >>"%MT7922_BUILD_LOG%"
DIR MT7922FWCHK.EXE >>"%MT7922_BUILD_LOG%"
DIR MT7922FWLOAD.EXE >>"%MT7922_BUILD_LOG%"
DIR MT7922AUTO.EXE >>"%MT7922_BUILD_LOG%"
ECHO. >>"%MT7922_BUILD_LOG%"
ECHO Full build log: %MT7922_BUILD_LOG%
TYPE "%MT7922_BUILD_LOG%"
ECHO MAC_INIT: WRITE_ONLY is not a register PASS (R0.8.9.4).
ECHO Run MT7922FWCHK.EXE for firmware file/parser checks only.
ECHO MT7922FWLOAD.EXE first measures BAR0 through a reversible PCI sizing probe, then runs DMA_VERIFY and the automatic AMD-Vi hardware check; only then is FWLOAD offered if
ECHO safe.
ECHO If AMD-Vi is active or unknown, the firmware loader aborts without enabling Bus Master.
GOTO END
:MISSING_WATCOM
ECHO Open Watcom not found under C:\WATCOM\BINP.
ECHO ERROR: Open Watcom compiler/linker/make tools missing. >>"%MT7922_BUILD_LOG%"
GOTO SHOW_BUILD_LOG
:MISSING_DRV32
ECHO DRV32 kit incomplete under C:\DRV32\KIT. Required: DEV32LIB.H, DEV32NDIS.H and DRV32.LIB.
ECHO ERROR: DRV32 kit incomplete. >>"%MT7922_BUILD_LOG%"
GOTO SHOW_BUILD_LOG
:MISSING_DDK
ECHO MiniDDK not found under C:\MINIDDK.
ECHO ERROR: MiniDDK missing. >>"%MT7922_BUILD_LOG%"
GOTO SHOW_BUILD_LOG
:MISSING_LXCHK_OUTPUT
ECHO BUILD FAILED: MT7922LXCHK.EXE was not created.
ECHO BUILD FAILED: MT7922LXCHK.EXE missing after WMAKE. >>"%MT7922_BUILD_LOG%"
GOTO SHOW_BUILD_LOG
:LXCHK_FAILED
ECHO BUILD FAILED: MT7922.SYS data object exceeds 64 KiB - OS/2 would reject it with SYS1719. Do not install.
ECHO BUILD FAILED: MT7922.SYS image check failed (see MT7922LXCHK output above). >>"%MT7922_BUILD_LOG%"
GOTO SHOW_BUILD_LOG
:WMAKE_FAILED
ECHO BUILD FAILED: WMAKE returned a non-zero error level.
ECHO BUILD FAILED: WMAKE returned a non-zero error level. >>"%MT7922_BUILD_LOG%"
GOTO SHOW_BUILD_LOG
:MISSING_SYS_OUTPUT
ECHO BUILD FAILED: MT7922.SYS was not created.
ECHO BUILD FAILED: MT7922.SYS missing after WMAKE. >>"%MT7922_BUILD_LOG%"
GOTO SHOW_BUILD_LOG
:MISSING_TEST_OUTPUT
ECHO BUILD FAILED: MT7922TEST.EXE was not created.
ECHO BUILD FAILED: MT7922TEST.EXE missing after WMAKE. >>"%MT7922_BUILD_LOG%"
GOTO SHOW_BUILD_LOG
:MISSING_FWCHK_OUTPUT
ECHO BUILD FAILED: MT7922FWCHK.EXE was not created.
ECHO BUILD FAILED: MT7922FWCHK.EXE missing after WMAKE. >>"%MT7922_BUILD_LOG%"
GOTO SHOW_BUILD_LOG
:MISSING_FWLOAD_OUTPUT
ECHO BUILD FAILED: MT7922FWLOAD.EXE was not created.
ECHO BUILD FAILED: MT7922FWLOAD.EXE missing after WMAKE. >>"%MT7922_BUILD_LOG%"
GOTO SHOW_BUILD_LOG
:FAILED
ECHO BUILD FAILED.
ECHO BUILD FAILED. >>"%MT7922_BUILD_LOG%"
:SHOW_BUILD_LOG
ECHO.
ECHO Build log: %MT7922_BUILD_LOG%
TYPE "%MT7922_BUILD_LOG%"
:END

ECHO Historical R0.8.9.4 used firmware IOCTL ABI v15 / 6768 bytes. Current R0.9.1.1 uses ABI v17 / 7460 bytes; it records and prints all 35 MAC_INIT tests; individual failures no longer stop subsequent
ECHO tests. RMAC_MIB_TIME0 is reported WRITE_ONLY according to Linux mt76_set semantics, not as a false hard failure.

ECHO R0.8.9.4 uses Linux mt7921 PCI fixed_map for all mapped MAC registers; L1 remap is used only for Linux L1 fallback ranges. MT_SWDEF_MODE 0x0041F23C is set to NORMAL
ECHO before firmware download.
