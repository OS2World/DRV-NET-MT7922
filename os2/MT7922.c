/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
/*
 * MT7922 OS/2 Revision 0.9.2.1.
 * R0.9.4.0: persistent link (LINK_KEEP): an OS/2 timer service drains the RX
 *   rings and TX-free events between IOCTLs; one XCHG lock serialises IOCTL and
 *   timer; 32-slot link pool (30 RX frames). Basis for the NDIS frontend.
 * R0.9.3.1: R0.9.3.0 was refused at boot (SYS1719): its 16:16 data object
 *   had grown to 79,896 bytes. Link pool, data frame, STA request copy and RX
 *   capture moved to host-only pages of the TX pool; build check MT7922LXCHK.
 * R0.9.3.0: encrypted data path in the connect session (DATA_TX/DATA_RX,
 *   hardware CCMP, Ethernet II via the NDIS model), ROC release; G14 R0.9.2.1
 *   confirmed WPA2 connections on 2.4 and 5 GHz.
 * R0.9.2.1: G14 confirmed TX on ring 0 (sniffer variant: 101 Probe Responses;
 * station variant: TXS ACK ok, wcid 19, PID 3..5). Added optional BSSID/RLM
 * (Linux uni_add_bss) and raw capture of unclassified RX frames.
 * R0.9.2.0: station path step 1 - opt-in operation 12 sends 802.11 Probe
 * Requests over TX ring 0 (Linux connac2 TXD + hw_txp) after uni_add_dev and
 * ROC JOIN; TXS/TX-free/normal packets on ring 4 are no longer treated as
 * MCU events (Linux PKT_TYPE dispatch). Default scan path unchanged.
 * Target: ASUS ROG Zephyrus G14 GA403UI, PCI 14C3:0616 / 105B:E0DF.
 *
 * R0.5 ports the Linux mt76 TX queue lifecycle: queue reset/index sync,
 * descriptor submission, CPU_IDX doorbell, DMA_IDX-based reclamation and
 * descriptor DMA_DONE confirmation for q16/q17. RX rings are brought online
 * only after all ring bases/sizes and indices have been initialized.
 * The Connac2 firmware download path remains available through MT7922FWLOAD.
 *
 * R0.8.8 added an explicit one-shot, polled RX_DATA0/q5 monitor capture. R0.8.9.4
 * adds a separate Beacon/Probe-Response-only diagnostic operation: it parses the
 * Linux-layout RXD groups, recycles unrelated frames and continues polling. The
 * legacy raw RX_PROBE remains available and retains its original IOCTL operation.
 * R0.8.9.14 added a host-orchestrated passive dual-band channel sweep.
 * R0.9.1.1 uses a host-orchestrated passive channel sweep for operation 9.
 * R0.9.1.2 follows the Linux CNM monitor path of the MT7922 RAM firmware
 * (feature byte 0xC0, MT792x_FW_CAP_CNM): SET_CHAN_DOMAIN once per session,
 * then per channel SNIFFER_ENABLE re-assert + SNIFFER_CONFIG as in
 * mt7921_change_chanctx(); CHANNEL_SWITCH is only an opt-in legacy flag.
 * Off-channel Beacons are recorded with their own DS/HT channel, MCU event
 * rings 3/4 are drained during the dwell, and every channel reports q5/q17
 * statistics. q17 transport telemetry and an opt-in idle ring rebase
 * (operation 10) characterise the hardware-observed stall at the 260th
 * q17 command (ring index 3 after the first wrap).
 * R0.9.1.3: the first R0.9.1.2 G14 run showed a firmware crash (1366
 * MCU_EVENT_COREDUMP 0xF0 events on ring 4) after the channel-2 retune.
 * Unsolicited events are journalled, a coredump aborts the sweep at once and
 * its first 16 KiB (assert text) are captured for operation 11.
 * R0.9.1.4: the captured assert (wsys_cfg_chip.c #2318, "0, 0x4670") was
 * caused by a malformed CHIP_CONFIG: KeepFullPwr text at offset 1 instead of
 * data[] (offset 8) made data_size 0x4670. Fixed to the 328-byte Linux
 * struct mt76_connac_config.
 * Each channel follows the Linux monitor lifecycle; SNIFFER_CONFIG is applied
 * before CHANNEL_SWITCH when the channel-context band changes. Q5 raw frames
 * are parsed and merged into one BSS list. This remains a diagnostic scan path,
 * not a complete NDIS/mac80211 network interface.
 * R0.8.9.1 separates MCU-command and data-ring diagnostics, captures RX_DATA0
 * register/descriptor state, and makes the OS/2 timer the RX wait deadline.
 * This is not continuous WLAN RX or an Ethernet/NDIS path.
 * The driver still uses bounded polling rather than a host IRQ handler; normal
 * RX refill, scan, association and the ArcaOS network-stack interface remain open.
 * R0.8.9.8 validates Beacon attribution to each German 2.4/5-GHz scan channel;
 * R0.8.9.9 adds q17 ownership and q5 timelines. The historically misnamed
 * R0.8.10 added timer-spaced q5 samples and q17 command-frame forensics.
 * R0.8.9.10 corrected SET_RX_PATH to once per monitor session. R0.8.9.12
 * matches Linux monitor channel-context lifetime: SNIFFER_CONFIG is sent once
 * when the monitor context is established; same-context channel retunes send
 * only CHANNEL_SWITCH. R0.8.9.14 recreates SNIFFER_CONFIG only on a band-context
 * transition. q17 DMA ownership/reclaim rules remain fail-closed.
 * R0.8.9.13 adds failure-safe TX/RX arbitration restore and q17 payload-slot
 * forensics; the channel-124 DMA stall remains fail-closed.
 * R0.8.9.14 tracks monitor channel-context band changes and adds per-channel
 * multi-frame batch diagnostics. R0.8.9.15 uses firmware-owned scanning and
 * returns a unified BSS list without changing the fixed firmware IOCTL ABI.
 * SET_RX_PATH/CHANNEL_SWITCH use nl80211 band 0/1; UNI SNIFFER_CONFIG uses
 * band 1/2. The utility decodes WPA2/WPA3 RSN AKM and PMF advertisements only;
 * authentication, association, key installation and NDIS scan remain open.
 * R0.9.0 adds a portable network framework: station state/WCID table, basic
 * Ethernet<->802.11 ToDS/FromDS/QoS framing, WMM queue model, BA reorder model,
 * packet ownership/NDIS ReceiveRelease model, deferred worker, EAPOL parser,
 * GenMAC OID subset, pointer-free 16:16/0:32 bridge ABI, regulatory gates,
 * power/recovery state machines and statistics. They are initialized as a
 * staged framework at Strategy INIT; they do not enable normal data DMA, IRQs,
 * a real NDIS CCT, association or WPA key installation.
 *
 * DMA SAFETY LIMITS:
 * - Strategy INIT is quiet by default; it creates a persistent Resource Manager
 *   adapter inventory after exact PCI/subsystem checks. /V prints the PCI banner.
 *   INIT does not write PCI Command or device MMIO registers.
 * - DMA buffers are cross-checked page by page with Dev32Help_LinToPhys before
 *   descriptors are built. This proves CPU physical-address consistency only.
 * - DRV32 exposes no IOMMU DMA-map API. The driver reads AMD-Vi hardware state;
 *   all discovered units must be inactive (IommuEn=0, or MMIO Enable=0 with
 *   the AMD-defined reset-0/RW1S semantics) before bus mastering.
 * - Host interrupts are not enabled; this is a DMA ring bring-up stage, not a
 *   complete network device implementation.
 * - If DMA cannot be stopped or memory freed, resources are retained fail-closed.
 * - Ring-0 MMIO access still has no private trap recovery handler.
 */
#include "Dev32lib.h"
#include "Dev32rmbase.h"
#include "pci_regs.h"
#include "mt7922_ids.h"
#include "mt7922_ioctl.h"
#include "mt7922_bar.h"
#include "mt7922_dma.h"
#include "mt7922_mt76_queue.h"
#include "mt7922_connac.h"
#include "mt7922_regs_R005_reference.h"
#include "mt7922_regmap.h"
#include "mt7922_rx_parse.h"
#include "mt7922_network.h"
#include "mt7922_packet.h"
#include "mt7922_ndis.h"
#include "Dev32ndis.h"   /* DRV32 kit (licensed, from %DRV32KIT%); host tests use a stand-in */
#include "mt7922_xwlan.h"  /* R0.9.5.0: GenMAC OID layer for XWLAN */
#include "mt7922_wpa.h"    /* R0.9.5.2: group key handshake in the driver */
#include "mt7922_agg.h"    /* R0.9.9.7: Block-Ack reorder buffer */

/* R0.9.10.0: low 32 bits of the CPU time stamp counter (RDTSC) for latency
 * counters. Host tests supply a counter function. */
#ifdef MT7922_HOST_TEST
ULONG MtTscLo(void);
#else
ULONG MtTscLo(void);
#pragma aux MtTscLo = 0x0F 0x31 value [eax] modify exact [eax edx] nomemory;
#endif

#define MT7922_BAR0_MEASURED_SIZE MT7922_DIRECT_MMIO_SIZE
#define MT7922_BAR0_ADDRESS_MASK  0xFFFFFFF0UL
#define MT7922_WFDMA0_GLO_CFG_SIZE 4UL
#define MT7922_WFDMA0_HOST_INT_STA_SIZE 4UL

#define MT7922_DRIVER_FILE_NAME     "MT7922.SYS"
#define MT7922_DRIVER_REVISION_TEXT "1.0 Test 3"
/* R0.9.4.0: real build date (from __DATE__ at compile time, ISO form) */
static char gBuildDateIso[11] = "0000-00-00";
#define MT7922_DRIVER_BUILD_DATE    gBuildDateIso
#define MT7922_VERBOSE_OPTION       "/V"

static MT7922_NETWORK_CONTEXT gNetworkContext;
/* R0.9.3.0: the live network context's packet pool and NDIS adapter carry the
 * station data path (8 RX frames queued + 2 TX); R0.9.4.0 binds NDIS here.
 * R0.9.3.1: while the link is up the pool uses 10 slots in the host-only
 * pages of the TX pool; the 4 static slots only back the idle context
 * (the 16:16 data object must stay below 64 KiB). */
#define MT7922_LINK_POOL_SLOTS 128UL  /* 1.0 Test 2: 94 RX FIFO (G14 242 Mbit/s: ring drain held 120x); R0.9.9.8: 96, 62 RX FIFO + Block-Ack reorder + TX headroom; R0.9.6.0: 64; R0.9.4.0: 32 */
#define MT7922_RX_POOL_HEADROOM 4UL   /* R0.9.9.8: the ring drain stops while fewer slots are free (send, pending free) */
#define MT7922_LINK_RX_FIFO    94UL   /* 1.0 Test 2: was 62 */
#define MT7922_LINK_RX_BUDGET  256UL  /* R0.9.6.0: data ring entries per timer tick (was 64) */
#define MT7922_LINK_WA_BUDGET  128UL  /* R0.9.6.0: ring 4 entries per tick (TX-free, TXS; was 32) */
#define MT7922_NDIS_IND_BUDGET 96UL   /* 1.0 Test 2: 96; R0.9.6.0: 64, frames indicated per tick (was 16) */
#define MT7922_NETWORK_STATIC_SLOTS 4UL
static MTPKT_SLOT gNetworkPacketSlots[MT7922_NETWORK_STATIC_SLOTS];
/* R0.9.9.8: fewest free packet slots seen; reset when the link pool opens */
static ULONG gRxPoolMinFree = MT7922_LINK_POOL_SLOTS;

static const ULONG gRingRegisterOffsets[24] = {
    MT7922_TX_BAND0_RING_BASE + MT7922_RING_REG_DESC_BASE,
    MT7922_TX_BAND0_RING_BASE + MT7922_RING_REG_SIZE,
    MT7922_TX_BAND0_RING_BASE + MT7922_RING_REG_CPU_IDX,
    MT7922_TX_BAND0_RING_BASE + MT7922_RING_REG_DMA_IDX,
    MT7922_TX_FWDL_RING_BASE + MT7922_RING_REG_DESC_BASE,
    MT7922_TX_FWDL_RING_BASE + MT7922_RING_REG_SIZE,
    MT7922_TX_FWDL_RING_BASE + MT7922_RING_REG_CPU_IDX,
    MT7922_TX_FWDL_RING_BASE + MT7922_RING_REG_DMA_IDX,
    MT7922_TX_MCU_WM_RING_BASE + MT7922_RING_REG_DESC_BASE,
    MT7922_TX_MCU_WM_RING_BASE + MT7922_RING_REG_SIZE,
    MT7922_TX_MCU_WM_RING_BASE + MT7922_RING_REG_CPU_IDX,
    MT7922_TX_MCU_WM_RING_BASE + MT7922_RING_REG_DMA_IDX,
    MT7922_RX_EVENT0_RING_BASE + MT7922_RING_REG_DESC_BASE,
    MT7922_RX_EVENT0_RING_BASE + MT7922_RING_REG_SIZE,
    MT7922_RX_EVENT0_RING_BASE + MT7922_RING_REG_CPU_IDX,
    MT7922_RX_EVENT0_RING_BASE + MT7922_RING_REG_DMA_IDX,
    MT7922_RX_MCU_WA_RING_BASE + MT7922_RING_REG_DESC_BASE,
    MT7922_RX_MCU_WA_RING_BASE + MT7922_RING_REG_SIZE,
    MT7922_RX_MCU_WA_RING_BASE + MT7922_RING_REG_CPU_IDX,
    MT7922_RX_MCU_WA_RING_BASE + MT7922_RING_REG_DMA_IDX,
    MT7922_RX_DATA0_RING_BASE + MT7922_RING_REG_DESC_BASE,
    MT7922_RX_DATA0_RING_BASE + MT7922_RING_REG_SIZE,
    MT7922_RX_DATA0_RING_BASE + MT7922_RING_REG_CPU_IDX,
    MT7922_RX_DATA0_RING_BASE + MT7922_RING_REG_DMA_IDX
};

static const ULONG gRingExtOffsets[14] = {
    MT7922_TX_RING0_EXT_CTRL, MT7922_TX_RING1_EXT_CTRL,
    MT7922_TX_RING2_EXT_CTRL, MT7922_TX_RING3_EXT_CTRL,
    MT7922_TX_RING4_EXT_CTRL, MT7922_TX_RING5_EXT_CTRL,
    MT7922_TX_RING6_EXT_CTRL, MT7922_TX_RING16_EXT_CTRL,
    MT7922_TX_RING17_EXT_CTRL, MT7922_RX_RING0_EXT_CTRL,
    MT7922_RX_RING2_EXT_CTRL, MT7922_RX_RING3_EXT_CTRL,
    MT7922_RX_RING4_EXT_CTRL, MT7922_RX_RING5_EXT_CTRL
};

static char cDevName[9] = "MT7922$";
static int gVerboseInit = 0;
/* R0.9.8.0: /V shows the banner without a pause; /V:n pauses n seconds (max 30).
 * The old fixed 5-s pause took ~30 s on the G14: the OS/2 timer does not tick
 * during INIT, so only the spin guard ended it. */
static ULONG gBootPauseSec = 0UL;
#define MT7922_BOOT_SPIN_PER_SEC 0x00900000UL   /* ~1 s of yields (G14: 0x10000000 ~ 30 s) */

/* Resource Manager inventory is intentionally longer-lived than WFDMA.
 * The adapter/resource claim remains visible after a failed firmware/DMA
 * attempt; descriptor pools, BAR mapping and PCI Bus Master remain temporary.
 */
static int gRmPersistentCreated = 0;
static USHORT gRmPersistentBdf = 0xFFFFU;
static ULONG gRmPersistentBar0 = 0UL;
static ULONG gRmPersistentIrq = 0UL;
static ULONG gRmPersistentPin = 0UL;
static ULONG gRmPersistentCreateDriverRc = 0xFFFFFFFFUL;
static ULONG gRmPersistentAddMemRc = 0xFFFFFFFFUL;
static ULONG gRmPersistentAddIrqRc = 0xFFFFFFFFUL;
static ULONG gRmPersistentCreateAdapterRc = 0xFFFFFFFFUL;
static ULONG gRmPersistentFlags = 0UL;

static ULONG EnsurePersistentRmEntry(USHORT bdf, ULONG bar0Raw,
                                     ULONG bar0High, ULONG irq, ULONG pin,
                                     MT7922_PCI_DIAG_PACKET *p);
static ULONG RegisterHardwareManagerEntry(void);
#ifdef MT7922_HOST_TEST
void Mt7922HostResetPersistentRm(void)
{
    gRmPersistentCreated = 0;
    gRmPersistentBdf = 0xFFFFU;
    gRmPersistentBar0 = 0UL;
    gRmPersistentIrq = 0UL;
    gRmPersistentPin = 0UL;
    gRmPersistentCreateDriverRc = 0xFFFFFFFFUL;
    gRmPersistentAddMemRc = 0xFFFFFFFFUL;
    gRmPersistentAddIrqRc = 0xFFFFFFFFUL;
    gRmPersistentCreateAdapterRc = 0xFFFFFFFFUL;
    gRmPersistentFlags = 0UL;
}
#endif

static DRIVERSTRUCT gDriverStruct =
{
    0, 0, 0,
    0, 0,                 /* set from MT7922_DRIVER_REVISION_TEXT by DriverIdentityInit */
    { 0, 0, 0 },          /* set from __DATE__ (real build date) */
    DRF_STATIC,
    DRT_NETWORK,
    DRS_UNDEFINED,
    0
};

/* R0.9.4.0 forward declarations (NDIS frontend, build identity) */
static void DriverIdentityInit(void);
static void DmaNdisIndicate(void);
static void DmaNdisLinkUp(void);
static int gDmaNoYield;      /* set while transmitting outside task time (no DevHlp_Yield) */

static ADJUNCT gAdjunct =
{
    0, sizeof(ADJUNCT), ADJ_ADAPTER_NUMBER, 0
};

static ADAPTERSTRUCT gAdapterStruct =
{
    0,
    AS_NO16MB_ADDRESS_LIMIT,
    AS_BASE_NETWORK,
    AS_SUB_OTHER,
    AS_INTF_GENERIC,
    AS_HOSTBUS_PCI,
    AS_BUSWIDTH_32BIT,
    0,
    0
};

static void ClearPacketOutputs(MT7922_PCI_DIAG_PACKET *p)
{
    p->ulStatus = MT7922_IOCTL_STATUS_BAD_PACKET;
    p->ulStage = MT7922_PCI_STAGE_NONE;
    p->ulBdf = 0xFFFFFFFFUL;
    p->ulVendorDevice = 0;
    p->ulSubsystem = 0;
    p->ulRevision = 0;
    p->ulPciCommand = 0;
    p->ulBar0Raw = 0;
    p->ulBar0High = 0;
    p->ulBar0Flags = 0;
    p->ulBar0MaskLow = 0;
    p->ulBar0MaskHigh = 0;
    p->ulBar0SizeLow = 0;
    p->ulBar0SizeHigh = 0;
    p->ulRestoreStatus = MT7922_RESTORE_NOT_ATTEMPTED;
    p->ulProbeFlags = 0;
    p->ulInterruptLine = 0xFFFFFFFFUL;
    p->ulInterruptPin = 0xFFFFFFFFUL;
    p->ulResourceFlags = 0;
    p->ulRmCreateDriverRc = 0xFFFFFFFFUL;
    p->ulRmAddMemRc = 0xFFFFFFFFUL;
    p->ulRmAddIrqRc = 0xFFFFFFFFUL;
    p->ulRmCreateAdapterRc = 0xFFFFFFFFUL;
    p->ulMapStatus = MT7922_RM_RESULT_NOT_RUN;
    p->ulUnmapStatus = 0xFFFFFFFFUL;
    p->ulResourceResult = MT7922_RM_RESULT_NOT_RUN;
    p->ulPmCapabilityOffset = 0;
    p->ulPmcsr = 0;
    p->ulPciCommandAfterEnable = 0;
    p->ulPciCommandAfterRestore = 0;
    p->ulPciCommandEnableRc = 0xFFFFFFFFUL;
    p->ulPciCommandRestoreRc = 0xFFFFFFFFUL;
    p->ulPciCommandRestoreStatus = MT7922_COMMAND_RESTORE_NOT_ATTEMPTED;
    p->ulMmioOffset = MT7922_WFDMA0_GLO_CFG;
    p->ulMmioValue = 0;
    p->ulMmioReadStatus = MT7922_MMIO_NOT_ATTEMPTED;
    p->ulMmioValue2 = 0;
    p->ulMmioValue3 = 0;
    p->ulMmioSamplesCompleted = 0;
    p->ulMmioSamplesIdentical = 0;
    p->ulMmioOffset2 = MT7922_WFDMA0_HOST_INT_STA;
    p->ulMmioValue4 = 0;
    p->ulMmioValue5 = 0;
    p->ulMmioValue6 = 0;
    p->ulMmioSamples2Completed = 0;
    p->ulMmioSamples2Identical = 0;
    p->ulMmioReadStatus2 = MT7922_MMIO_NOT_ATTEMPTED;
    p->ulWfdma0RstValue = 0;
    p->ulWfdma0BusyEnaValue = 0;
    p->ulMcu2HostSwIntEnaValue = 0;
    p->ulWfdma0IntRxPriValue = 0;
    p->ulWfdma0IntTxPriValue = 0;
    p->ulWfdmaExtHifMiscValue = 0;
    p->ulSnapshotValidMask = 0;
    p->ulMcuCmdOffset = MT7922_MCU_CMD;
    p->ulMcuCmdValue1 = 0; p->ulMcuCmdValue2 = 0; p->ulMcuCmdValue3 = 0;
    p->ulMcuCmdSamplesCompleted = 0; p->ulMcuCmdSamplesIdentical = 0;
    p->ulMcuCmdReadStatus = MT7922_MMIO_NOT_ATTEMPTED;
    p->ulMcuIntEventOffset = MT7922_MCU_INT_EVENT;
    p->ulMcuIntEventValue1 = 0; p->ulMcuIntEventValue2 = 0; p->ulMcuIntEventValue3 = 0;
    p->ulMcuIntEventSamplesCompleted = 0; p->ulMcuIntEventSamplesIdentical = 0;
    p->ulMcuIntEventReadStatus = MT7922_MMIO_NOT_ATTEMPTED;
    p->ulWfdma0WpdmaPauseRxqTh10 = 0; p->ulWfdma0WpdmaPauseRxqTh32 = 0;
    p->ulWfdma0WpdmaPauseRxqTh54 = 0; p->ulWfdma0WpdmaPauseRxqTh76 = 0;
    p->ulWfdma0GloCfgExt0 = 0; p->ulWfdma0GloCfgExt1 = 0;
    p->ulWfdma0PriDlyIntCfg0 = 0;
    p->ulWfdmaPrefetchCtrl = 0; p->ulWfdmaPrefetchCfg0 = 0;
    p->ulWfdmaPrefetchCfg1 = 0; p->ulWfdmaPrefetchCfg2 = 0;
    p->ulWfdmaPrefetchCfg3 = 0;
    p->ulExtendedSnapshotValidMask = 0;
    p->ulPciCapabilityCount = 0;
    p->ulMsiCapabilityOffset = 0; p->ulMsiControl = 0;
    p->ulMsixCapabilityOffset = 0; p->ulMsixControl = 0;
    p->ulPcieCapabilityOffset = 0; p->ulPcieLinkStatus = 0;
    p->ulMsiMessageAddressLow = 0; p->ulMsiMessageAddressHigh = 0;
    p->ulMsiMessageData = 0; p->ulMsiConfigValidMask = 0;
    p->ulPcieLinkControl = 0; p->ulPcieDeviceControl = 0;
    p->ulWfdma0HostIntEnaValue = 0;
    p->ulRingSnapshotValidMask = 0;
    p->ulRingExtSnapshotValidMask = 0;
    { unsigned int i; for (i = 0; i < 24; ++i) p->ulRingSnapshot[i] = 0; }
    { unsigned int i; for (i = 0; i < 14; ++i) p->ulRingExtSnapshot[i] = 0; }
    p->ulL1RemapOffset = MT7922_HIF_REMAP_L1;
    p->ulL1RemapWindow = MT7922_HIF_REMAP_BASE_L1;
    p->ulL1RemapOriginal = 0; p->ulL1RemapProgrammed = 0;
    p->ulL1RemapFlushReadback = 0; p->ulL1RemapRestoreReadback = 0;
    p->ulL1RemapStatus = 0; p->ulL1RemapRestoreStatus = 0;
    p->ulTopLpcrValue = 0; p->ulTopMiscValue = 0;
    p->ulOwnershipValidMask = 0; p->ulHostFwOwn = 0; p->ulHostDrvOwn = 0; p->ulFirmwareState = 0;
    p->ulDescAllocRc = 0xFFFFFFFFUL; p->ulDescFreeRc = 0xFFFFFFFFUL;
    p->ulDescPoolPhysical = 0; p->ulDescPoolBytes = MT7922_DESC_POOL_BYTES;
    p->ulRxBufferAllocRc = 0xFFFFFFFFUL; p->ulRxBufferFreeRc = 0xFFFFFFFFUL;
    p->ulRxBufferPoolPhysical = 0; p->ulRxBufferPoolBytes = MT7922_RX_BUFFER_POOL_BYTES;
    p->ulDmaPlanValidMask = 0; p->ulDmaPlanStatus = 0;
    { unsigned int i; for (i = 0; i < 6; ++i) p->ulCandidateDescPhys[i] = 0; }
    { unsigned int i; for (i = 0; i < 3; ++i) p->ulCandidateRxBufferPhys[i] = 0; }
    p->ulDmaState = MT7922_DMA_STATE_STOPPED;
    p->ulDmaLastError = MT7922_IOCTL_STATUS_OK;
    p->ulDmaRingMask = 0;
    p->ulDmaGloCfg = 0;
    p->ulDmaPciCommandAfter = 0;
    p->ulDmaAddressCheckStatus = MT7922_DMA_ADDR_CHECK_NOT_RUN;
    p->ulDmaAddressCheckCount = 0;
    p->ulDmaAddressCheckBadPool = 0;
    p->ulDmaAddressCheckBadOffset = 0;
    p->ulDmaAddressCheckExpected = 0;
    p->ulDmaAddressCheckActual = 0;
    p->ulDmaIommuState = MT7922_DMA_IOMMU_STATE_UNKNOWN;
    p->ulTxBufferPoolPhysical = 0;
    p->ulDmaIommuBdf = 0xFFFFFFFFUL;
    p->ulDmaIommuCapOffset = 0;
    p->ulDmaIommuBase = 0;
    p->ulDmaIommuControl = 0xFFFFFFFFUL;
    p->ulDmaIommuUnitCount = 0;
}

static ULONG BuildBar0Flags(ULONG bar0Raw, USHORT pciCommand)
{
    ULONG flags;

    flags = 0;
    if ((bar0Raw & PCI_BASE_ADDRESS_SPACE) == PCI_BASE_ADDRESS_SPACE_IO)
        flags |= MT7922_PCI_FLAG_BAR0_IO;
    else
    {
        if ((bar0Raw & PCI_BASE_ADDRESS_MEM_TYPE_MASK) == PCI_BASE_ADDRESS_MEM_TYPE_64)
            flags |= MT7922_PCI_FLAG_BAR0_64BIT;
        if ((bar0Raw & PCI_BASE_ADDRESS_MEM_PREFETCH) != 0)
            flags |= MT7922_PCI_FLAG_BAR0_PREFETCH;
    }
    if ((pciCommand & PCI_COMMAND_MEMORY) != 0)
        flags |= MT7922_PCI_FLAG_MEMORY_ENABLED;
    if ((pciCommand & PCI_COMMAND_IO) != 0)
        flags |= MT7922_PCI_FLAG_IO_ENABLED;
    if ((pciCommand & PCI_COMMAND_MASTER) != 0)
        flags |= MT7922_PCI_FLAG_BUSMASTER_ENABLED;
    return flags;
}


/* Read-only inventory of standard PCI capabilities relevant to future
 * interrupt support. This does not enable MSI/MSI-X or alter PCI configuration.
 */
#define MT7922_PCI_CAP_ID_MSI   0x05u
#define MT7922_PCI_CAP_ID_PCIE  0x10u
#define MT7922_PCI_CAP_ID_MSIX  0x11u
#define MT7922_PCI_EXP_LNKSTA   0x12u

static ULONG ReadPciCapabilityInventory(USHORT bdf, MT7922_PCI_DIAG_PACKET *p)
{
    USHORT pciStatus;
    USHORT control;
    USHORT linkStatus;
    USHORT linkControl;
    USHORT deviceControl;
    USHORT msiData;
    ULONG msiAddressLow;
    ULONG msiAddressHigh;
    UCHAR capPos;
    UCHAR capId;
    UCHAR nextPos;
    ULONG hops;

    p->ulPciCapabilityCount = 0;
    p->ulMsiCapabilityOffset = 0;
    p->ulMsiControl = 0;
    p->ulMsixCapabilityOffset = 0;
    p->ulMsixControl = 0;
    p->ulPcieCapabilityOffset = 0;
    p->ulPcieLinkStatus = 0;
    p->ulMsiMessageAddressLow = 0;
    p->ulMsiMessageAddressHigh = 0;
    p->ulMsiMessageData = 0;
    p->ulMsiConfigValidMask = 0;
    p->ulPcieLinkControl = 0;
    p->ulPcieDeviceControl = 0;

    if (PciReadConfig(bdf, PCI_STATUS, 2, &pciStatus) != 0)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
    if ((pciStatus & PCI_STATUS_CAP_LIST) == 0)
        return MT7922_IOCTL_STATUS_OK;
    if (PciReadConfig(bdf, PCI_CAPABILITY_LIST, 1, &capPos) != 0)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;

    for (hops = 0; hops < 48UL; ++hops) {
        if (capPos == 0)
            return MT7922_IOCTL_STATUS_OK;
        if (capPos < 0x40 || capPos > 0xFC || (capPos & 0x03) != 0)
            return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
        if (PciReadConfig(bdf, (UCHAR)(capPos + PCI_CAP_LIST_ID), 1, &capId) != 0 ||
            PciReadConfig(bdf, (UCHAR)(capPos + PCI_CAP_LIST_NEXT), 1, &nextPos) != 0)
            return MT7922_IOCTL_STATUS_PCI_READ_FAIL;

        ++p->ulPciCapabilityCount;
        if (capId == MT7922_PCI_CAP_ID_MSI) {
            if ((ULONG)capPos + 4UL > 0x100UL ||
                PciReadConfig(bdf, (UCHAR)(capPos + 2), 2, &control) != 0)
                return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
            p->ulMsiCapabilityOffset = (ULONG)capPos;
            p->ulMsiControl = (ULONG)control;
            if ((control & 0x0080U) != 0) {
                if ((ULONG)capPos + 14UL > 0x100UL ||
                    PciReadConfig(bdf, (UCHAR)(capPos + 4), 4, &msiAddressLow) != 0 ||
                    PciReadConfig(bdf, (UCHAR)(capPos + 8), 4, &msiAddressHigh) != 0 ||
                    PciReadConfig(bdf, (UCHAR)(capPos + 12), 2, &msiData) != 0)
                    return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
                p->ulMsiMessageAddressLow = msiAddressLow;
                p->ulMsiMessageAddressHigh = msiAddressHigh;
                p->ulMsiMessageData = (ULONG)msiData;
                p->ulMsiConfigValidMask = 0x07UL;
            } else {
                if ((ULONG)capPos + 10UL > 0x100UL ||
                    PciReadConfig(bdf, (UCHAR)(capPos + 4), 4, &msiAddressLow) != 0 ||
                    PciReadConfig(bdf, (UCHAR)(capPos + 8), 2, &msiData) != 0)
                    return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
                p->ulMsiMessageAddressLow = msiAddressLow;
                p->ulMsiMessageData = (ULONG)msiData;
                p->ulMsiConfigValidMask = 0x05UL;
            }
        } else if (capId == MT7922_PCI_CAP_ID_MSIX) {
            if ((ULONG)capPos + 4UL > 0x100UL ||
                PciReadConfig(bdf, (UCHAR)(capPos + 2), 2, &control) != 0)
                return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
            p->ulMsixCapabilityOffset = (ULONG)capPos;
            p->ulMsixControl = (ULONG)control;
        } else if (capId == MT7922_PCI_CAP_ID_PCIE) {
            if ((ULONG)capPos + MT7922_PCI_EXP_LNKSTA + 2UL > 0x100UL ||
                PciReadConfig(bdf, (UCHAR)(capPos + 0x08), 2, &deviceControl) != 0 ||
                PciReadConfig(bdf, (UCHAR)(capPos + 0x10), 2, &linkControl) != 0 ||
                PciReadConfig(bdf, (UCHAR)(capPos + MT7922_PCI_EXP_LNKSTA), 2, &linkStatus) != 0)
                return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
            p->ulPcieCapabilityOffset = (ULONG)capPos;
            p->ulPcieDeviceControl = (ULONG)deviceControl;
            p->ulPcieLinkControl = (ULONG)linkControl;
            p->ulPcieLinkStatus = (ULONG)linkStatus;
        }
        capPos = nextPos;
    }
    return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
}

static ULONG ReadPciDiagnostics(MT7922_PCI_DIAG_PACKET *p)
{
    USHORT bdf;
    USHORT pciCommand;
    ULONG vendorDevice;
    ULONG subsystem;
    ULONG bar0Raw;
    ULONG bar0High;
    UCHAR revision;
    UCHAR irqLine;
    UCHAR irqPin;

    p->ulStage = MT7922_PCI_STAGE_FIND_DEVICE;
    bdf = PciFindDevice(MT7922_VENDOR_ID, MT7922_DEVICE_ID, 0);
    if (bdf == 0xFFFF)
        return MT7922_IOCTL_STATUS_NO_DEVICE;
    p->ulBdf = (ULONG)bdf;

    p->ulStage = MT7922_PCI_STAGE_VENDOR_DEVICE;
    if (PciReadConfig(bdf, PCI_VENDOR_ID, 4, &vendorDevice) != 0)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
    if ((vendorDevice & 0xFFFFUL) != MT7922_VENDOR_ID ||
        ((vendorDevice >> 16) & 0xFFFFUL) != MT7922_DEVICE_ID)
        return MT7922_IOCTL_STATUS_ID_MISMATCH;

    p->ulStage = MT7922_PCI_STAGE_SUBSYSTEM;
    if (PciReadConfig(bdf, PCI_SUBSYSTEM_VENDOR_ID, 4, &subsystem) != 0)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
    if ((subsystem & 0xFFFFUL) != MT7922_SUBVENDOR_ID ||
        ((subsystem >> 16) & 0xFFFFUL) != MT7922_SUBDEVICE_ID)
        return MT7922_IOCTL_STATUS_ID_MISMATCH;

    p->ulStage = MT7922_PCI_STAGE_REVISION;
    if (PciReadConfig(bdf, PCI_REVISION_ID, 1, &revision) != 0)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;

    p->ulStage = MT7922_PCI_STAGE_COMMAND;
    if (PciReadConfig(bdf, PCI_COMMAND, 2, &pciCommand) != 0)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;

    p->ulStage = MT7922_PCI_STAGE_BAR0;
    if (PciReadConfig(bdf, PCI_BASE_ADDRESS_0, 4, &bar0Raw) != 0)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;

    bar0High = 0;
    if ((bar0Raw & PCI_BASE_ADDRESS_SPACE) == PCI_BASE_ADDRESS_SPACE_MEMORY &&
        (bar0Raw & PCI_BASE_ADDRESS_MEM_TYPE_MASK) == PCI_BASE_ADDRESS_MEM_TYPE_64)
    {
        p->ulStage = MT7922_PCI_STAGE_BAR0_HIGH;
        if (PciReadConfig(bdf, PCI_BASE_ADDRESS_1, 4, &bar0High) != 0)
            return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
    }

    p->ulStage = MT7922_PCI_STAGE_IRQ_LINE;
    if (PciReadConfig(bdf, PCI_INTERRUPT_LINE, 1, &irqLine) != 0)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;

    p->ulStage = MT7922_PCI_STAGE_IRQ_PIN;
    if (PciReadConfig(bdf, PCI_INTERRUPT_PIN, 1, &irqPin) != 0)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;

    p->ulVendorDevice = vendorDevice;
    p->ulSubsystem = subsystem;
    p->ulRevision = (ULONG)revision;
    p->ulPciCommand = (ULONG)pciCommand;
    p->ulBar0Raw = bar0Raw;
    p->ulBar0High = bar0High;
    p->ulBar0Flags = BuildBar0Flags(bar0Raw, pciCommand);
    p->ulInterruptLine = (ULONG)irqLine;
    p->ulInterruptPin = (ULONG)irqPin;
    p->ulStage = MT7922_PCI_STAGE_CAPABILITY_INVENTORY;
    if (ReadPciCapabilityInventory(bdf, p) != MT7922_IOCTL_STATUS_OK)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
    p->ulStage = MT7922_PCI_STAGE_NONE;
    return MT7922_IOCTL_STATUS_OK;
}

static ULONG ProbeBar0Size(MT7922_PCI_DIAG_PACKET *p)
{
    USHORT bdf;
    USHORT pciCommand;
    ULONG vendorDevice;
    ULONG subsystem;
    ULONG originalLow;
    ULONG originalHigh;
    ULONG maskLow;
    ULONG maskHigh;
    ULONG verifyLow;
    ULONG verifyHigh;
    UCHAR headerType;
    int lowWriteAttempted;
    int highWriteAttempted;
    int restoreOK;
    ULONG status;
    ULONG failureStage;

    lowWriteAttempted = 0;
    highWriteAttempted = 0;
    restoreOK = 1;
    status = MT7922_IOCTL_STATUS_OK;
    failureStage = MT7922_PCI_STAGE_NONE;
    originalLow = 0;
    originalHigh = 0;
    maskLow = 0;
    maskHigh = 0;

    p->ulRestoreStatus = MT7922_RESTORE_NOT_ATTEMPTED;
    p->ulProbeFlags = 0;
    p->ulBar0MaskLow = 0;
    p->ulBar0MaskHigh = 0;
    p->ulBar0SizeLow = 0;
    p->ulBar0SizeHigh = 0;

    p->ulStage = MT7922_PCI_STAGE_FIND_DEVICE;
    bdf = PciFindDevice(MT7922_VENDOR_ID, MT7922_DEVICE_ID, 0);
    if (bdf == 0xFFFF)
        return MT7922_IOCTL_STATUS_NO_DEVICE;
    p->ulBdf = (ULONG)bdf;

    p->ulStage = MT7922_PCI_STAGE_VENDOR_DEVICE;
    if (PciReadConfig(bdf, PCI_VENDOR_ID, 4, &vendorDevice) != 0)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
    p->ulVendorDevice = vendorDevice;
    if ((vendorDevice & 0xFFFFUL) != MT7922_VENDOR_ID ||
        ((vendorDevice >> 16) & 0xFFFFUL) != MT7922_DEVICE_ID)
        return MT7922_IOCTL_STATUS_ID_MISMATCH;

    p->ulStage = MT7922_PCI_STAGE_SUBSYSTEM;
    if (PciReadConfig(bdf, PCI_SUBSYSTEM_VENDOR_ID, 4, &subsystem) != 0)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
    p->ulSubsystem = subsystem;
    if ((subsystem & 0xFFFFUL) != MT7922_SUBVENDOR_ID ||
        ((subsystem >> 16) & 0xFFFFUL) != MT7922_SUBDEVICE_ID)
        return MT7922_IOCTL_STATUS_ID_MISMATCH;

    p->ulStage = MT7922_PCI_STAGE_HEADER_TYPE;
    if (PciReadConfig(bdf, PCI_HEADER_TYPE, 1, &headerType) != 0)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
    if ((headerType & 0x7F) != PCI_HEADER_TYPE_NORMAL)
        return MT7922_IOCTL_STATUS_BAD_HEADER_TYPE;

    p->ulStage = MT7922_PCI_STAGE_COMMAND;
    if (PciReadConfig(bdf, PCI_COMMAND, 2, &pciCommand) != 0)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
    p->ulPciCommand = (ULONG)pciCommand;
    if ((pciCommand & (PCI_COMMAND_IO | PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER)) != 0)
        return MT7922_IOCTL_STATUS_DEVICE_ACTIVE;

    p->ulStage = MT7922_PCI_STAGE_BAR0;
    if (PciReadConfig(bdf, PCI_BASE_ADDRESS_0, 4, &originalLow) != 0)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
    p->ulBar0Raw = originalLow;
    if ((originalLow & PCI_BASE_ADDRESS_SPACE) != PCI_BASE_ADDRESS_SPACE_MEMORY ||
        (originalLow & PCI_BASE_ADDRESS_MEM_TYPE_MASK) != PCI_BASE_ADDRESS_MEM_TYPE_64)
        return MT7922_IOCTL_STATUS_NOT_64BIT_MEMORY;
    p->ulProbeFlags |= MT7922_PROBE_FLAG_BAR0_64BIT;

    p->ulStage = MT7922_PCI_STAGE_BAR0_HIGH;
    if (PciReadConfig(bdf, PCI_BASE_ADDRESS_1, 4, &originalHigh) != 0)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
    p->ulBar0High = originalHigh;

    p->ulStage = MT7922_PCI_STAGE_PROBE_WRITE_BAR0;
    lowWriteAttempted = 1;
    if (PciWriteConfig(bdf, PCI_BASE_ADDRESS_0, 4, 0xFFFFFFFFUL) != 0) {
        status = MT7922_IOCTL_STATUS_PCI_WRITE_FAIL;
        failureStage = p->ulStage;
        goto restore_bar;
    }

    p->ulStage = MT7922_PCI_STAGE_PROBE_WRITE_BAR1;
    highWriteAttempted = 1;
    if (PciWriteConfig(bdf, PCI_BASE_ADDRESS_1, 4, 0xFFFFFFFFUL) != 0) {
        status = MT7922_IOCTL_STATUS_PCI_WRITE_FAIL;
        failureStage = p->ulStage;
        goto restore_bar;
    }

    p->ulStage = MT7922_PCI_STAGE_PROBE_READ_MASK0;
    if (PciReadConfig(bdf, PCI_BASE_ADDRESS_0, 4, &maskLow) != 0) {
        status = MT7922_IOCTL_STATUS_PCI_READ_FAIL;
        failureStage = p->ulStage;
        goto restore_bar;
    }
    p->ulStage = MT7922_PCI_STAGE_PROBE_READ_MASK1;
    if (PciReadConfig(bdf, PCI_BASE_ADDRESS_1, 4, &maskHigh) != 0) {
        status = MT7922_IOCTL_STATUS_PCI_READ_FAIL;
        failureStage = p->ulStage;
        goto restore_bar;
    }
    p->ulBar0MaskLow = maskLow;
    p->ulBar0MaskHigh = maskHigh;

restore_bar:
    if (highWriteAttempted) {
        p->ulStage = MT7922_PCI_STAGE_RESTORE_BAR1;
        if (PciWriteConfig(bdf, PCI_BASE_ADDRESS_1, 4, originalHigh) != 0)
            restoreOK = 0;
    }
    if (lowWriteAttempted) {
        p->ulStage = MT7922_PCI_STAGE_RESTORE_BAR0;
        if (PciWriteConfig(bdf, PCI_BASE_ADDRESS_0, 4, originalLow) != 0)
            restoreOK = 0;
    }
    if (lowWriteAttempted || highWriteAttempted) {
        p->ulStage = MT7922_PCI_STAGE_VERIFY_RESTORE;
        if (PciReadConfig(bdf, PCI_BASE_ADDRESS_0, 4, &verifyLow) != 0 || verifyLow != originalLow)
            restoreOK = 0;
        if (PciReadConfig(bdf, PCI_BASE_ADDRESS_1, 4, &verifyHigh) != 0 || verifyHigh != originalHigh)
            restoreOK = 0;
    }
    if (!restoreOK) {
        p->ulRestoreStatus = MT7922_RESTORE_FAILED;
        p->ulStage = MT7922_PCI_STAGE_VERIFY_RESTORE;
        return MT7922_IOCTL_STATUS_RESTORE_FAIL;
    }
    if (lowWriteAttempted || highWriteAttempted) {
        p->ulRestoreStatus = MT7922_RESTORE_VERIFIED;
        p->ulProbeFlags |= MT7922_PROBE_FLAG_RESTORED_VERIFIED;
    }
    if (status != MT7922_IOCTL_STATUS_OK) {
        p->ulStage = failureStage;
        return status;
    }
    if ((maskLow & 0x0FUL) != (originalLow & 0x0FUL)) {
        p->ulStage = MT7922_PCI_STAGE_CALCULATE_SIZE;
        return MT7922_IOCTL_STATUS_BAD_BAR_MASK;
    }
    p->ulStage = MT7922_PCI_STAGE_CALCULATE_SIZE;
    if (!mt7922_bar64_calculate_size(maskLow, maskHigh,
                                     &p->ulBar0SizeLow, &p->ulBar0SizeHigh))
        return MT7922_IOCTL_STATUS_BAD_BAR_MASK;
    if (!mt7922_bar64_base_aligned(originalLow, originalHigh,
                                   p->ulBar0SizeLow, p->ulBar0SizeHigh))
        return MT7922_IOCTL_STATUS_BAD_BAR_MASK;
    p->ulProbeFlags |= MT7922_PROBE_FLAG_BASE_ALIGNED;
    p->ulStage = MT7922_PCI_STAGE_NONE;
    return MT7922_IOCTL_STATUS_OK;
}

static ULONG TestResourceManagerMap(MT7922_PCI_DIAG_PACKET *p)
{
    ULONG status;
    ULONG bar0Base;
    void *bar0Linear;
    int driverCreated;

    driverCreated = 0;
    bar0Linear = 0;
    if (gRmPersistentCreated)
        return MT7922_IOCTL_STATUS_DEVICE_ACTIVE;
    status = ReadPciDiagnostics(p);
    if (status != MT7922_IOCTL_STATUS_OK)
        return status;

    if ((p->ulPciCommand & (PCI_COMMAND_IO | PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER)) != 0)
        return MT7922_IOCTL_STATUS_DEVICE_ACTIVE;

    if ((p->ulBar0Flags & MT7922_PCI_FLAG_BAR0_64BIT) == 0 ||
        (p->ulBar0Flags & MT7922_PCI_FLAG_BAR0_IO) != 0 ||
        p->ulBar0High != 0)
        return MT7922_IOCTL_STATUS_NOT_64BIT_MEMORY;

    if (p->ulInterruptLine == 0 || p->ulInterruptLine == 0xFFUL ||
        p->ulInterruptPin < RS_PCI_INT_A || p->ulInterruptPin > RS_PCI_INT_D)
        return MT7922_IOCTL_STATUS_BAD_IRQ_ROUTE;

    bar0Base = p->ulBar0Raw & MT7922_BAR0_ADDRESS_MASK;
    if (bar0Base == 0 ||
        (bar0Base & (MT7922_BAR0_MEASURED_SIZE - 1UL)) != 0 ||
        bar0Base > (0xFFFFFFFFUL - MT7922_BAR0_MEASURED_SIZE))
        return MT7922_IOCTL_STATUS_BAD_BAR0;

    p->ulBar0SizeLow = MT7922_BAR0_MEASURED_SIZE;
    p->ulBar0SizeHigh = 0;
    /* This mirrors the documented DRV32 sample order. In particular, the
       shared IRQ must be added before Rm1CreateAdapter(). */
    gDriverStruct.DrvrName = "MT7922.SYS";
    DriverIdentityInit();
    gDriverStruct.DrvrDescript = "MediaTek MT7922 resource/map diagnostic";
    gDriverStruct.VendorName = "MT7922 ArcaOS experimental driver";

    p->ulStage = MT7922_PCI_STAGE_RM_CREATE_DRIVER;
    p->ulRmCreateDriverRc = (ULONG)Rm1CreateDriver(&gDriverStruct);
    if (p->ulRmCreateDriverRc != 0) {
        p->ulResourceResult = MT7922_RM_RESULT_FAILED;
        return MT7922_IOCTL_STATUS_RM_DRIVER_FAIL;
    }
    driverCreated = 1;
    p->ulResourceFlags |= MT7922_RM_FLAG_DRIVER_CREATED;

    p->ulStage = MT7922_PCI_STAGE_RM_ADD_MEM;
    p->ulRmAddMemRc = (ULONG)Rm1AddMem(bar0Base, MT7922_BAR0_MEASURED_SIZE);
    if (p->ulRmAddMemRc != 0) {
        status = MT7922_IOCTL_STATUS_RM_MEM_FAIL;
        goto cleanup;
    }
    p->ulResourceFlags |= MT7922_RM_FLAG_MEM_CLAIMED;

    p->ulStage = MT7922_PCI_STAGE_RM_ADD_IRQ;
    p->ulRmAddIrqRc = (ULONG)Rm1AddIrq((USHORT)p->ulInterruptLine,
                                       (USHORT)p->ulInterruptPin,
                                       RS_IRQ_SHARED);
    if (p->ulRmAddIrqRc != 0) {
        status = MT7922_IOCTL_STATUS_RM_IRQ_FAIL;
        goto cleanup;
    }
    p->ulResourceFlags |= MT7922_RM_FLAG_IRQ_CLAIMED;

    gAdjunct.Adapter_Number = 0;
    gAdapterStruct.AdaptDescriptName = "MediaTek MT7922 (PCI diagnostic only)";
    gAdapterStruct.pAdjunctList = &gAdjunct;

    p->ulStage = MT7922_PCI_STAGE_RM_CREATE_ADAPTER;
    p->ulRmCreateAdapterRc = (ULONG)Rm1CreateAdapter(&gAdapterStruct);
    if (p->ulRmCreateAdapterRc != 0) {
        status = MT7922_IOCTL_STATUS_RM_ADAPTER_FAIL;
        goto cleanup;
    }
    p->ulResourceFlags |= MT7922_RM_FLAG_ADAPTER_CREATED;

    p->ulStage = MT7922_PCI_STAGE_MAP_BAR0;
    bar0Linear = MapPhysToLin(bar0Base, MT7922_BAR0_MEASURED_SIZE);
    if (bar0Linear == 0) {
        p->ulMapStatus = MT7922_RM_RESULT_FAILED;
        status = MT7922_IOCTL_STATUS_MAP_FAIL;
        goto cleanup;
    }
    p->ulMapStatus = MT7922_RM_RESULT_OK;
    p->ulResourceFlags |= MT7922_RM_FLAG_BAR0_MAPPED;

    /* This revision intentionally does not dereference the mapped pointer. */
    p->ulStage = MT7922_PCI_STAGE_UNMAP_BAR0;
    p->ulUnmapStatus = (ULONG)D32UnMap(bar0Linear);
    if (p->ulUnmapStatus != 0) {
        status = MT7922_IOCTL_STATUS_UNMAP_FAIL;
        goto cleanup;
    }
    bar0Linear = 0;
    p->ulResourceFlags |= MT7922_RM_FLAG_BAR0_UNMAPPED;
    status = MT7922_IOCTL_STATUS_OK;

cleanup:
    if (bar0Linear != 0) {
        p->ulStage = MT7922_PCI_STAGE_UNMAP_BAR0;
        p->ulUnmapStatus = (ULONG)D32UnMap(bar0Linear);
        if (p->ulUnmapStatus == 0) {
            bar0Linear = 0;
            p->ulResourceFlags |= MT7922_RM_FLAG_BAR0_UNMAPPED;
        } else {
            /* Do not release the Resource Manager claim while a physical
               mapping may still exist. A reboot is then required to clear it. */
            p->ulResourceResult = MT7922_RM_RESULT_FAILED;
            return MT7922_IOCTL_STATUS_UNMAP_FAIL;
        }
    }
    if (driverCreated) {
        p->ulStage = MT7922_PCI_STAGE_RM_DESTROY;
        Rm1Destroy(1);
        p->ulResourceFlags |= MT7922_RM_FLAG_RM_DESTROYED;
    }
    p->ulResourceResult = (status == MT7922_IOCTL_STATUS_OK) ?
                          MT7922_RM_RESULT_OK : MT7922_RM_RESULT_FAILED;
    if (status == MT7922_IOCTL_STATUS_OK)
        p->ulStage = MT7922_PCI_STAGE_NONE;
    return status;
}

/* Read the PCI Power Management capability without changing device state.
 * A bounded, aligned capability-list walk prevents loops/corrupt pointers.
 */
static ULONG CheckPciPowerD0(USHORT bdf, MT7922_PCI_DIAG_PACKET *p)
{
    USHORT pciStatus;
    USHORT pmcsr;
    UCHAR capPos;
    UCHAR capId;
    UCHAR nextPos;
    ULONG hops;

    p->ulStage = MT7922_PCI_STAGE_PM_CAPABILITY;
    if (PciReadConfig(bdf, PCI_STATUS, 2, &pciStatus) != 0)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
    if ((pciStatus & PCI_STATUS_CAP_LIST) == 0)
        return MT7922_IOCTL_STATUS_NO_PM_CAP;

    if (PciReadConfig(bdf, PCI_CAPABILITY_LIST, 1, &capPos) != 0)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;

    for (hops = 0; hops < 48UL; ++hops) {
        if (capPos == 0)
            return MT7922_IOCTL_STATUS_NO_PM_CAP;
        if (capPos < 0x40 || capPos > 0xFC || (capPos & 0x03) != 0)
            return MT7922_IOCTL_STATUS_PCI_READ_FAIL;

        if (PciReadConfig(bdf, (UCHAR)(capPos + PCI_CAP_LIST_ID), 1, &capId) != 0 ||
            PciReadConfig(bdf, (UCHAR)(capPos + PCI_CAP_LIST_NEXT), 1, &nextPos) != 0)
            return MT7922_IOCTL_STATUS_PCI_READ_FAIL;

        if (capId == PCI_CAP_ID_PM) {
            if ((ULONG)capPos + PCI_PM_CTRL + 2UL > 0x100UL)
                return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
            p->ulPmCapabilityOffset = (ULONG)capPos;
            p->ulStage = MT7922_PCI_STAGE_PMCSR;
            if (PciReadConfig(bdf, (UCHAR)(capPos + PCI_PM_CTRL), 2, &pmcsr) != 0)
                return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
            p->ulPmcsr = (ULONG)pmcsr;
            if ((pmcsr & PCI_PM_CTRL_STATE_MASK) != PCI_PM_CTRL_STATE_D0)
                return MT7922_IOCTL_STATUS_PM_NOT_D0;
            p->ulStage = MT7922_PCI_STAGE_NONE;
            return MT7922_IOCTL_STATUS_OK;
        }
        capPos = nextPos;
    }
    return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
}

/* Restore and verify the exact PCI Command word. One retry is made if the
 * first write/readback does not prove restoration. */
static int RestorePciCommand(USHORT bdf, USHORT originalCommand,
                             MT7922_PCI_DIAG_PACKET *p)
{
    USHORT verifyCommand;
    int writeRc;
    int attempt;

    p->ulPciCommandRestoreStatus = MT7922_COMMAND_RESTORE_FAILED;
    for (attempt = 0; attempt < 2; ++attempt) {
        p->ulStage = MT7922_PCI_STAGE_RESTORE_COMMAND;
        writeRc = PciWriteConfig(bdf, PCI_COMMAND, 2, (ULONG)originalCommand);
        p->ulPciCommandRestoreRc = (ULONG)writeRc;

        p->ulStage = MT7922_PCI_STAGE_VERIFY_COMMAND;
        if (PciReadConfig(bdf, PCI_COMMAND, 2, &verifyCommand) == 0) {
            p->ulPciCommandAfterRestore = (ULONG)verifyCommand;
            if (verifyCommand == originalCommand) {
                p->ulPciCommandRestoreStatus = MT7922_COMMAND_RESTORE_VERIFIED;
                return 1;
            }
        }
    }
    return 0;
}

static int IsValidMmio32Offset(ULONG offset)
{
    return ((offset & 3UL) == 0 &&
            offset <= (MT7922_BAR0_MEASURED_SIZE - 4UL));
}

/* CPU-side validation only. This proves that the allocated virtual range is
 * writable/readable by the host CPU; it does NOT prove PCI DMA coherency or
 * that the returned physical address is a PCI bus address. Never hand it to HW.
 */
static int TestCpuMemoryPattern(void *memory, ULONG bytes)
{
    volatile ULONG *words;
    ULONG count;
    ULONG i;
    ULONG expected;

    if (memory == 0 || (bytes & 3UL) != 0 || ((unsigned long)memory & 3UL) != 0)
        return 0;
    words = (volatile ULONG *)memory;
    count = bytes / 4UL;
    for (i = 0; i < count; ++i) {
        expected = (i * 0x9E3779B9UL) ^ 0xA55A7922UL;
        words[i] = expected;
    }
    for (i = 0; i < count; ++i) {
        expected = (i * 0x9E3779B9UL) ^ 0xA55A7922UL;
        if (words[i] != expected) {
            words[i] = 0;
            return 0;
        }
    }
    for (i = 0; i < count; ++i)
        words[i] = 0;
    return 1;
}

static ULONG TestMmioRead(MT7922_PCI_DIAG_PACKET *p)
{
    USHORT bdf;
    USHORT originalCommand;
    USHORT enabledCommand;
    USHORT commandReadback;
    ULONG status;
    ULONG bar0Base;
    ULONG registerValue;
    ULONG registerValue2;
    ULONG registerValue3;
    ULONG i;
    ULONG interruptStatus1;
    ULONG interruptStatus2;
    ULONG interruptStatus3;
    ULONG mcuCmdValue1;
    ULONG mcuCmdValue2;
    ULONG mcuCmdValue3;
    ULONG mcuEventValue1;
    ULONG mcuEventValue2;
    ULONG mcuEventValue3;
    UCHAR headerType;
    void *bar0Linear;
    volatile const ULONG *registerAddress;
    volatile const ULONG *interruptStatusAddress;
    volatile const ULONG *snapshotAddress;
    volatile const ULONG *mcuCmdAddress;
    volatile const ULONG *mcuEventAddress;
    volatile ULONG *remapAddress;
    ULONG remapOriginal;
    ULONG remapProgrammed;
    ULONG remapReadback;
    ULONG remapRestoreReadback;
    ULONG descPhysical;
    ULONG rxBufferPhysical;
    void *descPool;
    void *rxBufferPool;
    int driverCreated;
    int commandWriteAttempted;
    int commandRestored;
    int remapWriteAttempted;
    int preserveResources;
    int descCpuTestOk;
    int rxCpuTestOk;

    driverCreated = 0;
    commandWriteAttempted = 0;
    commandRestored = 0;
    bar0Linear = 0;
    registerAddress = 0;
    interruptStatusAddress = 0;
    snapshotAddress = 0;
    mcuCmdAddress = 0;
    mcuEventAddress = 0;
    remapAddress = 0;
    remapOriginal = 0; remapProgrammed = 0; remapReadback = 0; remapRestoreReadback = 0;
    descPhysical = 0; rxBufferPhysical = 0; descPool = 0; rxBufferPool = 0;
    remapWriteAttempted = 0; preserveResources = 0;
    descCpuTestOk = 0; rxCpuTestOk = 0;
    status = MT7922_IOCTL_STATUS_OK;
    registerValue = 0;
    registerValue2 = 0;
    registerValue3 = 0;
    interruptStatus1 = 0;
    interruptStatus2 = 0;
    interruptStatus3 = 0;
    mcuCmdValue1 = 0; mcuCmdValue2 = 0; mcuCmdValue3 = 0;
    mcuEventValue1 = 0; mcuEventValue2 = 0; mcuEventValue3 = 0;

    p->ulMmioOffset = MT7922_WFDMA0_GLO_CFG;
    p->ulMmioOffset2 = MT7922_WFDMA0_HOST_INT_STA;
    p->ulMmioReadStatus = MT7922_MMIO_NOT_ATTEMPTED;
    p->ulMmioValue = 0;
    p->ulMmioValue2 = 0;
    p->ulMmioValue3 = 0;
    p->ulMmioSamplesCompleted = 0;
    p->ulMmioSamplesIdentical = 0;
    p->ulMmioValue4 = 0;
    p->ulMmioValue5 = 0;
    p->ulMmioValue6 = 0;
    p->ulMmioSamples2Completed = 0;
    p->ulMmioSamples2Identical = 0;
    p->ulMmioReadStatus2 = MT7922_MMIO_NOT_ATTEMPTED;
    p->ulWfdma0RstValue = 0;
    p->ulWfdma0BusyEnaValue = 0;
    p->ulMcu2HostSwIntEnaValue = 0;
    p->ulWfdma0IntRxPriValue = 0;
    p->ulWfdma0IntTxPriValue = 0;
    p->ulWfdmaExtHifMiscValue = 0;
    p->ulSnapshotValidMask = 0;
    p->ulMcuCmdOffset = MT7922_MCU_CMD;
    p->ulMcuCmdValue1 = 0; p->ulMcuCmdValue2 = 0; p->ulMcuCmdValue3 = 0;
    p->ulMcuCmdSamplesCompleted = 0; p->ulMcuCmdSamplesIdentical = 0;
    p->ulMcuCmdReadStatus = MT7922_MMIO_NOT_ATTEMPTED;
    p->ulMcuIntEventOffset = MT7922_MCU_INT_EVENT;
    p->ulMcuIntEventValue1 = 0; p->ulMcuIntEventValue2 = 0; p->ulMcuIntEventValue3 = 0;
    p->ulMcuIntEventSamplesCompleted = 0; p->ulMcuIntEventSamplesIdentical = 0;
    p->ulMcuIntEventReadStatus = MT7922_MMIO_NOT_ATTEMPTED;
    p->ulWfdma0WpdmaPauseRxqTh10 = 0; p->ulWfdma0WpdmaPauseRxqTh32 = 0;
    p->ulWfdma0WpdmaPauseRxqTh54 = 0; p->ulWfdma0WpdmaPauseRxqTh76 = 0;
    p->ulWfdma0GloCfgExt0 = 0; p->ulWfdma0GloCfgExt1 = 0;
    p->ulWfdma0PriDlyIntCfg0 = 0;
    p->ulWfdmaPrefetchCtrl = 0; p->ulWfdmaPrefetchCfg0 = 0;
    p->ulWfdmaPrefetchCfg1 = 0; p->ulWfdmaPrefetchCfg2 = 0;
    p->ulWfdmaPrefetchCfg3 = 0;
    p->ulExtendedSnapshotValidMask = 0;
    p->ulWfdma0HostIntEnaValue = 0;
    p->ulRingSnapshotValidMask = 0;
    p->ulRingExtSnapshotValidMask = 0;
    for (i = 0; i < 24UL; ++i) p->ulRingSnapshot[i] = 0;
    for (i = 0; i < 14UL; ++i) p->ulRingExtSnapshot[i] = 0;
    p->ulPciCommandRestoreStatus = MT7922_COMMAND_RESTORE_NOT_ATTEMPTED;
    p->ulResourceResult = MT7922_RM_RESULT_NOT_RUN;

    /* This legacy probe creates and destroys its own RM driver node. Do not
     * allow it to tear down the persistent MT7922 inventory registration. */
    if (gRmPersistentCreated)
        return MT7922_IOCTL_STATUS_DEVICE_ACTIVE;
    status = ReadPciDiagnostics(p);
    if (status != MT7922_IOCTL_STATUS_OK)
        return status;
    bdf = (USHORT)p->ulBdf;
    originalCommand = (USHORT)p->ulPciCommand;

    /* This test is limited to a normal endpoint configuration header. */
    p->ulStage = MT7922_PCI_STAGE_HEADER_TYPE;
    if (PciReadConfig(bdf, PCI_HEADER_TYPE, 1, &headerType) != 0)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
    if ((headerType & 0x7FUL) != PCI_HEADER_TYPE_NORMAL)
        return MT7922_IOCTL_STATUS_BAD_HEADER_TYPE;

    /* Do not commandeer a device already configured by another driver. */
    if ((originalCommand & (PCI_COMMAND_IO | PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER)) != 0)
        return MT7922_IOCTL_STATUS_DEVICE_ACTIVE;

    if ((p->ulBar0Flags & MT7922_PCI_FLAG_BAR0_64BIT) == 0 ||
        (p->ulBar0Flags & MT7922_PCI_FLAG_BAR0_IO) != 0 ||
        p->ulBar0High != 0)
        return MT7922_IOCTL_STATUS_NOT_64BIT_MEMORY;

    if (p->ulInterruptLine == 0 || p->ulInterruptLine == 0xFFUL ||
        p->ulInterruptPin < RS_PCI_INT_A || p->ulInterruptPin > RS_PCI_INT_D)
        return MT7922_IOCTL_STATUS_BAD_IRQ_ROUTE;

    bar0Base = p->ulBar0Raw & MT7922_BAR0_ADDRESS_MASK;
    if (bar0Base == 0 ||
        (bar0Base & (MT7922_BAR0_MEASURED_SIZE - 1UL)) != 0 ||
        bar0Base > (0xFFFFFFFFUL - MT7922_BAR0_MEASURED_SIZE))
        return MT7922_IOCTL_STATUS_BAD_BAR0;
    if (!IsValidMmio32Offset(MT7922_WFDMA0_GLO_CFG) ||
        !IsValidMmio32Offset(MT7922_WFDMA0_HOST_INT_STA) ||
        !IsValidMmio32Offset(MT7922_WFDMA0_HOST_INT_ENA) ||
        !IsValidMmio32Offset(MT7922_WFDMA0_RST) ||
        !IsValidMmio32Offset(MT7922_WFDMA0_BUSY_ENA) ||
        !IsValidMmio32Offset(MT7922_MCU2HOST_SW_INT_ENA) ||
        !IsValidMmio32Offset(MT7922_WFDMA0_INT_RX_PRI) ||
        !IsValidMmio32Offset(MT7922_WFDMA0_INT_TX_PRI) ||
        !IsValidMmio32Offset(MT7922_WFDMA_EXT_CSR_HIF_MISC) ||
        !IsValidMmio32Offset(MT7922_HIF_REMAP_L1) ||
        !IsValidMmio32Offset(MT7922_TOP_LPCR_WIN_OFFSET) ||
        !IsValidMmio32Offset(MT7922_TOP_MISC_WIN_OFFSET) ||
        !IsValidMmio32Offset(MT7922_MCU_CMD) ||
        !IsValidMmio32Offset(MT7922_MCU_INT_EVENT) ||
        !IsValidMmio32Offset(MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH10) ||
        !IsValidMmio32Offset(MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH32) ||
        !IsValidMmio32Offset(MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH54) ||
        !IsValidMmio32Offset(MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH76) ||
        !IsValidMmio32Offset(MT7922_WFDMA0_GLO_CFG_EXT0) ||
        !IsValidMmio32Offset(MT7922_WFDMA0_GLO_CFG_EXT1) ||
        !IsValidMmio32Offset(MT7922_WFDMA0_PRI_DLY_INT_CFG0) ||
        !IsValidMmio32Offset(MT7922_WFDMA_PREFETCH_CTRL) ||
        !IsValidMmio32Offset(MT7922_WFDMA_PREFETCH_CFG0) ||
        !IsValidMmio32Offset(MT7922_WFDMA_PREFETCH_CFG1) ||
        !IsValidMmio32Offset(MT7922_WFDMA_PREFETCH_CFG2) ||
        !IsValidMmio32Offset(MT7922_WFDMA_PREFETCH_CFG3))
        return MT7922_IOCTL_STATUS_BAD_MMIO_RANGE;
    for (i = 0; i < 24UL; ++i)
        if (!IsValidMmio32Offset(gRingRegisterOffsets[i]))
            return MT7922_IOCTL_STATUS_BAD_MMIO_RANGE;
    for (i = 0; i < 14UL; ++i)
        if (!IsValidMmio32Offset(gRingExtOffsets[i]))
            return MT7922_IOCTL_STATUS_BAD_MMIO_RANGE;

    /* Only read the PMCSR; never force a transition from D1/D2/D3 to D0. */
    status = CheckPciPowerD0(bdf, p);
    if (status != MT7922_IOCTL_STATUS_OK)
        return status;

    p->ulBar0SizeLow = MT7922_BAR0_MEASURED_SIZE;
    p->ulBar0SizeHigh = 0;
    gDriverStruct.DrvrName = "MT7922.SYS";
    DriverIdentityInit();
    gDriverStruct.DrvrDescript = "MediaTek MT7922 ownership and DMA planning diagnostic";
    gDriverStruct.VendorName = "MT7922 ArcaOS experimental driver";

    p->ulStage = MT7922_PCI_STAGE_RM_CREATE_DRIVER;
    p->ulRmCreateDriverRc = (ULONG)Rm1CreateDriver(&gDriverStruct);
    if (p->ulRmCreateDriverRc != 0) {
        p->ulResourceResult = MT7922_RM_RESULT_FAILED;
        return MT7922_IOCTL_STATUS_RM_DRIVER_FAIL;
    }
    driverCreated = 1;
    p->ulResourceFlags |= MT7922_RM_FLAG_DRIVER_CREATED;

    p->ulStage = MT7922_PCI_STAGE_RM_ADD_MEM;
    p->ulRmAddMemRc = (ULONG)Rm1AddMem(bar0Base, MT7922_BAR0_MEASURED_SIZE);
    if (p->ulRmAddMemRc != 0) {
        status = MT7922_IOCTL_STATUS_RM_MEM_FAIL;
        goto cleanup;
    }
    p->ulResourceFlags |= MT7922_RM_FLAG_MEM_CLAIMED;

    p->ulStage = MT7922_PCI_STAGE_RM_ADD_IRQ;
    p->ulRmAddIrqRc = (ULONG)Rm1AddIrq((USHORT)p->ulInterruptLine,
                                       (USHORT)p->ulInterruptPin,
                                       RS_IRQ_SHARED);
    if (p->ulRmAddIrqRc != 0) {
        status = MT7922_IOCTL_STATUS_RM_IRQ_FAIL;
        goto cleanup;
    }
    p->ulResourceFlags |= MT7922_RM_FLAG_IRQ_CLAIMED;

    gAdjunct.Adapter_Number = 0;
    gAdapterStruct.AdaptDescriptName = "MediaTek MT7922 (reversible ownership/DMA memory probe)";
    gAdapterStruct.pAdjunctList = &gAdjunct;

    p->ulStage = MT7922_PCI_STAGE_RM_CREATE_ADAPTER;
    p->ulRmCreateAdapterRc = (ULONG)Rm1CreateAdapter(&gAdapterStruct);
    if (p->ulRmCreateAdapterRc != 0) {
        status = MT7922_IOCTL_STATUS_RM_ADAPTER_FAIL;
        goto cleanup;
    }
    p->ulResourceFlags |= MT7922_RM_FLAG_ADAPTER_CREATED;

    p->ulStage = MT7922_PCI_STAGE_MAP_BAR0;
    bar0Linear = MapPhysToLin(bar0Base, MT7922_BAR0_MEASURED_SIZE);
    if (bar0Linear == 0) {
        p->ulMapStatus = MT7922_RM_RESULT_FAILED;
        status = MT7922_IOCTL_STATUS_MAP_FAIL;
        goto cleanup;
    }
    p->ulMapStatus = MT7922_RM_RESULT_OK;
    p->ulResourceFlags |= MT7922_RM_FLAG_BAR0_MAPPED;

    /* Recheck the power state and PCI Command immediately before MMIO. */
    status = CheckPciPowerD0(bdf, p);
    if (status != MT7922_IOCTL_STATUS_OK)
        goto restore_command;
    p->ulStage = MT7922_PCI_STAGE_COMMAND;
    if (PciReadConfig(bdf, PCI_COMMAND, 2, &commandReadback) != 0) {
        status = MT7922_IOCTL_STATUS_PCI_READ_FAIL;
        goto restore_command;
    }
    if (commandReadback != originalCommand ||
        (commandReadback & (PCI_COMMAND_IO | PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER)) != 0) {
        status = MT7922_IOCTL_STATUS_DEVICE_ACTIVE;
        goto restore_command;
    }

    /* Enable only Memory Space. I/O decode and Bus Master remain disabled. */
    enabledCommand = (USHORT)(originalCommand | PCI_COMMAND_MEMORY);
    p->ulStage = MT7922_PCI_STAGE_ENABLE_MEMORY;
    commandWriteAttempted = 1;
    p->ulPciCommandEnableRc = (ULONG)PciWriteConfig(bdf, PCI_COMMAND, 2,
                                                     (ULONG)enabledCommand);
    p->ulStage = MT7922_PCI_STAGE_VERIFY_MEMORY;
    if (PciReadConfig(bdf, PCI_COMMAND, 2, &commandReadback) != 0) {
        status = MT7922_IOCTL_STATUS_COMMAND_ENABLE_FAIL;
        goto restore_command;
    }
    p->ulPciCommandAfterEnable = (ULONG)commandReadback;
    if (commandReadback != enabledCommand ||
        (commandReadback & (PCI_COMMAND_IO | PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER)) != PCI_COMMAND_MEMORY) {
        status = MT7922_IOCTL_STATUS_COMMAND_ENABLE_FAIL;
        goto restore_command;
    }
    if (p->ulPciCommandEnableRc != 0) {
        /* Readback proves whether the requested bit nevertheless took effect. */
        status = MT7922_IOCTL_STATUS_COMMAND_ENABLE_FAIL;
        goto restore_command;
    }

    /* Three separate aligned volatile reads from the previously validated
     * WFDMA0_GLO_CFG register. */
    p->ulStage = MT7922_PCI_STAGE_MMIO_READ;
    registerAddress = (volatile const ULONG *)((char *)bar0Linear +
                                         MT7922_WFDMA0_GLO_CFG);
    registerValue = *registerAddress;
    p->ulMmioValue = registerValue;
    p->ulMmioSamplesCompleted = 1;

    registerValue2 = *registerAddress;
    p->ulMmioValue2 = registerValue2;
    p->ulMmioSamplesCompleted = 2;

    registerValue3 = *registerAddress;
    p->ulMmioValue3 = registerValue3;
    p->ulMmioSamplesCompleted = 3;
    p->ulMmioSamplesIdentical =
        (registerValue == registerValue2 && registerValue2 == registerValue3) ? 1UL : 0UL;
    p->ulMmioReadStatus = MT7922_MMIO_READ_OK;

    /* WFDMA0_HOST_INT_STA is a documented interrupt-status register at
     * BAR0+0xD4200. Upstream mt76 reads it and acknowledges pending bits with
     * a separate write-back. We intentionally do NOT perform that write.
     * Thus this second group is read-only and cannot clear/acknowledge status. */
    interruptStatusAddress = (volatile const ULONG *)((char *)bar0Linear +
                                                 MT7922_WFDMA0_HOST_INT_STA);
    interruptStatus1 = *interruptStatusAddress;
    p->ulMmioValue4 = interruptStatus1;
    p->ulMmioSamples2Completed = 1;

    interruptStatus2 = *interruptStatusAddress;
    p->ulMmioValue5 = interruptStatus2;
    p->ulMmioSamples2Completed = 2;

    interruptStatus3 = *interruptStatusAddress;
    p->ulMmioValue6 = interruptStatus3;
    p->ulMmioSamples2Completed = 3;
    p->ulMmioSamples2Identical =
        (interruptStatus1 == interruptStatus2 &&
         interruptStatus2 == interruptStatus3) ? 1UL : 0UL;
    p->ulMmioReadStatus2 = MT7922_MMIO_READ_OK;

    /* Extended fixed-address snapshot. These are read exactly once each.
     * All offsets are aligned, lie inside the measured 1 MiB BAR0 aperture,
     * and are documented by the shared upstream mt76 MT792x register map.
     * No register values are written back; no reset/interrupt/DMA action is
     * requested. Bit 0..5 in ulSnapshotValidMask marks completed reads. */
    snapshotAddress = (volatile const ULONG *)((char *)bar0Linear + MT7922_WFDMA0_RST);
    p->ulWfdma0RstValue = *snapshotAddress;
    p->ulSnapshotValidMask |= (1UL << 0);

    snapshotAddress = (volatile const ULONG *)((char *)bar0Linear + MT7922_WFDMA0_BUSY_ENA);
    p->ulWfdma0BusyEnaValue = *snapshotAddress;
    p->ulSnapshotValidMask |= (1UL << 1);

    snapshotAddress = (volatile const ULONG *)((char *)bar0Linear + MT7922_MCU2HOST_SW_INT_ENA);
    p->ulMcu2HostSwIntEnaValue = *snapshotAddress;
    p->ulSnapshotValidMask |= (1UL << 2);

    snapshotAddress = (volatile const ULONG *)((char *)bar0Linear + MT7922_WFDMA0_INT_RX_PRI);
    p->ulWfdma0IntRxPriValue = *snapshotAddress;
    p->ulSnapshotValidMask |= (1UL << 3);

    snapshotAddress = (volatile const ULONG *)((char *)bar0Linear + MT7922_WFDMA0_INT_TX_PRI);
    p->ulWfdma0IntTxPriValue = *snapshotAddress;
    p->ulSnapshotValidMask |= (1UL << 4);

    snapshotAddress = (volatile const ULONG *)((char *)bar0Linear + MT7922_WFDMA_EXT_CSR_HIF_MISC);
    p->ulWfdmaExtHifMiscValue = *snapshotAddress;
    p->ulSnapshotValidMask |= (1UL << 5);

    /* MCU command/status register: sample three times. Linux reads this
     * register and separately writes back to acknowledge an event. This
     * driver only reads; it never performs that acknowledgement write. */
    mcuCmdAddress = (volatile const ULONG *)((char *)bar0Linear + MT7922_MCU_CMD);
    mcuCmdValue1 = *mcuCmdAddress;
    p->ulMcuCmdValue1 = mcuCmdValue1;
    p->ulMcuCmdSamplesCompleted = 1;
    mcuCmdValue2 = *mcuCmdAddress;
    p->ulMcuCmdValue2 = mcuCmdValue2;
    p->ulMcuCmdSamplesCompleted = 2;
    mcuCmdValue3 = *mcuCmdAddress;
    p->ulMcuCmdValue3 = mcuCmdValue3;
    p->ulMcuCmdSamplesCompleted = 3;
    p->ulMcuCmdSamplesIdentical =
        (mcuCmdValue1 == mcuCmdValue2 && mcuCmdValue2 == mcuCmdValue3) ? 1UL : 0UL;
    p->ulMcuCmdReadStatus = MT7922_MMIO_READ_OK;

    /* MCU WFDMA1 event status at 0x3108. No event acknowledge/write-back. */
    mcuEventAddress = (volatile const ULONG *)((char *)bar0Linear + MT7922_MCU_INT_EVENT);
    mcuEventValue1 = *mcuEventAddress;
    p->ulMcuIntEventValue1 = mcuEventValue1;
    p->ulMcuIntEventSamplesCompleted = 1;
    mcuEventValue2 = *mcuEventAddress;
    p->ulMcuIntEventValue2 = mcuEventValue2;
    p->ulMcuIntEventSamplesCompleted = 2;
    mcuEventValue3 = *mcuEventAddress;
    p->ulMcuIntEventValue3 = mcuEventValue3;
    p->ulMcuIntEventSamplesCompleted = 3;
    p->ulMcuIntEventSamplesIdentical =
        (mcuEventValue1 == mcuEventValue2 && mcuEventValue2 == mcuEventValue3) ? 1UL : 0UL;
    p->ulMcuIntEventReadStatus = MT7922_MMIO_READ_OK;

    /* Additional read-only configuration snapshot. Each offset is fixed,
     * aligned and checked against the 1 MiB BAR0 range before any MMIO. */
#define MT7922_SNAPSHOT_READ(field, offset, bitno) \
    do { \
        snapshotAddress = (volatile const ULONG *)((char *)bar0Linear + (offset)); \
        p->field = *snapshotAddress; \
        p->ulExtendedSnapshotValidMask |= (1UL << (bitno)); \
    } while (0)
    MT7922_SNAPSHOT_READ(ulWfdma0WpdmaPauseRxqTh10, MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH10, 0);
    MT7922_SNAPSHOT_READ(ulWfdma0WpdmaPauseRxqTh32, MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH32, 1);
    MT7922_SNAPSHOT_READ(ulWfdma0WpdmaPauseRxqTh54, MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH54, 2);
    MT7922_SNAPSHOT_READ(ulWfdma0WpdmaPauseRxqTh76, MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH76, 3);
    MT7922_SNAPSHOT_READ(ulWfdma0GloCfgExt0, MT7922_WFDMA0_GLO_CFG_EXT0, 4);
    MT7922_SNAPSHOT_READ(ulWfdma0GloCfgExt1, MT7922_WFDMA0_GLO_CFG_EXT1, 5);
    MT7922_SNAPSHOT_READ(ulWfdma0PriDlyIntCfg0, MT7922_WFDMA0_PRI_DLY_INT_CFG0, 6);
    MT7922_SNAPSHOT_READ(ulWfdmaPrefetchCtrl, MT7922_WFDMA_PREFETCH_CTRL, 7);
    MT7922_SNAPSHOT_READ(ulWfdmaPrefetchCfg0, MT7922_WFDMA_PREFETCH_CFG0, 8);
    MT7922_SNAPSHOT_READ(ulWfdmaPrefetchCfg1, MT7922_WFDMA_PREFETCH_CFG1, 9);
    MT7922_SNAPSHOT_READ(ulWfdmaPrefetchCfg2, MT7922_WFDMA_PREFETCH_CFG2, 10);
    MT7922_SNAPSHOT_READ(ulWfdmaPrefetchCfg3, MT7922_WFDMA_PREFETCH_CFG3, 11);
#undef MT7922_SNAPSHOT_READ

    /* Read the host interrupt-enable mask, but do not alter it. */
    snapshotAddress = (volatile const ULONG *)((char *)bar0Linear + MT7922_WFDMA0_HOST_INT_ENA);
    p->ulWfdma0HostIntEnaValue = *snapshotAddress;

    /* Six descriptor rings: TX data q0, TX firmware-download q16,
     * TX MCU-WM q17, RX event q0, RX MCU-WA q0, RX data q0.
     * Each contributes desc_base/ring_size/cpu_idx/dma_idx. Descriptor base
     * values are logged only; they are never dereferenced.
     */
    for (i = 0; i < 24UL; ++i) {
        snapshotAddress = (volatile const ULONG *)((char *)bar0Linear + gRingRegisterOffsets[i]);
        p->ulRingSnapshot[i] = *snapshotAddress;
        p->ulRingSnapshotValidMask |= (1UL << i);
    }

    /* Read per-ring TX/RX extension/prefetch control registers. */
    for (i = 0; i < 14UL; ++i) {
        snapshotAddress = (volatile const ULONG *)((char *)bar0Linear + gRingExtOffsets[i]);
        p->ulRingExtSnapshot[i] = *snapshotAddress;
        p->ulRingExtSnapshotValidMask |= (1UL << i);
    }

    /* Reversible L1 remap to the TOP block (base 0x1806). This is the only
     * MMIO write in R0.2.1. HOST/FW ownership and FW state are READ only.
     * Preserve the complete original remap word and restore/verify it before
     * any BAR unmap or RM release. */
    p->ulStage = MT7922_PCI_STAGE_MMIO_READ;
    remapAddress = (volatile ULONG *)((char *)bar0Linear + MT7922_HIF_REMAP_L1);
    remapOriginal = *remapAddress;
    p->ulL1RemapOriginal = remapOriginal;
    /* Linux mt7921_reg_map_l1() updates the selector's LOW 16-bit field
     * (MT_HIF_REMAP_L1_MASK), with BASE_TOP as the unshifted 0x1806 value.
     * Preserve every bit outside that field. */
    remapProgrammed = (remapOriginal & ~MT7922_HIF_REMAP_L1_REG_MASK) |
                      MT7922_HIF_REMAP_BASE_TOP;
    p->ulL1RemapProgrammed = remapProgrammed;
    remapWriteAttempted = 1;
    *remapAddress = remapProgrammed;
    remapReadback = *remapAddress; /* flush the posted selector write */
    p->ulL1RemapFlushReadback = remapReadback;
    if ((remapReadback & MT7922_HIF_REMAP_L1_REG_MASK) !=
        MT7922_HIF_REMAP_BASE_TOP) {
        status = MT7922_IOCTL_STATUS_L1_REMAP_FAIL;
        goto restore_l1_remap;
    }
    p->ulL1RemapStatus = 1;
    snapshotAddress = (volatile const ULONG *)((char *)bar0Linear + MT7922_TOP_LPCR_WIN_OFFSET);
    p->ulTopLpcrValue = *snapshotAddress;
    snapshotAddress = (volatile const ULONG *)((char *)bar0Linear + MT7922_TOP_MISC_WIN_OFFSET);
    p->ulTopMiscValue = *snapshotAddress;
    p->ulHostFwOwn = (p->ulTopLpcrValue & MT7922_TOP_LPCR_HOST_FW_OWN) ? 1UL : 0UL;
    p->ulHostDrvOwn = (p->ulTopLpcrValue & MT7922_TOP_LPCR_HOST_DRV_OWN) ? 1UL : 0UL;
    p->ulFirmwareState = p->ulTopMiscValue & MT7922_TOP_MISC_FW_STATE_MASK;
    p->ulOwnershipValidMask = 0x03UL;

restore_l1_remap:
    if (remapWriteAttempted) {
        *remapAddress = remapOriginal;
        remapRestoreReadback = *remapAddress;
        if (remapRestoreReadback != remapOriginal) {
            *remapAddress = remapOriginal;
            remapRestoreReadback = *remapAddress;
        }
        p->ulL1RemapRestoreReadback = remapRestoreReadback;
        if (remapRestoreReadback == remapOriginal) {
            p->ulL1RemapRestoreStatus = 1;
        } else {
            p->ulL1RemapRestoreStatus = 2;
            preserveResources = 1;
            status = MT7922_IOCTL_STATUS_L1_RESTORE_FAIL;
            goto restore_command;
        }
    }
    if (status != MT7922_IOCTL_STATUS_OK)
        goto restore_command;

    /* Probe the OS/2 contiguous physical-memory allocator without giving any
     * address to the WLAN device. Descriptor and RX-buffer pools are separate
     * blocks. D32AllocMem(flags=0) requests fixed contiguous memory; addresses
     * are candidates only and are freed before returning from this IOCTL. */
    descPool = D32AllocMem(MT7922_DESC_POOL_BYTES, &descPhysical, 0);
    p->ulDescAllocRc = (descPool != 0) ? 0UL : 0xFFFFFFFFUL;
    p->ulDescPoolPhysical = descPhysical;
    if (descPool != 0 && descPhysical != 0 &&
        descPhysical <= (0xFFFFFFFFUL - MT7922_DESC_POOL_BYTES) &&
        (descPhysical & 0x0FUL) == 0) {
        static const ULONG descOffsets[6] = {
            0x00000000UL, 0x00008000UL, 0x00008800UL,
            0x00009800UL, 0x00009880UL, 0x0000B880UL
        };
        for (i = 0; i < 6UL; ++i) {
            p->ulCandidateDescPhys[i] = descPhysical + descOffsets[i];
            if ((p->ulCandidateDescPhys[i] & 0x0FUL) != 0) break;
        }
        if (i == 6UL) p->ulDmaPlanValidMask |= 0x01UL;
    }

    rxBufferPool = D32AllocMem(MT7922_RX_BUFFER_POOL_BYTES, &rxBufferPhysical, 0);
    p->ulRxBufferAllocRc = (rxBufferPool != 0) ? 0UL : 0xFFFFFFFFUL;
    p->ulRxBufferPoolPhysical = rxBufferPhysical;
    if (descPool != 0)
        descCpuTestOk = TestCpuMemoryPattern(descPool, MT7922_DESC_POOL_BYTES);
    if (rxBufferPool != 0)
        rxCpuTestOk = TestCpuMemoryPattern(rxBufferPool, MT7922_RX_BUFFER_POOL_BYTES);
    if (rxBufferPool != 0 && rxBufferPhysical != 0 &&
        rxBufferPhysical <= (0xFFFFFFFFUL - MT7922_RX_BUFFER_POOL_BYTES) &&
        (rxBufferPhysical & 0x0FUL) == 0) {
        p->ulCandidateRxBufferPhys[0] = rxBufferPhysical;
        p->ulCandidateRxBufferPhys[1] = rxBufferPhysical + (8UL * MT7922_RX_BUF_SIZE);
        p->ulCandidateRxBufferPhys[2] = rxBufferPhysical + ((8UL + 512UL) * MT7922_RX_BUF_SIZE);
        p->ulDmaPlanValidMask |= 0x02UL;
    }
    if ((p->ulDmaPlanValidMask & 0x03UL) == 0x03UL &&
        (descPhysical + MT7922_DESC_POOL_BYTES <= rxBufferPhysical ||
         rxBufferPhysical + MT7922_RX_BUFFER_POOL_BYTES <= descPhysical)) {
        p->ulDmaPlanValidMask |= 0x04UL;
        p->ulDmaPlanStatus = 1UL;
    } else {
        p->ulDmaPlanStatus = 2UL;
    }
    if (descCpuTestOk && rxCpuTestOk) {
        p->ulDmaPlanValidMask |= 0x08UL;
        if (p->ulDmaPlanStatus == 1UL) p->ulDmaPlanStatus = 4UL;
    } else {
        p->ulDmaPlanStatus = 5UL;
    }
    if (rxBufferPool != 0) {
        p->ulRxBufferFreeRc = (ULONG)D32FreeMem(rxBufferPool);
        rxBufferPool = 0;
    }
    if (descPool != 0) {
        p->ulDescFreeRc = (ULONG)D32FreeMem(descPool);
        descPool = 0;
    }
    if ((p->ulRxBufferFreeRc != 0 && p->ulRxBufferFreeRc != 0xFFFFFFFFUL) ||
        (p->ulDescFreeRc != 0 && p->ulDescFreeRc != 0xFFFFFFFFUL)) {
        /* A failed free is not a successful diagnostic: report it so the
         * utility can tell the user that kernel memory may remain allocated. */
        p->ulDmaPlanStatus = 3UL;
        status = MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL;
    }

restore_command:
    if (commandWriteAttempted) {
        commandRestored = RestorePciCommand(bdf, originalCommand, p);
        if (!commandRestored)
            status = MT7922_IOCTL_STATUS_COMMAND_RESTORE_FAIL;
    }

cleanup:
    if (preserveResources) {
        /* A failed L1 remap restore is critical: retain the BAR mapping and
         * RM claims until reboot rather than release a possibly modified map. */
        p->ulResourceResult = MT7922_RM_RESULT_FAILED;
        return (status == MT7922_IOCTL_STATUS_OK) ? MT7922_IOCTL_STATUS_L1_RESTORE_FAIL : status;
    }
    if (bar0Linear != 0) {
        p->ulStage = MT7922_PCI_STAGE_UNMAP_BAR0;
        p->ulUnmapStatus = (ULONG)D32UnMap(bar0Linear);
        if (p->ulUnmapStatus == 0) {
            bar0Linear = 0;
            p->ulResourceFlags |= MT7922_RM_FLAG_BAR0_UNMAPPED;
        } else {
            /* Keep RM claims if unmap failed; reboot is required for cleanup. */
            p->ulResourceResult = MT7922_RM_RESULT_FAILED;
            return MT7922_IOCTL_STATUS_UNMAP_FAIL;
        }
    }

    if (driverCreated) {
        if (commandWriteAttempted && !commandRestored) {
            /* Do not release the BAR/IRQ claim while PCI decode may be on. */
            p->ulResourceResult = MT7922_RM_RESULT_FAILED;
            p->ulStage = MT7922_PCI_STAGE_RM_DESTROY;
            return MT7922_IOCTL_STATUS_COMMAND_RESTORE_FAIL;
        }
        p->ulStage = MT7922_PCI_STAGE_RM_DESTROY;
        Rm1Destroy(1);
        p->ulResourceFlags |= MT7922_RM_FLAG_RM_DESTROYED;
    }

    p->ulResourceResult = (status == MT7922_IOCTL_STATUS_OK) ?
                          MT7922_RM_RESULT_OK : MT7922_RM_RESULT_FAILED;
    if (status == MT7922_IOCTL_STATUS_OK)
        p->ulStage = MT7922_PCI_STAGE_NONE;
    return status;
}

/* R0.5 WFDMA runtime, AMD-Vi gate, mt76 TX queues and Connac2 firmware state. */
typedef struct _MT7922_DMA_RUNTIME {
    void *bar0_linear;
    void *descriptor_pool;
    void *rx_buffer_pool;
    void *tx_buffer_pool;
    ULONG bar0_base;
    ULONG descriptor_physical;
    ULONG rx_buffer_physical;
    ULONG tx_buffer_physical;
    MT7922_DMA_LAYOUT layout;
    MT7922_MT76_TX_QUEUE tx_fwdl_queue;
    MT7922_MT76_TX_QUEUE tx_mcu_queue;
    /* R0.9.2.0: TX ring 0 (WFDMA0 0x300, 2048 descriptors) for 802.11
       management frames; tx0_frames_used counts TX0 pool slots consumed. */
    MT7922_MT76_TX_QUEUE tx_data_queue;
    ULONG tx0_frames_used;
    ULONG tx0_slot_busy[4]; /* 1.0: 128 slots; R0.9.10.0: 64 slots; R0.9.2.1: bit n = TX0 slot n owned by HW until TX-free */
    ULONG aux_ring4_packets;
    ULONG rx_event_head;
    ULONG rx_event_tail;
    ULONG rx_wa_head;
    ULONG rx_wa_tail;
    ULONG rx_data_head;
    ULONG rx_data_tail;
    ULONG rx_wait_ring;
    UCHAR mcu_sequence;
    USHORT bdf;
    USHORT original_pci_command;
    ULONG original_pcie_mac_pm;
    ULONG wfdma_reset_snapshot;
    ULONG wfdma_glo_cfg_ext0_snapshot;
    ULONG dmashdl_sw_control_snapshot;
    int pcie_mac_pm_saved;
    int rm_created;
    int pci_memory_enabled;
    int bus_master_enabled;
    int dma_enabled;
    int dma_address_checked;
    int wfdma_touched;
    /* TOP driver ownership belongs to the firmware-start phase, after
       WFSYS reset and WFDMA ring bring-up. Cache the first handshake only. */
    int swdef_normal_set;
    int top_ownership_attempted;
    int top_driver_owned;
    /* Monitor mode is a scan-session transition, not a per-channel action.
       DmaStopHardware/DmaInitializeHardware clear this with the runtime. */
    int rx_monitor_session_ready;
    int rx_mac_enabled;
    /* Linux change_chanctx lifetime: reconfigure Sniffer only when band/context changes. */
    int rx_monitor_context_valid;
    ULONG rx_monitor_context_band;
    /* R0.9.1.2 q17 transport accounting, MCU event-ring hygiene and the
       opt-in idle q17 rebase policy (operation 10, default off). */
    ULONG q17_submitted;
    ULONG q17_rebase_threshold;
    ULONG q17_rebase_count;
    ULONG q17_last_rebase_result;
    ULONG rx_event_unsolicited;
    ULONG rx_wa_unsolicited;
    ULONG rx_last_unsolicited_event;
    /* R0.9.1.3 event journal / coredump capture state (buffers are global). */
    ULONG unsolicited_total;
    ULONG journal_count;
    ULONG coredump_events;
    ULONG coredump_bytes;
    ULONG coredump_first_q17;
    ULONG coredump_first_channel;
    int firmware_asserted;
    ULONG top_lpcr_snapshot;
    ULONG top_misc_snapshot;
    ULONG top_firmware_state_snapshot;
    ULONG top_ownership_valid_mask;
    ULONG top_remap_original;
    ULONG top_remap_selected;
    ULONG top_remap_restore_status;
    int running;
} MT7922_DMA_RUNTIME;

static MT7922_DMA_RUNTIME gDmaRuntime;
/* One serialized full-scan workspace; q5 descriptors are recycled before
 * parsed BSS records are committed to the common result table. */
#define MT7922_SCAN_RESULT_CAPACITY \
    (MT7922_FW_IOCTL_MAX_PAYLOAD / sizeof(MT7922_RX_BEACON_INFO))
static MT7922_RX_BEACON_INFO gDualBandScanResults[MT7922_SCAN_RESULT_CAPACITY];
/* R0.9.5.2: first raw beacon and the scan/connect workspace packet live in
 * the host pages (data object relief, see DmaHostArea). */
#define gDualBandFirstRaw (DmaHostArea(MT7922_HOST_OFF_FIRSTRAW))
static ULONG gDualBandFirstRawLength;
static UCHAR gDmaMcuCommandFrame[MT7922_CONNAC_MCU_FRAME_MAX];
static volatile ULONG gDmaScanDone;
static ULONG gScanFastDwell;          /* R0.9.5.0: dwell (ms) of a short scan, 0 = normal 1 s */
static ULONG gScanKeepTable;          /* R0.9.5.2: XWLAN scan: keep the list, abort for a join */
static ULONG gXwJob;                  /* R0.9.5.1: queued XWLAN job (0 none, 1 scan, 2 join) */
static volatile ULONG gDmaScanActive;

static ULONG gDualBandScanCount;
/* R0.9.1.2 host sweep state: flags for operations 6..9, per-channel and
 * summary statistics returned after the operation-9 BSS records. */
static ULONG gDmaScanFlags;
static volatile ULONG gDmaSweepActive;
static MT7922_SCAN_CHANNEL_STATS gDmaSweepStats[MT7922_SCAN_STATS_MAX_CHANNELS];
static ULONG gDmaSweepStatsCount;
static MT7922_SCAN_SUMMARY gDmaSweepSummary;
static int DmaRxProbeChannelBand(ULONG channel);
static MT7922_EVENT_JOURNAL_ENTRY gEventJournal[MT7922_EVENT_JOURNAL_ENTRIES];
static UCHAR gCoredumpCapture[MT7922_COREDUMP_CAPTURE_BYTES];
#define gDualBandChannelPacket (*(MT7922_FW_IOCTL_PACKET *)DmaHostArea(MT7922_HOST_OFF_CHPKT))

/* R0.9.2.0 operation 12 (opt-in management TX test) capture state. */
typedef struct _MT7922_TX_PROBE_STATE {
    int active;
    UCHAR ownMac[6];
    UCHAR bssid[6];
    ULONG tokens[MT7922_TX_PROBE_MAX_FRAMES];
    ULONG tokenCount;
    ULONG captureUsed;
} MT7922_TX_PROBE_STATE;
static MT7922_TX_PROBE_STATE gTxProbe;
static MT7922_TX_PROBE_RESULT gTxProbeResult;
/* R0.9.3.1: RX capture lives in the host-only TX pool pages (see DmaHostArea). */
#define MT7922_TX_PROBE_CAPTURE_BYTES (MT7922_FW_IOCTL_MAX_PAYLOAD - sizeof(MT7922_TX_PROBE_RESULT))
/* Host-only pages at the end of the TX pool (MT7922_DMA_TX_HOST_PAGES). */
#define MT7922_HOST_OFF_SLOTS     0UL
#define MT7922_HOST_OFF_DATAFRAME (MT7922_HOST_OFF_SLOTS + MT7922_LINK_POOL_SLOTS * sizeof(MTPKT_SLOT))
#define MT7922_HOST_OFF_REQUEST   ((MT7922_HOST_OFF_DATAFRAME + MT7922_CONNAC_DATA_FRAME_MAX + 15UL) & ~15UL)
#define MT7922_HOST_OFF_CAPTURE   ((MT7922_HOST_OFF_REQUEST + sizeof(MT7922_STA_REQUEST) + 15UL) & ~15UL)
#define MT7922_HOST_OFF_RSN       ((MT7922_HOST_OFF_CAPTURE + MT7922_TX_PROBE_CAPTURE_BYTES + 15UL) & ~15UL)
#define MT7922_HOST_OFF_FIRSTRAW  ((MT7922_HOST_OFF_RSN + MT7922_SCAN_RESULT_CAPACITY * MTXW_RSN_STRIDE + 15UL) & ~15UL)
#define MT7922_HOST_OFF_CHPKT     ((MT7922_HOST_OFF_FIRSTRAW + MT7922_FW_IOCTL_MAX_PAYLOAD + 15UL) & ~15UL)
#define MT7922_HOST_OFF_REKEY     ((MT7922_HOST_OFF_CHPKT + sizeof(MT7922_FW_IOCTL_PACKET) + 15UL) & ~15UL)
#define MT7922_HOST_REKEY_BYTES   64UL      /* KCK | KEK | replay counter (R0.9.5.2) */
#define MT7922_HOST_OFF_LASTJOIN  ((MT7922_HOST_OFF_REKEY + MT7922_HOST_REKEY_BYTES + 15UL) & ~15UL)
#define MT7922_HOST_OFF_REORDER   ((MT7922_HOST_OFF_LASTJOIN + MT7922_FW_IOCTL_MAX_PAYLOAD + 15UL) & ~15UL)   /* R0.9.9.7 */
#define MT7922_HOST_AREA_USED     (MT7922_HOST_OFF_REORDER + 8UL * sizeof(MTBA_REORDER))
typedef char MT7922_HOST_AREA_fits[(MT7922_HOST_AREA_USED <=
    MT7922_DMA_TX_HOST_PAGES * MT7922_DMA_TX_BUFFER_BYTES) ? 1 : -1];

static UCHAR *DmaHostArea(ULONG offset);
#define gTxProbeCapture (DmaHostArea(MT7922_HOST_OFF_CAPTURE))
static UCHAR gTxProbeFrame[MT7922_CONNAC_MGMT_FRAME_MAX];
static void DmaTxProbeAux(ULONG ringIndex, const UCHAR *data, ULONG length);
static void DmaTx0TokenFreed(ULONG token);
static void DmaTxProbeRecordEvent(ULONG ringIndex, const UCHAR *data, ULONG length);

/* Linux mt7921_queue_rx_skb(): RXD0 PKT_TYPE (31:27) and PKT_FLAG (19:16);
 * RX_EVENT with flag 1 is a normal frame from the MCU. Only a real RX_EVENT
 * is an MCU reply/event; TXS, TXRX_NOTIFY (TX-free) and normal frames are not. */
static int DmaRxIsMcuEvent(const UCHAR *data, ULONG length)
{
    if (length < 4UL) return 1; /* too short to classify: keep legacy handling */
    return ((ULONG)(data[3] >> 3) == MT7922_CONNAC_PKT_TYPE_RX_EVENT &&
            (data[2] & 0x0FU) != 0x01U);
}

/* R0.9.5.2: receive-ring problems seen while waiting for RX data
 * (reason 1 bad buffer address, 2 skipped length, 3 ring indices). */
static ULONG gRxBadCount[4], gRxBadFirst[4];
static void DmaRxBadNote(ULONG reason, ULONG tail, ULONG ctrl, ULONG buf)
{
    if (reason > 3UL) reason = 0UL;
    if (gRxBadCount[0] == 0UL) {
        gRxBadFirst[0] = reason | (tail << 8);
        gRxBadFirst[1] = ctrl;
        gRxBadFirst[2] = buf;
        gRxBadFirst[3] = gDmaRuntime.rx_data_head;
    }
    ++gRxBadCount[0];
    ++gRxBadCount[reason];
}

/* R0.9.5.3: a done descriptor shorter than an MCU event. On ring 4 these are
 * TX-free (TXRX_NOTIFY) and TXS records of 8..35 bytes (G14 R0.9.5.2: 16-byte
 * records after every management frame). They carry TX0 slot ownership and
 * the ACK status, so they go to the TX status path instead of being dropped.
 * The first one is kept (16 bytes) for /LINKSTAT. */
static ULONG gRxShortAux, gRxShortFirstLen;
static ULONG gLastJoinLength;          /* R0.9.5.3: bytes of the last START result */
static UCHAR gRxShortFirst[16];
static void DmaSyncForCpu(void *linear, ULONG bytes);
static void DmaRxShortRecord(ULONG ringIndex, ULONG tail, ULONG ctrl, ULONG bufferBus, ULONG length)
{
    ULONG off;
    const UCHAR *data;
    if (ringIndex != 4UL || length < 8UL || length >= MT7922_CONNAC_MCU_RXD_BYTES ||
        bufferBus < gDmaRuntime.rx_buffer_physical) {
        DmaRxBadNote(2UL, tail, ctrl, bufferBus);
        return;
    }
    off = bufferBus - gDmaRuntime.rx_buffer_physical;
    if (off > MT7922_DMA_RX_POOL_BYTES - MT7922_DMA_RX_BUFFER_BYTES) {
        DmaRxBadNote(2UL, tail, ctrl, bufferBus);
        return;
    }
    data = (const UCHAR *)gDmaRuntime.rx_buffer_pool + off;
    DmaSyncForCpu((void *)data, length);
    if (gRxShortAux == 0UL) {
        gRxShortFirstLen = length;
        memcpy(gRxShortFirst, data, (length < 16UL) ? length : 16UL);
    }
    ++gRxShortAux;
    if (DmaRxIsMcuEvent(data, length)) { DmaRxBadNote(2UL, tail, ctrl, bufferBus); return; }
    DmaTxProbeAux(ringIndex, data, length);
}

/* R0.9.5.1: per-entry "seen in this XWLAN scan" flags and the AP's RSN IE
 * (host pages, MTXW_RSN_STRIDE bytes per table entry). */
static UCHAR gBssSeen[MT7922_SCAN_RESULT_CAPACITY];
static void XwStoreRsn(ULONG idx, const MT7922_RX_BEACON_INFO *info,
                       const UCHAR *raw, ULONG rawLength)
{
    UCHAR *area = DmaHostArea(MT7922_HOST_OFF_RSN);
    ULONG off;
    if (area == 0 || idx >= MT7922_SCAN_RESULT_CAPACITY) return;
    area += idx * MTXW_RSN_STRIDE;
    area[0] = 0U;
    off = info->frame_offset + 36UL;
    if (raw != 0 && rawLength > off)
        (void)mtxw_extract_rsn(raw + off, rawLength - off, area, MTXW_RSN_STRIDE);
}

static void DmaDualBandRecordBeacon(const MT7922_RX_BEACON_INFO *info,
                                    const UCHAR *raw, ULONG rawLength)
{
    ULONG i;
    int duplicate;
    if (info == 0 || info->channel == 0U) return;
    if (gDualBandFirstRawLength == 0UL && gDualBandFirstRaw != 0 &&
        raw != 0 && rawLength != 0UL &&
        rawLength <= MT7922_FW_IOCTL_MAX_PAYLOAD) {
        memcpy(gDualBandFirstRaw, raw, rawLength);
        gDualBandFirstRawLength = rawLength;
    }
    duplicate = 0;
    for (i = 0UL; i < gDualBandScanCount; ++i) {
        if (memcmp(gDualBandScanResults[i].bssid, info->bssid, 6U) == 0 &&
            gDualBandScanResults[i].channel == info->channel) {
            duplicate = 1;
            if (((gScanFastDwell != 0UL || gScanKeepTable != 0UL) && !gBssSeen[i]) ||  /* refresh old entry */
                (info->signal_valid &&
                 (!gDualBandScanResults[i].signal_valid ||
                  info->rssi_dbm > gDualBandScanResults[i].rssi_dbm))) {
                gDualBandScanResults[i] = *info;
                XwStoreRsn(i, info, raw, rawLength);
            }
            gBssSeen[i] = 1U;
            break;
        }
    }
    if (!duplicate && gDualBandScanCount < MT7922_SCAN_RESULT_CAPACITY) {
        gBssSeen[gDualBandScanCount] = 1U;
        XwStoreRsn(gDualBandScanCount, info, raw, rawLength);
        gDualBandScanResults[gDualBandScanCount++] = *info;
    }
}

/* R0.9.5.1: after a complete XWLAN scan keep only networks seen again. */
/* R0.9.5.5: returns 0, or -20 when the sweep saw no network at all. That is
 * a failed sweep, not an empty neighbourhood (G14 R0.9.5.4: after the first
 * session every XWLAN sweep was empty and wiped the list, so the Wireless
 * LAN Monitor had nothing to connect to); the list is then kept. */
static int XwCompactBss(void)
{
    UCHAR *area = DmaHostArea(MT7922_HOST_OFF_RSN);
    ULONG i, n = 0UL, seen = 0UL;
    for (i = 0UL; i < gDualBandScanCount && i < MT7922_SCAN_RESULT_CAPACITY; ++i)
        if (gBssSeen[i]) ++seen;
    if (seen == 0UL && gDualBandScanCount != 0UL) {
        for (i = 0UL; i < gDualBandScanCount && i < MT7922_SCAN_RESULT_CAPACITY; ++i) gBssSeen[i] = 1U;
        return -20;
    }
    for (i = 0UL; i < gDualBandScanCount && i < MT7922_SCAN_RESULT_CAPACITY; ++i) {
        if (!gBssSeen[i]) continue;
        if (n != i) {
            gDualBandScanResults[n] = gDualBandScanResults[i];
            if (area != 0) memcpy(area + n * MTXW_RSN_STRIDE, area + i * MTXW_RSN_STRIDE, MTXW_RSN_STRIDE);
        }
        gBssSeen[n] = 1U;
        ++n;
    }
    gDualBandScanCount = n;
    return 0;
}

static int DmaEnsureFirmwareOwnership(MT7922_FW_IOCTL_PACKET *diag);
#ifdef MT7922_HOST_TEST
/* Test-only switch: suppress TX descriptor writeback to exercise timeout logs. */
int g_mt7922_test_suppress_tx_done = 0;
int g_mt7922_test_suppress_tx_writeback = 0;
int g_mt7922_test_suppress_channel_switch_tx = 0;
int g_mt7922_test_fail_lpctl_set = 0;
int g_mt7922_test_fail_lpctl_clear = 0;
int g_mt7922_test_lpctl_set_fail_attempts = 0;
int g_mt7922_test_lpctl_clear_fail_attempts = 0;
int g_mt7922_test_suppress_sniffer_rx = 0;
UCHAR g_mt7922_test_last_sniffer_enable[12];
UCHAR g_mt7922_test_last_sniffer_config[20];
UCHAR g_mt7922_test_last_chip_config[MT7922_CONNAC_CHIP_CONFIG_BYTES];
UCHAR g_mt7922_test_first_rx_filter[68];
UCHAR g_mt7922_test_last_rx_filter[68];
ULONG g_mt7922_test_sniffer_enable_seen = 0UL;
ULONG g_mt7922_test_sniffer_config_seen = 0UL;
ULONG g_mt7922_test_chip_config_seen = 0UL;
ULONG g_mt7922_test_rx_filter_seen = 0UL;
ULONG g_mt7922_test_mac_enable_seen = 0UL;
ULONG g_mt7922_test_set_rx_path_seen = 0UL;
ULONG g_mt7922_test_channel_switch_seen = 0UL;
ULONG g_mt7922_test_chan_domain_seen = 0UL;
UCHAR g_mt7922_test_last_chan_domain[MT7922_CONNAC_CHAN_DOMAIN_BYTES];
/* R0.9.1.2 sweep injection: deliver one raw RXD frame during the dwell of
 * g_mt7922_test_rx_frame_channel (cleared after delivery). */
const UCHAR *g_mt7922_test_rx_frame = 0;
ULONG g_mt7922_test_rx_frame_length = 0UL;
ULONG g_mt7922_test_rx_frame_channel = 0UL;
/* R0.9.1.3: inject one MCU_EVENT_COREDUMP fragment into ring 4 during the
 * dwell of this channel (cleared after delivery). */
ULONG g_mt7922_test_coredump_channel = 0UL;
int g_mt7922_test_fail_top_ownership = 0;
int g_mt7922_test_delay_patch_finish_rx = 0;
ULONG g_mt7922_test_patch_finish_delay_polls = 0UL;
int g_mt7922_test_patch_finish_rx_pending = 0;
int g_mt7922_test_rx_data_pending = 0;
ULONG g_mt7922_test_rx_data_length = 0UL;
#endif

/* Validate the CPU-linear -> CPU-physical mapping for every system page in a
 * fixed/contiguous D32AllocMem allocation. This deliberately does NOT claim
 * that the resulting physical address is also a PCI DMA address: the DRV32
 * kit exposes no IOMMU map/query API. */
static int DmaVerifyPhysicalRange(void *linear, ULONG physical, ULONG bytes,
                                  ULONG poolId, MT7922_PCI_DIAG_PACKET *p)
{
    ULONG offset;
    ULONG step;
    ULONG actual;
    ULONG expected;
    unsigned long linearAddress;
    ULONG rc;

    if (linear == 0 || physical == 0 || bytes == 0 ||
        physical > (0xFFFFFFFFUL - bytes) ||
        (((unsigned long)linear & 0x0FUL) != 0UL) ||
        ((physical & 0x0FUL) != 0UL)) {
        p->ulDmaAddressCheckStatus = MT7922_DMA_ADDR_CHECK_FAILED;
        p->ulDmaAddressCheckBadPool = poolId;
        p->ulDmaAddressCheckBadOffset = 0UL;
        p->ulDmaAddressCheckExpected = physical;
        p->ulDmaAddressCheckActual = 0UL;
        return 0;
    }

    offset = 0UL;
    while (offset < bytes) {
        actual = 0UL;
        expected = physical + offset;
        rc = Dev32Help_LinToPhys((char *)linear + offset, 1UL, &actual);
        ++p->ulDmaAddressCheckCount;
        if (rc != 0UL || actual != expected) {
            p->ulDmaAddressCheckStatus = MT7922_DMA_ADDR_CHECK_FAILED;
            p->ulDmaAddressCheckBadPool = poolId;
            p->ulDmaAddressCheckBadOffset = offset;
            p->ulDmaAddressCheckExpected = expected;
            p->ulDmaAddressCheckActual = (rc == 0UL) ? actual : 0xFFFFFFFFUL;
            return 0;
        }

        /* Visit the first byte of every distinct linear 4 KiB page. */
        linearAddress = (unsigned long)linear + (unsigned long)offset;
        step = MT7922_DMA_PAGE_BYTES -
               (ULONG)(linearAddress & (MT7922_DMA_PAGE_BYTES - 1UL));
        if (step == 0UL) step = MT7922_DMA_PAGE_BYTES;
        if (step > bytes - offset) break;
        offset += step;
    }

    /* Also verify the final byte, including a short final page tail. */
    if (bytes > 1UL) {
        offset = bytes - 1UL;
        actual = 0UL;
        expected = physical + offset;
        rc = Dev32Help_LinToPhys((char *)linear + offset, 1UL, &actual);
        ++p->ulDmaAddressCheckCount;
        if (rc != 0UL || actual != expected) {
            p->ulDmaAddressCheckStatus = MT7922_DMA_ADDR_CHECK_FAILED;
            p->ulDmaAddressCheckBadPool = poolId;
            p->ulDmaAddressCheckBadOffset = offset;
            p->ulDmaAddressCheckExpected = expected;
            p->ulDmaAddressCheckActual = (rc == 0UL) ? actual : 0xFFFFFFFFUL;
            return 0;
        }
    }
    return 1;
}

/* AMD-Vi discovery constants. The AMD IOMMU is a PCI class 08/06/00
 * function with capability ID 0x0F. Its capability +4/+8 registers provide
 * the MMIO base; bit 0 of the low dword enables the MMIO window. The control
 * register is at MMIO +0x18 and bit 0 is IommuEn. This probe is read-only. */
#define MT7922_AMD_IOMMU_PCI_CLASS       0x00080600UL
#define MT7922_AMD_IOMMU_VENDOR_ID       0x1022U
#define MT7922_AMD_IOMMU_CAP_ID          0x0FUL
#define MT7922_AMD_IOMMU_CAP_BASE_LOW    0x04U
#define MT7922_AMD_IOMMU_CAP_BASE_HIGH   0x08U
#define MT7922_AMD_IOMMU_BASE_ENABLE     0x00000001UL
#define MT7922_AMD_IOMMU_BASE_MASK       0xFFFFC000UL
#define MT7922_AMD_IOMMU_CONTROL_OFFSET  0x18UL
#define MT7922_AMD_IOMMU_CONTROL_ENABLE  0x00000001UL
#define MT7922_AMD_IOMMU_MMIO_MAP_BYTES  0x1000UL
#define MT7922_AMD_IOMMU_MAX_UNITS       32U

static ULONG DmaProbeAmdIommu(MT7922_PCI_DIAG_PACKET *p)
{
    USHORT index;
    USHORT iommuBdf;
    USHORT vendor;
    USHORT pciStatus;
    UCHAR capPos;
    UCHAR capId;
    UCHAR nextPos;
    ULONG baseLow;
    ULONG baseHigh;
    ULONG mmioBase;
    ULONG control;
    ULONG hops;
    ULONG state;
    ULONG unknownSeen;
    ULONG activeSeen;
    ULONG functionCount;
    ULONG capCount;
    void *mmio;
    int foundCap;
    int windowDisabledSeen;

    p->ulDmaIommuState = MT7922_DMA_IOMMU_STATE_UNKNOWN;
    p->ulDmaIommuBdf = 0xFFFFFFFFUL;
    p->ulDmaIommuCapOffset = 0;
    p->ulDmaIommuBase = 0;
    p->ulDmaIommuControl = 0xFFFFFFFFUL;
    p->ulDmaIommuUnitCount = 0;
    unknownSeen = 0UL;
    activeSeen = 0UL;
    functionCount = 0UL;
    capCount = 0UL;
    windowDisabledSeen = 0;

    for (index = 0; index < MT7922_AMD_IOMMU_MAX_UNITS; ++index) {
        iommuBdf = PciFindClass(MT7922_AMD_IOMMU_PCI_CLASS, index);
        if (iommuBdf == 0xFFFFU)
            break;
        ++functionCount;
        if (PciReadConfig(iommuBdf, PCI_VENDOR_ID, 2, &vendor) != 0 ||
            vendor != MT7922_AMD_IOMMU_VENDOR_ID ||
            PciReadConfig(iommuBdf, PCI_STATUS, 2, &pciStatus) != 0 ||
            (pciStatus & PCI_STATUS_CAP_LIST) == 0 ||
            PciReadConfig(iommuBdf, PCI_CAPABILITY_LIST, 1, &capPos) != 0) {
            unknownSeen = 1UL;
            continue;
        }

        foundCap = 0;
        for (hops = 0; hops < 48UL; ++hops) {
            if (capPos == 0)
                break;
            if (capPos < 0x40U || capPos > 0xF4U || (capPos & 0x03U) != 0U ||
                PciReadConfig(iommuBdf, capPos, 1, &capId) != 0 ||
                PciReadConfig(iommuBdf, (UCHAR)(capPos + 1U), 1, &nextPos) != 0) {
                unknownSeen = 1UL;
                break;
            }

            if (capId == MT7922_AMD_IOMMU_CAP_ID) {
                foundCap = 1;
                ++capCount;
                p->ulDmaIommuBdf = (ULONG)iommuBdf;
                p->ulDmaIommuCapOffset = (ULONG)capPos;
                if ((ULONG)capPos + 12UL > 0x100UL ||
                    PciReadConfig(iommuBdf,
                                  (UCHAR)(capPos + MT7922_AMD_IOMMU_CAP_BASE_LOW),
                                  4, &baseLow) != 0 ||
                    PciReadConfig(iommuBdf,
                                  (UCHAR)(capPos + MT7922_AMD_IOMMU_CAP_BASE_HIGH),
                                  4, &baseHigh) != 0) {
                    unknownSeen = 1UL;
                } else if ((baseLow & MT7922_AMD_IOMMU_BASE_ENABLE) == 0UL) {
                    /* AMD defines this RW1S bit as enabling the IOMMU MMIO
                     * register window. With the window not enabled the unit
                     * cannot be configured/started through the defined path. */
                    p->ulDmaIommuBase = baseLow & MT7922_AMD_IOMMU_BASE_MASK;
                    p->ulDmaIommuControl = 0xFFFFFFFFUL;
                    windowDisabledSeen = 1;
                } else {
                    mmioBase = baseLow & MT7922_AMD_IOMMU_BASE_MASK;
                    p->ulDmaIommuBase = mmioBase;
                    if (baseHigh != 0UL || mmioBase == 0UL ||
                        mmioBase > (0xFFFFFFFFUL - MT7922_AMD_IOMMU_MMIO_MAP_BYTES)) {
                        unknownSeen = 1UL;
                    } else {
                        mmio = MapPhysToLin(mmioBase, MT7922_AMD_IOMMU_MMIO_MAP_BYTES);
                        if (mmio == 0) {
                            unknownSeen = 1UL;
                        } else {
                            control = *((volatile ULONG *)((char *)mmio +
                                                          MT7922_AMD_IOMMU_CONTROL_OFFSET));
                            p->ulDmaIommuControl = control;
                            if (D32UnMap(mmio) != 0 || control == 0xFFFFFFFFUL) {
                                unknownSeen = 1UL;
                            } else if ((control & MT7922_AMD_IOMMU_CONTROL_ENABLE) != 0UL) {
                                activeSeen = 1UL;
                            }
                        }
                    }
                }
            }

            if (nextPos == capPos) {
                unknownSeen = 1UL;
                break;
            }
            capPos = nextPos;
        }
        if (hops >= 48UL)
            unknownSeen = 1UL;
        if (!foundCap)
            unknownSeen = 1UL;
    }

    /* Do not silently truncate enumeration if an unusual platform exposes
     * more AMD IOMMU PCI functions than this bounded scan supports. */
    if (index >= MT7922_AMD_IOMMU_MAX_UNITS &&
        PciFindClass(MT7922_AMD_IOMMU_PCI_CLASS,
                     MT7922_AMD_IOMMU_MAX_UNITS) != 0xFFFFU)
        unknownSeen = 1UL;
    p->ulDmaIommuUnitCount = capCount;
    if (functionCount == 0UL || capCount == 0UL)
        unknownSeen = 1UL;
    if (windowDisabledSeen)
        p->ulDmaIommuControl = 0xFFFFFFFFUL;

    if (activeSeen)
        state = MT7922_DMA_IOMMU_STATE_ACTIVE;
    else if (unknownSeen)
        state = MT7922_DMA_IOMMU_STATE_UNKNOWN;
    else
        state = MT7922_DMA_IOMMU_STATE_DISABLED;

    p->ulDmaIommuState = state;
    return state;
}

static int DmaVerifyAddressSet(void *descPool, ULONG descPhysical,
                               void *rxPool, ULONG rxPhysical,
                               void *txPool, ULONG txPhysical,
                               MT7922_PCI_DIAG_PACKET *p)
{
    p->ulDmaAddressCheckStatus = MT7922_DMA_ADDR_CHECK_NOT_RUN;
    p->ulDmaAddressCheckCount = 0UL;
    p->ulDmaAddressCheckBadPool = 0UL;
    p->ulDmaAddressCheckBadOffset = 0UL;
    p->ulDmaAddressCheckExpected = 0UL;
    p->ulDmaAddressCheckActual = 0UL;
    p->ulDescPoolPhysical = descPhysical;
    p->ulRxBufferPoolPhysical = rxPhysical;
    p->ulTxBufferPoolPhysical = txPhysical;

    if (!DmaVerifyPhysicalRange(descPool, descPhysical,
                                MT7922_DMA_DESC_POOL_BYTES, 1UL, p) ||
        !DmaVerifyPhysicalRange(rxPool, rxPhysical,
                                MT7922_DMA_RX_POOL_BYTES, 2UL, p) ||
        !DmaVerifyPhysicalRange(txPool, txPhysical,
                                MT7922_DMA_TX_POOL_BYTES, 3UL, p)) {
        p->ulDmaAddressCheckStatus = MT7922_DMA_ADDR_CHECK_FAILED;
        return 0;
    }
    p->ulDmaAddressCheckStatus = MT7922_DMA_ADDR_CHECK_CPU_PHYS_MATCH;
    return 1;
}

typedef struct _MT7922_DMA_DESC {
    ULONG buf0;
    ULONG ctrl;
    ULONG buf1;
    ULONG info;
} MT7922_DMA_DESC;

typedef char MT7922_DMA_DESC_must_be_16_bytes[(sizeof(MT7922_DMA_DESC) == 16) ? 1 : -1];

#define MT7922_FW_READY_REGISTER       0x000E00F0UL /* MT_CONN_ON_MISC fixed map */
#define MT7922_WFSYS_RESET_REGISTER    0x18000140UL /* Connac2 WFSYS_SW_RST_B */
#define MT7922_PCIE_MAC_PM             0x00010194UL /* PCIE_MAC_IREG + 0x194 */
#define MT7922_PCIE_MAC_PM_L0S_DIS     0x00000100UL /* Disable PCIe L0s */
#define MT7922_WFSYS_RESET_BIT         0x00000001UL
#define MT7922_WFSYS_INIT_DONE_BIT     0x00000010UL
#define MT7922_WFSYS_RESET_TIMEOUT_TICKS 16UL
#ifndef MT7922_HOST_TEST
#define MT7922_WFSYS_TIMER_SPIN_LIMIT 0x01000000UL
#else
#define MT7922_WFSYS_TIMER_SPIN_LIMIT 4096UL
#endif
/* The /V boot pause waits for 156 OS/2 clock ticks (about five seconds).
 * The previously shared short spin guard could expire before this timer
 * callback was invoked. Keep the WFSYS timeout guard unchanged and give only
 * the optional boot pause a separate, larger finite guard. */
#define MT7922_BOOT_TIMER_SPIN_LIMIT 0x10000000UL
#define MT7922_FW_READY_MASK           0x00000003UL
#define MT7922_FW_READY_VALUE          0x00000003UL
#define MT7922_FW_MCU_RESPONSE_TIMEOUT_TICKS 96UL /* about 3.07 s at 32 ms/tick */
#define MT7922_FW_MCU_RESPONSE_SPIN_LIMIT 0x10000000UL
#ifdef MT7922_HOST_TEST
#define MT7922_FW_MCU_RESPONSE_EMERGENCY_LIMIT 4096UL
#else
/* Only a last-resort guard. With a working OS/2 timer the 96-tick deadline
 * (about 3.07 s) must win; the old 0x10000000 cap could expire first. */
#define MT7922_FW_MCU_RESPONSE_EMERGENCY_LIMIT 0xFFFFFFFFUL
#endif
#define MT7922_PCIE_LPCTL_RETRY_COUNT 3UL
#define MT7922_PCIE_LPCTL_TIMEOUT_TICKS 2UL /* ~64 ms, Linux poll budget ~50 ms */
#ifdef MT7922_HOST_TEST
#define MT7922_PCIE_LPCTL_SPIN_LIMIT 4096UL
#else
#define MT7922_PCIE_LPCTL_SPIN_LIMIT 0x01000000UL
#endif
#ifdef MT7922_HOST_TEST
#define MT7922_FW_RX_DATA_POLL_SPIN_LIMIT 4096UL
#define MT7922_FW_RX_DATA_POLL_YIELD_MASK 0x003FUL
#else
#define MT7922_FW_RX_DATA_POLL_SPIN_LIMIT 0xFFFFFFFFUL
#define MT7922_FW_RX_DATA_POLL_YIELD_MASK 0x03FFUL
#endif
#define MT7922_FW_TX_TIMEOUT_ITERS      500000UL

static ULONG DmaMmioRead32(void *bar0Linear, ULONG offset)
{
    volatile ULONG *address;
    address = (volatile ULONG *)((char *)bar0Linear + offset);
    return *address;
}

static void DmaMmioWrite32(void *bar0Linear, ULONG offset, ULONG value)
{
    volatile ULONG *address;
    address = (volatile ULONG *)((char *)bar0Linear + offset);
    *address = value;
    DevMfence();
}

/* Linux mt76 uses dma_map_single()/dma_sync_single_for_device() for TX
 * payloads and wmb() before publishing cpu_idx. DRV32 has no DMA mapping API.
 * These ArcaOS adapters use the D32AllocMem physical address already checked
 * page-by-page and a global x86 cache writeback plus ordering fence. This is
 * the strongest available non-IOMMU fallback, not a claim of a Linux-equivalent
 * IOMMU or cache-coherent DMA mapping contract. */
/* R0.9.9.7 (opt-in /KOHAERENT, only on the held link): x86 PCIe DMA is
 * cache-coherent (the root complex snoops the CPU caches), which is why
 * Linux' dma_sync_single_for_*() do nothing on x86. WBINVD writes back and
 * invalidates ALL caches of the CPU for every descriptor and buffer; with
 * coherent DMA only the ordering fence is needed. The PCIe "Enable No
 * Snoop" bit of the MT7922 is cleared, so the chip cannot bypass snooping. */
static ULONG gDmaCoherent, gSyncSkipped;
static int gQ17NoWait;
static ULONG gQ17NoWaitCount;

static void DmaSyncForDevice(void *linear, ULONG bytes)
{
    (void)linear;
    (void)bytes;
    if (gDmaCoherent) { ++gSyncSkipped; DevMfence(); return; }
    DevWbinvd();
    DevMfence();
}

static void DmaSyncForCpu(void *linear, ULONG bytes)
{
    (void)linear;
    (void)bytes;
    if (gDmaCoherent) { ++gSyncSkipped; DevMfence(); return; }
    DevWbinvd();
    DevMfence();
}

static int DmaWaitMmio(void *bar0Linear, ULONG offset, ULONG mask,
                       ULONG expected, ULONG iterations);

static void DmaSetDiagnosticStage(MT7922_PCI_DIAG_PACKET *p,
                                  ULONG stage, ULONG offset, ULONG value)
{
    if (p == 0) return;
    p->ulStage = stage;
    p->ulMmioOffset = offset;
    p->ulMmioValue = value;
    p->ulMmioValue2 = 0UL;
    p->ulMmioReadStatus = MT7922_MMIO_READ_OK;
}

/* Program DMASHDL through the PCI fixed-map alias used by the Linux
 * mt7921 PCI driver: physical 0x7c020000 is mapped at BAR0+0xd0000,
 * therefore 0x7c026004 is BAR0+0xd6004.  Keep the generic L1 remapper for
 * other register blocks, but do not use it for this fixed-mapped register. */
static int DmaSetDmashdlBypassDirect(void *bar0Linear, ULONG *valueAfter,
                                     MT7922_PCI_DIAG_PACKET *p)
{
    ULONG before;
    ULONG desired;
    ULONG readback;
    ULONG offset;

    offset = MT7922_DMASHDL_SW_CONTROL_BAR0;
    if (valueAfter != 0) *valueAfter = 0UL;
    DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_DMASHDL_DIRECT_BAR0,
                          offset, MT7922_DMASHDL_DMASHDL_BYPASS);
    if (bar0Linear == 0 || !IsValidMmio32Offset(offset)) return 0;

    before = DmaMmioRead32(bar0Linear, offset);
    desired = before | MT7922_DMASHDL_DMASHDL_BYPASS;
    DmaMmioWrite32(bar0Linear, offset, desired);
    readback = DmaMmioRead32(bar0Linear, offset);
    if (valueAfter != 0) *valueAfter = readback;
    if (p != 0) {
        p->ulMmioOffset = offset;
        p->ulMmioValue = readback;
        p->ulMmioValue2 = before;
        p->ulMmioValue3 = MT7922_DMASHDL_DMASHDL_BYPASS;
    }
    return ((readback & MT7922_DMASHDL_DMASHDL_BYPASS) != 0UL);
}

/* Match mt792x_dma_disable(dev, true), called by the current mt7921/mt7922
 * PCI initialization path: quiesce WFDMA first, wait for TX/RX idle, disable
 * DMASHDL and enable bypass, then toggle the WFDMA/DMASHDL reset bits. */
static int DmaPrepareWfdma(void *bar0Linear, MT7922_PCI_DIAG_PACKET *p)
{
    ULONG resetValue;
    ULONG ext0Value;
    ULONG dmashdlValue;
    ULONG glo;
    ULONG disableMask;

    if (bar0Linear == 0 ||
        !IsValidMmio32Offset(MT7922_WFDMA0_RST) ||
        !IsValidMmio32Offset(MT7922_WFDMA0_GLO_CFG_EXT0) ||
        !IsValidMmio32Offset(MT7922_WFDMA0_GLO_CFG)) {
        DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_WFDMA_RESET,
                              MT7922_WFDMA0_RST, 0xFFFFFFFFUL);
        return 0;
    }

    /* Follow the current Linux mt792x_dma_disable(dev, true) sequence.
     * First stop new TX/RX DMA and clear the format/chain bits, then wait
     * until both engines report idle. Only after quiescence may DMASHDL be
     * disabled/bypassed and the WFDMA/DMASHDL logic reset. Resetting first
     * while either DMA engine may still be active is not equivalent and can
     * leave the queue engine unable to fetch the first q17 descriptor. */
    gDmaRuntime.wfdma_touched = 1;
    disableMask = MT7922_WFDMA0_PCI_DMA_ENABLE_MASK |
                  MT7922_WFDMA0_GLO_CFG_CSR_DISP_BASE_PTR_CHAIN_EN |
                  MT7922_WFDMA0_GLO_CFG_OMIT_TX_INFO |
                  MT7922_WFDMA0_GLO_CFG_OMIT_RX_INFO |
                  MT7922_WFDMA0_GLO_CFG_OMIT_RX_INFO_PFET2;

    DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_WFDMA_DISABLE,
                          MT7922_WFDMA0_GLO_CFG, disableMask);
    glo = DmaMmioRead32(bar0Linear, MT7922_WFDMA0_GLO_CFG);
    DmaMmioWrite32(bar0Linear, MT7922_WFDMA0_GLO_CFG, glo & ~disableMask);
    glo = DmaMmioRead32(bar0Linear, MT7922_WFDMA0_GLO_CFG);
    DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_WFDMA_DISABLE,
                          MT7922_WFDMA0_GLO_CFG, glo);
    if ((glo & disableMask) != 0UL)
        return 0;

    DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_WFDMA_BUSY_WAIT,
                          MT7922_WFDMA0_GLO_CFG, glo);
    if (!DmaWaitMmio(bar0Linear, MT7922_WFDMA0_GLO_CFG,
                     MT7922_WFDMA0_GLO_CFG_TX_DMA_BUSY |
                     MT7922_WFDMA0_GLO_CFG_RX_DMA_BUSY, 0UL, 500000UL)) {
        DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_WFDMA_BUSY_WAIT,
                              MT7922_WFDMA0_GLO_CFG,
                              DmaMmioRead32(bar0Linear, MT7922_WFDMA0_GLO_CFG));
        return 0;
    }

    DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_DMASHDL_TX_DISABLE,
                          MT7922_WFDMA0_GLO_CFG_EXT0, 0UL);
    ext0Value = DmaMmioRead32(bar0Linear, MT7922_WFDMA0_GLO_CFG_EXT0);
    DmaMmioWrite32(bar0Linear, MT7922_WFDMA0_GLO_CFG_EXT0,
                   ext0Value & ~MT7922_WFDMA0_CSR_TX_DMASHDL_ENABLE);
    gDmaRuntime.wfdma_glo_cfg_ext0_snapshot =
        DmaMmioRead32(bar0Linear, MT7922_WFDMA0_GLO_CFG_EXT0);
    if (p != 0) p->ulWfdma0GloCfgExt0 =
        gDmaRuntime.wfdma_glo_cfg_ext0_snapshot;
    DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_DMASHDL_TX_DISABLE,
                          MT7922_WFDMA0_GLO_CFG_EXT0,
                          gDmaRuntime.wfdma_glo_cfg_ext0_snapshot);
    if ((gDmaRuntime.wfdma_glo_cfg_ext0_snapshot &
         MT7922_WFDMA0_CSR_TX_DMASHDL_ENABLE) != 0UL)
        return 0;

    if (!DmaSetDmashdlBypassDirect(bar0Linear, &dmashdlValue, p))
        return 0;
    gDmaRuntime.dmashdl_sw_control_snapshot = dmashdlValue;
    DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_DMASHDL_BYPASS_VERIFY,
                          MT7922_DMASHDL_SW_CONTROL_BAR0, dmashdlValue);
    if ((dmashdlValue & MT7922_DMASHDL_DMASHDL_BYPASS) == 0UL)
        return 0;

    /* Linux force-reset is deliberately last: clear then set the reset bits
     * after the DMA engines are idle and DMASHDL has entered bypass. Re-read
     * after each RMW so unrelated reset bits are not overwritten. */
    DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_WFDMA_RESET,
                          MT7922_WFDMA0_RST, 0UL);
    resetValue = DmaMmioRead32(bar0Linear, MT7922_WFDMA0_RST);
    DmaMmioWrite32(bar0Linear, MT7922_WFDMA0_RST,
                   resetValue & ~MT7922_WFDMA0_RST_DMA_PREP_MASK);
    resetValue = DmaMmioRead32(bar0Linear, MT7922_WFDMA0_RST);
    DmaMmioWrite32(bar0Linear, MT7922_WFDMA0_RST,
                   resetValue | MT7922_WFDMA0_RST_DMA_PREP_MASK);
    gDmaRuntime.wfdma_reset_snapshot =
        DmaMmioRead32(bar0Linear, MT7922_WFDMA0_RST);
    if (p != 0) p->ulWfdma0RstValue = gDmaRuntime.wfdma_reset_snapshot;
    if ((gDmaRuntime.wfdma_reset_snapshot &
         MT7922_WFDMA0_RST_DMA_PREP_MASK) !=
        MT7922_WFDMA0_RST_DMA_PREP_MASK)
        return 0;

    return 1;
}

static int DmaWrite32Callback(void *context, MT7922_FW_U32 offset,
                              MT7922_FW_U32 value)
{
    if (context == 0 || !IsValidMmio32Offset((ULONG)offset)) return -1;
    DmaMmioWrite32(context, (ULONG)offset, (ULONG)value);
    return 0;
}

static int DmaWaitMmio(void *bar0Linear, ULONG offset, ULONG mask,
                       ULONG expected, ULONG iterations)
{
    ULONG i;
    ULONG value;
    for (i = 0; i < iterations; ++i) {
        value = DmaMmioRead32(bar0Linear, offset);
        if ((value & mask) == expected) return 1;
        if ((i & 0x03FFUL) == 0) Dev32Help_Yield();
    }
    return 0;
}

/* OS/2 system timer ticks are approximately 32 ms. The helper is used for
 * WFSYS reset timing and the optional five-second /V boot pause. The callback
 * only sets a flag; a finite spin guard prevents a broken timer from hanging
 * the boot path indefinitely. */
static volatile ULONG gDmaWfsysTimerExpired;
static volatile ULONG gDmaMcuResponseTimerExpired;

static void DmaWfsysTimerCallback(void)
{
    gDmaWfsysTimerExpired = 1UL;
}

/* Separate callback: the MCU response wait runs only after the WFSYS timer
 * has been stopped. OS/2 clock ticks are approximately 32 ms. */
static void DmaMcuResponseTimerCallback(void)
{
    gDmaMcuResponseTimerExpired = 1UL;
}

/* R0.8.9.10: q5 samples are scheduled against OS/2 timer ticks, not CPU-speed
 * spin iterations. Each callback requests exactly one sample/re-arm. */
static volatile ULONG gDmaRxDataSampleDue;
static volatile ULONG gDmaRxDataTimerExpired;
static void DmaRxDataSampleTimerCallback(void)
{
    gDmaRxDataSampleDue = 1UL;
}

/* A bounded 2-tick (~64 ms) q17 grace period gives a slow WFDMA completion
 * one final chance to advance DMA_IDX. It never changes descriptor ownership. */
static volatile ULONG gDmaTxGraceTimerExpired;
static void DmaTxGraceTimerCallback(void)
{
    gDmaTxGraceTimerExpired = 1UL;
}

#define MT7922_TX_GRACE_TIMEOUT_TICKS 2UL
#define MT7922_TX_FORENSIC_FRAME_BYTES 140UL

static UCHAR gDmaLastGoodChannelSwitchFrame[MT7922_TX_FORENSIC_FRAME_BYTES];
static ULONG gDmaLastGoodChannelSwitchFrameLength;
static ULONG gDmaLastGoodChannelSwitchChannel;
static ULONG gDmaLastGoodChannelSwitchBand;

/* PCIe LPCTL ownership polling follows Linux mt7921e's bounded read-poll
 * sequence. OS/2 exposes coarse ~32 ms ticks, so two ticks approximate the
 * Linux 50 ms window. This callback is kept separate from the WFSYS and MCU
 * timers because those routines have independent lifetimes. */
static volatile ULONG gDmaPcieLpctlTimerExpired;

static void DmaPcieLpctlTimerCallback(void)
{
    gDmaPcieLpctlTimerExpired = 1UL;
}

static int DmaWaitPcieLpctl(void *bar0Linear, ULONG expectedSet,
                            ULONG *polls, ULONG *lastValue)
{
    ULONG i;
    ULONG value;
    ULONG rc;
    int matched;

    if (polls != 0) *polls = 0UL;
    if (lastValue != 0) *lastValue = 0UL;
    gDmaPcieLpctlTimerExpired = 0UL;
    rc = Dev32Help_TickCount((void *)DmaPcieLpctlTimerCallback,
                             MT7922_PCIE_LPCTL_TIMEOUT_TICKS);
    if (rc != 0UL) return -1;

    matched = 0;
    value = 0UL;
    for (i = 0UL; i < MT7922_PCIE_LPCTL_SPIN_LIMIT; ++i) {
        value = DmaMmioRead32(bar0Linear, MT7922_CONN_ON_LPCTL);
        if (((value & MT7922_PCIE_LPCR_HOST_OWN_SYNC) != 0UL) ==
            (expectedSet != 0UL)) {
            matched = 1;
            break;
        }
        if (gDmaPcieLpctlTimerExpired != 0UL) break;
        if ((i & 0x003FUL) == 0UL) Dev32Help_Yield();
    }
    rc = Dev32Help_ResetTimer((void *)DmaPcieLpctlTimerCallback);
    if (polls != 0) *polls = (i < MT7922_PCIE_LPCTL_SPIN_LIMIT) ?
                              (i + 1UL) : MT7922_PCIE_LPCTL_SPIN_LIMIT;
    if (lastValue != 0) *lastValue = value;
    if (rc != 0UL) return -1;
    if (matched) return 1;
    return 0;
}

static ULONG gTimerArmFails, gTimerArmFailsStart;     /* R0.9.5.4 */
static int DmaWaitTimerTicksLimit(ULONG ticks, ULONG spinLimit)
{
    void *handler;
    ULONG rc;
    ULONG spin;
    handler = (void *)DmaWfsysTimerCallback;
    gDmaWfsysTimerExpired = 0UL;
    rc = Dev32Help_TickCount(handler, ticks);
    if (rc != 0UL) { ++gTimerArmFails; return 0; }     /* R0.9.5.4: counted */
    for (spin = 0UL; spin < spinLimit; ++spin) {
        if (gDmaWfsysTimerExpired != 0UL) break;
        Dev32Help_Yield();
    }
    rc = Dev32Help_ResetTimer(handler);
    return (gDmaWfsysTimerExpired != 0UL && rc == 0UL);
}

static int DmaWaitTimerTicks(ULONG ticks)
{
    return DmaWaitTimerTicksLimit(ticks, MT7922_WFSYS_TIMER_SPIN_LIMIT);
}

/* Read a Linux mt7921_l1_rr() register through the same BAR0 L1 remap
 * aperture.  Keep the exact selector word and verify restoration before
 * returning; this helper is read-only with respect to the target register. */
static int DmaReadL1Register(void *bar0Linear, ULONG physicalAddress,
                             ULONG *value, ULONG *selectorOriginal,
                             ULONG *selectorRestored)
{
    volatile ULONG *remap;
    volatile ULONG *registerAddress;
    ULONG original;
    ULONG selected;
    ULONG readback;
    ULONG result;

    if (value != 0) *value = 0UL;
    if (selectorOriginal != 0) *selectorOriginal = 0UL;
    if (selectorRestored != 0) *selectorRestored = 0UL;
    if (bar0Linear == 0 || value == 0 ||
        !((physicalAddress >= 0x70000000UL && physicalAddress < 0x78000000UL) ||
          (physicalAddress >= 0x82000000UL && physicalAddress < 0x83000000UL)) ||
        (physicalAddress & 3UL) != 0UL ||
        !IsValidMmio32Offset(MT7922_HIF_REMAP_L1) ||
        !IsValidMmio32Offset(MT7922_HIF_REMAP_BASE_L1 +
                             (physicalAddress & 0xFFFFUL)))
        return 0;

    remap = (volatile ULONG *)((char *)bar0Linear + MT7922_HIF_REMAP_L1);
    original = *remap;
    if (selectorOriginal != 0) *selectorOriginal = original;
    selected = (original & ~MT7922_HIF_REMAP_L1_REG_MASK) |
               ((physicalAddress >> 16) & 0xFFFFUL);
    *remap = selected;
    DevMfence();
    readback = *remap;
    if ((readback & MT7922_HIF_REMAP_L1_REG_MASK) !=
        ((physicalAddress >> 16) & 0xFFFFUL)) {
        *remap = original;
        DevMfence();
        readback = *remap;
        if (selectorRestored != 0) *selectorRestored = readback;
        return 0;
    }

    registerAddress = (volatile ULONG *)((char *)bar0Linear +
        MT7922_HIF_REMAP_BASE_L1 + (physicalAddress & 0xFFFFUL));
    result = *registerAddress;

    *remap = original;
    DevMfence();
    readback = *remap;
    if (selectorRestored != 0) *selectorRestored = readback;
    if (readback != original)
        return 0;

    *value = result;
    return 1;
}

/* Connac2 WFSYS reset register 0x18000140 is reached through the HIF L1
 * remap aperture: selector 0x1800, BAR0 + 0x40000 + 0x0140.  Preserve and
 * verify the previous selector so this operation does not poison later L1
 * accesses (the driver-own LPCR window uses selector 0x1806). */
static int DmaResetWfsys(void *bar0Linear)
{
    volatile ULONG *remap;
    volatile ULONG *reset;
    ULONG original;
    ULONG programmed;
    ULONG readback;
    ULONG value;
    ULONG timeoutTicks;
    ULONG spin;
    int result;

    if (bar0Linear == 0 ||
        !IsValidMmio32Offset(MT7922_HIF_REMAP_L1) ||
        !IsValidMmio32Offset(MT7922_HIF_REMAP_BASE_L1 +
                             (MT7922_WFSYS_RESET_REGISTER & 0xFFFFUL)))
        return 0;

    remap = (volatile ULONG *)((char *)bar0Linear + MT7922_HIF_REMAP_L1);
    original = *remap;
    programmed = (original & ~MT7922_HIF_REMAP_L1_REG_MASK) |
                 ((MT7922_WFSYS_RESET_REGISTER >> 16) & 0xFFFFUL);
    *remap = programmed;
    DevMfence();
    readback = *remap;
    if ((readback & MT7922_HIF_REMAP_L1_REG_MASK) !=
        ((MT7922_WFSYS_RESET_REGISTER >> 16) & 0xFFFFUL)) {
        *remap = original;
        DevMfence();
        return 0;
    }

    reset = (volatile ULONG *)((char *)bar0Linear +
             MT7922_HIF_REMAP_BASE_L1 +
             (MT7922_WFSYS_RESET_REGISTER & 0xFFFFUL));
    value = *reset;
    *reset = value & ~MT7922_WFSYS_RESET_BIT;
    DevMfence();
    if ((*reset & MT7922_WFSYS_RESET_BIT) != 0UL) {
        result = 0;
        goto restore_selector;
    }

    /* 2 OS/2 timer ticks provide at least the Linux reference's 50 ms. */
    if (!DmaWaitTimerTicks(2UL)) {
        /* Do not leave WFSYS held in reset if the OS timer helper fails. */
        value = *reset;
        *reset = value | MT7922_WFSYS_RESET_BIT;
        DevMfence();
        result = 0;
        goto restore_selector;
    }

    value = *reset;
    *reset = value | MT7922_WFSYS_RESET_BIT;
    DevMfence();
    if ((*reset & MT7922_WFSYS_RESET_BIT) == 0UL) {
        result = 0;
        goto restore_selector;
    }

    /* Linux polls WFSYS_SW_INIT_DONE for 500 ms; 16 x ~32 ms ticks is
     * a bounded OS/2 equivalent.  Poll the same mapped word while timer runs. */
    gDmaWfsysTimerExpired = 0UL;
    timeoutTicks = MT7922_WFSYS_RESET_TIMEOUT_TICKS;
    if (Dev32Help_TickCount((void *)DmaWfsysTimerCallback, timeoutTicks) != 0UL) {
        result = 0;
        goto restore_selector;
    }
    result = 0;
    for (spin = 0UL; spin < MT7922_WFSYS_TIMER_SPIN_LIMIT; ++spin) {
        if ((*reset & MT7922_WFSYS_INIT_DONE_BIT) != 0UL) {
            result = 1;
            break;
        }
        if (gDmaWfsysTimerExpired != 0UL)
            break;
        Dev32Help_Yield();
    }
    if (Dev32Help_ResetTimer((void *)DmaWfsysTimerCallback) != 0UL)
        result = 0;
    if ((*reset & MT7922_WFSYS_INIT_DONE_BIT) == 0UL)
        result = 0;

restore_selector:
    *remap = original;
    DevMfence();
    readback = *remap;
    if (readback != original)
        result = 0;
    return result;
}

static ULONG DmaTxRingBase(ULONG queue)
{
    return (queue == 16UL) ? MT7922_TX_FWDL_RING_BASE :
           MT7922_TX_MCU_WM_RING_BASE;
}

static MT7922_MT76_TX_QUEUE *DmaGetTxQueueState(ULONG queue)
{
    return (queue == 16UL) ? &gDmaRuntime.tx_fwdl_queue :
                             &gDmaRuntime.tx_mcu_queue;
}

/* Linux mt76-style synchronous queue pump. q->head is the software producer,
 * q->tail is the reclaim boundary, and hardware DMA_IDX is authoritative for
 * ownership. DMA_DONE is retained as a second confirmation before reuse. */
/* Read-only PCI configuration snapshot at the TX failure point.  The
 * upstream bridge is located by its AMD Phoenix GPP ID and accepted as the
 * MT7922 path only when its secondary bus matches the endpoint BDF. */
#define MT7922_PCI_BRIDGE_VENDOR          0x1022U
#define MT7922_PCI_BRIDGE_DEVICE          0x14EEU
#define MT7922_PCI_BRIDGE_BUS_NUMBERS     0x18U
#define MT7922_PCI_BRIDGE_SECONDARY_STATUS 0x1EU

static void DmaCaptureTxPcieStatus(MT7922_FW_IOCTL_PACKET *diag)
{
    USHORT pciStatus;
    UCHAR capPos;
    UCHAR capId;
    UCHAR nextPos;
    USHORT deviceControl;
    USHORT linkControl;
    USHORT linkStatus;
    ULONG hops;

    if (diag == 0) return;
    if (PciReadConfig(gDmaRuntime.bdf, PCI_STATUS, 2, &pciStatus) != 0 ||
        (pciStatus & PCI_STATUS_CAP_LIST) == 0 ||
        PciReadConfig(gDmaRuntime.bdf, PCI_CAPABILITY_LIST, 1, &capPos) != 0)
        return;
    for (hops = 0; hops < 48UL && capPos != 0; ++hops) {
        if (capPos < 0x40U || capPos > 0xECU || (capPos & 3U) != 0U ||
            PciReadConfig(gDmaRuntime.bdf, capPos, 1, &capId) != 0 ||
            PciReadConfig(gDmaRuntime.bdf, (UCHAR)(capPos + 1U), 1, &nextPos) != 0)
            return;
        if (capId == MT7922_PCI_CAP_ID_PCIE) {
            if (PciReadConfig(gDmaRuntime.bdf, (UCHAR)(capPos + 0x08U), 2, &deviceControl) != 0 ||
                PciReadConfig(gDmaRuntime.bdf, (UCHAR)(capPos + 0x10U), 2, &linkControl) != 0 ||
                PciReadConfig(gDmaRuntime.bdf, (UCHAR)(capPos + 0x12U), 2, &linkStatus) != 0)
                return;
            diag->ulTxPcieCapabilityOffset = (ULONG)capPos;
            diag->ulTxPcieDeviceControl = (ULONG)deviceControl;
            diag->ulTxPcieLinkControl = (ULONG)linkControl;
            diag->ulTxPcieLinkStatus = (ULONG)linkStatus;
            diag->ulTxSnapshotValidMask |= (1UL << 24);
            return;
        }
        if (nextPos == capPos) return;
        capPos = nextPos;
    }
}

static void DmaCaptureTxPciStatus(MT7922_FW_IOCTL_PACKET *diag)
{
    USHORT command;
    USHORT status;
    USHORT bridgeBdf;
    USHORT candidateBdf;
    USHORT bridgeIndex;
    USHORT secondaryStatus;
    ULONG busNumbers;
    ULONG candidateBusNumbers;
    ULONG bridgeCommandStatus;
    ULONG endpointBus;
    int haveFallback;

    if (diag == 0) return;
    diag->ulTxPciValidMask = 0UL;
    diag->ulTxBridgeValidMask = 0UL;
    diag->ulTxBridgeBdf = 0xFFFFFFFFUL;
    if (PciReadConfig(gDmaRuntime.bdf, PCI_COMMAND, 2, &command) == 0) {
        diag->ulTxPciCommand = (ULONG)command;
        diag->ulTxPciValidMask |= 0x01UL;
    }
    if (PciReadConfig(gDmaRuntime.bdf, PCI_STATUS, 2, &status) == 0) {
        diag->ulTxPciStatus = (ULONG)status;
        diag->ulTxPciValidMask |= 0x02UL;
    }

    /* Some Phoenix systems expose more than one GPP bridge with the same
     * device ID. Prefer the instance whose secondary bus is the endpoint's
     * bus; retain the first readable instance as a useful fallback. */
    bridgeBdf = 0xFFFFU;
    busNumbers = 0UL;
    haveFallback = 0;
    endpointBus = ((ULONG)gDmaRuntime.bdf >> 8) & 0xFFUL;
    for (bridgeIndex = 0U; bridgeIndex < 16U; ++bridgeIndex) {
        candidateBdf = PciFindDevice((USHORT)MT7922_PCI_BRIDGE_VENDOR,
                                     (USHORT)MT7922_PCI_BRIDGE_DEVICE,
                                     bridgeIndex);
        if (candidateBdf == 0xFFFFU) break;
        if (PciReadConfig(candidateBdf, MT7922_PCI_BRIDGE_BUS_NUMBERS, 4,
                          &candidateBusNumbers) != 0)
            continue;
        if (!haveFallback) {
            bridgeBdf = candidateBdf;
            busNumbers = candidateBusNumbers;
            haveFallback = 1;
        }
        if (((candidateBusNumbers >> 8) & 0xFFUL) == endpointBus) {
            bridgeBdf = candidateBdf;
            busNumbers = candidateBusNumbers;
            diag->ulTxBridgeValidMask |= 0x08UL;
            break;
        }
    }
    if (!haveFallback) return;
    diag->ulTxBridgeBdf = (ULONG)bridgeBdf;
    diag->ulTxBridgeBusNumbers = busNumbers;
    diag->ulTxBridgeValidMask |= 0x01UL;
    if (PciReadConfig(bridgeBdf, PCI_COMMAND, 4,
                      &bridgeCommandStatus) == 0) {
        diag->ulTxBridgeCommandStatus = bridgeCommandStatus;
        diag->ulTxBridgeValidMask |= 0x02UL;
    }
    if (PciReadConfig(bridgeBdf, MT7922_PCI_BRIDGE_SECONDARY_STATUS, 2,
                      &secondaryStatus) == 0) {
        diag->ulTxBridgeSecondaryStatus = (ULONG)secondaryStatus;
        diag->ulTxBridgeValidMask |= 0x04UL;
    }
}

/* Snapshot the active host/firmware ownership and restore the exact L1
 * remap selector.  No ownership bit is changed here; this is observation only. */
static void DmaCaptureTxPciSnapshotBefore(MT7922_FW_IOCTL_PACKET *diag)
{
    if (diag == 0) return;
    DmaCaptureTxPciStatus(diag);
    diag->ulTxPciCommandBefore = diag->ulTxPciCommand;
    diag->ulTxPciStatusBefore = diag->ulTxPciStatus;
    diag->ulTxPciValidMaskBefore = diag->ulTxPciValidMask;
    diag->ulTxBridgeBdfBefore = diag->ulTxBridgeBdf;
    diag->ulTxBridgeCommandStatusBefore = diag->ulTxBridgeCommandStatus;
    diag->ulTxBridgeSecondaryStatusBefore = diag->ulTxBridgeSecondaryStatus;
    diag->ulTxBridgeBusNumbersBefore = diag->ulTxBridgeBusNumbers;
    diag->ulTxBridgeValidMaskBefore = diag->ulTxBridgeValidMask;
    DmaCaptureTxPcieStatus(diag);
    diag->ulTxPcieDeviceControlBefore = diag->ulTxPcieDeviceControl;
    diag->ulTxPcieLinkControlBefore = diag->ulTxPcieLinkControl;
    diag->ulTxPcieLinkStatusBefore = diag->ulTxPcieLinkStatus;
}

static void DmaCaptureTxAllRingRegisters(void *bar0Linear,
                                         MT7922_FW_IOCTL_PACKET *diag)
{
    ULONG i;
    if (bar0Linear == 0 || diag == 0) return;
    diag->ulTxAllRingValidMask = 0UL;
    diag->ulTxAllRingExtValidMask = 0UL;
    for (i = 0UL; i < 24UL; ++i) {
        diag->ulTxAllRingRegisters[i] =
            DmaMmioRead32(bar0Linear, gRingRegisterOffsets[i]);
        diag->ulTxAllRingValidMask |= (1UL << i);
    }
    for (i = 0UL; i < 14UL; ++i) {
        diag->ulTxAllRingExtRegisters[i] =
            DmaMmioRead32(bar0Linear, gRingExtOffsets[i]);
        diag->ulTxAllRingExtValidMask |= (1UL << i);
    }
}

static void DmaCaptureTxOwnership(void *bar0Linear,
                                  MT7922_FW_IOCTL_PACKET *diag)
{
    volatile ULONG *remap;
    ULONG original;
    ULONG programmed;
    ULONG readback;
    ULONG restoreReadback;
    ULONG lpcr;
    ULONG topMisc;

    if (bar0Linear == 0 || diag == 0) return;
    remap = (volatile ULONG *)((char *)bar0Linear + MT7922_HIF_REMAP_L1);
    original = *remap;
    programmed = (original & ~MT7922_HIF_REMAP_L1_REG_MASK) |
                 MT7922_HIF_REMAP_BASE_TOP;
    diag->ulTxOwnershipRemapOriginal = original;
    *remap = programmed;
    DevMfence();
    readback = *remap;
    diag->ulTxOwnershipRemapSelected = readback;
    if ((readback & MT7922_HIF_REMAP_L1_REG_MASK) ==
        MT7922_HIF_REMAP_BASE_TOP) {
        lpcr = DmaMmioRead32(bar0Linear, MT7922_TOP_LPCR_WIN_OFFSET);
        topMisc = DmaMmioRead32(bar0Linear, MT7922_TOP_MISC_WIN_OFFSET);
        diag->ulTxOwnershipLpcr = lpcr;
        diag->ulTxOwnershipMisc = topMisc;
        diag->ulTxFirmwareState = topMisc & MT7922_TOP_MISC_FW_STATE_MASK;
        diag->ulTxOwnershipValidMask |= 0x03UL;
    }
    *remap = original;
    DevMfence();
    restoreReadback = *remap;
    if (restoreReadback == original) {
        diag->ulTxOwnershipRemapRestoreStatus = 1UL;
        diag->ulTxOwnershipValidMask |= 0x04UL;
    } else {
        diag->ulTxOwnershipRemapRestoreStatus = 2UL;
        *remap = original;
        DevMfence();
        if (*remap == original) {
            diag->ulTxOwnershipRemapRestoreStatus = 1UL;
            diag->ulTxOwnershipValidMask |= 0x04UL;
        }
    }
}

/* R0.9.1.2 opt-in q17 idle rebase. Every G14 scan run stalled q17 exactly
 * at the 260th MCU command (descriptor 3 after the first ring wrap). This
 * Linux mt76_dma_queue_reset() analogue is executed only when the policy is
 * enabled, the MCU queue is idle (queued 0, CPU_IDX == DMA_IDX == head) and
 * head reached the threshold: TX DMA is paused, ring 17 descriptors return to
 * the idle DMA_DONE state, CPU_IDX/DMA_IDX are reset to 0 and TX DMA resumes.
 * RX DMA keeps running. Returns 1 after a rebase, 0 when not applicable and a
 * negative value (state preserved fail-closed) when the reset was refused. */
static int DmaRebaseQ17IfIdle(void)
{
    MT7922_MT76_TX_QUEUE *q;
    MT7922_DMA_DESC *desc;
    ULONG ringBase, count, i, dmaIndex, cpuIndex, glo;
    q = &gDmaRuntime.tx_mcu_queue;
    if (gDmaRuntime.q17_rebase_threshold == 0UL) return 0;
    if (q->head < gDmaRuntime.q17_rebase_threshold) return 0;
    ringBase = MT7922_TX_MCU_WM_RING_BASE;
    count = gDmaRuntime.layout.ring[2].descriptor_count;
    if (count < 2UL || gDmaRuntime.descriptor_pool == 0) return -1;
    dmaIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
                             ringBase + MT7922_RING_REG_DMA_IDX);
    cpuIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
                             ringBase + MT7922_RING_REG_CPU_IDX);
    if (q->queued != 0UL || dmaIndex != q->head || cpuIndex != q->head) {
        gDmaRuntime.q17_last_rebase_result = 0xFFFFFFFFUL; /* -1: not idle */
        return -1;
    }
    glo = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG);
    DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG,
                   glo & ~MT7922_WFDMA0_GLO_CFG_TX_DMA_EN);
    for (i = 0UL; i < 100000UL; ++i) {
        if ((DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG) &
             MT7922_WFDMA0_GLO_CFG_TX_DMA_BUSY) == 0UL) break;
    }
    if (i >= 100000UL) {
        DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG, glo);
        gDmaRuntime.q17_last_rebase_result = 0xFFFFFFFEUL; /* -2: TX busy */
        return -2;
    }
    desc = (MT7922_DMA_DESC *)((char *)gDmaRuntime.descriptor_pool +
           gDmaRuntime.layout.ring[2].descriptor_offset);
    for (i = 0UL; i < count; ++i) {
        desc[i].buf0 = 0UL;
        desc[i].buf1 = 0UL;
        desc[i].info = 0UL;
        desc[i].ctrl = MT7922_DMA_DESC_DMA_DONE;
    }
    DmaSyncForDevice((void *)desc, count * MT7922_DMA_DESC_BYTES);
    DmaMmioWrite32(gDmaRuntime.bar0_linear,
                   ringBase + MT7922_RING_REG_CPU_IDX, 0UL);
    DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_RST_DTX_PTR,
                   (1UL << 17));
    dmaIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
                             ringBase + MT7922_RING_REG_DMA_IDX);
    if (dmaIndex != 0UL) {
        /* Linux mt76_dma_queue_reset() writes both indices to zero. */
        DmaMmioWrite32(gDmaRuntime.bar0_linear,
                       ringBase + MT7922_RING_REG_DMA_IDX, 0UL);
        dmaIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
                                 ringBase + MT7922_RING_REG_DMA_IDX);
    }
    cpuIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
                             ringBase + MT7922_RING_REG_CPU_IDX);
    DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG, glo);
    if (dmaIndex != 0UL || cpuIndex != 0UL ||
        mt7922_mt76_txq_init(q, count, 0UL) != 0) {
        gDmaRuntime.q17_last_rebase_result = 0xFFFFFFFDUL; /* -3: no reset */
        return -3;
    }
    ++gDmaRuntime.q17_rebase_count;
    gDmaRuntime.q17_last_rebase_result = 1UL;
    return 1;
}

static int DmaSubmitTx(ULONG queue, const UCHAR *data, ULONG length,
                       MT7922_FW_IOCTL_PACKET *diag)
{
    ULONG ringId;
    ULONG ringBase;
    ULONG count;
    ULONG index;
    ULONG next;
    ULONG dmaIndexOffset;
    ULONG dmaIndex;
    ULONG reclaimed;
    ULONG control;
    ULONG i;
    ULONG nextSample;
    ULONG sampleInterval;
    ULONG sampleSlot;
    ULONG frameWord;
    ULONG frameByte;
    ULONG rxDescriptorIndex;
    ULONG graceIterations;
    ULONG gracePollLimit;
    ULONG graceResetRc;
    ULONG previousWord;
    ULONG previousByte;
    int isChannelSwitch;
    int graceTimerArmed;
    volatile MT7922_DMA_DESC *desc;
    ULONG prefetchOffset;
    MT7922_MT76_TX_QUEUE *queueState;
    UCHAR *txBuffer;
    ULONG txBufferPhysical;
    ULONG txBufferSlot;
    int txDone;

    if (!gDmaRuntime.running || !gDmaRuntime.dma_address_checked ||
        gDmaRuntime.bar0_linear == 0 || gDmaRuntime.tx_buffer_pool == 0 ||
        data == 0 || length == 0 || length > MT7922_DMA_TX_BUFFER_BYTES ||
        (queue != 16UL && queue != 17UL)) return -1;

    if (queue == 17UL && DmaRebaseQ17IfIdle() < 0 &&
        gDmaRuntime.q17_last_rebase_result == 0xFFFFFFFDUL)
        return -2; /* indices unknown after a refused reset: fail closed */
    ringId = (queue == 16UL) ? 1UL : 2UL;
    ringBase = DmaTxRingBase(queue);
    count = gDmaRuntime.layout.ring[ringId].descriptor_count;
    dmaIndexOffset = ringBase + MT7922_RING_REG_DMA_IDX;
    prefetchOffset = (queue == 16UL) ? MT7922_TX_RING16_EXT_CTRL :
                                       MT7922_TX_RING17_EXT_CTRL;
    queueState = DmaGetTxQueueState(queue);
    isChannelSwitch = (queue == 17UL && length >=
        (MT7922_CONNAC_MCU_TXD_BYTES + 11UL) &&
        data[36] == 0xEDU &&
        data[41] == MT7922_CONNAC_EXT_CHANNEL_SWITCH);
    dmaIndex = DmaMmioRead32(gDmaRuntime.bar0_linear, dmaIndexOffset);
    if (mt7922_mt76_txq_reclaim(queueState, dmaIndex, &reclaimed) != 0)
        return -2;
    /* R0.9.9.7: a command sent without waiting may still be in flight */
    for (i = 0UL; queue == 17UL && queueState->queued != 0UL && i < 200000UL; ++i) {
        dmaIndex = DmaMmioRead32(gDmaRuntime.bar0_linear, dmaIndexOffset);
        if (mt7922_mt76_txq_reclaim(queueState, dmaIndex, &reclaimed) != 0) return -2;
    }
    if (queueState->queued != 0UL)
        return -2;
    if (mt7922_mt76_txq_reserve(queueState, &index) != 0 || index >= count)
        return -2;
    /* Linux mt76 keeps each DMA-mapped skb buffer alive until this exact
     * descriptor is reclaimed. Keep the same lifetime with one 4-KiB slot
     * per q16/q17 descriptor; never overwrite a different queued entry. */
    txBufferSlot = (queue == 16UL ? 0UL : MT7922_DMA_TX_Q16_DESC_COUNT) + index;
    if (txBufferSlot >= MT7922_DMA_TX_BUFFER_COUNT) return -2;
    txBuffer = (UCHAR *)gDmaRuntime.tx_buffer_pool +
               txBufferSlot * MT7922_DMA_TX_BUFFER_BYTES;
    txBufferPhysical = gDmaRuntime.tx_buffer_physical +
                       txBufferSlot * MT7922_DMA_TX_BUFFER_BYTES;
    next = index + 1UL;
    if (next >= count) next = 0UL;

    if (diag != 0) {
        diag->ulTxDmaIndexBefore = dmaIndex;
        diag->ulTxDmaIndexAfter = dmaIndex;
        diag->ulTxCpuIndexBefore = DmaMmioRead32(gDmaRuntime.bar0_linear,
                                                 ringBase + MT7922_RING_REG_CPU_IDX);
        diag->ulTxCpuIndex = diag->ulTxCpuIndexBefore;
        diag->ulTxRingRegisterBase = ringBase;
        diag->ulTxRingDescriptorBase = gDmaRuntime.layout.ring[ringId].bus_address;
        diag->ulTxRingSize = count;
        diag->ulTxDescriptorBusAddress =
            gDmaRuntime.layout.ring[ringId].bus_address +
            index * MT7922_DMA_DESC_BYTES;
        diag->ulTxDescriptorControl = 0UL;
        diag->ulTxGlobalConfig = DmaMmioRead32(gDmaRuntime.bar0_linear,
                                               MT7922_WFDMA0_GLO_CFG);
        diag->ulTxRingDescriptorBaseReadback =
            DmaMmioRead32(gDmaRuntime.bar0_linear,
                          ringBase + MT7922_RING_REG_DESC_BASE);
        diag->ulTxRingSizeReadback =
            DmaMmioRead32(gDmaRuntime.bar0_linear,
                          ringBase + MT7922_RING_REG_SIZE);
        diag->ulTxGlobalConfigBefore = diag->ulTxGlobalConfig;
        diag->ulTxPrefetchControl = DmaMmioRead32(gDmaRuntime.bar0_linear,
                                                  prefetchOffset);
        diag->ulTxRingCpuIndexBefore = diag->ulTxCpuIndexBefore;
        diag->ulTxRingDmaIndexBefore = dmaIndex;
        diag->ulTxRingExtControlBefore = diag->ulTxPrefetchControl;
        diag->ulTxSnapshotValidMask |= 0x0000003FUL;
        diag->ulTxPollIterations = 0UL;
        diag->ulTxDmaSampleCount = 0UL;
        diag->ulTxPollSampleMask = 0UL;
        for (i = 0UL; i < 8UL; ++i) {
            diag->ulTxDmaIndexSamples[i] = 0UL;
            diag->ulTxDescriptorControlSamples[i] = 0UL;
            diag->ulTxTimelineHifMisc[i] = 0UL;
            diag->ulTxTimelineGloCfg[i] = 0UL;
            diag->ulTxTimelinePrefetch[i] = 0UL;
            diag->ulTxTimelineMcuCmd[i] = 0UL;
            diag->ulTxTimelineMcuIntEvent[i] = 0UL;
            diag->ulTxTimelineCpuIndex[i] = 0UL;
        }
        diag->ulTxFrameLength = length;
        diag->ulTxGracePollIterations = 0UL;
        diag->ulTxGraceStatus = 0UL;
        for (i = 0UL; i < 35UL; ++i) {
            diag->ulTxFrameWords[i] = 0UL;
            diag->ulTxPreviousChannelSwitchFrameWords[i] = 0UL;
        }
        diag->ulTxPreviousChannelSwitchFrameLength = 0UL;
        diag->ulTxPreviousChannelSwitchChannel = 0UL;
        diag->ulTxPreviousChannelSwitchBand = 0UL;
        for (frameByte = 0UL; frameByte < length &&
             frameByte < MT7922_TX_FORENSIC_FRAME_BYTES; ++frameByte) {
            frameWord = frameByte >> 2;
            diag->ulTxFrameWords[frameWord] |=
                ((ULONG)data[frameByte] << ((frameByte & 3UL) * 8UL));
        }
        if (isChannelSwitch && gDmaLastGoodChannelSwitchFrameLength != 0UL) {
            diag->ulTxPreviousChannelSwitchFrameLength =
                gDmaLastGoodChannelSwitchFrameLength;
            diag->ulTxPreviousChannelSwitchChannel =
                gDmaLastGoodChannelSwitchChannel;
            diag->ulTxPreviousChannelSwitchBand =
                gDmaLastGoodChannelSwitchBand;
            for (previousByte = 0UL; previousByte <
                 gDmaLastGoodChannelSwitchFrameLength &&
                 previousByte < MT7922_TX_FORENSIC_FRAME_BYTES; ++previousByte) {
                previousWord = previousByte >> 2;
                diag->ulTxPreviousChannelSwitchFrameWords[previousWord] |=
                    ((ULONG)gDmaLastGoodChannelSwitchFrame[previousByte] <<
                     ((previousByte & 3UL) * 8UL));
            }
        }
        diag->ulTxSnapshotValidMask |= (1UL << 25);
        DmaCaptureTxPciSnapshotBefore(diag);
    }

    if (mt7922_mt76_tx_desc_control(length, &control) != 0)
        return -1;
    memcpy(txBuffer, data, length);
    /* dma_map_single(DMA_TO_DEVICE) analogue: the contiguous TX pool address
     * was checked at DMA init; flush payload before exposing its bus address. */
    DmaSyncForDevice(txBuffer, length);
    desc = (volatile MT7922_DMA_DESC *)((char *)gDmaRuntime.descriptor_pool +
           gDmaRuntime.layout.ring[ringId].descriptor_offset +
           index * MT7922_DMA_DESC_BYTES);
    desc->buf0 = txBufferPhysical;
    desc->buf1 = 0UL;
    desc->info = 0UL;
    desc->ctrl = control;
    if (diag != 0) {
        diag->ulTxDescriptorCpuLinear = (ULONG)(unsigned long)(void *)desc;
        diag->ulTxBufferCpuLinear = (ULONG)(unsigned long)txBuffer;
        diag->ulTxBufferBusAddress = txBufferPhysical;
        diag->ulTxDescriptorWord0 = desc->buf0; /* memory DWord 0: buf0 */
        diag->ulTxDescriptorWord1 = desc->ctrl; /* memory DWord 1: ctrl */
        diag->ulTxDescriptorWord2 = desc->buf1; /* memory DWord 2: buf1 */
        diag->ulTxDescriptorWord3 = desc->info; /* memory DWord 3: info */
    }
    if (mt7922_mt76_txq_commit(queueState, index) != 0 ||
        queueState->head != next)
        return -2;

    /* mt76_dma_kick_queue(): publish descriptor/payload after a write barrier.
     * WBINVD supplies the device-visible writeback fallback; MFENCE orders the
     * descriptor stores before the CPU_IDX MMIO doorbell. */
    DmaSyncForDevice((void *)desc, MT7922_DMA_DESC_BYTES);
    if (queue == 17UL) ++gDmaRuntime.q17_submitted;
    DmaMmioWrite32(gDmaRuntime.bar0_linear,
                   ringBase + MT7922_RING_REG_CPU_IDX, queueState->head);
    if (diag != 0) {
        diag->ulTxCpuIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
                                           ringBase + MT7922_RING_REG_CPU_IDX);
        diag->ulTxDmaIndexAfterDoorbell =
            DmaMmioRead32(gDmaRuntime.bar0_linear, dmaIndexOffset);
        diag->ulTxRingCpuIndexAfter = diag->ulTxCpuIndex;
        diag->ulTxRingDmaIndexAfter = diag->ulTxDmaIndexAfterDoorbell;
        diag->ulTxRingExtControlAfter = DmaMmioRead32(gDmaRuntime.bar0_linear,
                                                       prefetchOffset);
        diag->ulTxSnapshotValidMask |= (1UL << 6) | (1UL << 7) | (1UL << 8);
    }

#ifdef MT7922_HOST_TEST
    /* Fake endpoint advances DMA_IDX. Optional suppression of the descriptor
     * writeback tests Linux mt76 ownership semantics independently: DMA_IDX
     * retires the descriptor; DMA_DONE is diagnostic, not the ownership gate. */
    if (!g_mt7922_test_suppress_tx_done &&
        !(g_mt7922_test_suppress_channel_switch_tx && isChannelSwitch)) {
        DmaMmioWrite32(gDmaRuntime.bar0_linear, dmaIndexOffset, queueState->head);
        if (!g_mt7922_test_suppress_tx_writeback)
            desc->ctrl |= MT7922_DMA_DESC_DMA_DONE;
    }
    if (queue == 17UL && !g_mt7922_test_suppress_tx_done &&
        !(g_mt7922_test_suppress_channel_switch_tx && isChannelSwitch)) {
        ULONG rxTail;
        ULONG rxBus;
        ULONG rxOffset;
        ULONG cid;
        ULONG operation;
        ULONG rxRingIndex;
        UCHAR *rxData;
        MT7922_DMA_DESC *rxDesc;
        cid = ((UCHAR *)txBuffer)[36];
#ifdef MT7922_HOST_TEST
        {
            const UCHAR *txFrame;
            const UCHAR *txPayload;
            txFrame = (const UCHAR *)txBuffer;
            txPayload = txFrame +
                ((txFrame[36] == 0U && txFrame[43] == 7U) ? /* any UNI cmd */
                 MT7922_CONNAC_MCU_UNI_TXD_BYTES :
                 MT7922_CONNAC_MCU_TXD_BYTES);
            if (cid == 0xEDU) {
                if (txFrame[41] == MT7922_CONNAC_EXT_MAC_INIT_CTRL)
                    ++g_mt7922_test_mac_enable_seen;
                else if (txFrame[41] == MT7922_CONNAC_EXT_SET_RX_PATH)
                    ++g_mt7922_test_set_rx_path_seen;
                else if (txFrame[41] == MT7922_CONNAC_EXT_CHANNEL_SWITCH)
                    ++g_mt7922_test_channel_switch_seen;
            }
            if (cid == MT7922_CONNAC_CE_SET_CHAN_DOMAIN &&
                ((ULONG)txFrame[32] | ((ULONG)txFrame[33] << 8)) ==
                (MT7922_CONNAC_CHAN_DOMAIN_BYTES + 32UL)) {
                memcpy(g_mt7922_test_last_chan_domain, txPayload,
                       MT7922_CONNAC_CHAN_DOMAIN_BYTES);
                ++g_mt7922_test_chan_domain_seen;
            } else
            if (cid == MT7922_CONNAC_CE_CHIP_CONFIG &&
                ((ULONG)txFrame[32] | ((ULONG)txFrame[33] << 8)) ==
                (MT7922_CONNAC_CHIP_CONFIG_BYTES + 32UL)) {
                memcpy(g_mt7922_test_last_chip_config, txPayload,
                       MT7922_CONNAC_CHIP_CONFIG_BYTES);
                ++g_mt7922_test_chip_config_seen;
            } else if (cid == MT7922_CONNAC_CE_SET_RX_FILTER &&
                       ((ULONG)txFrame[32] | ((ULONG)txFrame[33] << 8)) == 100UL) {
                if (g_mt7922_test_rx_filter_seen == 0UL)
                    memcpy(g_mt7922_test_first_rx_filter, txPayload, 68UL);
                memcpy(g_mt7922_test_last_rx_filter, txPayload, 68UL);
                ++g_mt7922_test_rx_filter_seen;
            } else if (txFrame[34] == 0x24U && txFrame[35] == 0U &&
                       txFrame[43] == 7U) {
                if (txPayload[4] == 0U) {
                    memcpy(g_mt7922_test_last_sniffer_enable, txPayload, 12UL);
                    ++g_mt7922_test_sniffer_enable_seen;
                } else if (txPayload[4] == 1U) {
                    memcpy(g_mt7922_test_last_sniffer_config, txPayload, 20UL);
                    ++g_mt7922_test_sniffer_config_seen;
                }
            }
        }
#endif
        /* RX_FILTER (CE 0x0a) and CHIP_CONFIG (CE 0xca) are fire-and-forget
         * commands in Linux mt76. Do not fabricate RX events for them. */
        if (cid != MT7922_CONNAC_CE_SET_RX_FILTER &&
            cid != MT7922_CONNAC_CE_CHIP_CONFIG) {
            /* After firmware start, Linux receives CE/UNI MCU-WA replies on
             * dedicated q4; only ROM/patch commands use the WM event q3. */
            if (cid == 0x8AUL || cid == 0xEDUL ||
                (((UCHAR *)txBuffer)[36] == 0U &&
                 ((UCHAR *)txBuffer)[43] == 7U)) /* any UNI command */
                rxRingIndex = 4UL;
            else
                rxRingIndex = 3UL;
            rxTail = (rxRingIndex == 4UL) ? gDmaRuntime.rx_wa_tail :
                                           gDmaRuntime.rx_event_tail;
            rxDesc = (MT7922_DMA_DESC *)((char *)gDmaRuntime.descriptor_pool +
                      gDmaRuntime.layout.ring[rxRingIndex].descriptor_offset +
                      rxTail * MT7922_DMA_DESC_BYTES);
            rxBus = rxDesc->buf0;
            rxOffset = rxBus - gDmaRuntime.rx_buffer_physical;
            rxData = (UCHAR *)gDmaRuntime.rx_buffer_pool + rxOffset;
#ifdef MT7922_HOST_TEST
            if (g_mt7922_test_suppress_sniffer_rx &&
                ((UCHAR *)txBuffer)[34] == 0x24U &&
                ((UCHAR *)txBuffer)[35] == 0U &&
                ((UCHAR *)txBuffer)[43] == 7U) {
                /* Leave TX DMA_DONE visible but model a firmware SNIFFER timeout. */
            } else
#endif
            if (cid == 0x07UL && g_mt7922_test_delay_patch_finish_rx) {
                g_mt7922_test_patch_finish_rx_pending = 1;
            } else {
                memset(rxData, 0, MT7922_CONNAC_MCU_RXD_BYTES);
                /* RXD0 as on the G14 (R0.9.1.3 journal 0x380000xx):
                 * length | PKT_TYPE_RX_EVENT(7) << 27. */
                rxData[0] = (UCHAR)MT7922_CONNAC_MCU_RXD_BYTES;
                rxData[3] = (UCHAR)(MT7922_CONNAC_PKT_TYPE_RX_EVENT << 3);
                rxData[29] = ((UCHAR *)txBuffer)[39] & 0x0FU;
                operation = 0xFFFFFFFFUL;
                if (cid == 0x10UL) {
                    const UCHAR *semPayload;
                    semPayload = (const UCHAR *)txBuffer +
                                 MT7922_CONNAC_MCU_TXD_BYTES;
                    operation = (ULONG)semPayload[0] | ((ULONG)semPayload[1] << 8) |
                                ((ULONG)semPayload[2] << 16) | ((ULONG)semPayload[3] << 24);
                    rxData[32] = (operation == 1UL) ? 2U : 3U;
                } else {
                    rxData[32] = 0U;
                }
                rxDesc->ctrl = (MT7922_CONNAC_MCU_RXD_BYTES << MT7922_FW_RX_LENGTH_SHIFT) |
                               MT7922_DMA_DESC_DMA_DONE;
            }
        }
    }
#endif

    /* R0.9.9.7: MCU command from the link service (timer/interrupt context,
     * no waiting allowed): the descriptor is published, the firmware answer
     * arrives as an unsolicited event and the next submit reclaims the slot. */
    if (queue == 17UL && gQ17NoWait) { ++gQ17NoWaitCount; return 0; }

    txDone = 0;
    sampleSlot = 0UL;
    nextSample = 0UL;
    sampleInterval = MT7922_FW_TX_TIMEOUT_ITERS / 8UL;
    if (sampleInterval == 0UL) sampleInterval = 1UL;
    dmaIndex = DmaMmioRead32(gDmaRuntime.bar0_linear, dmaIndexOffset);
    for (i = 0UL; i < MT7922_FW_TX_TIMEOUT_ITERS; ++i) {
        if ((i & 0x03FFUL) == 0UL) {
            DmaSyncForCpu((void *)desc, MT7922_DMA_DESC_BYTES);
            dmaIndex = DmaMmioRead32(gDmaRuntime.bar0_linear, dmaIndexOffset);
            if (diag != 0 && sampleSlot < 8UL && i >= nextSample) {
                diag->ulTxDmaIndexSamples[sampleSlot] = dmaIndex;
                diag->ulTxDescriptorControlSamples[sampleSlot] = desc->ctrl;
                diag->ulTxTimelineHifMisc[sampleSlot] = DmaMmioRead32(
                    gDmaRuntime.bar0_linear, MT7922_WFDMA_EXT_CSR_HIF_MISC);
                diag->ulTxTimelineGloCfg[sampleSlot] = DmaMmioRead32(
                    gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG);
                diag->ulTxTimelinePrefetch[sampleSlot] = DmaMmioRead32(
                    gDmaRuntime.bar0_linear, prefetchOffset);
                diag->ulTxTimelineMcuCmd[sampleSlot] = DmaMmioRead32(
                    gDmaRuntime.bar0_linear, MT7922_MCU_CMD);
                diag->ulTxTimelineMcuIntEvent[sampleSlot] = DmaMmioRead32(
                    gDmaRuntime.bar0_linear, MT7922_MCU_INT_EVENT);
                diag->ulTxTimelineCpuIndex[sampleSlot] = DmaMmioRead32(
                    gDmaRuntime.bar0_linear,
                    ringBase + MT7922_RING_REG_CPU_IDX);
                diag->ulTxPollSampleMask |= (1UL << sampleSlot);
                ++sampleSlot;
                nextSample += sampleInterval;
            }
            /* Linux mt76 cleanup uses DMA_IDX as the ownership boundary.
             * A missing DMA_DONE writeback is logged, but must not block
             * reclamation after hardware has advanced past this descriptor. */
            if (dmaIndex == queueState->head) {
                txDone = 1;
                break;
            }
            Dev32Help_Yield();
        }
    }
    if (diag != 0) {
        diag->ulTxPollIterations = i;
        diag->ulTxDmaSampleCount = sampleSlot;
    }
    DmaSyncForCpu((void *)desc, MT7922_DMA_DESC_BYTES);
    dmaIndex = DmaMmioRead32(gDmaRuntime.bar0_linear, dmaIndexOffset);
    if (dmaIndex == queueState->head)
        txDone = 1;

    /* One short timer-based grace period is permitted for q17 only. Linux
     * mt76 still treats DMA_IDX as the ownership boundary: if it does not
     * reach head, the queue remains owned by the device and is not reclaimed. */
    graceIterations = 0UL;
    graceTimerArmed = 0;
    if (!txDone && queue == 17UL) {
        gDmaTxGraceTimerExpired = 0UL;
        if (Dev32Help_TickCount((void *)DmaTxGraceTimerCallback,
                                MT7922_TX_GRACE_TIMEOUT_TICKS) == 0UL) {
            graceTimerArmed = 1;
            gracePollLimit = 0x01000000UL;
#ifdef MT7922_HOST_TEST
            gracePollLimit = 4096UL;
#endif
            for (graceIterations = 0UL;
                 graceIterations < gracePollLimit &&
                 gDmaTxGraceTimerExpired == 0UL; ++graceIterations) {
                if ((graceIterations & 0x003FUL) == 0UL) {
                    DmaSyncForCpu((void *)desc, MT7922_DMA_DESC_BYTES);
                    dmaIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
                                             dmaIndexOffset);
                    if (dmaIndex == queueState->head) {
                        txDone = 1;
                        break;
                    }
                    Dev32Help_Yield();
                }
            }
            DmaSyncForCpu((void *)desc, MT7922_DMA_DESC_BYTES);
            dmaIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
                                     dmaIndexOffset);
            if (dmaIndex == queueState->head) txDone = 1;
            graceResetRc = Dev32Help_ResetTimer(
                (void *)DmaTxGraceTimerCallback);
            graceTimerArmed = 0;
            if (diag != 0) {
                diag->ulTxGraceStatus = (graceResetRc != 0UL) ? 4UL :
                                         (txDone ? 2UL : 3UL);
            }
        } else if (diag != 0) {
            diag->ulTxGraceStatus = 1UL; /* timer arm failure */
        }
    }
    if (graceTimerArmed)
        (void)Dev32Help_ResetTimer((void *)DmaTxGraceTimerCallback);
    if (diag != 0)
        diag->ulTxGracePollIterations = graceIterations;

    if (diag != 0) {
        diag->ulTxDmaIndexAfter = dmaIndex;
        diag->ulTxDescriptorControl = desc->ctrl;
        diag->ulTxGlobalConfig = DmaMmioRead32(gDmaRuntime.bar0_linear,
                                               MT7922_WFDMA0_GLO_CFG);
        diag->ulTxQueueHead = queueState->head;
        diag->ulTxQueueTail = queueState->tail;
        diag->ulTxQueueQueued = queueState->queued;
        diag->ulTxDescriptorWord0 = desc->buf0; /* memory DWord 0: buf0 */
        diag->ulTxDescriptorWord1 = desc->ctrl; /* memory DWord 1: ctrl */
        diag->ulTxDescriptorWord2 = desc->buf1; /* memory DWord 2: buf1 */
        diag->ulTxDescriptorWord3 = desc->info; /* memory DWord 3: info */
        diag->ulTxRingDescriptorBaseReadback =
            DmaMmioRead32(gDmaRuntime.bar0_linear,
                          ringBase + MT7922_RING_REG_DESC_BASE);
        diag->ulTxRingSizeReadback =
            DmaMmioRead32(gDmaRuntime.bar0_linear,
                          ringBase + MT7922_RING_REG_SIZE);
        diag->ulWfdmaBusyEnable =
            DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_BUSY_ENA);
        diag->ulWfdmaHostIntStatus =
            DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_HOST_INT_STA);
        diag->ulWfdmaResetAfter =
            DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_RST);
        diag->ulMcuCommandState =
            DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_MCU_CMD);
        diag->ulMcuInterruptEvent =
            DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_MCU_INT_EVENT);
        diag->ulTxPrefetchControlAfter =
            DmaMmioRead32(gDmaRuntime.bar0_linear, prefetchOffset);
        diag->ulTxCpuIndexFinal =
            DmaMmioRead32(gDmaRuntime.bar0_linear,
                          ringBase + MT7922_RING_REG_CPU_IDX);
        diag->ulTxRingCpuIndexAfter = diag->ulTxCpuIndexFinal;
        diag->ulTxRingDmaIndexAfter = dmaIndex;
        diag->ulTxRingExtControlAfter = DmaMmioRead32(gDmaRuntime.bar0_linear,
                                                       prefetchOffset);
        diag->ulTxPrefetchCfg0 = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA_PREFETCH_CFG0);
        diag->ulTxPrefetchCfg1 = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA_PREFETCH_CFG1);
        diag->ulTxPrefetchCfg2 = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA_PREFETCH_CFG2);
        diag->ulTxPrefetchCfg3 = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA_PREFETCH_CFG3);
        diag->ulTxWfdmaIntRxPri = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_INT_RX_PRI);
        diag->ulTxWfdmaIntTxPri = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_INT_TX_PRI);
        diag->ulTxHostIntEnable = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_HOST_INT_ENA);
        diag->ulTxPauseRxqTh10 = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH10);
        diag->ulTxPauseRxqTh32 = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH32);
        diag->ulTxPauseRxqTh54 = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH54);
        diag->ulTxPauseRxqTh76 = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH76);
        diag->ulTxDescriptorDmaDone = (desc->ctrl & MT7922_DMA_DESC_DMA_DONE) ? 1UL : 0UL;
        diag->ulTxDescriptorLength = (desc->ctrl >> 16) & 0x3FFFUL; /* SD_LEN0 bytes */
        diag->ulTxSnapshotValidMask |= 0x0000FF00UL;
        if (gDmaRuntime.descriptor_pool != 0 && gDmaRuntime.layout.ring[3].descriptor_count != 0UL) {
            MT7922_DMA_DESC *rxDesc;
            ULONG rxTail;
            rxTail = gDmaRuntime.rx_event_tail;
            rxDesc = (MT7922_DMA_DESC *)((char *)gDmaRuntime.descriptor_pool +
                      gDmaRuntime.layout.ring[3].descriptor_offset +
                      rxTail * MT7922_DMA_DESC_BYTES);
            diag->ulTxRxEventCpuIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
                MT7922_RX_EVENT0_RING_BASE + MT7922_RING_REG_CPU_IDX);
            diag->ulTxRxEventDmaIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
                MT7922_RX_EVENT0_RING_BASE + MT7922_RING_REG_DMA_IDX);
            diag->ulTxRxEventDescControl = rxDesc->ctrl;
            diag->ulTxRxEventDescBuffer = rxDesc->buf0;
            for (rxDescriptorIndex = 0UL; rxDescriptorIndex < 8UL; ++rxDescriptorIndex) {
                rxDesc = (MT7922_DMA_DESC *)((char *)gDmaRuntime.descriptor_pool +
                          gDmaRuntime.layout.ring[3].descriptor_offset +
                          rxDescriptorIndex * MT7922_DMA_DESC_BYTES);
                diag->ulTxRxEventDescControlAll[rxDescriptorIndex] = rxDesc->ctrl;
                diag->ulTxRxEventDescBufferAll[rxDescriptorIndex] = rxDesc->buf0;
            }
            diag->ulTxSnapshotValidMask |= (1UL << 16);
            DmaCaptureTxAllRingRegisters(gDmaRuntime.bar0_linear, diag);
        }
        if (!txDone) {
            diag->ulTxWfdmaHifMisc = DmaMmioRead32(
                gDmaRuntime.bar0_linear, MT7922_WFDMA_EXT_CSR_HIF_MISC);
            diag->ulTxWfdmaGloCfgExt1 = DmaMmioRead32(
                gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG_EXT1);
            diag->ulTxPrefetchGlobal = DmaMmioRead32(
                gDmaRuntime.bar0_linear, MT7922_WFDMA_PREFETCH_CTRL);
            DmaCaptureTxPciStatus(diag);
            DmaCaptureTxPcieStatus(diag);
            DmaCaptureTxOwnership(gDmaRuntime.bar0_linear, diag);
        }
    }
    if (!txDone) return -3;

    if (mt7922_mt76_txq_reclaim(queueState, dmaIndex, &reclaimed) != 0 ||
        reclaimed == 0UL || queueState->queued != 0UL ||
        queueState->tail != queueState->head)
        return -4;
    DevMfence();
    if (isChannelSwitch && length <= MT7922_TX_FORENSIC_FRAME_BYTES) {
        memcpy(gDmaLastGoodChannelSwitchFrame, data, length);
        gDmaLastGoodChannelSwitchFrameLength = length;
        gDmaLastGoodChannelSwitchChannel =
            data[MT7922_CONNAC_MCU_TXD_BYTES];
        gDmaLastGoodChannelSwitchBand =
            data[MT7922_CONNAC_MCU_TXD_BYTES + 10UL];
    }
    return 0;
}

static int DmaRecycleRxRing(ULONG ringIndex, ULONG tail, ULONG bufferBus)
{
    ULONG head;
    ULONG count;
    ULONG ringBus;
    ULONG ringBase;
    ULONG descriptorOffset;
    ULONG *headPtr;
    ULONG *tailPtr;
    MT7922_DMA_DESC *headDesc;
    MT7922_DMA_DESC *tailDesc;

    if (ringIndex != 3UL && ringIndex != 4UL && ringIndex != 5UL) return -1;
    count = gDmaRuntime.layout.ring[ringIndex].descriptor_count;
    if (ringIndex == 3UL) {
        ringBus = gDmaRuntime.layout.rx_event_bus;
        headPtr = &gDmaRuntime.rx_event_head;
        tailPtr = &gDmaRuntime.rx_event_tail;
    } else if (ringIndex == 4UL) {
        ringBus = gDmaRuntime.layout.rx_wa_bus;
        headPtr = &gDmaRuntime.rx_wa_head;
        tailPtr = &gDmaRuntime.rx_wa_tail;
    } else {
        ringBus = gDmaRuntime.layout.rx_data_bus;
        headPtr = &gDmaRuntime.rx_data_head;
        tailPtr = &gDmaRuntime.rx_data_tail;
    }
    ringBase = gDmaRuntime.layout.ring[ringIndex].register_base;
    descriptorOffset = gDmaRuntime.layout.ring[ringIndex].descriptor_offset;
    if (count < 2UL || tail >= count ||
        bufferBus < ringBus ||
        bufferBus >= ringBus + (count - 1UL) * MT7922_DMA_RX_BUFFER_BYTES ||
        ((bufferBus - ringBus) & (MT7922_DMA_RX_BUFFER_BYTES - 1UL)) != 0)
        return -1;
    head = *headPtr;
    if (head >= count || head == tail) return -2;
    headDesc = (MT7922_DMA_DESC *)((char *)gDmaRuntime.descriptor_pool +
               descriptorOffset + head * MT7922_DMA_DESC_BYTES);
    tailDesc = (MT7922_DMA_DESC *)((char *)gDmaRuntime.descriptor_pool +
               descriptorOffset + tail * MT7922_DMA_DESC_BYTES);
    if (headDesc->buf0 != 0UL) return -3;

    headDesc->buf0 = bufferBus;
    headDesc->buf1 = 0UL;
    headDesc->info = 0UL;
    /* Linux mt76_dma_add_rx_buf() reposts RX with SD_LEN0 only. Do not
     * copy LAST_SEC0 from the TX scatter/gather helper into an RX descriptor. */
    headDesc->ctrl = (MT7922_DMA_RX_BUFFER_BYTES << MT7922_DMA_DESC_RX_LEN_SHIFT);
    tailDesc->buf0 = 0UL;
    tailDesc->ctrl = MT7922_DMA_DESC_DMA_DONE;
    tailDesc->buf1 = 0UL;
    tailDesc->info = 0UL;
    DevWbinvd();
    DevMfence();

    head = (head + 1UL) % count;
    *headPtr = head;
    *tailPtr = (tail + 1UL) % count;
    DmaMmioWrite32(gDmaRuntime.bar0_linear,
                   ringBase + MT7922_RING_REG_CPU_IDX, head);
    return 0;
}

/* R0.9.1.3: record one unsolicited MCU event (already DMA-synced, still owned
 * by the CPU). Journals the first 16 events with their first 64 bytes and
 * appends coredump payload (RXD stripped, as Linux
 * mt76_connac_mcu_coredump_event()) to the capture buffer. Returns 1 for a
 * firmware coredump event, 0 otherwise. */
static int DmaRecordUnsolicitedEvent(ULONG ringIndex, const UCHAR *data,
                                     ULONG length)
{
    MT7922_EVENT_JOURNAL_ENTRY *entry;
    MT7922_SCAN_CHANNEL_STATS *stats;
    ULONG i, eid, seq, packed, copy, channel;
    int coredump;

    eid = (length >= MT7922_CONNAC_MCU_RXD_BYTES) ? (ULONG)data[28] : 0xFFUL;
    seq = (length >= MT7922_CONNAC_MCU_RXD_BYTES) ? (ULONG)(data[29] & 0x0FU) : 0xFUL;
    coredump = (length >= MT7922_CONNAC_MCU_RXD_BYTES &&
                eid == MT7922_MCU_EVENT_COREDUMP);
    packed = (ringIndex << 16) | (eid << 8) | seq;
    if (ringIndex == 3UL) ++gDmaRuntime.rx_event_unsolicited;
    else ++gDmaRuntime.rx_wa_unsolicited;
    if (gTxProbe.active) DmaTxProbeRecordEvent(ringIndex, data, length);
    gDmaRuntime.rx_last_unsolicited_event = packed;
    ++gDmaRuntime.unsolicited_total;
    stats = (gDmaSweepActive && gDmaSweepStatsCount != 0UL &&
             gDmaSweepStatsCount <= MT7922_SCAN_STATS_MAX_CHANNELS) ?
        &gDmaSweepStats[gDmaSweepStatsCount - 1UL] : 0;
    channel = (stats != 0) ? stats->ulChannel : 0UL;
    if (stats != 0) {
        ++stats->ulUnsolicitedEvents;
        if (stats->ulFirstUnsolicited == 0UL) stats->ulFirstUnsolicited = packed | 0x80000000UL;
        if (coredump) ++stats->ulCoredumpEvents;
    }
    if (gDmaRuntime.journal_count < MT7922_EVENT_JOURNAL_ENTRIES) {
        entry = &gEventJournal[gDmaRuntime.journal_count];
        memset(entry, 0, sizeof(*entry));
        entry->ulRing = ringIndex;
        entry->ulEid = eid;
        entry->ulSeq = seq;
        entry->ulLength = length;
        entry->ulPktTypeId = (length >= 28UL) ?
            ((ULONG)data[26] | ((ULONG)data[27] << 8)) : 0UL;
        entry->ulQ17Submitted = gDmaRuntime.q17_submitted;
        entry->ulChannel = channel;
        entry->ulOrdinal = gDmaRuntime.unsolicited_total;
        copy = (length < 64UL) ? length : 64UL;
        for (i = 0UL; i < copy; ++i)
            entry->ulRaw[i >> 2] |= (ULONG)data[i] << ((i & 3UL) * 8UL);
        ++gDmaRuntime.journal_count;
    }
    if (coredump) {
        if (gDmaRuntime.coredump_events == 0UL) {
            gDmaRuntime.coredump_first_q17 = gDmaRuntime.q17_submitted;
            gDmaRuntime.coredump_first_channel = channel;
        }
        ++gDmaRuntime.coredump_events;
        gDmaRuntime.firmware_asserted = 1;
        if (length > MT7922_CONNAC_MCU_RXD_BYTES &&
            gDmaRuntime.coredump_bytes < MT7922_COREDUMP_CAPTURE_BYTES) {
            copy = length - MT7922_CONNAC_MCU_RXD_BYTES;
            if (copy > MT7922_COREDUMP_CAPTURE_BYTES - gDmaRuntime.coredump_bytes)
                copy = MT7922_COREDUMP_CAPTURE_BYTES - gDmaRuntime.coredump_bytes;
            memcpy(gCoredumpCapture + gDmaRuntime.coredump_bytes,
                   data + MT7922_CONNAC_MCU_RXD_BYTES, copy);
            gDmaRuntime.coredump_bytes += copy;
        }
    }
    return coredump;
}

/* R0.9.1.2: inspect one completed MCU event descriptor at the software
 * tail of ring 3 (WM event) or ring 4 (post-download MCU RX). Linux NAPI
 * drains both rings continuously; this polled driver must not leave stale
 * events behind. When expectedSequence is nonzero and the event carries that
 * sequence, *matched is set and the descriptor is recycled as the reply.
 * Return: 1 = one descriptor consumed, 0 = ring empty, <0 = descriptor error. */
static int DmaConsumeMcuEvent(ULONG ringIndex, UCHAR expectedSequence,
                              int *matched, UCHAR *eventEid)
{
    ULONG ringCount, tail, ctrl, length, bufferBus, bufferOffset;
    ULONG ringBus, descriptorOffset;
    ULONG *tailPtr;
    MT7922_DMA_DESC *desc;
    UCHAR *eventData;

    if (matched != 0) *matched = 0;
    if (ringIndex != 3UL && ringIndex != 4UL) return -1;
    if (gDmaRuntime.descriptor_pool == 0 || gDmaRuntime.rx_buffer_pool == 0)
        return -1;
    ringCount = gDmaRuntime.layout.ring[ringIndex].descriptor_count;
    descriptorOffset = gDmaRuntime.layout.ring[ringIndex].descriptor_offset;
    ringBus = (ringIndex == 4UL) ? gDmaRuntime.layout.rx_wa_bus :
                                   gDmaRuntime.layout.rx_event_bus;
    tailPtr = (ringIndex == 4UL) ? &gDmaRuntime.rx_wa_tail :
                                   &gDmaRuntime.rx_event_tail;
    tail = *tailPtr;
    if (ringCount < 2UL || tail >= ringCount) return -1;
    desc = (MT7922_DMA_DESC *)((char *)gDmaRuntime.descriptor_pool +
           descriptorOffset + tail * MT7922_DMA_DESC_BYTES);
    DmaSyncForCpu((void *)desc, MT7922_DMA_DESC_BYTES);
    ctrl = desc->ctrl;
    if ((ctrl & MT7922_DMA_DESC_DMA_DONE) == 0UL) return 0;
    length = (ctrl & MT7922_FW_RX_LENGTH_MASK) >> MT7922_FW_RX_LENGTH_SHIFT;
    bufferBus = desc->buf0;
    if (bufferBus < ringBus ||
        bufferBus >= ringBus + (ringCount - 1UL) * MT7922_DMA_RX_BUFFER_BYTES ||
        ((bufferBus - ringBus) & (MT7922_DMA_RX_BUFFER_BYTES - 1UL)) != 0UL) {
        DmaRxBadNote(1UL, tail, ctrl, bufferBus);
        return -2;
    }
    if (length > MT7922_DMA_RX_BUFFER_BYTES) {
        DmaRxBadNote(2UL, tail, ctrl, bufferBus);       /* R0.9.5.2: skip */
        if (DmaRecycleRxRing(ringIndex, tail, bufferBus) != 0) return -3;
        return 1;
    }
    bufferOffset = bufferBus - gDmaRuntime.rx_buffer_physical;
    if (bufferOffset > MT7922_DMA_RX_POOL_BYTES - MT7922_DMA_RX_BUFFER_BYTES)
        return -2;
    eventData = (UCHAR *)gDmaRuntime.rx_buffer_pool + bufferOffset;
    if (length != 0UL) DmaSyncForCpu(eventData, length);
    if (ringIndex == 4UL && !DmaRxIsMcuEvent(eventData, length)) {
        /* R0.9.2.0: TXS / TX-free / normal frame on the MCU-WA ring. */
        DmaTxProbeAux(ringIndex, eventData, length);
        if (DmaRecycleRxRing(ringIndex, tail, bufferBus) != 0) return -3;
        return 1;
    }
    if (length >= MT7922_CONNAC_MCU_RXD_BYTES) {
        if (eventEid != 0) *eventEid = eventData[28];
        /* A coredump fragment is never a command reply, whatever its seq. */
        if (expectedSequence != 0U && matched != 0 &&
            (ULONG)eventData[28] != MT7922_MCU_EVENT_COREDUMP &&
            (eventData[29] & 0x0FU) == (expectedSequence & 0x0FU))
            *matched = 1;
    }
    if (matched == 0 || *matched == 0)
        (void)DmaRecordUnsolicitedEvent(ringIndex, eventData, length);
    if (DmaRecycleRxRing(ringIndex, tail, bufferBus) != 0) return -3;
    return 1;
}

/* Drain up to maxEntries unsolicited events. Only legal while no MCU reply
 * is outstanding; every MCU command in this driver is synchronous. */
static int DmaDrainMcuEventRing(ULONG ringIndex, ULONG maxEntries)
{
    ULONG n;
    int rc;
    for (n = 0UL; n < maxEntries; ++n) {
        rc = DmaConsumeMcuEvent(ringIndex, 0U, 0, 0);
        if (rc < 0) return rc;
        if (rc == 0) break;
    }
    return (int)n;
}

static void DmaCaptureMcuRxSnapshot(MT7922_FW_IOCTL_PACKET *diag)
{
    ULONG i;
    ULONG ringIndex;
    ULONG ringBase;
    ULONG ringCount;
    ULONG ringTail;
    ULONG descOffset;
    MT7922_DMA_DESC *desc;

    if (diag == 0 || gDmaRuntime.descriptor_pool == 0 ||
        gDmaRuntime.bar0_linear == 0) return;
    ringIndex = gDmaRuntime.rx_wait_ring;
    if (ringIndex != 3UL && ringIndex != 4UL) return;
    ringCount = gDmaRuntime.layout.ring[ringIndex].descriptor_count;
    if (ringCount < 2UL) return;
    ringBase = gDmaRuntime.layout.ring[ringIndex].register_base;
    ringTail = (ringIndex == 4UL) ? gDmaRuntime.rx_wa_tail :
                                   gDmaRuntime.rx_event_tail;
    diag->ulTxRxEventCpuIndex = DmaMmioRead32(
        gDmaRuntime.bar0_linear, ringBase + MT7922_RING_REG_CPU_IDX);
    diag->ulTxRxEventDmaIndex = DmaMmioRead32(
        gDmaRuntime.bar0_linear, ringBase + MT7922_RING_REG_DMA_IDX);
    descOffset = gDmaRuntime.layout.ring[ringIndex].descriptor_offset;
    for (i = 0UL; i < 8UL && i < ringCount; ++i) {
        desc = (MT7922_DMA_DESC *)((char *)gDmaRuntime.descriptor_pool +
               descOffset + i * MT7922_DMA_DESC_BYTES);
        DmaSyncForCpu((void *)desc, MT7922_DMA_DESC_BYTES);
        diag->ulTxRxEventDescControlAll[i] = desc->ctrl;
        diag->ulTxRxEventDescBufferAll[i] = desc->buf0;
    }
    if (ringTail < ringCount) {
        desc = (MT7922_DMA_DESC *)((char *)gDmaRuntime.descriptor_pool +
               descOffset + ringTail * MT7922_DMA_DESC_BYTES);
        DmaSyncForCpu((void *)desc, MT7922_DMA_DESC_BYTES);
        diag->ulTxRxEventDescControl = desc->ctrl;
        diag->ulTxRxEventDescBuffer = desc->buf0;
    }
    diag->ulTxSnapshotValidMask |= (1UL << 16);
}

static int DmaWaitMcuResponse(UCHAR sequence,
                              enum MT7922_FW_COMMAND command,
                              const UCHAR *requestPayload,
                              ULONG requestLength,
                              UCHAR *responseCode,
                              UCHAR *responsePayload, ULONG responseCapacity,
                              ULONG *responseLength,
                              MT7922_FW_IOCTL_PACKET *diag)
{
    ULONG i;
    ULONG loopLimit;
    ULONG tail;
    ULONG ctrl;
    ULONG length;
    ULONG bufferBus;
    ULONG bufferOffset;
    ULONG pollCount;
    ULONG discardedCount;
    ULONG lastSequence;
    ULONG lastEid;
    ULONG lastExtEid;
    ULONG lastLength;
    ULONG lastDescIndex;
    ULONG lastDescControl;
    ULONG lastBufferBus;
    ULONG ringIndex;
    ULONG ringCount;
    ULONG ringBus;
    ULONG ringDescOffset;
    ULONG *ringTailPtr;
    MT7922_DMA_DESC *desc;
    UCHAR *response;
    UCHAR code;
    int rc;
    int timerArmed;

    if (!gDmaRuntime.running || !gDmaRuntime.dma_address_checked ||
        gDmaRuntime.rx_buffer_pool == 0 || responseCode == 0) return -1;
    if (responseLength != 0) *responseLength = 0UL;

    /* Linux mt7921 PCI allocates the WM event ring for firmware-download
     * events, then a separate MCU-WA ring at 0x540 for post-download MCU RX.
     * GET_NIC_CAPABILITY is the first post-download capability transaction. */
    ringIndex = (command >= MT7922_FW_CMD_GET_NIC_CAPABILITY) ? 4UL : 3UL;
    ringCount = gDmaRuntime.layout.ring[ringIndex].descriptor_count;
    ringDescOffset = gDmaRuntime.layout.ring[ringIndex].descriptor_offset;
    ringBus = (ringIndex == 4UL) ? gDmaRuntime.layout.rx_wa_bus :
                                   gDmaRuntime.layout.rx_event_bus;
    ringTailPtr = (ringIndex == 4UL) ? &gDmaRuntime.rx_wa_tail :
                                      &gDmaRuntime.rx_event_tail;
    gDmaRuntime.rx_wait_ring = ringIndex;

    pollCount = 0UL;
    discardedCount = 0UL;
    lastSequence = 0UL;
    lastEid = 0UL;
    lastExtEid = 0UL;
    lastLength = 0UL;
    lastDescIndex = *ringTailPtr;
    lastDescControl = 0UL;
    lastBufferBus = 0UL;
    if (diag != 0) {
        diag->ulRxWaitTimeoutTicks = MT7922_FW_MCU_RESPONSE_TIMEOUT_TICKS;
        diag->ulRxWaitPollCount = 0UL;
        diag->ulRxWaitDiscardedCount = 0UL;
        diag->ulRxWaitLastSequence = 0UL;
        diag->ulRxWaitLastEid = 0UL;
        diag->ulRxWaitLastExtEid = 0UL;
        diag->ulRxWaitLastLength = 0UL;
        diag->ulRxWaitLastDescIndex = *ringTailPtr;
        diag->ulRxWaitLastDescControl = 0UL;
        diag->ulRxWaitLastBufferBus = 0UL;
    }

    /* Linux mt7921 PCI sets mcu.timeout = 3 * HZ. Do not approximate that
     * deadline with a CPU-dependent loop count: use 96 OS/2 ticks (~3.07 s). */
    gDmaMcuResponseTimerExpired = 0UL;
    timerArmed = (Dev32Help_TickCount((void *)DmaMcuResponseTimerCallback,
                                      MT7922_FW_MCU_RESPONSE_TIMEOUT_TICKS) == 0UL);
    if (!timerArmed) ++gTimerArmFails;                  /* R0.9.5.4 */
    if (diag != 0 && diag->ulOperation == MT7922_FW_IOCTL_OP_RX_PROBE) {
        diag->ulRxProbeMcuWaitTimeoutReason = timerArmed ?
            MT7922_RX_PROBE_TIMEOUT_NONE :
            MT7922_RX_PROBE_TIMEOUT_TIMER_ARM_FAILED;
    }
    /* If the timer was armed, it is the authoritative ~3.07 s deadline.
     * The separate emergency limit is intentionally much larger than the
     * old CPU-speed-dependent 0x10000000 guard. If timer setup failed, keep
     * the finite legacy fallback and report TIMER_ARM_FAILED, not SPIN_GUARD.
     */
    loopLimit = timerArmed ? MT7922_FW_MCU_RESPONSE_EMERGENCY_LIMIT :
                             MT7922_FW_MCU_RESPONSE_SPIN_LIMIT;
    rc = -4;
    for (i = 0UL; i < loopLimit; ++i) {
        /* Poll in small batches. Crucially, invalidate/write back the CPU
         * cache BEFORE reading the RX descriptor: the device may update it
         * after an earlier CPU read cached the old DMA_DONE-clear value. */
        if ((i & 0x03FFUL) == 0UL) {
            Dev32Help_Yield();
            /* R0.9.1.2: after firmware start the reply belongs to ring 4,
             * but ring 3 must not silently fill. A matching sequence on ring 3
             * is accepted for commands without a response body. */
            if (ringIndex == 4UL) {
                int secondaryMatched;
                int secondaryRc;
                secondaryRc = DmaConsumeMcuEvent(3UL, sequence,
                                                 &secondaryMatched, 0);
                if (secondaryRc < 0) {
                    rc = -2;
                    break;
                }
                if (gDmaRuntime.firmware_asserted) {
                    rc = -50;
                    break;
                }
                if (secondaryMatched) {
                    if (command == MT7922_FW_CMD_GET_NIC_CAPABILITY ||
                        command == MT7922_FW_CMD_EFUSE_ACCESS) {
                        rc = -6; /* body would be lost: report, never guess */
                        break;
                    }
                    *responseCode = 0U;
                    rc = mt7922_connac_map_response(command, requestPayload,
                                                     requestLength, 0U);
                    rc = (rc < 0) ? (-20 + rc) : rc;
                    lastDescIndex = 0xFFFF0003UL; /* reply taken from ring 3 */
                    break;
                }
            }
            tail = *ringTailPtr;
            if (tail >= ringCount) {
                rc = -2;
                break;
            }
            desc = (MT7922_DMA_DESC *)((char *)gDmaRuntime.descriptor_pool +
                   ringDescOffset + tail * MT7922_DMA_DESC_BYTES);
            DmaSyncForCpu((void *)desc, MT7922_DMA_DESC_BYTES);
            ctrl = desc->ctrl;
            ++pollCount;
            lastDescIndex = tail;
            lastDescControl = ctrl;
            lastBufferBus = desc->buf0;

#ifdef MT7922_HOST_TEST
            /* Model a ROM response that arrives only after the first cache
             * refreshes; this guards against reverting to a one-shot read. */
            if (command == MT7922_FW_CMD_PATCH_FINISH &&
                g_mt7922_test_patch_finish_rx_pending &&
                pollCount >= g_mt7922_test_patch_finish_delay_polls) {
                ULONG rxBus;
                ULONG rxOffset;
                UCHAR *rxData;
                rxBus = desc->buf0;
                rxOffset = rxBus - gDmaRuntime.rx_buffer_physical;
                rxData = (UCHAR *)gDmaRuntime.rx_buffer_pool + rxOffset;
                memset(rxData, 0, MT7922_CONNAC_MCU_RXD_BYTES);
                rxData[29] = (UCHAR)(sequence & 0x0FU);
                rxData[32] = 0U;
                desc->ctrl = (MT7922_CONNAC_MCU_RXD_BYTES << MT7922_FW_RX_LENGTH_SHIFT) |
                             MT7922_DMA_DESC_DMA_DONE;
                g_mt7922_test_patch_finish_rx_pending = 0;
                DmaSyncForCpu((void *)desc, MT7922_DMA_DESC_BYTES);
                ctrl = desc->ctrl;
            }
#endif

            if (ctrl & MT7922_DMA_DESC_DMA_DONE) {
                length = (ctrl & MT7922_FW_RX_LENGTH_MASK) >> MT7922_FW_RX_LENGTH_SHIFT;
                bufferBus = desc->buf0;
                if (bufferBus < ringBus ||
                    bufferBus >= ringBus +
                                 (ringCount - 1UL) * MT7922_DMA_RX_BUFFER_BYTES) {
                    DmaRxBadNote(1UL, tail, ctrl, bufferBus);
                    rc = -2;
                    break;
                }
                if (length < MT7922_CONNAC_MCU_RXD_BYTES ||
                    length > MT7922_DMA_RX_BUFFER_BYTES) {
                    /* R0.9.5.2: skip an unusable event, keep waiting.
                       R0.9.5.3: a short TX-free/TXS record on ring 4 is
                       handed to the TX status path (returns TX0 slots). */
                    DmaRxShortRecord(ringIndex, tail, ctrl, bufferBus, length);
                    if (DmaRecycleRxRing(ringIndex, tail, bufferBus) != 0) {
                        rc = -3;
                        break;
                    }
                    continue;
                }
                bufferOffset = bufferBus - gDmaRuntime.rx_buffer_physical;
                if (bufferOffset > MT7922_DMA_RX_POOL_BYTES - MT7922_DMA_RX_BUFFER_BYTES) {
                    rc = -2;
                    break;
                }
                response = (UCHAR *)gDmaRuntime.rx_buffer_pool + bufferOffset;
                DmaSyncForCpu(response, length);
                lastSequence = (ULONG)(response[29] & 0x0FU);
                lastEid = response[28];
                lastExtEid = response[32];
                lastLength = length;
                lastDescControl = ctrl;
                lastBufferBus = bufferBus;
                if (ringIndex == 4UL && !DmaRxIsMcuEvent(response, length)) {
                    /* R0.9.2.0: never match a TXS/TX-free/normal packet. */
                    DmaTxProbeAux(ringIndex, response, length);
                    ++discardedCount;
                    if (DmaRecycleRxRing(ringIndex, tail, bufferBus) != 0) {
                        rc = -3;
                        break;
                    }
                    rc = -4;
                    continue;
                }
                if (ringIndex == 4UL && (ULONG)response[28] == MT7922_MCU_EVENT_COREDUMP) {
                    /* R0.9.1.3: firmware assert. Capture, recycle, stop now
                     * instead of discarding coredump fragments for 3 s. */
                    (void)DmaRecordUnsolicitedEvent(ringIndex, response, length);
                    ++discardedCount;
                    if (DmaRecycleRxRing(ringIndex, tail, bufferBus) != 0) {
                        rc = -3;
                        break;
                    }
                    rc = -50;
                    break;
                }
                rc = mt7922_connac_parse_response(response, length, sequence,
                                                   command, &code);
                if (rc == -2) {
                    ++discardedCount;
                    if (ringIndex == 4UL)
                        (void)DmaRecordUnsolicitedEvent(ringIndex, response, length);
                    if (DmaRecycleRxRing(ringIndex, tail, bufferBus) != 0) {
                        rc = -3;
                        break;
                    }
                    rc = -4;
                } else if (rc != 0) {
                    rc = -2;
                    break;
                } else {
                    if (command == MT7922_FW_CMD_GET_NIC_CAPABILITY ||
                        command == MT7922_FW_CMD_EFUSE_ACCESS) {
                        ULONG bodyLength;
                        bodyLength = (length >= MT7922_CONNAC_MCU_RXD_BYTES) ?
                            length - MT7922_CONNAC_MCU_RXD_BYTES : 0UL;
                        if (responsePayload == 0 || responseLength == 0 ||
                            bodyLength > responseCapacity ||
                            (command == MT7922_FW_CMD_EFUSE_ACCESS && bodyLength < 24UL)) {
                            rc = -6;
                            break;
                        }
                        memcpy(responsePayload, response + MT7922_CONNAC_MCU_RXD_BYTES,
                               bodyLength);
                        *responseLength = bodyLength;
                    }
                    if (DmaRecycleRxRing(ringIndex, tail, bufferBus) != 0) {
                        rc = -3;
                        break;
                    }
                    *responseCode = code;
                    rc = mt7922_connac_map_response(command, requestPayload,
                                                     requestLength, code);
                    rc = (rc < 0) ? (-20 + rc) : rc;
                    break;
                }
            }
            if (timerArmed && gDmaMcuResponseTimerExpired != 0UL) break;
        }
        if (timerArmed && gDmaMcuResponseTimerExpired != 0UL) break;
    }

    if (rc == -4 &&
        ((timerArmed && gDmaMcuResponseTimerExpired != 0UL) ||
         i >= loopLimit))
        rc = -5; /* real timer deadline or independent emergency guard */
    if (timerArmed &&
        Dev32Help_ResetTimer((void *)DmaMcuResponseTimerCallback) != 0UL &&
        rc == 0)
        rc = -5;

    if (diag != 0) {
        if (diag->ulOperation == MT7922_FW_IOCTL_OP_RX_PROBE && rc != 0) {
            if (!timerArmed)
                diag->ulRxProbeMcuWaitTimeoutReason =
                    MT7922_RX_PROBE_TIMEOUT_TIMER_ARM_FAILED;
            else if (gDmaMcuResponseTimerExpired != 0UL)
                diag->ulRxProbeMcuWaitTimeoutReason =
                    MT7922_RX_PROBE_TIMEOUT_TIMER_EXPIRED;
            else if (i >= loopLimit)
                diag->ulRxProbeMcuWaitTimeoutReason =
                    MT7922_RX_PROBE_TIMEOUT_SPIN_GUARD;
        }
        diag->ulRxWaitPollCount = pollCount;
        diag->ulRxWaitDiscardedCount = discardedCount;
        diag->ulRxWaitLastSequence = lastSequence;
        diag->ulRxWaitLastEid = lastEid;
        diag->ulRxWaitLastExtEid = lastExtEid;
        diag->ulRxWaitLastLength = lastLength;
        diag->ulRxWaitLastDescIndex = lastDescIndex;
        diag->ulRxWaitLastDescControl = lastDescControl;
        diag->ulRxWaitLastBufferBus = lastBufferBus;
        DmaCaptureMcuRxSnapshot(diag);
    }
    return rc;
}

static int DmaSendMcuCommand(enum MT7922_FW_COMMAND command,
                             const UCHAR *payload, ULONG length,
                             UCHAR *sequenceOut, UCHAR *responseCode,
                             UCHAR *responsePayload, ULONG responseCapacity,
                             ULONG *responseLength,
                             MT7922_FW_IOCTL_PACKET *diag)
{
    UCHAR *frame;
    ULONG frameLength;
    UCHAR sequence;
    int rc;
    if (gDmaRuntime.firmware_asserted) return -50; /* firmware coredumping */
    sequence = (UCHAR)((gDmaRuntime.mcu_sequence % 15U) + 1U);
    gDmaRuntime.mcu_sequence = sequence;
    frame = gDmaMcuCommandFrame;
    rc = mt7922_connac_build_mcu_frame(frame, MT7922_CONNAC_MCU_FRAME_MAX, command,
                                       sequence, payload, length, &frameLength);
    if (rc != 0) return -10;
    if (sequenceOut != 0) *sequenceOut = sequence;
    rc = DmaSubmitTx(17UL, frame, frameLength, diag);
    if (rc != 0) return -30 + rc;
    if (responseCode != 0)
        return DmaWaitMcuResponse(sequence, command, payload, length, responseCode,
                                  responsePayload, responseCapacity, responseLength, diag);
    return 0;
}

static int DmaRxProbeSend(MT7922_FW_IOCTL_PACKET *diag,
                          enum MT7922_FW_COMMAND command,
                          const UCHAR *payload, ULONG length, int waitResponse,
                          ULONG stage)
{
    UCHAR sequence;
    UCHAR responseCode;
    ULONG responseLength;
    int rc;

    sequence = 0U;
    responseCode = 0U;
    responseLength = 0UL;
    if (diag != 0) {
        diag->ulRxProbeStage = stage;
        diag->ulRxProbeLastCommand = (ULONG)command;
        diag->ulRxProbeCommandResult = 0xFFFFFFFFUL;
        diag->ulRxProbeCommandSequence = 0UL;
        diag->ulRxProbeCommandResponse = 0UL;
        diag->ulRxProbeCommandQueue = 17UL;
        diag->ulRxProbeMcuWaitTimeoutReason = MT7922_RX_PROBE_TIMEOUT_NONE;
    }
    rc = DmaSendMcuCommand(command, payload, length, &sequence,
                           waitResponse ? &responseCode : 0,
                           0, 0UL, &responseLength, diag);
    if (diag != 0) {
        diag->ulSequence = sequence;
        diag->ulResponseCode = responseCode;
        diag->ulQueue = 17UL;
        diag->ulRxProbeCommandSequence = (ULONG)sequence;
        diag->ulRxProbeCommandResponse = (ULONG)responseCode;
        diag->ulRxProbeCommandResult = (ULONG)rc;
        diag->ulRxProbeMcuWaitPolls = waitResponse ?
            diag->ulRxWaitPollCount : 0UL;
        if (!waitResponse)
            diag->ulRxProbeMcuWaitTimeoutReason =
                MT7922_RX_PROBE_TIMEOUT_NONE;
        if (rc == -4 || rc == -5)
            diag->ulRxProbeTimeoutReason =
                MT7922_RX_PROBE_TIMEOUT_MCU_RESPONSE;
    }
    return rc;
}

/* Poll the already-programmed RX_DATA0/q5 ring.  This is a diagnostic
 * one-shot capture path; it does not expose packets to NDIS and does not
 * enable device interrupts. The copied bytes start at the hardware RXD. */
static void DmaRecordRxProbeTimeline(MT7922_FW_IOCTL_PACKET *diag,
                                     ULONG ringBase, ULONG descControl,
                                     ULONG elapsedTicks)
{
    ULONG slot;
    slot = diag->ulRxProbeTimelineSampleCount;
    if (slot >= 8UL) return;
    diag->ulRxProbeTimelineDmaIndex[slot] = DmaMmioRead32(
        gDmaRuntime.bar0_linear, ringBase + MT7922_RING_REG_DMA_IDX);
    diag->ulRxProbeTimelineCpuIndex[slot] = DmaMmioRead32(
        gDmaRuntime.bar0_linear, ringBase + MT7922_RING_REG_CPU_IDX);
    diag->ulRxProbeTimelineHead[slot] = gDmaRuntime.rx_data_head;
    diag->ulRxProbeTimelineTail[slot] = gDmaRuntime.rx_data_tail;
    diag->ulRxProbeTimelineDescControl[slot] = descControl;
    diag->ulRxProbeTimelineGloCfg[slot] = DmaMmioRead32(
        gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG);
    diag->ulRxProbeTimelineHifMisc[slot] = DmaMmioRead32(
        gDmaRuntime.bar0_linear, MT7922_WFDMA_EXT_CSR_HIF_MISC);
    diag->ulRxProbeTimelineElapsedTicks[slot] = elapsedTicks;
    diag->ulRxProbeTimelineSampleCount = slot + 1UL;
}


/* Drain MCU-WA RX ring 4 while q5 is running. Scan completion is an
 * unsolicited Connac2 event (RXD EID 0x0d). The firmware scan IOCTL is
 * serialized and no other MCU command is outstanding during this pump, so
 * unrelated events can be recycled here without stealing a command reply. */
static int DmaPollScanDoneEvent(void)
{
    ULONG ringCount, tail, ctrl, length, bufferBus, bufferOffset;
    ULONG ringBus, descriptorOffset;
    MT7922_DMA_DESC *desc;
    UCHAR *eventData;

    if (!gDmaScanActive || gDmaScanDone) return 0;
    ringCount = gDmaRuntime.layout.ring[4].descriptor_count;
    descriptorOffset = gDmaRuntime.layout.ring[4].descriptor_offset;
    ringBus = gDmaRuntime.layout.rx_wa_bus;
    tail = gDmaRuntime.rx_wa_tail;
    if (ringCount < 2UL || tail >= ringCount) return -1;

    desc = (MT7922_DMA_DESC *)((char *)gDmaRuntime.descriptor_pool +
           descriptorOffset + tail * MT7922_DMA_DESC_BYTES);
    DmaSyncForCpu((void *)desc, MT7922_DMA_DESC_BYTES);
    ctrl = desc->ctrl;
    if ((ctrl & MT7922_DMA_DESC_DMA_DONE) == 0UL) return 0;

    length = (ctrl & MT7922_FW_RX_LENGTH_MASK) >> MT7922_FW_RX_LENGTH_SHIFT;
    bufferBus = desc->buf0;
    if (bufferBus < ringBus ||
        bufferBus >= ringBus + (ringCount - 1UL) * MT7922_DMA_RX_BUFFER_BYTES ||
        ((bufferBus - ringBus) & (MT7922_DMA_RX_BUFFER_BYTES - 1UL)) != 0UL) {
        DmaRxBadNote(1UL, tail, ctrl, bufferBus);
        return -2;
    }
    if (length < MT7922_CONNAC_MCU_RXD_BYTES || length > MT7922_DMA_RX_BUFFER_BYTES) {
        DmaRxShortRecord(4UL, tail, ctrl, bufferBus, length);   /* R0.9.5.3 */
        if (DmaRecycleRxRing(4UL, tail, bufferBus) != 0) return -3;
        return 1;
    }
    bufferOffset = bufferBus - gDmaRuntime.rx_buffer_physical;
    if (bufferOffset > MT7922_DMA_RX_POOL_BYTES - MT7922_DMA_RX_BUFFER_BYTES)
        return -2;
    eventData = (UCHAR *)gDmaRuntime.rx_buffer_pool + bufferOffset;
    DmaSyncForCpu(eventData, length);

    if (eventData[28] == 0x0DU) { /* MCU_EVENT_SCAN_DONE */
        gDmaScanDone = 1UL;
    }
    if (DmaRecycleRxRing(4UL, tail, bufferBus) != 0) return -3;
    return 1;
}

static int DmaPollRxDataEx(MT7922_FW_IOCTL_PACKET *diag, ULONG timeoutMs,
                            int beaconOnly, ULONG expectedChannel, int batchMode)
{
    ULONG i, tail, ctrl, length, bufferBus, bufferOffset;
    ULONG pollCount, timeoutTicks, ringCount, descriptorOffset;
    ULONG lastDescIndex, lastDescControl, lastBufferBus, ringBus, ringBase;
    ULONG timerResetRc, sampleSlot, elapsedTicks, nextSampleTargetTicks;
    ULONG sampleTimerInterval;
    ULONG batchCount, batchBytes;
    MT7922_DMA_DESC *desc;
    UCHAR *rxData;
    int timerArmed, timerResetFailed, scanDoneDrain, rc;

    if (diag == 0 || !gDmaRuntime.running ||
        !gDmaRuntime.dma_address_checked ||
        gDmaRuntime.descriptor_pool == 0 ||
        gDmaRuntime.rx_buffer_pool == 0 ||
        timeoutMs < ((gScanFastDwell != 0UL) ? 100UL : 1000UL) ||   /* R0.9.5.1 */
        timeoutMs > 60000UL) return -1;

    ringCount = gDmaRuntime.layout.ring[5].descriptor_count;
    descriptorOffset = gDmaRuntime.layout.ring[5].descriptor_offset;
    ringBus = gDmaRuntime.layout.rx_data_bus;
    ringBase = MT7922_RX_DATA0_RING_BASE;
    if (ringCount < 2UL || gDmaRuntime.rx_data_tail >= ringCount ||
        gDmaRuntime.rx_data_head >= ringCount) {
        DmaRxBadNote(3UL, gDmaRuntime.rx_data_tail, gDmaRuntime.rx_data_head, ringCount);
        return -2;
    }

    diag->ulRxProbeStage = MT7922_RX_PROBE_STAGE_DATA_POLL;
    diag->ulQueue = 5UL;
    diag->ulRxProbeTimeoutReason = MT7922_RX_PROBE_TIMEOUT_NONE;
    diag->ulRxProbeTimeoutTicksRequested = (timeoutMs + 31UL) / 32UL;
    diag->ulRxProbeDataPollIterations = 0UL;
    diag->ulRxProbeDataPollSamples = 0UL;
    diag->ulRxProbeDmaDoneCount = 0UL;
    diag->ulRxProbeTimelineSampleCount = 0UL;
    diag->ulRxProbeRecycleCount = 0UL;
    diag->ulRxProbeRecycleFailCount = 0UL;
    for (i = 0UL; i < 8UL; ++i) {
        diag->ulRxProbeTimelineDmaIndex[i] = 0UL;
        diag->ulRxProbeTimelineCpuIndex[i] = 0UL;
        diag->ulRxProbeTimelineHead[i] = 0UL;
        diag->ulRxProbeTimelineTail[i] = 0UL;
        diag->ulRxProbeTimelineDescControl[i] = 0UL;
        diag->ulRxProbeTimelineGloCfg[i] = 0UL;
        diag->ulRxProbeTimelineHifMisc[i] = 0UL;
        diag->ulRxProbeTimelineElapsedTicks[i] = 0UL;
    }
    diag->ulRxProbeRingDescBase = DmaMmioRead32(
        gDmaRuntime.bar0_linear, ringBase + MT7922_RING_REG_DESC_BASE);
    diag->ulRxProbeRingSize = DmaMmioRead32(
        gDmaRuntime.bar0_linear, ringBase + MT7922_RING_REG_SIZE);
    diag->ulRxProbeCpuIndexBefore = DmaMmioRead32(
        gDmaRuntime.bar0_linear, ringBase + MT7922_RING_REG_CPU_IDX);
    diag->ulRxProbeDmaIndexBefore = DmaMmioRead32(
        gDmaRuntime.bar0_linear, ringBase + MT7922_RING_REG_DMA_IDX);

    timeoutTicks = diag->ulRxProbeTimeoutTicksRequested;
    if (timeoutTicks == 0UL) timeoutTicks = 1UL;
    diag->ulRxProbeLastDescIndex = gDmaRuntime.rx_data_tail;
    diag->ulRxProbeLastDescControl = 0UL;
    diag->ulRxProbeLastBufferBus = 0UL;
    diag->ulPayloadLength = 0UL;
    gDmaRuntime.rx_wait_ring = 5UL;

    pollCount = 0UL;
    batchCount = 0UL;
    batchBytes = 0UL;
    lastDescIndex = gDmaRuntime.rx_data_tail;
    desc = (MT7922_DMA_DESC *)((char *)gDmaRuntime.descriptor_pool +
           descriptorOffset + lastDescIndex * MT7922_DMA_DESC_BYTES);
    DmaSyncForCpu((void *)desc, MT7922_DMA_DESC_BYTES);
    lastDescControl = desc->ctrl;
    lastBufferBus = desc->buf0;
    diag->ulRxProbeLastDescControl = lastDescControl;
    diag->ulRxProbeLastBufferBus = lastBufferBus;
    gDmaRxDataSampleDue = 0UL;
    gDmaRxDataTimerExpired = 0UL;
    timerArmed = 0;
    timerResetFailed = 0;
    scanDoneDrain = 0;

    /* Sample zero is the baseline. Seven one-shot OS/2 timers then divide
     * the requested timeout into seven near-equal intervals. This is based
     * on timer ticks, never on CPU-dependent spin iteration estimates. */
    sampleSlot = 0UL;
    elapsedTicks = 0UL;
    DmaRecordRxProbeTimeline(diag, ringBase, lastDescControl, elapsedTicks);
    sampleSlot = diag->ulRxProbeTimelineSampleCount;
    nextSampleTargetTicks = (timeoutTicks + 6UL) / 7UL;
    if (nextSampleTargetTicks == 0UL) nextSampleTargetTicks = 1UL;
    sampleTimerInterval = nextSampleTargetTicks;
    if (Dev32Help_TickCount((void *)DmaRxDataSampleTimerCallback,
                            sampleTimerInterval) == 0UL)
        timerArmed = 1;
    else {
        ++gTimerArmFails;                                /* R0.9.5.4 */
        diag->ulRxProbeTimeoutReason =
            MT7922_RX_PROBE_TIMEOUT_TIMER_ARM_FAILED;
        diag->ulRxProbeCpuIndexAfter = DmaMmioRead32(
            gDmaRuntime.bar0_linear, ringBase + MT7922_RING_REG_CPU_IDX);
        diag->ulRxProbeDmaIndexAfter = DmaMmioRead32(
            gDmaRuntime.bar0_linear, ringBase + MT7922_RING_REG_DMA_IDX);
        return -6;
    }

    rc = -5;
    for (i = 0UL; i < MT7922_FW_RX_DATA_POLL_SPIN_LIMIT; ++i) {
        if ((i & MT7922_FW_RX_DATA_POLL_YIELD_MASK) == 0UL) {
            Dev32Help_Yield();
            if (gDmaSweepActive) {
                /* No MCU reply is outstanding during a dwell: recycle any
                 * unsolicited WM/MCU events so neither event ring fills. */
                if (DmaDrainMcuEventRing(3UL, 8UL) < 0 ||
                    DmaDrainMcuEventRing(4UL, 32UL) < 0) { rc = -10; break; }
                if (gDmaRuntime.firmware_asserted) {
                    diag->ulRxProbeStage = MT7922_RX_PROBE_STAGE_FIRMWARE_ASSERT;
                    rc = -50;
                    break;
                }
            }
            if (gDmaScanActive && !gDmaScanDone) {
                int eventRc;
                eventRc = DmaPollScanDoneEvent();
                if (eventRc < 0) { rc = -10; break; }
                if (gDmaScanDone) scanDoneDrain = 1;
            }
            if (gDmaRxDataSampleDue != 0UL) {
                gDmaRxDataSampleDue = 0UL;
                timerResetRc = Dev32Help_ResetTimer(
                    (void *)DmaRxDataSampleTimerCallback);
                timerArmed = 0;
                if (timerResetRc != 0UL) {
                    /* Preserve a descriptor that completed at this boundary:
                     * record cleanup failure, inspect/recycle the RX buffer,
                     * then terminate without attempting another timer arm. */
                    diag->ulRxProbeTimeoutReason =
                        MT7922_RX_PROBE_TIMEOUT_TIMER_RESET_FAIL;
                    timerResetFailed = 1;
                }
                elapsedTicks = nextSampleTargetTicks;
                tail = gDmaRuntime.rx_data_tail;
                if (tail >= ringCount) { rc = -2; break; }
                desc = (MT7922_DMA_DESC *)((char *)gDmaRuntime.descriptor_pool +
                       descriptorOffset + tail * MT7922_DMA_DESC_BYTES);
                DmaSyncForCpu((void *)desc, MT7922_DMA_DESC_BYTES);
                DmaRecordRxProbeTimeline(diag, ringBase, desc->ctrl,
                                         elapsedTicks);
                sampleSlot = diag->ulRxProbeTimelineSampleCount;
                if (sampleSlot >= 8UL) {
                    gDmaRxDataTimerExpired = 1UL;
                    break;
                }
                nextSampleTargetTicks =
                    ((sampleSlot * timeoutTicks) + 6UL) / 7UL;
                if (nextSampleTargetTicks <= elapsedTicks)
                    nextSampleTargetTicks = elapsedTicks + 1UL;
                sampleTimerInterval = nextSampleTargetTicks - elapsedTicks;
                gDmaRxDataSampleDue = 0UL;
                if (!timerResetFailed) {
                    if (Dev32Help_TickCount((void *)DmaRxDataSampleTimerCallback,
                                            sampleTimerInterval) == 0UL)
                        timerArmed = 1;
                    else {
                        diag->ulRxProbeTimeoutReason =
                            MT7922_RX_PROBE_TIMEOUT_TIMER_ARM_FAILED;
                        rc = -6;
                        break;
                    }
                }
            }
            if (gDmaRxDataTimerExpired != 0UL) break;
            tail = gDmaRuntime.rx_data_tail;
            if (tail >= ringCount) { rc = -2; break; }
            desc = (MT7922_DMA_DESC *)((char *)gDmaRuntime.descriptor_pool +
                   descriptorOffset + tail * MT7922_DMA_DESC_BYTES);
            DmaSyncForCpu((void *)desc, MT7922_DMA_DESC_BYTES);
            ctrl = desc->ctrl;
#ifdef MT7922_HOST_TEST
            if (g_mt7922_test_coredump_channel != 0UL &&
                expectedChannel == g_mt7922_test_coredump_channel) {
                static const char assertText[] =
                    "<ASSERT> wf_chan.c line 4242 test coredump";
                MT7922_DMA_DESC *cdDesc;
                UCHAR *cdData;
                ULONG cdLen;
                cdDesc = (MT7922_DMA_DESC *)((char *)gDmaRuntime.descriptor_pool +
                    gDmaRuntime.layout.ring[4].descriptor_offset +
                    gDmaRuntime.rx_wa_tail * MT7922_DMA_DESC_BYTES);
                cdData = (UCHAR *)gDmaRuntime.rx_buffer_pool +
                    (cdDesc->buf0 - gDmaRuntime.rx_buffer_physical);
                cdLen = MT7922_CONNAC_MCU_RXD_BYTES + 64UL;
                memset(cdData, 0, cdLen);
                cdData[0] = (UCHAR)cdLen;
                cdData[3] = (UCHAR)(MT7922_CONNAC_PKT_TYPE_RX_EVENT << 3);
                cdData[26] = 0x00U; cdData[27] = 0xA0U;
                cdData[28] = (UCHAR)MT7922_MCU_EVENT_COREDUMP;
                cdData[29] = 0x03U;
                memcpy(cdData + MT7922_CONNAC_MCU_RXD_BYTES, assertText,
                       sizeof(assertText));
                cdDesc->ctrl = (cdLen << MT7922_FW_RX_LENGTH_SHIFT) |
                               MT7922_DMA_DESC_DMA_DONE;
                g_mt7922_test_coredump_channel = 0UL;
            }
            if (g_mt7922_test_rx_frame != 0 &&
                g_mt7922_test_rx_frame_length != 0UL &&
                g_mt7922_test_rx_frame_length <= MT7922_DMA_RX_BUFFER_BYTES &&
                expectedChannel != 0UL &&
                expectedChannel == g_mt7922_test_rx_frame_channel &&
                (ctrl & MT7922_DMA_DESC_DMA_DONE) == 0UL) {
                UCHAR *injectData;
                injectData = (UCHAR *)gDmaRuntime.rx_buffer_pool +
                    (desc->buf0 - gDmaRuntime.rx_buffer_physical);
                memcpy(injectData, g_mt7922_test_rx_frame,
                       g_mt7922_test_rx_frame_length);
                desc->ctrl = (g_mt7922_test_rx_frame_length <<
                              MT7922_FW_RX_LENGTH_SHIFT) |
                             MT7922_DMA_DESC_DMA_DONE;
                ctrl = desc->ctrl;
                g_mt7922_test_rx_frame_channel = 0UL;
            }
            if (g_mt7922_test_rx_data_pending) {
                ULONG testIndex;
                ULONG testLength;
                ULONG testBus;
                ULONG testOffset;
                UCHAR *testData;
                testLength = g_mt7922_test_rx_data_length;
                testBus = desc->buf0;
                testOffset = testBus - gDmaRuntime.rx_buffer_physical;
                testData = (UCHAR *)gDmaRuntime.rx_buffer_pool + testOffset;
                if (testLength <= MT7922_DMA_RX_BUFFER_BYTES &&
                    testLength != 0UL) {
                    for (testIndex = 0UL; testIndex < testLength; ++testIndex)
                        testData[testIndex] = (UCHAR)(0xA0U + (testIndex & 0x1FUL));
                    desc->ctrl = (testLength << MT7922_FW_RX_LENGTH_SHIFT) |
                                 MT7922_DMA_DESC_DMA_DONE;
                    DmaSyncForCpu((void *)desc, MT7922_DMA_DESC_BYTES);
                    ctrl = desc->ctrl;
                }
                g_mt7922_test_rx_data_pending = 0;
            }
#endif
            ++pollCount;
            lastDescIndex = tail;
            lastDescControl = ctrl;
            lastBufferBus = desc->buf0;
            diag->ulRxProbeLastDescIndex = lastDescIndex;
            diag->ulRxProbeLastDescControl = lastDescControl;
            diag->ulRxProbeLastBufferBus = lastBufferBus;
            if ((ctrl & MT7922_DMA_DESC_DMA_DONE) != 0UL) {
                ++diag->ulRxProbeDmaDoneCount;
                length = (ctrl & MT7922_FW_RX_LENGTH_MASK) >>
                         MT7922_FW_RX_LENGTH_SHIFT;
                bufferBus = desc->buf0;
                if (bufferBus < ringBus ||
                    bufferBus >= ringBus + (ringCount - 1UL) *
                                         MT7922_DMA_RX_BUFFER_BYTES ||
                    ((bufferBus - ringBus) &
                     (MT7922_DMA_RX_BUFFER_BYTES - 1UL)) != 0UL) {
                    DmaRxBadNote(1UL, tail, ctrl, bufferBus);
                    rc = -2;
                    break;
                }
                if (length == 0UL || length > MT7922_DMA_RX_BUFFER_BYTES) {
                    /* R0.9.5.2: a done descriptor with an unusable length
                       (empty or multi-buffer frame) is skipped, not fatal */
                    DmaRxBadNote(2UL, tail, ctrl, bufferBus);
                    if (DmaRecycleRxRing(5UL, tail, bufferBus) != 0) {
                        ++diag->ulRxProbeRecycleFailCount;
                        rc = -3;
                        break;
                    }
                    ++diag->ulRxProbeRecycleCount;
                    if (gDmaRxDataTimerExpired != 0UL) break;
                    continue;
                }
                bufferOffset = bufferBus - gDmaRuntime.rx_buffer_physical;
                if (bufferOffset > MT7922_DMA_RX_POOL_BYTES -
                                    MT7922_DMA_RX_BUFFER_BYTES ||
                    length > sizeof(diag->payload)) {
                    rc = -2;
                    break;
                }
                rxData = (UCHAR *)gDmaRuntime.rx_buffer_pool + bufferOffset;
                DmaSyncForCpu(rxData, length);
                if (gDmaSweepActive && beaconOnly) {
                    /* R0.9.1.2 sweep: every valid Beacon/Probe Response is a
                     * real BSS, recorded under its own DS/HT channel. Frames
                     * from a neighbouring channel prove reception but are
                     * counted separately from on-channel hits. */
                    MT7922_RX_BEACON_INFO sweepInfo;
                    MT7922_SCAN_CHANNEL_STATS *stats;
                    ULONG before;
                    stats = (gDmaSweepStatsCount != 0UL &&
                             gDmaSweepStatsCount <= MT7922_SCAN_STATS_MAX_CHANNELS) ?
                        &gDmaSweepStats[gDmaSweepStatsCount - 1UL] : 0;
                    if (stats != 0) ++stats->ulFrames;
                    ++gDmaSweepSummary.ulFramesTotal;
                    if (mt7922_rx_parse_beacon(rxData, length, &sweepInfo) == 1 &&
                        sweepInfo.channel != 0U &&
                        DmaRxProbeChannelBand((ULONG)sweepInfo.channel) >= 0) {
                        ++gDmaSweepSummary.ulBeaconsTotal;
                        if ((ULONG)sweepInfo.channel == expectedChannel) {
                            if (stats != 0) ++stats->ulBeaconsOnChannel;
                        } else {
                            ++gDmaSweepSummary.ulBeaconsOffChannel;
                            if (stats != 0) {
                                ++stats->ulBeaconsOffChannel;
                                stats->ulLastOffChannel = (ULONG)sweepInfo.channel;
                            }
                        }
                        before = gDualBandScanCount;
                        DmaDualBandRecordBeacon(&sweepInfo, rxData, length);
                        if (gDualBandScanCount > before && stats != 0)
                            ++stats->ulNewBss;
                    }
                    diag->ulRxProbeLastDescIndex = tail;
                    diag->ulRxProbeLastDescControl = ctrl;
                    diag->ulRxProbeLastBufferBus = bufferBus;
                    if (DmaRecycleRxRing(5UL, tail, bufferBus) != 0) {
                        ++diag->ulRxProbeRecycleFailCount;
                        rc = -3;
                        break;
                    }
                    ++diag->ulRxProbeRecycleCount;
                    if (gDmaRxDataTimerExpired != 0UL || timerResetFailed) break;
                    /* Inspect the next descriptor immediately: busy 2.4-GHz
                     * channels deliver hundreds of frames per dwell. */
                    i |= MT7922_FW_RX_DATA_POLL_YIELD_MASK;
                    continue;
                }
                if (beaconOnly) {
                    MT7922_RX_BEACON_INFO beaconInfo;
                    int beaconRc;
                    beaconRc = mt7922_rx_parse_beacon(rxData, length,
                                                       &beaconInfo);
                    /* RX_DATA0 may still contain frames queued on the
                     * previous channel. A Beacon is a scan hit only when
                     * its own DS/HT Operation IE identifies the channel we
                     * requested. Unknown channel (0) is not guessed from the
                     * request, and off-channel frames are recycled. */
                    if (beaconRc != 1 || beaconInfo.channel == 0U ||
                        (expectedChannel != 0UL &&
                         (ULONG)beaconInfo.channel != expectedChannel)) {
                        if (DmaRecycleRxRing(5UL, tail, bufferBus) != 0) {
                            ++diag->ulRxProbeRecycleFailCount;
                            rc = -3;
                            break;
                        }
                        ++diag->ulRxProbeRecycleCount;
                        if (gDmaRxDataTimerExpired != 0UL) break;
                        continue;
                    }
                    if (gDmaScanActive)
                        DmaDualBandRecordBeacon(&beaconInfo, rxData, length);
                }
                if (batchMode && !gDmaScanActive) {
                    /* Batch wire format: repeated little-endian U16 frame length
                     * followed by the complete raw RXD/802.11 frame. The fixed
                     * IOCTL ABI is unchanged; the new operation has its own format. */
                    if (batchBytes + 2UL + length > sizeof(diag->payload)) {
                        /* The current completed descriptor still belongs to us;
                         * recycle it before ending a full result batch. */
                        if (DmaRecycleRxRing(5UL, tail, bufferBus) != 0) {
                            ++diag->ulRxProbeRecycleFailCount;
                            rc = -3;
                            break;
                        }
                        ++diag->ulRxProbeRecycleCount;
                        rc = 0;
                        break;
                    }
                    diag->payload[batchBytes++] = (UCHAR)(length & 0xFFUL);
                    diag->payload[batchBytes++] = (UCHAR)((length >> 8) & 0xFFUL);
                    memcpy(diag->payload + batchBytes, rxData, length);
                    batchBytes += length;
                    ++batchCount;
                    diag->ulPayloadLength = batchBytes;
                    diag->ulResult = batchCount;
                } else if (!gDmaScanActive) {
                    memcpy(diag->payload, rxData, length);
                    diag->ulPayloadLength = length;
                    diag->ulResult = 0UL;
                } else {
                    diag->ulResult = gDualBandScanCount;
                }
                diag->ulRxProbeLastDescIndex = tail;
                diag->ulRxProbeLastDescControl = ctrl;
                diag->ulRxProbeLastBufferBus = bufferBus;
                if (DmaRecycleRxRing(5UL, tail, bufferBus) != 0) {
                    ++diag->ulRxProbeRecycleFailCount;
                    rc = -3;
                    break;
                }
                ++diag->ulRxProbeRecycleCount;
                rc = 0;
                if (!batchMode || batchBytes + 4UL >= sizeof(diag->payload) ||
                    gDmaRxDataTimerExpired != 0UL || timerResetFailed)
                    break;
                continue;
            }
            /* SCAN_DONE may arrive before the final q5 descriptors have been
             * drained. Keep recycling completed q5 entries until the next
             * descriptor is still device-owned, then finish the scan. */
            if (scanDoneDrain) { rc = 0; break; }
            if (timerResetFailed) break;
            if (gDmaRxDataTimerExpired != 0UL) break;
        }
        if (timerResetFailed || gDmaRxDataTimerExpired != 0UL) break;
    }

    diag->ulRxProbeDataPollIterations = i;
    diag->ulRxProbeDataPollSamples = pollCount;
    if (batchMode && gDmaScanActive)
        diag->ulResult = gDualBandScanCount;
    else if (batchMode)
        diag->ulResult = batchCount;

    /* A normal dwell expiry ends a successful batch when at least one BSS was
     * collected. Timer-reset failures and descriptor/ownership errors remain errors. */
    if (gDmaSweepActive && beaconOnly && rc == -5 &&
        !timerResetFailed && gDmaRxDataTimerExpired != 0UL)
        rc = 0; /* R0.9.1.2: a completed dwell is success, even when quiet */
    else if (gDmaScanActive && !gDmaScanDone && rc == -5 &&
        !timerResetFailed && gDmaRxDataTimerExpired != 0UL)
        rc = -9;
    else if (batchMode && batchCount != 0UL && rc == -5 &&
             !timerResetFailed && gDmaRxDataTimerExpired != 0UL)
        rc = 0;

    if (timerResetFailed) {
        diag->ulRxProbeTimeoutReason =
            MT7922_RX_PROBE_TIMEOUT_TIMER_RESET_FAIL;
        if (rc == 0 || rc == -5) rc = -8;
    }
    if (rc == -5 && !timerResetFailed) {
        if (gDmaRxDataTimerExpired != 0UL) {
            diag->ulRxProbeTimeoutReason =
                MT7922_RX_PROBE_TIMEOUT_TIMER_EXPIRED;
        } else {
            diag->ulRxProbeTimeoutReason =
                MT7922_RX_PROBE_TIMEOUT_SPIN_GUARD;
            rc = -7;
        }
    }
    if (timerArmed) {
        timerResetRc = Dev32Help_ResetTimer(
            (void *)DmaRxDataSampleTimerCallback);
        timerArmed = 0;
        if (timerResetRc != 0UL && rc == 0) {
            diag->ulRxProbeTimeoutReason =
                MT7922_RX_PROBE_TIMEOUT_TIMER_RESET_FAIL;
            rc = -8;
        }
    }

    diag->ulRxProbeCpuIndexAfter = DmaMmioRead32(
        gDmaRuntime.bar0_linear, ringBase + MT7922_RING_REG_CPU_IDX);
    diag->ulRxProbeDmaIndexAfter = DmaMmioRead32(
        gDmaRuntime.bar0_linear, ringBase + MT7922_RING_REG_DMA_IDX);
    if (rc == 0) diag->ulRxProbeStage = MT7922_RX_PROBE_STAGE_COMPLETE;
    return rc;
}

/* Return the Linux nl80211 band value used by SET_RX_PATH/CHANNEL_SWITCH:
 * 0 = 2.4 GHz, 1 = 5 GHz. This build uses the German public WLAN allocation:
 * channels 36-64 and 100-140. The passive scan never transmits 802.11 frames. */
static int DmaRxProbeChannelBand(ULONG channel)
{
    if (channel >= 1UL && channel <= 13UL) return 0;
    switch (channel) {
    case 36UL: case 40UL: case 44UL: case 48UL:
    case 52UL: case 56UL: case 60UL: case 64UL:
    case 100UL: case 104UL: case 108UL: case 112UL:
    case 116UL: case 120UL: case 124UL: case 128UL:
    case 132UL: case 136UL: case 140UL:
    case 149UL: case 153UL: case 157UL: case 161UL: case 165UL:   /* R0.9.9.4: band 4 (DE: 25 mW) */
        return 1;
    default:
        return -1;
    }
}

#ifdef MT7922_HOST_TEST
int Mt7922HostTestRxProbeChannelBand(ULONG channel)
{
    return DmaRxProbeChannelBand(channel);
}
void Mt7922HostTestSetScanFlags(ULONG flags)
{
    gDmaScanFlags = flags;
}
#endif

static int DmaLinuxMacChannelFollowup(ULONG channelBand,
                                      MT7922_FW_IOCTL_PACKET *diag);

static int DmaRxProbeConfigureSnifferContext(
    MT7922_FW_IOCTL_PACKET *diag, ULONG channel, int channelBand,
    UCHAR snifferBand)
{
    UCHAR payload[20];
    ULONG i;
    int rc;

    /* Linux mt7921_mcu_config_sniffer() from mt7921_change_chanctx(): with
     * CNM firmware this UNI SNIFFER tag-1 TLV is the channel retune itself.
     * R0.9.1.2 sends it for the initial context and for every later channel. */
    for (i = 0UL; i < sizeof(payload); ++i) payload[i] = 0U;
    payload[0] = 0U;
    payload[4] = 1U; payload[5] = 0U;
    payload[6] = 16U; payload[7] = 0U;
    payload[8] = 0U; payload[9] = 0U;
    payload[10] = snifferBand;
    payload[11] = 0U;
    payload[12] = (UCHAR)channel;
    payload[13] = 0U;
    payload[14] = (UCHAR)channel;
    payload[15] = 0U;
    payload[16] = 1U;
    rc = DmaRxProbeSend(diag, MT7922_FW_CMD_SNIFFER_CONFIG, payload,
                        sizeof(payload), 1,
                        MT7922_RX_PROBE_STAGE_SNIFFER_CONFIG);
    if (rc != 0) return rc;
    gDmaRuntime.rx_monitor_context_valid = 1;
    gDmaRuntime.rx_monitor_context_band = (ULONG)channelBand;
    return 0;
}

static int DmaRxProbeSendChannelSwitch(MT7922_FW_IOCTL_PACKET *diag,
                                       ULONG channel, int channelBand)
{
    UCHAR payload[76];
    ULONG i;
    int rc;
    /* Linux mt7921_mcu_set_chan_info(CHANNEL_SWITCH). With CNM firmware
     * mac80211 never calls .config(CHANGE_CHANNEL) for a chanctx driver, so
     * this is only sent for the opt-in legacy comparison flag. */
    for (i = 0UL; i < sizeof(payload); ++i) payload[i] = 0U;
    payload[0] = (UCHAR)channel;
    payload[1] = (UCHAR)channel;
    payload[2] = 0U;
    payload[3] = 2U;
    payload[4] = 2U;                      /* CHANNEL_SWITCH: hweight8(0x03) */
    payload[10] = (UCHAR)channelBand;
    rc = DmaRxProbeSend(diag, MT7922_FW_CMD_CHANNEL_SWITCH, payload,
                        sizeof(payload), 1, MT7922_RX_PROBE_STAGE_CHANNEL_SWITCH);
    if (rc != 0) return rc;
    return DmaLinuxMacChannelFollowup((ULONG)channelBand, diag);
}

static int DmaRxProbeSnifferEnable(MT7922_FW_IOCTL_PACKET *diag)
{
    UCHAR payload[12];
    ULONG i;
    /* Linux mt7921_mcu_set_sniffer(true): UNI SNIFFER tag 0, len 8, enable. */
    for (i = 0UL; i < sizeof(payload); ++i) payload[i] = 0U;
    payload[6] = 8U;
    payload[8] = 1U;
    return DmaRxProbeSend(diag, MT7922_FW_CMD_SNIFFER_ENABLE, payload,
                          sizeof(payload), 1,
                          MT7922_RX_PROBE_STAGE_SNIFFER_ENABLE);
}

/* ======================================================================
 * R0.9.2.0 operation 12: opt-in 802.11 management TX test (station step 1)
 * ====================================================================== */
#ifdef MT7922_HOST_TEST
ULONG g_mt7922_test_tx0_frames = 0UL;
UCHAR g_mt7922_test_last_txwi[MT7922_CONNAC_TXWI_BYTES];
UCHAR g_mt7922_test_last_dev_info[MT7922_CONNAC_UNI_DEV_INFO_BYTES];
UCHAR g_mt7922_test_last_bss_info[MT7922_CONNAC_UNI_BSS_BASIC_BYTES];
UCHAR g_mt7922_test_last_bss_qbss[MT7922_CONNAC_UNI_BSS_BASIC_BYTES + MT7922_CONNAC_UNI_BSS_QBSS_BYTES];   /* R0.9.13.0 */
UCHAR g_mt7922_test_last_roc[MT7922_CONNAC_UNI_ROC_ACQUIRE_BYTES];
ULONG g_mt7922_test_uni_dev_seen = 0UL;
ULONG g_mt7922_test_uni_bss_seen = 0UL;
ULONG g_mt7922_test_uni_roc_seen = 0UL;
UCHAR g_mt7922_test_last_rlm[MT7922_CONNAC_UNI_BSS_RLM_BYTES];
ULONG g_mt7922_test_uni_rlm_seen = 0UL;
UCHAR g_mt7922_test_last_sta_rec[MT7922_CONNAC_STA_REC_MAX_BYTES];
ULONG g_mt7922_test_last_sta_rec_len = 0UL;
ULONG g_mt7922_test_sta_rec_seen = 0UL;
UCHAR g_mt7922_test_last_sta_key[MT7922_CONNAC_STA_KEY_BYTES];
ULONG g_mt7922_test_sta_key_seen = 0UL;
UCHAR g_mt7922_test_last_sta_ba[MT7922_CONNAC_STA_BA_BYTES];   /* R0.9.9.7 */
UCHAR g_mt7922_test_last_sta_rec_ap[MT7922_CONNAC_STA_REC_MAX_BYTES];
ULONG g_mt7922_test_last_sta_rec_ap_len = 0UL;
UCHAR g_mt7922_test_last_data_frame[128];
ULONG g_mt7922_test_last_data_len = 0UL;
UCHAR g_mt7922_test_last_data_txwi[MT7922_CONNAC_TXWI_BYTES];
ULONG g_mt7922_test_sta_ba_seen = 0UL;
int g_mt7922_test_tx0_no_response = 0;
int g_mt7922_test_ap_silent = 0;
UCHAR g_mt7922_test_assoc_ies[160];   /* R0.9.9.7: elements of the simulated Assoc Response */
ULONG g_mt7922_test_assoc_ies_len = 0UL;
ULONG g_mt7922_test_data_seq;
UCHAR g_mt7922_test_last_tx_frame[640];
ULONG g_mt7922_test_last_tx_frame_len = 0UL;

/* Place one fabricated packet into the first device-owned descriptor of an
 * RX ring (models the firmware DMA-writing a received packet). */
static int DmaTestInjectRx(ULONG ringIndex, const UCHAR *data, ULONG length)
{
    ULONG count, tail, k, idx, off;
    MT7922_DMA_DESC *desc;
    count = gDmaRuntime.layout.ring[ringIndex].descriptor_count;
    tail = (ringIndex == 4UL) ? gDmaRuntime.rx_wa_tail :
           (ringIndex == 3UL) ? gDmaRuntime.rx_event_tail : gDmaRuntime.rx_data_tail;
    for (k = 0UL; k + 1UL < count; ++k) {
        idx = (tail + k) % count;
        desc = (MT7922_DMA_DESC *)((char *)gDmaRuntime.descriptor_pool +
               gDmaRuntime.layout.ring[ringIndex].descriptor_offset +
               idx * MT7922_DMA_DESC_BYTES);
        if ((desc->ctrl & MT7922_DMA_DESC_DMA_DONE) != 0UL) continue;
        if (desc->buf0 == 0UL || length > MT7922_DMA_RX_BUFFER_BYTES) return -1;
        off = desc->buf0 - gDmaRuntime.rx_buffer_physical;
        memcpy((UCHAR *)gDmaRuntime.rx_buffer_pool + off, data, length);
        desc->ctrl = (length << MT7922_FW_RX_LENGTH_SHIFT) | MT7922_DMA_DESC_DMA_DONE;
        return 0;
    }
    return -1;
}

static void DmaTestPutLe32(UCHAR *p, ULONG v)
{
    p[0] = (UCHAR)v; p[1] = (UCHAR)(v >> 8); p[2] = (UCHAR)(v >> 16); p[3] = (UCHAR)(v >> 24);
}

/* Host test: the AP sends an EAPOL frame (data, FromDS, LLC/SNAP 888E). */
int Mt7922HostTestInjectEapol(const UCHAR *bssid, const UCHAR *da,
                              const UCHAR *eapol, ULONG length)
{
    static UCHAR f[700];
    static const UCHAR llc[8] = {0xAA,0xAA,0x03,0x00,0x00,0x00,0x88,0x8E};
    ULONG n = 24UL, i;
    if (length + 24UL + 32UL > sizeof(f)) return -1;
    memset(f, 0, 24 + 24);
    f[n] = 0x08U; f[n + 1] = 0x02U;
    for (i = 0UL; i < 6UL; ++i) { f[n + 4 + i] = da[i]; f[n + 10 + i] = bssid[i]; f[n + 16 + i] = bssid[i]; }
    n += 24UL;
    memcpy(f + n, llc, 8U); n += 8UL;
    memcpy(f + n, eapol, length); n += length;
    DmaTestPutLe32(f, n | (MT7922_CONNAC_PKT_TYPE_NORMAL << 27));
    return DmaTestInjectRx(5UL, f, n);
}

/* R0.9.3.0 host test: the AP sends a data frame (FromDS). flags: 1 protected
 * and decrypted (RXD1 SEC_MODE CCMP), 2 CCMP header kept, 4 FCS error,
 * 8 protected but not decrypted, 16 QoS data. */
/* R0.9.5.2: a done descriptor with an unusable length (0) on a ring */
int Mt7922HostTestInjectEmpty(ULONG ringIndex)
{
    static UCHAR none[4];
    return DmaTestInjectRx(ringIndex, none, 0UL);
}
/* R0.9.5.3: a 16-byte TX-free record on ring 4 (as on the G14) met by a
 * ring-4 event poll: handed to the TX status path, not counted as bad. */
int Mt7922HostTestShortTxFree(ULONG token, ULONG *shortCount, ULONG *badLength)
{
    static UCHAR rec[16];
    int rc;
    memset(rec, 0, sizeof(rec));
    DmaTestPutLe32(rec, 16UL | (MT7922_CONNAC_PKT_TYPE_TXRX_NOTIFY << 27));
    DmaTestPutLe32(rec + 8, 0x80000000UL | (19UL << 14));
    DmaTestPutLe32(rec + 12, (token << 16) | 0x8001UL);
    if (DmaTestInjectRx(4UL, rec, 16UL) != 0) return -100;
    {
        ULONG saveActive = gDmaScanActive, saveDone = gDmaScanDone, k;
        gDmaScanActive = 1UL; gDmaScanDone = 0UL;
        for (k = 0UL, rc = 1; k < 64UL && rc == 1; ++k) rc = DmaPollScanDoneEvent();
        gDmaScanActive = saveActive; gDmaScanDone = saveDone;
    }
    if (shortCount != 0) *shortCount = gRxShortAux;
    if (badLength != 0) *badLength = gRxBadCount[2];
    return rc;
}
/* R0.9.9.7: any 802.11 frame on RX ring 5 (rxd1 e.g. decrypted CCMP) */
int Mt7922HostTestInjectFrame(const UCHAR *frame, ULONG length, ULONG rxd1)
{
    static UCHAR f[600];
    if (length + 24UL > sizeof(f)) return -1;
    memset(f, 0, 24);
    memcpy(f + 24, frame, length);
    DmaTestPutLe32(f, (length + 24UL) | (MT7922_CONNAC_PKT_TYPE_NORMAL << 27));
    DmaTestPutLe32(f + 4, rxd1);
    return DmaTestInjectRx(5UL, f, length + 24UL);
}
int Mt7922HostTestInjectData(const UCHAR *bssid, const UCHAR *da, const UCHAR *sa,
                             ULONG ethType, const UCHAR *payload, ULONG length, ULONG flags)
{
    static UCHAR f[1700];
    ULONG n = 24UL, i, rxd1 = 0UL, fc = 0x0208UL;
    if (length + 24UL + 26UL + 8UL + 8UL > sizeof(f)) return -1;
    memset(f, 0, 24 + 26 + 8);
    if (flags & 16UL) fc |= 0x0080UL;
    if (flags & (1UL | 8UL)) fc |= 0x4000UL;
    if (flags & 1UL) rxd1 |= (4UL << 16) | 0x80000000UL;
    if (flags & 4UL) rxd1 |= 0x08000000UL;
    f[n] = (UCHAR)fc; f[n + 1] = (UCHAR)(fc >> 8);
    for (i = 0UL; i < 6UL; ++i) { f[n + 4 + i] = da[i]; f[n + 10 + i] = bssid[i]; f[n + 16 + i] = sa[i]; }
    f[n + 22] = (UCHAR)(++g_mt7922_test_data_seq << 4);
    n += (flags & 16UL) ? 26UL : 24UL;
    if (flags & 2UL) { memset(f + n, 0, 8); f[n] = 1U; f[n + 3] = 0x20U; n += 8UL; }
    f[n] = 0xAAU; f[n + 1] = 0xAAU; f[n + 2] = 0x03U; f[n + 3] = 0U; f[n + 4] = 0U; f[n + 5] = 0U;
    f[n + 6] = (UCHAR)(ethType >> 8); f[n + 7] = (UCHAR)ethType;
    n += 8UL;
    memcpy(f + n, payload, length); n += length;
    DmaTestPutLe32(f, n | (MT7922_CONNAC_PKT_TYPE_NORMAL << 27));
    DmaTestPutLe32(f + 4, rxd1);
    return DmaTestInjectRx(5UL, f, n);
}
#endif

static void DmaTxProbeRecord(ULONG ringIndex, ULONG pktType,
                             const UCHAR *data, ULONG length)
{
    ULONG copy, need, i;
    UCHAR *out;
    if (!gTxProbe.active) return;
    copy = (length < MT7922_TX_PROBE_RECORD_COPY) ? length : MT7922_TX_PROBE_RECORD_COPY;
    need = 4UL + ((copy + 3UL) & ~3UL);
    if (DmaHostArea(0UL) == 0 ||
        gTxProbe.captureUsed + need > MT7922_TX_PROBE_CAPTURE_BYTES) {
        ++gTxProbeResult.ulDroppedRecords;
        return;
    }
    out = gTxProbeCapture + gTxProbe.captureUsed;
    out[0] = (UCHAR)ringIndex;
    out[1] = (UCHAR)pktType;
    out[2] = (UCHAR)(length & 0xFFUL);
    out[3] = (UCHAR)((length >> 8) & 0xFFUL);
    for (i = 0UL; i < need - 4UL; ++i)
        out[4UL + i] = (i < copy) ? data[i] : 0U;
    gTxProbe.captureUsed += need;
    ++gTxProbeResult.ulCapturedRecords;
    gTxProbeResult.ulCapturedBytes = gTxProbe.captureUsed;
}

/* MCU event seen while operation 12 runs (called from the unsolicited path).
 * MCU_UNI_EVENT_ROC: RXD(36) + hdr(4) + grant tlv {tag, len, bss_idx,
 * tokenid, status, primarychannel, ...} (Linux mt7921_mcu_uni_roc_event). */
static void DmaTxProbeRecordEvent(ULONG ringIndex, const UCHAR *data, ULONG length)
{
    ++gTxProbeResult.ulMcuEvents;
    if (length >= MT7922_CONNAC_MCU_RXD_BYTES &&
        (ULONG)data[28] == MT7922_CONNAC_UNI_EVENT_ROC &&
        length >= MT7922_CONNAC_MCU_RXD_BYTES + 12UL) {
        gTxProbeResult.ulRocGrantSeen = 1UL;
        gTxProbeResult.ulRocGrantStatus = data[MT7922_CONNAC_MCU_RXD_BYTES + 10UL];
        gTxProbeResult.ulRocGrantChannel = data[MT7922_CONNAC_MCU_RXD_BYTES + 11UL];
    }
    DmaTxProbeRecord(ringIndex, MT7922_CONNAC_PKT_TYPE_RX_EVENT, data, length);
}

static void DmaTxProbeOther(ULONG ringIndex, const UCHAR *data, ULONG length)
{
    if (gTxProbeResult.ulOtherFramesRecorded >= MT7922_TX_PROBE_OTHER_FRAME_RECORDS) return;
    ++gTxProbeResult.ulOtherFramesRecorded;
    DmaTxProbeRecord(ringIndex, MT7922_CONNAC_PKT_TYPE_NORMAL, data, length);
}

/* R0.9.2.1 connect session (operation 13). */
#define MT7922_STA_EAPOL_SLOTS 4UL
#define MT7922_STA_EAPOL_MAX   600UL
#define MT7922_LINK_LOST_FAILS 12UL   /* R0.9.5.2: unanswered TX frames in a row */
typedef struct _MT7922_STA_SESSION {
    int active;
    int devActive, bssActive, apRecActive, bmcRecActive, rocActive, is5g;
    ULONG channel, apWcid, bssWcid, omac, aid;
    UCHAR bssid[6];
    UCHAR ownMac[6];
    UCHAR eapol[MT7922_STA_EAPOL_SLOTS][MT7922_STA_EAPOL_MAX];
    ULONG eapolLen[MT7922_STA_EAPOL_SLOTS];
    ULONG eapolHead, eapolCount;
    /* R0.9.3.0 data path */
    ULONG linkState, keys;
    ULONG rxFifo[MT7922_LINK_RX_FIFO];
    ULONG rxHead, rxCount;
    ULONG lastSeq[2], lastSeqValid[2];
    int ndisOpen;
    /* R0.9.4.0 persistent link: timer service owns the rings between IOCTLs */
    int persistent;
    ULONG svcTicks, svcSkipped, svcErrors;
    /* R0.9.5.0: SSID of the session (XWLAN status) */
    UCHAR ssid[32];
    ULONG ssidLen;
    /* R0.9.5.2: long-term operation */
    ULONG lost, lostEvents, failRun, lastAckOk, lastAckFail, lossTick;
    ULONG rekeyEapolRx, rekeyOk, rekeyErrors, rekeyLastRc;
    /* R0.9.9.3: SAE Authentication frames from the AP (slot 0 Commit, 1 Confirm) */
    UCHAR authFrame[2][MT7922_STA_AUTH_MAX];
    ULONG authLen[2];
} MT7922_STA_SESSION;
static MT7922_STA_SESSION gSta;
static MT7922_STA_RESULT gStaResult;

/* R0.9.3.0 link layer: Ethernet II frames between the MAC and its user.
 * The packet pool and the NDIS adapter model (mt7922_packet/mt7922_ndis,
 * TransmitChain / ReceiveChain WAIT_FOR_RELEASE / ReceiveRelease) carry
 * real hardware frames in gNetworkContext; R0.9.4.0 replaces the IOCTL
 * consumer by the Protocol Manager binding. 8 RX frames queue, 2 slots TX. */
#define gStaDataFrame (DmaHostArea(MT7922_HOST_OFF_DATAFRAME))

/* mt76_connac2 RXD1 status bits (Linux mt76_connac2_mac.h) */
#define MT7922_RXD1_SEC_MODE_SHIFT 16
#define MT7922_RXD1_SEC_MODE_MASK  0x1FUL
#define MT7922_RXD1_CM             0x00800000UL
#define MT7922_RXD1_CLM            0x01000000UL
#define MT7922_RXD1_ICV_ERR        0x02000000UL
#define MT7922_RXD1_TKIP_MIC_ERR   0x04000000UL
#define MT7922_RXD1_FCS_ERR        0x08000000UL

static UCHAR *DmaHostArea(ULONG offset)
{
    if (gDmaRuntime.tx_buffer_pool == 0) return 0;
    return (UCHAR *)gDmaRuntime.tx_buffer_pool +
           MT7922_DMA_TX_HOST_FIRST_SLOT * MT7922_DMA_TX_BUFFER_BYTES + offset;
}

static void DmaLinkFlushQueue(void)
{
    ULONG token;
    while (gSta.rxCount != 0UL) {
        token = gSta.rxFifo[gSta.rxHead];
        (void)mtpkt_cancel(&gNetworkContext.packet_pool, token);
        gSta.rxHead = (gSta.rxHead + 1UL) % MT7922_LINK_RX_FIFO;
        --gSta.rxCount;
    }
}

static void EigenFlush(void);    /* R0.9.12.0: /NDISEIGEN, frames still held by TCP/IP */
static void EigenSelMap(void);   /* R0.9.12.0: GDT selectors over the packet pool */

static void DmaLinkFlush(void)
{
    EigenFlush();
    DmaLinkFlushQueue();
    if (gSta.ndisOpen) { (void)mtndis_close(&gNetworkContext.ndis); gSta.ndisOpen = 0; }
    /* back to the static idle pool before the host pages can be freed */
    mtpkt_pool_init(&gNetworkContext.packet_pool, gNetworkPacketSlots,
                    MT7922_NETWORK_STATIC_SLOTS);
    mtndis_init(&gNetworkContext.ndis, &gNetworkContext.packet_pool);
}

static void DmaLinkOpen(void)
{
    mtpkt_pool_init(&gNetworkContext.packet_pool,
                    (MTPKT_SLOT *)DmaHostArea(MT7922_HOST_OFF_SLOTS), MT7922_LINK_POOL_SLOTS);
    mtndis_init(&gNetworkContext.ndis, &gNetworkContext.packet_pool);
    gSta.ndisOpen = (mtndis_open(&gNetworkContext.ndis) == 0);
    gSta.rxHead = gSta.rxCount = 0UL;
    gRxPoolMinFree = MT7922_LINK_POOL_SLOTS;   /* R0.9.9.8 */
    EigenSelMap();                             /* R0.9.12.0: task time (IOCTL) */
    gSta.lastSeqValid[0] = gSta.lastSeqValid[1] = 0UL;
    gSta.linkState = MT7922_STA_LINK_UP;
}

/* ======================================================================
 * R0.9.9.7 speed: QoS/HT/VHT negotiation, Block Ack (A-MPDU) and the
 * receive reorder buffer (mt76 agg-rx.c does the same in software: the
 * MT7922 hands A-MPDU subframes over unsorted).
 * ====================================================================== */
#define MT7922_BA_RX_WIN          64UL   /* 1.0: was 32 (G14 HE: up to 30 held); packet pool 96 slots, back-pressure keeps frames in the HW ring */
#define MT7922_BA_TX_WIN          64UL
#define MT7922_REO_TIMEOUT_TICKS  3UL    /* about 100 ms like mt76 REORDER_TIMEOUT */
#define MT7922_BA_TX_WAIT_TICKS   31UL   /* about 1 s for the AP's ADDBA Response */
#define MT7922_BA_PENDING         4UL
#define MT7922_BA_STATUS_DECLINED 37U
typedef struct _MT7922_SPEED_STATE {
    int qos, ht, vht, ba, batx, ies, bw20;   /* requested (START flags) */
    int qosNeg, htNeg, vhtNeg;               /* negotiated with the AP */
    int he, heNeg;                           /* R0.9.13.0: 802.11ax requested / negotiated */
    MT7922_CONNAC_PEER_CAPS ap;
    ULONG apSeen, bw, center, nss;
    ULONG rxMask;                            /* TIDs with a receive BA session */
    ULONG heldSince[8];
    ULONG pendCount;
    UCHAR pendKind[MT7922_BA_PENDING];       /* 0 ADDBA Request, 1 DELBA, 2 ADDBA Response */
    UCHAR pendDialog[MT7922_BA_PENDING];
    USHORT pendParam[MT7922_BA_PENDING], pendTimeout[MT7922_BA_PENDING];
    USHORT pendSsn[MT7922_BA_PENDING], pendStatus[MT7922_BA_PENDING];
    ULONG txState, txTick, txSn, txSsn, txWin, txDialog;
} MT7922_SPEED_STATE;
static MT7922_SPEED_STATE gBa;
static MT7922_SPEED_INFO gSpeed;
static ULONG gReoReady[MT7922_LINK_RX_FIFO];
static UCHAR gBaFrame[64];
static UCHAR gBaCmd[MT7922_CONNAC_STA_BA_BYTES];
#define gReorder ((MTBA_REORDER *)DmaHostArea(MT7922_HOST_OFF_REORDER))

static ULONG gRxStamp[MT7922_LINK_RX_FIFO];   /* R0.9.10.0: RX latency */
static void DmaLinkFifoPut(ULONG token, ULONG flags)
{
    gSta.rxFifo[(gSta.rxHead + gSta.rxCount) % MT7922_LINK_RX_FIFO] = token;
    gRxStamp[(gSta.rxHead + gSta.rxCount) % MT7922_LINK_RX_FIFO] = MtTscLo();   /* R0.9.10.0 */
    ++gSta.rxCount;
    ++gStaResult.ulRxEthQueued;
    if (flags & MTPKT_RXF_GROUP) ++gStaResult.ulRxGroupFrames;
    if (flags & MTPKT_RXF_CCMP_HDR) ++gStaResult.ulRxCcmpHdrSeen;
    gStaResult.ulRxLastFlags = flags;
}

/* Tokens released by the reorder buffer go to the link FIFO in order. */
static void DmaReoOut(ULONG tid, ULONG n)
{
    ULONG i, held;
    for (i = 0UL; i < n; ++i) DmaLinkFifoPut(gReoReady[i], 0UL);
    held = mtba_held(&gReorder[tid], 0);
    if (held > gSpeed.ulReoHeldMax) gSpeed.ulReoHeldMax = held;
    if (n != 0UL) gBa.heldSince[tid] = gSta.svcTicks;   /* the oldest held frame is newer now */
}

static ULONG DmaReoCapacity(void)
{
    return (gSta.rxCount < MT7922_LINK_RX_FIFO) ? MT7922_LINK_RX_FIFO - gSta.rxCount : 0UL;
}

/* Session end or DELBA: everything held goes up in order. */
static void DmaReoDrain(ULONG tid)
{
    ULONG n = 0UL;
    if (gReorder == 0 || (gBa.rxMask & (1UL << tid)) == 0UL) return;
    (void)mtba_drain(&gReorder[tid], gReoReady, DmaReoCapacity(), &n);
    DmaReoOut(tid, n);
    {   /* what did not fit is dropped (the pool slot is freed) */
        ULONG first, k;
        while (mtba_held(&gReorder[tid], &first) != 0UL) {
            ULONG tok[1];
            if (mtba_advance(&gReorder[tid], first, tok, 1UL, &k) != 0 || k == 0UL) break;
            (void)mtpkt_cancel(&gNetworkContext.packet_pool, tok[0]);
            ++gSpeed.ulReoNoSpace;
        }
    }
}

/* Timer tick: release frames that waited too long for a missing one. */
static void DmaReoTimeout(void)
{
    ULONG tid, first, n;
    if (gReorder == 0 || gBa.rxMask == 0UL) return;
    for (tid = 0UL; tid < 8UL; ++tid) {
        if ((gBa.rxMask & (1UL << tid)) == 0UL) continue;
        if (mtba_held(&gReorder[tid], &first) == 0UL) continue;
        if (gSta.svcTicks - gBa.heldSince[tid] < MT7922_REO_TIMEOUT_TICKS) continue;
        n = 0UL;
        if (mtba_advance(&gReorder[tid], first, gReoReady, DmaReoCapacity(), &n) == 0 && n != 0UL) {
            ++gSpeed.ulReoTimeout;
            DmaReoOut(tid, n);
        }
    }
}

/* BlockAckReq from the AP: the window starts at its SSN. */
static void DmaStaBar(const UCHAR *hdr)
{
    ULONG tid = (ULONG)(hdr[17] >> 4), ssn, n = 0UL;
    ++gSpeed.ulBaRxBar;
    if (tid > 7UL || gReorder == 0 || (gBa.rxMask & (1UL << tid)) == 0UL) return;
    ssn = (((ULONG)hdr[18] | ((ULONG)hdr[19] << 8)) >> 4) & 0x0FFFUL;
    if (mtba_advance(&gReorder[tid], ssn, gReoReady, DmaReoCapacity(), &n) == 0) DmaReoOut(tid, n);
}

/* Action frame from the AP: Block Ack category (ADDBA/DELBA) is queued for
 * DmaBaService (the frame and the firmware command are sent outside the
 * ring drain). */
static void DmaStaAction(const UCHAR *rxd, const UCHAR *hdr, ULONG avail)
{
    ULONG fc = (ULONG)hdr[0] | ((ULONG)hdr[1] << 8), b = 24UL, rxd1, i, k;
    const UCHAR *a;
    ++gSpeed.ulActionFrames;
    for (i = 0UL; i < 6UL; ++i) if (hdr[4UL + i] != gSta.ownMac[i]) return;
    if ((fc & 0x4000UL) != 0UL) {          /* robust action frame (PMF) */
        rxd1 = (ULONG)rxd[4] | ((ULONG)rxd[5] << 8) | ((ULONG)rxd[6] << 16) | ((ULONG)rxd[7] << 24);
        if (((rxd1 >> MT7922_RXD1_SEC_MODE_SHIFT) & MT7922_RXD1_SEC_MODE_MASK) == 0UL ||
            (rxd1 & (MT7922_RXD1_CM | MT7922_RXD1_CLM | MT7922_RXD1_ICV_ERR)) != 0UL) return;
        ++gSpeed.ulActionProtected;
        if (avail >= b + 8UL + 3UL && hdr[b + 2UL] == 0U && (hdr[b + 3UL] & 0x20U) != 0U &&
            hdr[b + 8UL] == 3U) b += 8UL;  /* CCMP header still present */
    }
    if (avail < b + 6UL) return;
    a = hdr + b;
    if (a[0] != 3U || gBa.pendCount >= MT7922_BA_PENDING) return;
    k = gBa.pendCount;
    if (a[1] == 0U && avail >= b + 9UL) {                     /* ADDBA Request */
        ++gSpeed.ulBaRxReq;
        if (!gBa.ba) return;               /* not opted in: behaviour as before R0.9.9.7 */
        gBa.pendKind[k] = 0U;
        gBa.pendDialog[k] = a[2];
        gBa.pendParam[k] = (USHORT)(a[3] | (a[4] << 8));
        gBa.pendTimeout[k] = (USHORT)(a[5] | (a[6] << 8));
        gBa.pendSsn[k] = (USHORT)(((a[7] | (a[8] << 8)) >> 4) & 0x0FFF);
        ++gBa.pendCount;
    } else if (a[1] == 1U && avail >= b + 9UL) {              /* ADDBA Response */
        gBa.pendKind[k] = 2U;
        gBa.pendDialog[k] = a[2];
        gBa.pendStatus[k] = (USHORT)(a[3] | (a[4] << 8));
        gBa.pendParam[k] = (USHORT)(a[5] | (a[6] << 8));
        gBa.pendTimeout[k] = (USHORT)(a[7] | (a[8] << 8));
        ++gBa.pendCount;
    } else if (a[1] == 2U) {                                  /* DELBA */
        ++gSpeed.ulBaRxDelba;
        gBa.pendKind[k] = 1U;
        gBa.pendParam[k] = (USHORT)(a[2] | (a[3] << 8));
        ++gBa.pendCount;
    }
}

/* Data frame from the AP (unicast to us or group) after the handshake. */
/* R0.9.6.1: opt-in receive tuning (STA op TUNE bits 1 and 2) */
static ULONG gTuneFlags, gOwnIp, gOwnIpValid, gRxFiltered, gRxDropGroupPrio;
/* R0.9.6.2: back-pressure - while the link FIFO is full, frames stay in the
   1536-entry data ring instead of being dropped (G14 R0.9.6.0: 1006 drops in
   41046 frames = 2.5 % loss, which alone caps TCP at about 165 KB/s). */
static ULONG gRxBackpressure, gLinkRounds;
#define MT7922_LINK_ROUNDS 4UL           /* drain/indicate rounds per timer tick */
#define MT7922_RX_UNICAST_RESERVE 12UL   /* last FIFO places kept for unicast frames */

/* RXFILTER: frames OS/2 TCP/IP rejects or never needs (G14 R0.9.6.0: 1335 of
   4905 rejected, 2595 ARP) do not take a receive place. Returns 1 = drop. */
static int DmaRxFilterDrop(const UCHAR *e, ULONG len)
{
    ULONG type;
    if (len < 14UL) return 0;
    type = ((ULONG)e[12] << 8) | e[13];
    if (type != 0x0800UL && type != 0x0806UL) return 1;      /* IPv6, LLDP, STP, ... */
    if (e[0] == 0x01U && e[1] == 0x00U && e[2] == 0x5EU) return 1;   /* IPv4 multicast */
    if (type == 0x0806UL && len >= 42UL && gOwnIpValid &&
        e[20] == 0x00U && e[21] == 0x01U) {                     /* ARP request ... */
        ULONG target = ((ULONG)e[38] << 24) | ((ULONG)e[39] << 16) | ((ULONG)e[40] << 8) | e[41];
        if (target != gOwnIp) return 1;                         /* ... for another host */
    }
    return 0;
}

/* Own IPv4 address from frames TCP/IP sends (IPv4 source, ARP sender). */
static void DmaLearnOwnIp(const UCHAR *e, ULONG len)
{
    ULONG ip = 0UL;
    if (len >= 34UL && e[12] == 0x08U && e[13] == 0x00U)
        ip = ((ULONG)e[26] << 24) | ((ULONG)e[27] << 16) | ((ULONG)e[28] << 8) | e[29];
    else if (len >= 42UL && e[12] == 0x08U && e[13] == 0x06U)
        ip = ((ULONG)e[28] << 24) | ((ULONG)e[29] << 16) | ((ULONG)e[30] << 8) | e[31];
    if (ip != 0UL && (ip >> 24) != 169UL && (ip >> 28) != 0xEUL) { gOwnIp = ip; gOwnIpValid = 1UL; }
}

static void DmaStaData(const UCHAR *rxd, const UCHAR *hdr, ULONG avail)
{
    ULONG rxd1, fc, seq, g, tid = 0UL, ba = 0UL;
    MTNET_U32 flags, len, token;
    MTNET_U8 *buf;
    int r;
    if (gSta.linkState != MT7922_STA_LINK_UP || avail < 24UL) return;
    rxd1 = (ULONG)rxd[4] | ((ULONG)rxd[5] << 8) | ((ULONG)rxd[6] << 16) | ((ULONG)rxd[7] << 24);
    gStaResult.ulRxLastRxd1 = rxd1;
    fc = (ULONG)hdr[0] | ((ULONG)hdr[1] << 8);
    if ((rxd1 & (MT7922_RXD1_FCS_ERR | MT7922_RXD1_ICV_ERR | MT7922_RXD1_TKIP_MIC_ERR)) != 0UL) {
        ++gStaResult.ulRxSecError;
        return;
    }
    if ((fc & 0x4000UL) != 0UL) {
        if (((rxd1 >> MT7922_RXD1_SEC_MODE_SHIFT) & MT7922_RXD1_SEC_MODE_MASK) == 0UL ||
            (rxd1 & (MT7922_RXD1_CM | MT7922_RXD1_CLM)) != 0UL) {
            ++gStaResult.ulRxUndecrypted;
            return;
        }
        ++gStaResult.ulRxProtectedOk;
    }
    g = (hdr[4] & 1U) ? 1UL : 0UL;
    seq = (ULONG)hdr[22] | ((ULONG)hdr[23] << 8);
    /* R0.9.9.7: QoS data of a TID with a Block-Ack session goes through the
       reorder buffer (it also removes duplicates) */
    if (!g && (fc & 0x0080UL) != 0UL && avail >= 26UL) {
        tid = (ULONG)(hdr[24] & 0x07U);
        if ((hdr[24] & 0x80U) != 0U) ++gSpeed.ulRxAmsdu;
        if (gReorder != 0 && (gBa.rxMask & (1UL << tid)) != 0UL && (fc & 0x0040UL) == 0UL) ba = 1;
    }
    if (!ba && (fc & 0x0800UL) != 0UL && gSta.lastSeqValid[g] && gSta.lastSeq[g] == seq) {
        ++gStaResult.ulRxDuplicates;
        return;
    }
    if ((gTuneFlags & MT7922_STA_TUNE_UCPRIO) != 0UL && g &&
        gSta.rxCount + MT7922_RX_UNICAST_RESERVE >= MT7922_LINK_RX_FIFO) {
        ++gRxDropGroupPrio;              /* R0.9.6.1: the last places stay for unicast */
        return;
    }
    if (gSta.rxCount >= MT7922_LINK_RX_FIFO) {
        ++gStaResult.ulRxDropFull;
        ++gSpeed.ulRxDropFifo;           /* R0.9.9.8 */
        return;
    }
    if (mtpkt_acquire(&gNetworkContext.packet_pool, &token, &buf) != 0) {
        ++gStaResult.ulRxDropFull;
        ++gSpeed.ulRxDropPool;           /* R0.9.9.8: should stay 0 with the pool headroom */
        return;
    }
    {
        ULONG fr = mtpkt_free_count(&gNetworkContext.packet_pool);
        if (fr < gRxPoolMinFree) gRxPoolMinFree = fr;
    }
    r = mtpkt_rx_80211_to_eth(hdr, avail, gSta.ownMac, gSta.bssid, buf,
                              MTPKT_MAX_FRAME, &len, &flags);
    if (r != 0) {
        (void)mtpkt_cancel(&gNetworkContext.packet_pool, token);
        if (r == MTPKT_E_OWN_ECHO) ++gStaResult.ulRxOwnEcho;
        else if (r == MTPKT_E_NULL_DATA) ++gStaResult.ulRxNullFrames;
        else ++gStaResult.ulRxNotConverted;
        return;
    }
    gSta.lastSeq[g] = seq;
    gSta.lastSeqValid[g] = 1UL;
    if (len >= 18UL && buf[12] == 0x88U && buf[13] == 0x8EU) {
        /* R0.9.5.2: EAPOL after the handshake (group key renewal) goes to the
           EAPOL queue - for wpa_supplicant (OID 0D) or the driver's own rekey */
        ULONG n = len - 14UL, slot;
        if (n > MT7922_STA_EAPOL_MAX) n = MT7922_STA_EAPOL_MAX;
        if (gSta.eapolCount < MT7922_STA_EAPOL_SLOTS) {
            slot = (gSta.eapolHead + gSta.eapolCount) % MT7922_STA_EAPOL_SLOTS;
            memcpy(gSta.eapol[slot], buf + 14, n);
            gSta.eapolLen[slot] = n;
            ++gSta.eapolCount;
        }
        ++gSta.rekeyEapolRx;
        (void)mtpkt_cancel(&gNetworkContext.packet_pool, token);
        return;
    }
    if ((gTuneFlags & MT7922_STA_TUNE_RXFILTER) != 0UL && DmaRxFilterDrop(buf, len)) {
        ++gRxFiltered;                   /* R0.9.6.1 */
        (void)mtpkt_cancel(&gNetworkContext.packet_pool, token);
        return;
    }
    (void)mtpkt_set_length(&gNetworkContext.packet_pool, token, len);
    if (ba) {                            /* R0.9.9.7 */
        ULONG n = 0UL, before = mtba_held(&gReorder[tid], 0);
        ++gSpeed.ulReoFrames;
        r = mtba_push(&gReorder[tid], seq >> 4, token, gReoReady, DmaReoCapacity(), &n);
        if (r != MTNET_OK) {
            (void)mtpkt_cancel(&gNetworkContext.packet_pool, token);
            if (r == MTNET_E_NOSPACE) ++gSpeed.ulReoNoSpace; else ++gSpeed.ulReoStale;
            return;
        }
        if (before == 0UL) gBa.heldSince[tid] = gSta.svcTicks;
        DmaReoOut(tid, n);
        gStaResult.ulRxLastFlags = flags;
        return;
    }
    DmaLinkFifoPut(token, flags);
}

/* Frame addressed to us (header at hdr, hdrLen bytes available after it). */
static void DmaStaFrame(const UCHAR *rxd, const UCHAR *hdr, ULONG avail)
{
    ULONG fc, body, reason, i;
    if (!gSta.active || avail < 20UL) return;
    for (i = 0UL; i < 6UL; ++i) if (hdr[10UL + i] != gSta.bssid[i]) return;
    if ((hdr[0] & 0xFCU) == 0x84U) {                          /* R0.9.9.7: BlockAckReq */
        for (i = 0UL; i < 6UL; ++i) if (hdr[4UL + i] != gSta.ownMac[i]) return;
        DmaStaBar(hdr);
        return;
    }
    if (avail < 24UL) return;
    ++gStaResult.ulApFrames;
    if ((hdr[4] & 1U) != 0U) ++gTxProbeResult.ulApFramesGroup;   /* R0.9.5.3 */
    else ++gTxProbeResult.ulApFramesToUs;
    fc = (ULONG)hdr[0] | ((ULONG)hdr[1] << 8);
    if ((fc & 0x00FCUL) == 0x00B0UL && avail >= 30UL && hdr[24] == 3U && hdr[25] == 0U &&
        (hdr[26] == 1U || hdr[26] == 2U) && hdr[27] == 0U) {  /* R0.9.9.3: SAE Commit/Confirm */
        ULONG k = (ULONG)hdr[26] - 1UL, n = (avail > MT7922_STA_AUTH_MAX) ? MT7922_STA_AUTH_MAX : avail;
        memcpy(gSta.authFrame[k], hdr, n);
        gSta.authLen[k] = n;
        gStaResult.ulAuthStatus = (ULONG)hdr[28] | ((ULONG)hdr[29] << 8);
    } else if ((fc & 0x00FCUL) == 0x00B0UL && avail >= 30UL &&
        hdr[26] == 2U && hdr[27] == 0U) {                     /* Auth, seq 2 */
        gStaResult.ulAuthSeen = 1UL;
        gStaResult.ulAuthStatus = (ULONG)hdr[28] | ((ULONG)hdr[29] << 8);
    } else if ((fc & 0x00FCUL) == 0x00B0UL) {
        ++gTxProbeResult.ulAuthFramesOdd;                     /* R0.9.5.3 */
    } else if (((fc & 0x00FCUL) == 0x0010UL || (fc & 0x00FCUL) == 0x0030UL) &&
               avail >= 30UL) {                               /* (Re)Assoc Resp */
        gStaResult.ulAssocSeen = 1UL;
        gStaResult.ulAssocStatus = (ULONG)hdr[26] | ((ULONG)hdr[27] << 8);
        gStaResult.ulAid = ((ULONG)hdr[28] | ((ULONG)hdr[29] << 8)) & 0x3FFFUL;
        (void)mt7922_connac_parse_peer_caps(hdr + 30, avail - 30UL, &gBa.ap);   /* R0.9.9.7 */
        gBa.apSeen = 1UL;
    } else if ((fc & 0x00FCUL) == 0x00D0UL) {                 /* R0.9.9.7: Action */
        DmaStaAction(rxd, hdr, avail);
    } else if (((fc & 0x00FCUL) == 0x00C0UL || (fc & 0x00FCUL) == 0x00A0UL) &&
               avail >= 26UL) {                               /* Deauth / Disassoc */
        reason = (ULONG)hdr[24] | ((ULONG)hdr[25] << 8);
        gStaResult.ulDeauthSeen = ((fc & 0x00FCUL) == 0x00C0UL) ? 1UL : 2UL;
        gStaResult.ulDeauthReason = reason;
    } else if ((fc & 0x000CUL) == 0x0008UL) {                 /* data */
        body = 24UL;
        if ((fc & 0x0080UL) != 0UL) body += 2UL;             /* QoS */
        if ((fc & 0x0080UL) != 0UL && (fc & 0x8000UL) != 0UL) body += 4UL; /* HTC */
        if (avail >= body + 8UL + 4UL && (hdr[4] & 1U) == 0U &&
            hdr[body] == 0xAAU && hdr[body + 1] == 0xAAU && hdr[body + 2] == 0x03U &&
            hdr[body + 6] == 0x88U && hdr[body + 7] == 0x8EU &&
            (fc & 0x4000UL) == 0UL) {                         /* unprotected EAPOL */
            ULONG n = avail - body - 8UL, slot;
            if (n > MT7922_STA_EAPOL_MAX) n = MT7922_STA_EAPOL_MAX;
            if (gSta.eapolCount < MT7922_STA_EAPOL_SLOTS) {
                slot = (gSta.eapolHead + gSta.eapolCount) % MT7922_STA_EAPOL_SLOTS;
                memcpy(gSta.eapol[slot], hdr + body + 8UL, n);
                gSta.eapolLen[slot] = n;
                ++gSta.eapolCount;
                ++gStaResult.ulEapolQueued;
            }
        } else {
            ++gStaResult.ulDataFrames;
            DmaStaData(rxd, hdr, avail);
        }
    }
}

static void DmaTxProbeNormal(ULONG ringIndex, const UCHAR *data, ULONG length)
{
    ULONG off, fc, i, o, lim;
    int toUs, fromTarget, ok;
    if (ringIndex == 4UL) ++gTxProbeResult.ulRxNormalRing4;
    ok = (mt7922_rx_frame_offset(data, length, &off) == 0);
    toUs = 0;
    if (ok) {
        toUs = 1;
        for (i = 0UL; i < 6UL; ++i)
            if (data[off + 4UL + i] != gTxProbe.ownMac[i]) toUs = 0;
    }
    if (!toUs) {
        /* R0.9.2.1 fallback: locate "A1 = own MAC, A2 = target BSSID" anywhere
         * in the first bytes (unknown RXD layout on ring 4 in station mode). */
        lim = (length < 192UL) ? length : 192UL;
        for (o = 4UL; o + 16UL <= lim; ++o) {   /* R0.9.9.7: 16 (was 24) - BlockAckReq is 20 bytes */
            for (i = 0UL; i < 6UL && data[o + i] == gTxProbe.ownMac[i]; ++i) ;
            if (i != 6UL) continue;
            for (i = 0UL; i < 6UL && data[o + 6UL + i] == gTxProbe.bssid[i]; ++i) ;
            if (i != 6UL) continue;
            if (!ok || o != off + 4UL) {
                if (gTxProbeResult.ulOwnMacElsewhere == 0UL)
                    gTxProbeResult.ulOwnMacElsewhereOffset = o - 4UL;
                ++gTxProbeResult.ulOwnMacElsewhere;
            }
            off = o - 4UL; ok = 1; toUs = 1;
            break;
        }
    }
    if (!ok) {
        DmaTxProbeOther(ringIndex, data, length);
        return;
    }
    ++gTxProbeResult.ulRxNormalFrames;
    fc = (ULONG)data[off] | ((ULONG)data[off + 1UL] << 8);
    fromTarget = 1;
    for (i = 0UL; i < 6UL; ++i)
        if (data[off + 16UL + i] != gTxProbe.bssid[i]) fromTarget = 0;
    if (!toUs && gSta.active && (data[off + 4UL] & 1U) != 0U) {
        /* R0.9.3.0: group-addressed frames from our AP (A2 = BSSID):
         * broadcast/multicast data and broadcast Deauth/Disassoc. */
        for (i = 0UL; i < 6UL && data[off + 10UL + i] == gSta.bssid[i]; ++i) ;
        if (i == 6UL && ((fc & 0x000CUL) == 0x0008UL || (fc & 0x00FCUL) == 0x00C0UL ||
                         (fc & 0x00FCUL) == 0x00A0UL)) {
            DmaStaFrame(data, data + off, length - off);
            return;
        }
    }
    if (toUs) {
        DmaStaFrame(data, data + off, length - off);
        if ((fc & 0x000CUL) == 0UL) {
            ++gTxProbeResult.ulMgmtToUs;
            if ((fc & 0x00FCUL) == 0x0050UL) ++gTxProbeResult.ulProbeRespToUs;
        }
        DmaTxProbeRecord(ringIndex, MT7922_CONNAC_PKT_TYPE_NORMAL, data, length);
    } else if (fromTarget && (fc & 0x00FCUL) == 0x0080UL) {
        if (gTxProbeResult.ulBeaconsFromTarget == 0UL)
            DmaTxProbeRecord(ringIndex, MT7922_CONNAC_PKT_TYPE_NORMAL, data, length);
        ++gTxProbeResult.ulBeaconsFromTarget;
    } else {
        DmaTxProbeOther(ringIndex, data, length);
    }
}

/* Non-event packet (TXS, TXRX_NOTIFY = TX-free, normal frame). */
static void DmaTxProbeAux(ULONG ringIndex, const UCHAR *data, ULONG length)
{
    ULONG type, off, w, k;
    if (ringIndex == 4UL) ++gDmaRuntime.aux_ring4_packets;
    if (length < 8UL) return;
    if (!gTxProbe.active && !gSta.persistent) {
        /* Outside a capture window TX-free still returns TX0 slot ownership. */
        if ((ULONG)(data[3] >> 3) == MT7922_CONNAC_PKT_TYPE_TXRX_NOTIFY) {
            for (off = 8UL; off + 4UL <= length; off += 4UL) {
                w = (ULONG)data[off] | ((ULONG)data[off + 1UL] << 8) |
                    ((ULONG)data[off + 2UL] << 16) | ((ULONG)data[off + 3UL] << 24);
                if ((w & 0x80000000UL) == 0UL) DmaTx0TokenFreed((w >> 16) & 0x7FFFUL);
            }
        }
        return;
    }
    if (ringIndex == 4UL) ++gTxProbeResult.ulAuxRing4;
    type = (ULONG)(data[3] >> 3);
    if (type == MT7922_CONNAC_PKT_TYPE_RX_EVENT && (data[2] & 0x0FU) == 0x01U)
        type = MT7922_CONNAC_PKT_TYPE_NORMAL; /* PKT_TYPE_NORMAL_MCU */
    if (type == MT7922_CONNAC_PKT_TYPE_TXS) {
        if (length >= 12UL) {
            w = (ULONG)data[8] | ((ULONG)data[9] << 8) |
                ((ULONG)data[10] << 16) | ((ULONG)data[11] << 24);
            if (gTxProbeResult.ulTxsCount == 0UL) gTxProbeResult.ulTxsFirstWord = w;
            gStaResult.ulTxs0Last = w;
            if (((w >> 16) & 7UL) != 0UL) ++gStaResult.ulTxAckFail;
            else ++gStaResult.ulTxAckOk;
            /* 1.0 Test 2: send rate of data frames (mt76 connac2 TXS: rate 15:0,
               mode 9:6 - 2 HT, 4 VHT, 8/9 HE SU; bandwidth 30:29) */
            if (((w >> 16) & 7UL) == 0UL && ((w >> 6) & 0xFUL) >= 2UL) {
                gSpeed.ulTxsData = w;
                ++gSpeed.ulTxsDataCount;
            }
        }
        ++gTxProbeResult.ulTxsCount;
        DmaTxProbeRecord(ringIndex, type, data, length);
    } else if (type == MT7922_CONNAC_PKT_TYPE_TXRX_NOTIFY) {
        ++gTxProbeResult.ulTxFreeCount;
        /* Info words follow the 8-byte header. Bit 31 set = wcid pair
         * (wlan idx 23:14); otherwise the MSDU id (token) is in bits 30:16,
         * status 14:13, TX count in the low bits (G14 R0.9.2.0: 0x00018001 =
         * token 1, acked first try; sniffer 0x0001A00F = 15 tries, failed). */
        for (off = 8UL; off + 4UL <= length; off += 4UL) {
            w = (ULONG)data[off] | ((ULONG)data[off + 1UL] << 8) |
                ((ULONG)data[off + 2UL] << 16) | ((ULONG)data[off + 3UL] << 24);
            if ((w & 0x80000000UL) != 0UL) continue;
            gTxProbeResult.ulTxFreeLastInfo = w;
            DmaTx0TokenFreed((w >> 16) & 0x7FFFUL);
            for (k = 0UL; k < gTxProbe.tokenCount; ++k)
                if (((w >> 16) & 0x7FFFUL) == gTxProbe.tokens[k]) {
                    ++gTxProbeResult.ulTxFreeTokenMatches;
                    break;
                }
        }
        DmaTxProbeRecord(ringIndex, type, data, length);
    } else if (type == MT7922_CONNAC_PKT_TYPE_NORMAL) {
        DmaTxProbeNormal(ringIndex, data, length);
    } else {
        DmaTxProbeRecord(ringIndex, type, data, length);
    }
}

/* R0.9.9.8: the receive path leaves MT7922_RX_POOL_HEADROOM slots for the
   send path (one frame), a pending free and the frame being indicated */
static int DmaRxPoolLow(void)
{
    /* only the big link pool (held link) keeps a headroom; the small static
     * idle pool (XWLAN/EAPOL before DmaLinkOpen) is never held back */
    if (gNetworkContext.packet_pool.count < MT7922_LINK_POOL_SLOTS) return 0;
    return mtpkt_free_count(&gNetworkContext.packet_pool) <= MT7922_RX_POOL_HEADROOM;
}

/* Drain completed RX_DATA0 descriptors (same validation as DmaPollRxDataEx). */
static int DmaTxProbeDrainData(ULONG maxEntries)
{
    ULONG n, tail, ctrl, length, bufferBus, bufferOffset, ringCount, ringBus;
    MT7922_DMA_DESC *desc;
    UCHAR *rxData;
    ringCount = gDmaRuntime.layout.ring[5].descriptor_count;
    ringBus = gDmaRuntime.layout.rx_data_bus;
    for (n = 0UL; n < maxEntries; ++n) {
        if (gSta.persistent && gSta.rxCount >= MT7922_LINK_RX_FIFO) {
            ++gRxBackpressure;           /* R0.9.6.2: leave it in the ring */
            break;
        }
        if (gSta.persistent && DmaRxPoolLow()) {
            /* R0.9.9.8 (G14 TEMPO3, 24.11.2026: 2774 frames dropped as "full",
               backpressure 0): the receive FIFO had room, but the shared packet
               pool did not (frames being indicated, a pending free, a send).
               The frame stays in the hardware ring until a slot is free. */
            ++gRxBackpressure;
            ++gSpeed.ulRxPoolHold;
            break;
        }
        tail = gDmaRuntime.rx_data_tail;
        if (ringCount < 2UL || tail >= ringCount) return -2;
        desc = (MT7922_DMA_DESC *)((char *)gDmaRuntime.descriptor_pool +
               gDmaRuntime.layout.ring[5].descriptor_offset +
               tail * MT7922_DMA_DESC_BYTES);
        DmaSyncForCpu((void *)desc, MT7922_DMA_DESC_BYTES);
        ctrl = desc->ctrl;
        if ((ctrl & MT7922_DMA_DESC_DMA_DONE) == 0UL) break;
        length = (ctrl & MT7922_FW_RX_LENGTH_MASK) >> MT7922_FW_RX_LENGTH_SHIFT;
        bufferBus = desc->buf0;
        if (bufferBus < ringBus ||
            bufferBus >= ringBus + (ringCount - 1UL) * MT7922_DMA_RX_BUFFER_BYTES ||
            ((bufferBus - ringBus) & (MT7922_DMA_RX_BUFFER_BYTES - 1UL)) != 0UL) {
            DmaRxBadNote(1UL, tail, ctrl, bufferBus);
            return -2;
        }
        if (length == 0UL || length > MT7922_DMA_RX_BUFFER_BYTES) {
            /* R0.9.5.2: skip it. Before, this one descriptor stopped the
               whole receive path (G14 R0.9.5.1: no AP frames, auth rc -5). */
            DmaRxBadNote(2UL, tail, ctrl, bufferBus);
            if (DmaRecycleRxRing(5UL, tail, bufferBus) != 0) return -3;
            continue;
        }
        bufferOffset = bufferBus - gDmaRuntime.rx_buffer_physical;
        if (bufferOffset > MT7922_DMA_RX_POOL_BYTES - MT7922_DMA_RX_BUFFER_BYTES)
            return -2;
        rxData = (UCHAR *)gDmaRuntime.rx_buffer_pool + bufferOffset;
        DmaSyncForCpu(rxData, length);
        DmaTxProbeAux(5UL, rxData, length);
        if (DmaRecycleRxRing(5UL, tail, bufferBus) != 0) return -3;
    }
    return (int)n;
}

/* Wait about ms milliseconds in 32-ms timer ticks, draining RX data and
 * both MCU event rings after every tick (Linux NAPI keeps all rings live). */
static int DmaTxProbePoll(ULONG ms)
{
    ULONG ticks, t;
    ticks = (ms + 31UL) / 32UL;
    if (ticks == 0UL) ticks = 1UL;
    for (t = 0UL; t < ticks; ++t) {
        (void)DmaWaitTimerTicks(1UL);
        if (DmaTxProbeDrainData(512UL) < 0) return -2;
        if (DmaDrainMcuEventRing(4UL, 64UL) < 0) return -2;
        if (DmaDrainMcuEventRing(3UL, 8UL) < 0) return -2;
        if (gDmaRuntime.firmware_asserted) return -50;
    }
    return 0;
}

/* ======================================================================
 * R0.9.4.0 link lock and background service.
 * One lock serialises all ring/DMA access between the IOCTL path (thread
 * context, may wait) and the OS/2 timer service (interrupt context, never
 * waits: it skips the tick when the lock is taken). XCHG with a memory
 * operand is implicitly locked, so this is SMP-safe without KEE spinlocks.
 * ====================================================================== */
static volatile ULONG gLinkLock;
#ifdef MT7922_HOST_TEST
static ULONG LinkXchg(volatile ULONG *p, ULONG v)
{
    ULONG o = *p;
    *p = v;
    return o;
}
#else
ULONG LinkXchg(volatile ULONG *p, ULONG v);
#pragma aux LinkXchg = "xchg [ecx], eax" parm [ecx] [eax] value [eax] modify exact [eax];
#endif

/* 1.0 Test 3: the holder's source line is kept for the lock diagnosis */
static volatile ULONG gLinkOwner;
static int LinkTryLockAt(ULONG line)
{
    if (LinkXchg(&gLinkLock, 1UL) != 0UL) return 0;
    gLinkOwner = line;
    return 1;
}
#define LinkTryLock() LinkTryLockAt((ULONG)__LINE__)

static void LinkLockAt(ULONG line)
{
    ULONG n = 0UL;
    while (!LinkTryLockAt(line)) {
        if ((++n & 0x3FFUL) == 0UL) Dev32Help_Yield();
    }
}
#define LinkLock() LinkLockAt((ULONG)__LINE__)

static void LinkUnlock(void)
{
    (void)LinkXchg(&gLinkLock, 0UL);
}

/* Cheap "anything new?" test: compare the ring's DMA_IDX register with the
 * software tail; only then touch descriptors (DmaSyncForCpu = WBINVD). */
static int DmaRingHasWork(ULONG ringIndex, ULONG tail)
{
#ifdef MT7922_HOST_TEST
    (void)ringIndex; (void)tail;
    return 1;
#else
    ULONG dmaIdx;
    if (gDmaRuntime.bar0_linear == 0) return 0;
    dmaIdx = DmaMmioRead32(gDmaRuntime.bar0_linear,
        gDmaRuntime.layout.ring[ringIndex].register_base + MT7922_RING_REG_DMA_IDX);
    return dmaIdx != tail;
#endif
}

/* One bounded service pass (timer context): RX data ring 5, MCU-WA ring 4
 * (TXS, TX-free, management frames, events) and the WM event ring 3. */
static int DmaIrqLive(void);   /* R0.9.9.0 */
static void DmaBaService(void);   /* R0.9.9.7 */

static volatile ULONG gRxForceDrain;   /* 1.0 Test 3 */
static void DmaLinkService(void)
{
    int irqLive;
    if (!gSta.active || !gSta.persistent || !gDmaRuntime.running ||
        gDmaRuntime.firmware_asserted) return;
    ++gSta.svcTicks;
    /* R0.9.5.2: about once a second: TX to the AP without any ACK in a row
       means the AP is gone (out of range, switched off) */
    if (gSta.svcTicks - gSta.lossTick >= 31UL) {
        ULONG ok = gStaResult.ulTxAckOk, fail = gStaResult.ulTxAckFail;
        gSta.lossTick = gSta.svcTicks;
        if (ok != gSta.lastAckOk) gSta.failRun = 0UL;
        else gSta.failRun += fail - gSta.lastAckFail;
        gSta.lastAckOk = ok;
        gSta.lastAckFail = fail;
        if (!gSta.lost && gSta.failRun >= MT7922_LINK_LOST_FAILS) {
            gSta.lost = 1UL;
            ++gSta.lostEvents;
        }
    }
    /* R0.9.9.0: while interrupts arrive, the interrupt handler empties rings 5
     * and 4; the tick then only does the housekeeping (AP loss, ring 3) and
     * a fallback drain once the handler has been quiet for a tick. */
    irqLive = DmaIrqLive();
    if (gRxForceDrain) { gRxForceDrain = 0UL; irqLive = 0; }   /* 1.0 Test 3: wake/stall rescue */
    if (!irqLive && DmaRingHasWork(5UL, gDmaRuntime.rx_data_tail) &&
        DmaTxProbeDrainData(MT7922_LINK_RX_BUDGET) < 0) ++gSta.svcErrors;
    if (!irqLive && DmaRingHasWork(4UL, gDmaRuntime.rx_wa_tail) &&
        DmaDrainMcuEventRing(4UL, MT7922_LINK_WA_BUDGET) < 0) ++gSta.svcErrors;
    if (DmaRingHasWork(3UL, gDmaRuntime.rx_event_tail) &&
        DmaDrainMcuEventRing(3UL, 8UL) < 0) ++gSta.svcErrors;
    DmaReoTimeout();                     /* R0.9.9.7 */
    DmaBaService();
}

/* R0.9.6.2/R0.9.7.0: extra drain/indicate rounds while back-pressure moves frames */
static void DmaLinkMoreRounds(ULONG bp)
{
    ULONG round, delivered;
    for (round = 1UL; round < MT7922_LINK_ROUNDS; ++round) {
        if (gRxBackpressure == bp) break;
        delivered = gStaResult.ulRxEthDelivered;
        if (!LinkTryLock()) break;
        bp = gRxBackpressure;
        if (gSta.active && gSta.persistent && gDmaRuntime.running && !gDmaRuntime.firmware_asserted &&
            DmaRingHasWork(5UL, gDmaRuntime.rx_data_tail) &&
            DmaTxProbeDrainData(MT7922_LINK_RX_BUDGET) < 0) ++gSta.svcErrors;
        LinkUnlock();
        ++gLinkRounds;
        DmaNdisIndicate();
        if (gStaResult.ulRxEthDelivered == delivered) break;
    }
}

static void DmaIrqWatchdog(void);   /* R0.9.8.0 */
static void DmaTscCalibrate(void);  /* R0.9.10.0 */

static ULONG gNdisRxCount(void);   /* 1.0 Test 2 */
static ULONG gNdisRxNotOnCount(void);
static void DmaRxStallCheck(void);   /* 1.0 Test 3 */
static ULONG gLockSkipTimer, gLockSkipIrq, gLockStreak, gLockStreakMax, gLockStreakOwner;
static void DmaLinkTimerCallback(void)
{
    ULONG bp, before;
    DmaTscCalibrate();                            /* R0.9.10.0 */
    DmaIrqWatchdog();                             /* 1.0 Test 3: also while the lock is held */
    DmaRxStallCheck();
    if (!LinkTryLock()) {
        ++gSta.svcSkipped;
        ++gLockSkipTimer;
        if (++gLockStreak > gLockStreakMax) { gLockStreakMax = gLockStreak; gLockStreakOwner = gLinkOwner; }
        return;
    }
    gLockStreak = 0UL;
    bp = gRxBackpressure;
    DmaLinkService();
    LinkUnlock();
    before = gNdisRxCount();
    DmaNdisIndicate();
    DmaLinkMoreRounds(bp);
    gSpeed.ulIndTick += gNdisRxCount() - before;  /* 1.0 Test 2 */
}

/* ---------------------------------------------------------------------------
 * R0.9.7.0: interrupt path (opt-in, STA op 15). The 32-ms timer stays as the
 * safety net; an interrupt only brings the ring service forward. Linux:
 * mt7921_irq_handler() masks MT_WFDMA0_HOST_INT_ENA, acknowledges
 * MT_WFDMA0_HOST_INT_STA and schedules NAPI; MT_PCIE_MAC_INT_ENABLE = 0xff.
 * Handler return: 0 = our interrupt (claimed, EOI issued), 1 = not ours;
 * MT7922_STA_IRQ_INVERT swaps that in case the DRV32 convention is the other way.
 * ------------------------------------------------------------------------- */
#define MT7922_PCIE_MAC_INT_ENABLE 0x00010188UL
#define MT7922_INT_RX_DONE_ALL     0x00000007UL   /* RX rings 0 (WM), 1 (WA), 2 (data) */
/* 1.0 Test 3: Linux mt792x_dma_enable() also enables MT_INT_MCU_CMD (bit 29) and
 * MT_MCU2HOST_SW_INT_ENA |= MT_MCU_CMD_WAKE_RX_PCIE; mt792x_irq_tasklet() reads
 * MT_MCU_CMD, writes it back (acknowledge) and on WAKE_RX_PCIE treats the data
 * RX ring as complete. Without it the firmware's receive wake-up goes unanswered. */
#define MT7922_INT_MCU_CMD         0x20000000UL
#define MT7922_MCU_CMD_ERROR_MASK  0x0000003EUL   /* bits 1-5: STOP_DMA_FW_RELOAD .. NORMAL_STATE */
static ULONG gIrqNum, gIrqRegistered, gIrqActive, gIrqMode, gIrqMsi, gIrqSetRc;
static ULONG gIrqCount, gIrqOurs, gIrqForeign, gIrqLastSta;
/* R0.9.8.0: re-arm watchdog. On the G14 (R0.9.7.0) MSI stopped after 11
 * interrupts while frames kept arriving. The interrupt line of the chip is
 * re-armed like Linux mt7921e does around its tasklet: mask the PCIe MAC
 * interrupt, acknowledge HOST_INT_STA, unmask (0xff) - a fresh MSI edge. */
static ULONG gIrqRearm, gIrqLastOurs, gIrqStallTicks;
static ULONG gIrqSvcOurs, gIrqTickRelief;   /* R0.9.9.0 */
static ULONG gMcuCmdIrq, gWakeRx, gWakeRxTick, gMcuCmdErr, gMcuCmdLast;   /* 1.0 Test 3 */

static int DmaWakeOn(void) { return (gIrqMode & MT7922_STA_IRQ_NOWAKE) == 0UL; }
static ULONG DmaIrqMask(void)
{
    return MT7922_INT_RX_DONE_ALL | (DmaWakeOn() ? MT7922_INT_MCU_CMD : 0UL);
}
/* read and acknowledge MT_MCU_CMD; returns 1 on WAKE_RX_PCIE */
static int DmaMcuCmdAck(void *b)
{
    ULONG sw = DmaMmioRead32(b, MT7922_MCU_CMD);
    if (sw == 0UL || sw == 0xFFFFFFFFUL) return 0;
    DmaMmioWrite32(b, MT7922_MCU_CMD, sw);
    gMcuCmdLast = sw;
    if ((sw & MT7922_MCU_CMD_ERROR_MASK) != 0UL) ++gMcuCmdErr;
    return (sw & MT7922_MCU_CMD_WAKE_RX_PCIE) != 0UL;
}
static void DmaWakeEnable(void *b)
{
    ULONG v;
    if (!DmaWakeOn() || b == 0) return;
    v = DmaMmioRead32(b, MT7922_MCU2HOST_SW_INT_ENA);
    if (v != 0xFFFFFFFFUL && (v & MT7922_MCU_CMD_WAKE_RX_PCIE) == 0UL)
        DmaMmioWrite32(b, MT7922_MCU2HOST_SW_INT_ENA, v | MT7922_MCU_CMD_WAKE_RX_PCIE);
}

/* R0.9.9.0: true when the interrupt handler ran since the previous tick */
static int DmaIrqLive(void)
{
    ULONG o = gIrqOurs;
    int live = (gIrqActive && o != gIrqSvcOurs) ? 1 : 0;
    gIrqSvcOurs = o;
    if (live) ++gIrqTickRelief;
    return live;
}
#define MT7922_IRQ_STALL_TICKS 2UL

static void DmaLinkIrqService(void)
{
    ULONG bp, before, refused;
    if (!LinkTryLock()) { ++gSta.svcSkipped; ++gLockSkipIrq; gRxForceDrain = 1UL; return; }
    bp = gRxBackpressure;
    if (gSta.active && gSta.persistent && gDmaRuntime.running && !gDmaRuntime.firmware_asserted) {
        if (DmaRingHasWork(5UL, gDmaRuntime.rx_data_tail) &&
            DmaTxProbeDrainData(MT7922_LINK_RX_BUDGET) < 0) ++gSta.svcErrors;
        if (DmaRingHasWork(4UL, gDmaRuntime.rx_wa_tail) &&
            DmaDrainMcuEventRing(4UL, MT7922_LINK_WA_BUDGET) < 0) ++gSta.svcErrors;
        if (gBa.pendCount != 0UL) DmaBaService();   /* R0.9.9.7: answer ADDBA at once */
    }
    LinkUnlock();
    before = gNdisRxCount();
    refused = gNdisRxNotOnCount();
    DmaNdisIndicate();
    DmaLinkMoreRounds(bp);
    gSpeed.ulIndIrq += gNdisRxCount() - before;   /* 1.0 Test 2 */
    if (gNdisRxNotOnCount() != refused) ++gSpeed.ulRxRefusedIrq;
}

int MT7922IrqHandler(ULONG data);
#ifndef MT7922_HOST_TEST
#pragma aux MT7922IrqHandler parm [eax]
#endif
int MT7922IrqHandler(ULONG data)
{
    ULONG sta;
    int ours = (gIrqMode & MT7922_STA_IRQ_INVERT) ? 1 : 0, notOurs = ours ? 0 : 1;
    (void)data;
    ++gIrqCount;
    if (!gIrqActive || !gDmaRuntime.running || gDmaRuntime.bar0_linear == 0) { ++gIrqForeign; return notOurs; }
    sta = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_HOST_INT_STA);
    if (sta == 0UL || sta == 0xFFFFFFFFUL) { ++gIrqForeign; return notOurs; }
    gIrqLastSta = sta;
    DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_PCIE_MAC_INT_ENABLE, 0UL);   /* R0.9.8.0 */
    DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_HOST_INT_ENA, 0UL);
    DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_HOST_INT_STA, sta);   /* write 1 to clear */
    ++gIrqOurs;
    if ((sta & MT7922_INT_MCU_CMD) != 0UL) {      /* 1.0 Test 3: Linux mt792x_irq_tasklet() */
        ++gMcuCmdIrq;
        if (DmaMcuCmdAck(gDmaRuntime.bar0_linear)) { ++gWakeRx; gRxForceDrain = 1UL; }
    }
    Dev32Help_EOI(gIrqNum);
    DmaLinkIrqService();
    if (gIrqActive) {
        DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_HOST_INT_ENA, DmaIrqMask());
        DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_PCIE_MAC_INT_ENABLE, 0xFFUL);
    }
    return ours;
}

/* R0.9.8.0: fresh interrupt edge - mask, acknowledge, unmask */
static void DmaIrqRearm(void)
{
    void *b = gDmaRuntime.bar0_linear;
    if (!gIrqActive || !gDmaRuntime.running || b == 0) return;
    DmaMmioWrite32(b, MT7922_PCIE_MAC_INT_ENABLE, 0UL);
    DmaMmioWrite32(b, MT7922_WFDMA0_HOST_INT_ENA, 0UL);
    DmaMmioWrite32(b, MT7922_WFDMA0_HOST_INT_STA, 0xFFFFFFFFUL);
    if (DmaWakeOn() && DmaMcuCmdAck(b)) { ++gWakeRxTick; gRxForceDrain = 1UL; }   /* 1.0 Test 3 */
    DmaWakeEnable(b);
    DmaMmioWrite32(b, MT7922_WFDMA0_HOST_INT_ENA, DmaIrqMask());
    DmaMmioWrite32(b, MT7922_PCIE_MAC_INT_ENABLE, 0xFFUL);
    ++gIrqRearm;
}

/* R0.9.8.0: called every timer tick. If an RX-done bit stays pending in
 * HOST_INT_STA for MT7922_IRQ_STALL_TICKS ticks without an interrupt, the
 * edge was lost and the line is re-armed. */
static void DmaIrqWatchdog(void)
{
    ULONG sta;
    if (!gIrqActive || !gDmaRuntime.running || gDmaRuntime.bar0_linear == 0) return;
    if (gIrqOurs != gIrqLastOurs) { gIrqLastOurs = gIrqOurs; gIrqStallTicks = 0UL; return; }
    sta = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_HOST_INT_STA);
    if (sta == 0xFFFFFFFFUL) return;
    if ((sta & DmaIrqMask()) == 0UL) {
        gIrqStallTicks = 0UL;                /* nothing pending: no lost edge */
        return;
    }
    if (++gIrqStallTicks >= MT7922_IRQ_STALL_TICKS) {
        gIrqStallTicks = 0UL;
        DmaIrqRearm();
    }
}

static void DmaIrqDisable(void)
{
    gIrqActive = 0UL;
    if (gDmaRuntime.running && gDmaRuntime.bar0_linear != 0)
        DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_HOST_INT_ENA, 0UL);
}

/* 1.0 Test 3: PCIe ASPM L1 off on request (MediaTek asks to test without ASPM
 * for mt7921e stalls). Link Control bits 0-1 = ASPM L0s/L1. Only bit 1 is
 * cleared; nothing is touched without /L1:0. */
static ULONG gPcieLnkCtl;
static void DmaPcieL1(int off)
{
    UCHAR pos = 0U, id = 0U, next = 0U;
    USHORT ctl = 0U, after = 0U, status = 0U;
    ULONG hops;
    if (!off) return;
    if (PciReadConfig(gDmaRuntime.bdf, PCI_STATUS, 2, &status) != 0 ||
        (status & PCI_STATUS_CAP_LIST) == 0 ||
        PciReadConfig(gDmaRuntime.bdf, PCI_CAPABILITY_LIST, 1, &pos) != 0) return;
    for (hops = 0UL; hops < 48UL && pos >= 0x40U && (pos & 3U) == 0U; ++hops) {
        if (PciReadConfig(gDmaRuntime.bdf, (UCHAR)(pos + PCI_CAP_LIST_ID), 1, &id) != 0 ||
            PciReadConfig(gDmaRuntime.bdf, (UCHAR)(pos + PCI_CAP_LIST_NEXT), 1, &next) != 0) return;
        if (id == MT7922_PCI_CAP_ID_PCIE) break;
        pos = next;
    }
    if (id != MT7922_PCI_CAP_ID_PCIE || pos < 0x40U ||
        PciReadConfig(gDmaRuntime.bdf, (UCHAR)(pos + 0x10U), 2, &ctl) != 0) return;
    if ((ctl & 0x0002U) != 0U)
        (void)PciWriteConfig(gDmaRuntime.bdf, (UCHAR)(pos + 0x10U), 2, (ULONG)(ctl & ~0x0002U));
    if (PciReadConfig(gDmaRuntime.bdf, (UCHAR)(pos + 0x10U), 2, &after) != 0) after = 0xFFFFU;
    gPcieLnkCtl = (ULONG)ctl | ((ULONG)after << 16) | 0x80000000UL;
}

/* 1.0 Test 3: receive stall watchdog (Linux has mt792x_reset()/mac_work as the
 * last resort). About once a second: our frames are still acknowledged by the
 * AP, but no frame came from the AP. After 3 s the interrupt line and the
 * WAKE_RX_PCIE path are re-armed and the rings are drained from the timer;
 * after 10 s the link is reported dead so the manager reconnects. Only counters
 * and MMIO of the interrupt registers here; the drain itself runs under the lock. */
static ULONG gRxStallEvents, gRxStallRescued, gRxDead, gRxStallSecs;
static ULONG gRxStallTick, gRxStallAck, gRxStallAp;
static void DmaRxStallCheck(void)
{
    ULONG ap, ack;
    if ((gIrqMode & MT7922_STA_IRQ_NORXWD) != 0UL || !gSta.active || !gSta.persistent ||
        !gDmaRuntime.running || gDmaRuntime.firmware_asserted) { gRxStallSecs = 0UL; return; }
    if (++gRxStallTick < 31UL) return;
    gRxStallTick = 0UL;
    ap = gStaResult.ulApFrames;
    ack = gStaResult.ulTxAckOk;
    if (ap != gRxStallAp) {
        if (gRxStallSecs >= 3UL) ++gRxStallRescued;
        gRxStallSecs = 0UL;
        gRxDead = 0UL;
    } else if (ack != gRxStallAck) {
        ++gRxStallSecs;
        if (gRxStallSecs == 3UL) ++gRxStallEvents;
        if (gRxStallSecs == 3UL || gRxStallSecs == 6UL) {
            DmaIrqRearm();
            gRxForceDrain = 1UL;
        }
        if (gRxStallSecs >= 10UL) gRxDead = 1UL;
    }
    gRxStallAp = ap;
    gRxStallAck = ack;
}

/* STA op 15: ulFlags = MT7922_STA_IRQ_* (bit 0 on, bit 1 INTx instead of MSI, bit 2 invert) */
static int DmaIrqControl(ULONG flags)
{
    ULONG count, cmd = 0UL;
    UCHAR irq = 0U, line = 0U;
    int rc;
    if ((flags & MT7922_STA_IRQ_ON) == 0UL) { DmaIrqDisable(); return 0; }
    if (!gSta.active || !gSta.persistent || !gDmaRuntime.running) return -9;
    gIrqMode = flags;
    if (!gIrqRegistered || ((flags & MT7922_STA_IRQ_INTX) != 0UL) == (gIrqMsi != 0UL)) {
        gIrqMsi = 0UL;
        if ((flags & MT7922_STA_IRQ_INTX) == 0UL) {
            count = 1UL;
            if (PsdMsiAlloc(gDmaRuntime.bdf, &count, &irq) == 0 && irq != 0U) gIrqMsi = 1UL;
        }
        if (!gIrqMsi) {
            if (PciReadConfig(gDmaRuntime.bdf, PCI_INTERRUPT_LINE, 1, &line) != 0 ||
                line == 0U || line == 0xFFU) { gIrqSetRc = 0xFFFFUL; return -20; }
            irq = line;
            if (PciReadConfig(gDmaRuntime.bdf, PCI_COMMAND, 2, &cmd) == 0 && (cmd & 0x0400UL) != 0UL)
                (void)PciWriteConfig(gDmaRuntime.bdf, PCI_COMMAND, 2, cmd & ~0x0400UL);   /* INTx enable */
        }
        gIrqSetRc = Dev32Help_SetIRQ((void *)MT7922IrqHandler, (USHORT)irq, (UCHAR)(gIrqMsi ? 0U : 1U), 0UL);
        if (gIrqSetRc != 0UL) return -21;
        gIrqNum = irq;
        gIrqRegistered = 1UL;
    }
    DmaPcieL1((flags & MT7922_STA_IRQ_NOL1) != 0UL);   /* 1.0 Test 3: opt-in */
    DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_PCIE_MAC_INT_ENABLE, 0xFFUL);
    DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_HOST_INT_STA, 0xFFFFFFFFUL);
    if (DmaWakeOn()) (void)DmaMcuCmdAck(gDmaRuntime.bar0_linear);   /* old bits away */
    DmaWakeEnable(gDmaRuntime.bar0_linear);
    gIrqActive = 1UL;
    DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_HOST_INT_ENA, DmaIrqMask());
    rc = 0;
    return rc;
}

/* R0.9.8.0: power save off on the held link. Linux: mt76_connac_mcu_set_deep_sleep()
 * -> CHIP_CONFIG "KeepFullPwr 1" (deep sleep off) and mt76_connac_mcu_set_vif_ps()
 * -> MCU_CE_CMD_SET_PS_PROFILE {bss_idx, ps_state 0 = awake}. On the G14 the ping to
 * the AP was 10-110 ms (beacon-interval pattern) while the chip was left at its
 * firmware default. Flag 0 restores "KeepFullPwr 0" and ps_state 2 (dynamic PS). */
static ULONG gPowerInfo;
static int DmaStaPowerControl(MT7922_FW_IOCTL_PACKET *p, ULONG flags)
{
    static UCHAR cfg[MT7922_CONNAC_CHIP_CONFIG_BYTES];
    static const UCHAR on[] = "KeepFullPwr 1", off[] = "KeepFullPwr 0";
    UCHAR ps[4];
    const UCHAR *t = (flags & MT7922_STA_POWER_AWAKE) ? on : off;
    ULONG i;
    int rc;
    if (!gSta.active || !gDmaRuntime.running) return -9;
    gPowerInfo = (flags & MT7922_STA_POWER_AWAKE) ? 1UL : 0UL;
    for (i = 0UL; i < sizeof(cfg); ++i) cfg[i] = 0U;
    for (i = 0UL; i < sizeof(on); ++i) cfg[MT7922_CONNAC_CHIP_CONFIG_DATA_OFFSET + i] = t[i];
    rc = DmaRxProbeSend(p, MT7922_FW_CMD_CHIP_CONFIG, cfg, sizeof(cfg), 0, p->ulRxProbeStage);
    if (rc == 0) {
        ps[0] = 0U;                                       /* bss_idx (BSS_INFO uses 0) */
        ps[1] = (flags & MT7922_STA_POWER_AWAKE) ? 0U : 2U;
        ps[2] = ps[3] = 0U;
        rc = DmaRxProbeSend(p, MT7922_FW_CMD_SET_PS_PROFILE, ps, 4UL, 0, p->ulRxProbeStage);
    }
    if (rc == 0) gPowerInfo |= 2UL;
    gPowerInfo |= ((ULONG)(USHORT)(short)rc) << 16;
    return rc;
}

/* R0.9.9.7: clear "Enable No Snoop" (PCIe Device Control bit 11) so every
 * DMA access of the chip is snooped by the CPU caches (/KOHAERENT). */
static void DmaPcieNoSnoopOff(void)
{
    UCHAR pos = 0U, id = 0U, next = 0U;
    USHORT ctl = 0U, after = 0U, status = 0U;
    ULONG hops;
    gSpeed.ulCoherent |= 8UL;                         /* no PCIe capability (yet) */
    if (PciReadConfig(gDmaRuntime.bdf, PCI_STATUS, 2, &status) != 0 ||
        (status & PCI_STATUS_CAP_LIST) == 0 ||
        PciReadConfig(gDmaRuntime.bdf, PCI_CAPABILITY_LIST, 1, &pos) != 0) return;
    for (hops = 0UL; hops < 48UL && pos >= 0x40U && (pos & 3U) == 0U; ++hops) {
        if (PciReadConfig(gDmaRuntime.bdf, (UCHAR)(pos + PCI_CAP_LIST_ID), 1, &id) != 0 ||
            PciReadConfig(gDmaRuntime.bdf, (UCHAR)(pos + PCI_CAP_LIST_NEXT), 1, &next) != 0) return;
        if (id == MT7922_PCI_CAP_ID_PCIE) break;
        pos = next;
    }
    if (id != MT7922_PCI_CAP_ID_PCIE || pos < 0x40U ||
        PciReadConfig(gDmaRuntime.bdf, (UCHAR)(pos + 0x08U), 2, &ctl) != 0) return;
    gSpeed.ulCoherent &= ~8UL;
    if ((ctl & 0x0800U) != 0U) {
        gSpeed.ulCoherent |= 4UL;
        (void)PciWriteConfig(gDmaRuntime.bdf, (UCHAR)(pos + 0x08U), 2, (ULONG)(ctl & ~0x0800U));
    }
    if (PciReadConfig(gDmaRuntime.bdf, (UCHAR)(pos + 0x08U), 2, &after) == 0 && (after & 0x0800U) == 0U)
        gSpeed.ulCoherent |= 2UL;
    gSpeed.ulPcieDevCtl = (ULONG)ctl | ((ULONG)after << 16);
}

static int DmaLinkStartService(void)
{
    if (gSta.persistent) return 0;
    gSta.persistent = 1;
    if (Dev32Help_TickCount((void *)DmaLinkTimerCallback, 1UL) != 0UL) {
        ++gTimerArmFails;                                /* R0.9.5.4 */
        gSta.persistent = 0;
        return -12;
    }
    return 0;
}

static void DmaLinkStopService(void)
{
    DmaIrqDisable();                     /* R0.9.7.0 */
    gDmaCoherent = 0UL;                  /* R0.9.9.7: WBINVD again outside the held link */
    if (!gSta.persistent) return;
    (void)Dev32Help_ResetTimer((void *)DmaLinkTimerCallback);
    gSta.persistent = 0;
}

#ifdef MT7922_HOST_TEST
/* Host test: one OS/2 timer tick of the link service (lock honoured). */
void Mt7922HostTestLinkTick(void)
{
    DmaLinkTimerCallback();
}
int Mt7922HostTestLinkLockHeld(int hold)
{
    if (hold) return LinkTryLock();
    LinkUnlock();
    return 1;
}
#endif

/* Linux mt7921e_tx_prepare_skb() + mt76_dma_tx_queue_skb(): TXWI (TXD+TXP)
 * and the 802.11 frame share one owned 4-KiB TX0 slot; the WFDMA descriptor
 * only covers the 64-byte TXWI, the TXP points at the frame. */
static int DmaSubmitTx0Frame(const UCHAR *frame, ULONG frameLength, ULONG wcid,
                             ULONG omac, int is5g, ULONG pid, ULONG lmacQueue);

/* R0.9.2.1: a TX0 slot is owned by the hardware from submission until the
 * TX-free event returns its token (0x100 + slot), as Linux keeps the skb
 * until mt7921_mac_tx_free(). */
#define MT7922_TX0_TOKEN_BASE 0x100UL
/* R0.9.10.0: latency of the data path in 0.1 ms, measured with the low 32 bits
 * of the CPU time stamp counter and calibrated against the OS/2 timer tick
 * (31.25 ms). Differences stay valid while below about one second. */
static ULONG gTx0Stamp[MT7922_DMA_TX_TX0_SLOT_COUNT];
static ULONG gTscLastTick, gTscMinTick, gTscTickCount, gTscPerTenthMs;
static void DmaTscCalibrate(void)
{
    ULONG now = MtTscLo(), d;
    if (gTscLastTick != 0UL) {
        d = now - gTscLastTick;
        if (d != 0UL && (gTscMinTick == 0UL || d < gTscMinTick)) gTscMinTick = d;
        if (++gTscTickCount >= 64UL && gTscMinTick != 0UL) {
            gSpeed.ulTscPerTick = gTscMinTick;
            gTscPerTenthMs = (gTscMinTick / 625UL) * 2UL;   /* 31.25 ms = 312.5 x 0.1 ms */
            gTscTickCount = 0UL;
            gTscMinTick = 0UL;
        }
    }
    gTscLastTick = now;
}
static void DmaLatSample(ULONG stamp, MT7922_U32 *cnt, MT7922_U32 *sum, MT7922_U32 *mx)
{
    ULONG v;
    MT7922_U32 *h;
    if (gTscPerTenthMs == 0UL || stamp == 0UL) return;
    v = (MtTscLo() - stamp) / gTscPerTenthMs;
    if (v > 100000UL) return;                    /* wrapped or stale: ignore */
    ++*cnt;
    *sum += v;
    if (v > *mx) *mx = v;
    /* 1.0 Test 2: buckets in 0.1 ms - RX < 1/10/40 ms, TX < 2/10/40 ms */
    if (cnt == &gSpeed.ulRxLatCount) {
        h = gSpeed.ulRxLatHist;
        ++h[v < 10UL ? 0 : v < 100UL ? 1 : v < 400UL ? 2 : 3];
    } else if (cnt == &gSpeed.ulTxLatCount) {
        h = gSpeed.ulTxLatHist;
        ++h[v < 20UL ? 0 : v < 100UL ? 1 : v < 400UL ? 2 : 3];
    }
}
/* R0.9.6.0: opt-in rate adaptation for unicast data from NDIS (STA op TUNE) */
static ULONG gTxAutoRate, gTxAutoRateNow, gTxAutoRateFrames, gNdisIndMaxTick;
static ULONG gTxWiExtraNow;   /* R0.9.9.7: MT7922_CONNAC_TXWI_BA/SN for the next TX0 frame */
static void DmaTx0TokenFreed(ULONG token)
{
    if (token >= MT7922_TX0_TOKEN_BASE &&
        token < MT7922_TX0_TOKEN_BASE + MT7922_DMA_TX_TX0_SLOT_COUNT) {
        ULONG s = token - MT7922_TX0_TOKEN_BASE;
        if ((gDmaRuntime.tx0_slot_busy[s >> 5] & (1UL << (s & 31UL))) != 0UL)
            DmaLatSample(gTx0Stamp[s], &gSpeed.ulTxLatCount, &gSpeed.ulTxLatSum, &gSpeed.ulTxLatMax);
        gDmaRuntime.tx0_slot_busy[s >> 5] &= ~(1UL << (s & 31UL));
    }
}

static ULONG DmaTx0FreeSlots(void)
{
    ULONG s, n = 0;
    for (s = 0; s < MT7922_DMA_TX_TX0_SLOT_COUNT; ++s)
        if ((gDmaRuntime.tx0_slot_busy[s >> 5] & (1UL << (s & 31UL))) == 0UL) ++n;
    return n;
}

static int DmaSubmitTx0Mgmt(const UCHAR *frame, ULONG frameLength, ULONG wcid,
                            ULONG omac, int is5g, ULONG pid, ULONG token)
{
    (void)token;
    return DmaSubmitTx0Frame(frame, frameLength, wcid, omac, is5g, pid,
                             MT7922_CONNAC_LMAC_ALTX0);
}

static int DmaSubmitTx0Frame(const UCHAR *frame, ULONG frameLength, ULONG wcid,
                             ULONG omac, int is5g, ULONG pid, ULONG lmacQueue)
{
    ULONG token;
    MT7922_MT76_TX_QUEUE *q;
    volatile MT7922_DMA_DESC *desc;
    UCHAR *buf;
    ULONG bus, slot, index, dmaIndex, reclaimed, control, count, i;
    if (!gDmaRuntime.running || !gDmaRuntime.dma_address_checked ||
        gDmaRuntime.tx_buffer_pool == 0 || frame == 0 ||
        frameLength < 24UL || frameLength > MT7922_CONNAC_DATA_FRAME_MAX ||
        (frameLength > MT7922_CONNAC_MGMT_FRAME_MAX && (frame[0] & 0x0CU) != 0x08U))
        return -1;
    for (slot = 0UL; slot < MT7922_DMA_TX_TX0_SLOT_COUNT; ++slot)
        if ((gDmaRuntime.tx0_slot_busy[slot >> 5] & (1UL << (slot & 31UL))) == 0UL) break;
    if (slot >= MT7922_DMA_TX_TX0_SLOT_COUNT) return -3; /* all slots still HW-owned */
    token = MT7922_TX0_TOKEN_BASE + slot;
    q = &gDmaRuntime.tx_data_queue;
    count = gDmaRuntime.layout.ring[0].descriptor_count;
    dmaIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
                             MT7922_TX_BAND0_RING_BASE + MT7922_RING_REG_DMA_IDX);
    if (mt7922_mt76_txq_reclaim(q, dmaIndex, &reclaimed) != 0) return -2;
    if (mt7922_mt76_txq_reserve(q, &index) != 0 || index >= count) return -2;
    buf = (UCHAR *)gDmaRuntime.tx_buffer_pool +
          (MT7922_DMA_TX_TX0_FIRST_SLOT + slot) * MT7922_DMA_TX_BUFFER_BYTES;
    bus = gDmaRuntime.tx_buffer_physical +
          (MT7922_DMA_TX_TX0_FIRST_SLOT + slot) * MT7922_DMA_TX_BUFFER_BYTES;
    memcpy(buf + MT7922_CONNAC_TXWI_BYTES, frame, frameLength);
    if (mt7922_connac_build_txwi_80211_ex(buf, buf + MT7922_CONNAC_TXWI_BYTES,
            frameLength, (MT7922_FW_U16)wcid, (MT7922_FW_U8)omac, is5g,
            (MT7922_FW_U8)pid, (MT7922_FW_U16)token,
            bus + MT7922_CONNAC_TXWI_BYTES, lmacQueue,
            (gTxAutoRateNow ? MT7922_CONNAC_TXWI_AUTORATE : 0UL) | gTxWiExtraNow) != 0)
        return -1;
    if (gTxAutoRateNow && (buf[11] & 0x80U) == 0U)
        ++gTxAutoRateFrames;                     /* TXD2 without FIX_RATE */
    if (gTxProbe.tokenCount < MT7922_TX_PROBE_MAX_FRAMES)
        gTxProbe.tokens[gTxProbe.tokenCount++] = token;
    if (gTxProbeResult.ulFramesSubmitted == 0UL)
        for (i = 0UL; i < 16UL; ++i)
            gTxProbeResult.ulTxWords[i] = (ULONG)buf[i * 4UL] |
                ((ULONG)buf[i * 4UL + 1UL] << 8) |
                ((ULONG)buf[i * 4UL + 2UL] << 16) |
                ((ULONG)buf[i * 4UL + 3UL] << 24);
    DmaSyncForDevice(buf, MT7922_CONNAC_TXWI_BYTES + frameLength);
    if (mt7922_mt76_tx_desc_control(MT7922_CONNAC_TXWI_BYTES, &control) != 0)
        return -1;
    desc = (volatile MT7922_DMA_DESC *)((char *)gDmaRuntime.descriptor_pool +
           gDmaRuntime.layout.ring[0].descriptor_offset +
           index * MT7922_DMA_DESC_BYTES);
    desc->buf0 = bus;
    desc->buf1 = 0UL;
    desc->info = 0UL;
    desc->ctrl = control;
    if (mt7922_mt76_txq_commit(q, index) != 0) return -2;
    ++gDmaRuntime.tx0_frames_used;
    gDmaRuntime.tx0_slot_busy[slot >> 5] |= (1UL << (slot & 31UL));
    gTx0Stamp[slot] = MtTscLo();                 /* R0.9.10.0: TX latency */
    DmaSyncForDevice((void *)desc, MT7922_DMA_DESC_BYTES);
    DmaMmioWrite32(gDmaRuntime.bar0_linear,
                   MT7922_TX_BAND0_RING_BASE + MT7922_RING_REG_CPU_IDX, q->head);
    ++gTxProbeResult.ulFramesSubmitted;
#ifdef MT7922_HOST_TEST
    memcpy(g_mt7922_test_last_txwi, buf, MT7922_CONNAC_TXWI_BYTES);
    ++g_mt7922_test_tx0_frames;
    DmaMmioWrite32(gDmaRuntime.bar0_linear,
                   MT7922_TX_BAND0_RING_BASE + MT7922_RING_REG_DMA_IDX, q->head);
    desc->ctrl |= MT7922_DMA_DESC_DMA_DONE;
    if (!g_mt7922_test_tx0_no_response) {
        static UCHAR fake[256];
        ULONG n;
        /* TXS (pkt type 0) on RX data: 8-byte header + one 32-byte record. */
        memset(fake, 0, sizeof(fake));
        DmaTestPutLe32(fake, 40UL | (MT7922_CONNAC_PKT_TYPE_TXS << 27));
        DmaTestPutLe32(fake + 8, 0x00000000UL);
        (void)DmaTestInjectRx(5UL, fake, 40UL);
        /* TX-free (pkt type 6) on ring 4 with this token. */
        memset(fake, 0, sizeof(fake));
        DmaTestPutLe32(fake, 16UL | (MT7922_CONNAC_PKT_TYPE_TXRX_NOTIFY << 27));
        DmaTestPutLe32(fake + 8, 0x80000000UL | (wcid << 14));
        DmaTestPutLe32(fake + 12, (token << 16) | 0x8001UL); /* G14 format */
        (void)DmaTestInjectRx(4UL, fake, 16UL);
        /* AP answer by frame type: Probe Response (to a Probe Request),
         * Auth seq 2 (to Auth), Assoc Response AID 1 (to Assoc Request).
         * 24-byte RXD + 802.11 header addressed to our SA. */
        memset(fake, 0, sizeof(fake));
        n = 24UL;
        if (frame[0] == 0xB0U || frame[0] == 0x00U) {
            fake[n] = (frame[0] == 0xB0U) ? 0xB0U : 0x10U;
            for (i = 0UL; i < 6UL; ++i) {
                fake[n + 4UL + i] = frame[10UL + i];
                fake[n + 10UL + i] = frame[4UL + i];
                fake[n + 16UL + i] = frame[4UL + i];
            }
            n += 24UL;
            if (frame[0] == 0xB0U && frameLength >= 30UL && frame[24] == 3U) {
                /* R0.9.9.3 SAE: the simulated AP answers with the same body
                   (alg 3, same seq, status 0); after a Commit it also sends
                   its Confirm right away, as hostapd does. */
                ULONG blen = frameLength - 24UL;
                if (blen > 104UL) blen = 104UL;
                memcpy(fake + n, frame + 24, blen);
                fake[n + 4] = 0U; fake[n + 5] = 0U;
                if (blen > 8UL) fake[n + 8] ^= 0x01U;            /* not a reflection */
                n += blen;
                DmaTestPutLe32(fake, n | (MT7922_CONNAC_PKT_TYPE_NORMAL << 27));
                if (!g_mt7922_test_ap_silent) (void)DmaTestInjectRx(5UL, fake, n);
                if (frame[26] == 1U) {
                    n = 48UL;
                    fake[n] = 3U; fake[n + 1] = 0U; fake[n + 2] = 2U; fake[n + 3] = 0U;
                    fake[n + 4] = 0U; fake[n + 5] = 0U; fake[n + 6] = 1U; fake[n + 7] = 0U;
                    memset(fake + n + 8, 0x5A, 32U);
                    n += 40UL;
                    DmaTestPutLe32(fake, n | (MT7922_CONNAC_PKT_TYPE_NORMAL << 27));
                    if (!g_mt7922_test_ap_silent) (void)DmaTestInjectRx(5UL, fake, n);
                }
                n = 0UL;
            } else if (frame[0] == 0xB0U) { fake[n + 2] = 2U; n += 6UL; }       /* alg 0, seq 2, status 0 */
            else if (frame[0] != 0xB0U) {
                fake[n] = 0x11U; fake[n + 4] = 0x01U; fake[n + 5] = 0xC0U; n += 6UL;   /* AID 1 */
                if (g_mt7922_test_assoc_ies_len != 0UL && n + g_mt7922_test_assoc_ies_len <= sizeof(fake)) {
                    memcpy(fake + n, g_mt7922_test_assoc_ies, g_mt7922_test_assoc_ies_len);
                    n += g_mt7922_test_assoc_ies_len;   /* R0.9.9.7 */
                }
            }
            if (n != 0UL) {
                DmaTestPutLe32(fake, n | (MT7922_CONNAC_PKT_TYPE_NORMAL << 27));
                if (!g_mt7922_test_ap_silent) (void)DmaTestInjectRx(5UL, fake, n);
            }
            n = 0UL;
        }
        if (frame[0] != 0x40U) n = 0UL;
        else fake[n] = 0x50U;
        if (n != 0UL) for (i = 0UL; i < 6UL; ++i) {
            fake[n + 4UL + i] = frame[10UL + i];        /* addr1 = our SA */
            fake[n + 10UL + i] = gTxProbe.bssid[i];
            fake[n + 16UL + i] = gTxProbe.bssid[i];
        }
        if (n != 0UL) {
            n += 24UL + 12UL;
            fake[n++] = 0U; fake[n++] = 6U;
            memcpy(fake + n, "TestAP", 6U); n += 6UL;
            fake[n++] = 3U; fake[n++] = 1U; fake[n++] = 6U;
        }
        if (n != 0UL) {
            DmaTestPutLe32(fake, n | (MT7922_CONNAC_PKT_TYPE_NORMAL << 27));
            (void)DmaTestInjectRx(5UL, fake, n);
        }
    }
    memcpy(g_mt7922_test_last_tx_frame, frame,
           frameLength < sizeof(g_mt7922_test_last_tx_frame) ? frameLength : sizeof(g_mt7922_test_last_tx_frame));
    g_mt7922_test_last_tx_frame_len = frameLength;
    if ((frame[0] & 0x0CU) == 0x08U) {   /* R0.9.9.7: last data frame and its TXWI */
        memcpy(g_mt7922_test_last_data_frame, frame, frameLength < 128UL ? frameLength : 128UL);
        g_mt7922_test_last_data_len = frameLength;
        memcpy(g_mt7922_test_last_data_txwi, g_mt7922_test_last_txwi, MT7922_CONNAC_TXWI_BYTES);
    }
#endif
    for (i = 0UL; i < MT7922_FW_TX_TIMEOUT_ITERS; ++i) {
        if ((i & 0x03FFUL) == 0UL) {
            dmaIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
                                     MT7922_TX_BAND0_RING_BASE + MT7922_RING_REG_DMA_IDX);
            if (dmaIndex == q->head) break;
            /* R0.9.4.0: NDIS TransmitChain may run at interrupt time, where
             * DevHlp_Yield is not allowed; the slot stays owned until TX-free. */
            if (gDmaNoYield) { if (i >= 0x2000UL) break; }
            else Dev32Help_Yield();
        }
    }
    gTxProbeResult.ulTx0DmaIdx = DmaMmioRead32(gDmaRuntime.bar0_linear,
        MT7922_TX_BAND0_RING_BASE + MT7922_RING_REG_DMA_IDX);
    gTxProbeResult.ulTx0CpuIdx = DmaMmioRead32(gDmaRuntime.bar0_linear,
        MT7922_TX_BAND0_RING_BASE + MT7922_RING_REG_CPU_IDX);
    if (gTxProbeResult.ulTx0DmaIdx == q->head) {
        ++gTxProbeResult.ulTx0DoneCount;
        return 0;
    }
    return -4; /* still device-owned: descriptor/slot stay reserved */
}

static int DmaTxProbeSendUni(MT7922_FW_IOCTL_PACKET *diag,
                             enum MT7922_FW_COMMAND command,
                             const UCHAR *payload, ULONG length, int wait)
{
#ifdef MT7922_HOST_TEST
    if (command == MT7922_FW_CMD_UNI_DEV_INFO) {
        memcpy(g_mt7922_test_last_dev_info, payload, MT7922_CONNAC_UNI_DEV_INFO_BYTES);
        ++g_mt7922_test_uni_dev_seen;
    } else if (command == MT7922_FW_CMD_UNI_BSS_INFO &&
               length == MT7922_CONNAC_UNI_BSS_BASIC_BYTES) {
        memcpy(g_mt7922_test_last_bss_info, payload, MT7922_CONNAC_UNI_BSS_BASIC_BYTES);
        ++g_mt7922_test_uni_bss_seen;
    } else if (command == MT7922_FW_CMD_UNI_BSS_INFO &&   /* R0.9.13.0: basic + QBSS */
               length == MT7922_CONNAC_UNI_BSS_BASIC_BYTES + MT7922_CONNAC_UNI_BSS_QBSS_BYTES) {
        memcpy(g_mt7922_test_last_bss_qbss, payload, length);
        ++g_mt7922_test_uni_bss_seen;
    } else if (command == MT7922_FW_CMD_UNI_BSS_INFO &&
               length == MT7922_CONNAC_UNI_BSS_RLM_BYTES) {
        memcpy(g_mt7922_test_last_rlm, payload, MT7922_CONNAC_UNI_BSS_RLM_BYTES);
        ++g_mt7922_test_uni_rlm_seen;
    } else if (command == MT7922_FW_CMD_UNI_ROC && length == MT7922_CONNAC_UNI_ROC_ACQUIRE_BYTES) {
        memcpy(g_mt7922_test_last_roc, payload, MT7922_CONNAC_UNI_ROC_ACQUIRE_BYTES);
        ++g_mt7922_test_uni_roc_seen;
    }
#endif
    return DmaRxProbeSend(diag, command, payload, length, wait,
                          diag != 0 ? diag->ulRxProbeStage : 0UL);
}

static void DmaTxProbeStage(ULONG stage, int rc)
{
    gTxProbeResult.ulStage = stage;
    gTxProbeResult.ulStageRc = (ULONG)rc;
}

static int DmaRunTxProbe(MT7922_FW_IOCTL_PACKET *p)
{
    static MT7922_TX_PROBE_REQUEST req; /* serialized IOCTL; off the ring-0 stack */
    UCHAR payload[40];
    ULONG len, k, frameLength;
    int rc, cleanupRc, is5g, station, devActive, bssActive, rocActive;

    memcpy(&req, p->payload, sizeof(req));
    memset(&gTxProbeResult, 0, sizeof(gTxProbeResult));
    memset(&gTxProbe, 0, sizeof(gTxProbe));
    gTxProbeResult.ulMagic = MT7922_TX_PROBE_MAGIC;
    gTxProbeResult.ulVersion = MT7922_TX_PROBE_VERSION;
    gTxProbeResult.ulFlags = req.ulFlags;
    gTxProbeResult.ulChannel = req.ulChannel;
    devActive = bssActive = rocActive = 0;
    cleanupRc = 0;
    rc = 0;

    is5g = DmaRxProbeChannelBand(req.ulChannel);
    if (req.ulMagic != MT7922_TX_PROBE_MAGIC ||
        (req.ulFlags & ~MT7922_TX_PROBE_FLAG_VALID_MASK) != 0UL ||
        is5g < 0 || req.ulCount == 0UL || req.ulCount > MT7922_TX_PROBE_MAX_FRAMES ||
        req.ulIntervalMs < 100UL || req.ulIntervalMs > 2000UL ||
        req.ulWcid > 0x3FFUL || req.ulOmac > 3UL || req.ulSsidLength > 32UL)
        return -1;
    /* Preconditions: radio brought up by a monitor scan in this DMA session,
     * firmware alive, enough never-used TX0 slots. */
    if (!gDmaRuntime.rx_monitor_context_valid || gDmaRuntime.firmware_asserted ||
        DmaTx0FreeSlots() < req.ulCount) {
        DmaTxProbeStage(MT7922_TX_PROBE_STAGE_PRECONDITION, -1);
        return -9;
    }
    station = ((req.ulFlags & MT7922_TX_PROBE_FLAG_INJECT) == 0UL);
    memcpy(gTxProbe.ownMac, req.ownMac, 6U);
    memcpy(gTxProbe.bssid, req.bssid, 6U);
    gTxProbe.active = 1;
    /* Anything still queued from the scan is not part of this test. */
    gTxProbe.active = 0;
    (void)DmaTxProbeDrainData(1535UL);
    (void)DmaDrainMcuEventRing(4UL, 512UL);
    gTxProbe.active = 1;

    if (station) {
        /* mt7921_mcu_set_sniffer(false): UNI SNIFFER tag 0, enable 0. */
        memset(payload, 0, sizeof(payload));
        payload[6] = 8U;
        payload[8] = 0U;
        p->ulRxProbeStage = MT7922_RX_PROBE_STAGE_SNIFFER_ENABLE;
        rc = DmaRxProbeSend(p, MT7922_FW_CMD_SNIFFER_ENABLE, payload, 12UL, 1,
                            MT7922_RX_PROBE_STAGE_SNIFFER_ENABLE);
        DmaTxProbeStage(MT7922_TX_PROBE_STAGE_SNIFFER_OFF, rc);
        if (rc != 0) goto cleanup;
        gDmaRuntime.rx_monitor_context_valid = 0; /* monitor context left */

        /* mt76_connac_mcu_uni_add_dev(enable): DEV_INFO, then BSS_INFO. */
        rc = mt7922_connac_build_uni_dev_info(payload, sizeof(payload),
                (MT7922_FW_U8)req.ulOmac, 0U, req.ownMac, 1, &len);
        if (rc == 0) rc = DmaTxProbeSendUni(p, MT7922_FW_CMD_UNI_DEV_INFO, payload, len, 1);
        DmaTxProbeStage(MT7922_TX_PROBE_STAGE_DEV_INFO, rc);
        if (rc != 0) goto cleanup;
        devActive = 1;
        rc = mt7922_connac_build_uni_bss_basic(payload, sizeof(payload), 0U,
                (MT7922_FW_U8)req.ulOmac, 0U, 0U, MT7922_CONNAC_CONNECTION_INFRA_STA,
                (MT7922_FW_U16)req.ulWcid, 1, &len);
        if (rc == 0) rc = DmaTxProbeSendUni(p, MT7922_FW_CMD_UNI_BSS_INFO, payload, len, 1);
        DmaTxProbeStage(MT7922_TX_PROBE_STAGE_BSS_INFO, rc);
        if (rc != 0) goto cleanup;
        bssActive = 1;

        if ((req.ulFlags & MT7922_TX_PROBE_FLAG_SET_BSSID) != 0UL) {
            /* mt76_connac_mcu_uni_add_bss(enable): BSS_INFO basic with the
             * AP BSSID, then BSS_INFO RLM (20 MHz, 2 streams). */
            rc = mt7922_connac_build_uni_bss_basic(payload, sizeof(payload), 0U,
                    (MT7922_FW_U8)req.ulOmac, 0U, 0U, MT7922_CONNAC_CONNECTION_INFRA_STA,
                    (MT7922_FW_U16)req.ulWcid, 1, &len);
            if (rc == 0) rc = mt7922_connac_set_uni_bss_basic_bssid(payload, len,
                    req.bssid, 100U, 1U, 1);
            if (rc == 0) rc = DmaTxProbeSendUni(p, MT7922_FW_CMD_UNI_BSS_INFO, payload, len, 1);
            if (rc == 0) rc = mt7922_connac_build_uni_bss_rlm(payload, sizeof(payload), 0U,
                    (MT7922_FW_U8)req.ulChannel, is5g, 2U, 3U, &len);
            if (rc == 0) rc = DmaTxProbeSendUni(p, MT7922_FW_CMD_UNI_BSS_INFO, payload, len, 1);
            DmaTxProbeStage(MT7922_TX_PROBE_STAGE_BSS_BSSID, rc);
            if (rc != 0) goto cleanup;
            gTxProbeResult.ulBssidSent = 1UL;
        }

        /* mt7921_mcu_set_roc(JOIN): fire-and-forget, grant arrives as
         * MCU_UNI_EVENT_ROC on ring 4. */
        rc = mt7922_connac_build_uni_roc_acquire(payload, sizeof(payload), 0U, 1U,
                (MT7922_FW_U8)req.ulChannel, is5g,
                req.ulCount * req.ulIntervalMs + 1000UL,
                MT7922_CONNAC_ROC_REQ_JOIN, &len);
        if (rc == 0) rc = DmaTxProbeSendUni(p, MT7922_FW_CMD_UNI_ROC, payload, len, 0);
        DmaTxProbeStage(MT7922_TX_PROBE_STAGE_ROC, rc);
        if (rc != 0) goto cleanup;
        rocActive = 1;
#ifdef MT7922_HOST_TEST
        {
            static UCHAR grant[64];
            memset(grant, 0, sizeof(grant));
            DmaTestPutLe32(grant, 56UL | (MT7922_CONNAC_PKT_TYPE_RX_EVENT << 27));
            grant[28] = MT7922_CONNAC_UNI_EVENT_ROC;
            grant[36 + 4] = 0U; grant[36 + 6] = 16U;
            grant[36 + 8] = 0U; grant[36 + 9] = 1U;
            grant[36 + 10] = 0U; grant[36 + 11] = (UCHAR)req.ulChannel;
            (void)DmaTestInjectRx(4UL, grant, 56UL);
        }
#endif
        for (k = 0UL; k < 50UL && !gTxProbeResult.ulRocGrantSeen; ++k) {
            rc = DmaTxProbePoll(32UL);
            gTxProbeResult.ulRocGrantWaitMs = (k + 1UL) * 32UL;
            if (rc != 0) break;
        }
        DmaTxProbeStage(MT7922_TX_PROBE_STAGE_ROC, rc);
        if (rc != 0) goto cleanup;
        /* No grant within 1.6 s is recorded, not fatal: the TX attempt
         * still shows whether ring 0 and TXD/TXP are accepted. */
    } else {
        rc = DmaRxProbeConfigureSnifferContext(p, req.ulChannel, is5g,
                                               (UCHAR)(is5g + 1));
        DmaTxProbeStage(MT7922_TX_PROBE_STAGE_INJECT_RETUNE, rc);
        if (rc != 0) goto cleanup;
    }

    for (k = 0UL; k < req.ulCount; ++k) {
        if (mt7922_connac_build_probe_request(gTxProbeFrame, sizeof(gTxProbeFrame),
                req.ownMac, req.bssid, req.ssid, req.ulSsidLength, is5g,
                &frameLength) != 0) { rc = -1; break; }
        rc = DmaSubmitTx0Mgmt(gTxProbeFrame, frameLength, req.ulWcid, req.ulOmac,
                              is5g, MT7922_CONNAC_TXD_PID_FIRST + k, 0UL);
        DmaTxProbeStage(MT7922_TX_PROBE_STAGE_TX, rc);
        if (rc != 0 && rc != -4) break;
        rc = DmaTxProbePoll(req.ulIntervalMs);
        DmaTxProbeStage(MT7922_TX_PROBE_STAGE_RX_WAIT, rc);
        if (rc != 0) break;
    }

cleanup:
    /* Linux order for enable=false: ROC abort, then BSS_INFO, then DEV_INFO. */
    if (!gDmaRuntime.firmware_asserted) {
        int r;
        if (rocActive) {
            if (mt7922_connac_build_uni_roc_abort(payload, sizeof(payload), 0U, 1U, &len) == 0) {
                r = DmaTxProbeSendUni(p, MT7922_FW_CMD_UNI_ROC, payload, len, 0);
                if (r != 0 && cleanupRc == 0) cleanupRc = r;
            }
            (void)DmaTxProbePoll(100UL);
        }
        if (bssActive &&
            mt7922_connac_build_uni_bss_basic(payload, sizeof(payload), 0U,
                (MT7922_FW_U8)req.ulOmac, 0U, 0U, MT7922_CONNAC_CONNECTION_INFRA_STA,
                (MT7922_FW_U16)req.ulWcid, 0, &len) == 0) {
            r = DmaTxProbeSendUni(p, MT7922_FW_CMD_UNI_BSS_INFO, payload, len, 1);
            if (r != 0 && cleanupRc == 0) cleanupRc = r;
        }
        if (devActive &&
            mt7922_connac_build_uni_dev_info(payload, sizeof(payload),
                (MT7922_FW_U8)req.ulOmac, 0U, req.ownMac, 0, &len) == 0) {
            r = DmaTxProbeSendUni(p, MT7922_FW_CMD_UNI_DEV_INFO, payload, len, 1);
            if (r != 0 && cleanupRc == 0) cleanupRc = r;
        }
        (void)DmaTxProbePoll(64UL);
    }
    gTxProbe.active = 0;
    gTxProbeResult.ulCleanupRc = (ULONG)cleanupRc;
    gTxProbeResult.ulFirmwareAsserted = (ULONG)gDmaRuntime.firmware_asserted;
    if (rc == 0) DmaTxProbeStage(MT7922_TX_PROBE_STAGE_DONE, 0);
    memcpy(p->payload, &gTxProbeResult, sizeof(gTxProbeResult));
    memcpy(p->payload + sizeof(gTxProbeResult), gTxProbeCapture, gTxProbe.captureUsed);
    p->ulPayloadLength = (ULONG)sizeof(gTxProbeResult) + gTxProbe.captureUsed;
    p->ulResult = gTxProbeResult.ulProbeRespToUs;
    if (gDmaRuntime.firmware_asserted) return -50;
    return (rc == -4) ? 0 : rc;
}

/* ======================================================================
 * R0.9.2.1 operation 13: WPA2 station connect session (opt-in)
 * Linux order (mac80211 + mt7921): add_interface -> uni_add_dev;
 * sta_add(AP) -> uni_add_bss(BSSID) + STA_REC(NONE); mgd_prepare_tx -> ROC
 * JOIN; Auth/Assoc on TX ring 0; sta_assoc -> uni_add_bss + STA_REC(ASSOC)
 * + bmc STA_REC; EAPOL over data; set_key -> STA_REC KEY_V2.
 * ====================================================================== */
static int gStaHt;   /* R0.9.9.2: session uses 802.11n HT20 */
static int gStaPmf;  /* R0.9.9.3: protected management frames negotiated */
static ULONG gStaAkm; /* R0.9.9.3: AKM of the session (2 PSK, 6 PSK-SHA256, 8 SAE), status only */
static ULONG gStaRcpi; /* R0.9.11.0: RCPI of the AP at START (status window) */
static int gStaSaeH2e; /* R0.9.9.4: SAE with hash-to-element, status only */
static int DmaStaSendStaRec(MT7922_FW_IOCTL_PACKET *p, ULONG wcid, int enable,
                            int newly, ULONG aid, ULONG state, int bmc, ULONG rcpi)
{
    static UCHAR rec[MT7922_CONNAC_STA_REC_MAX_BYTES];
    MT7922_CONNAC_STA_REC r;
    ULONG len;
    memset(&r, 0, sizeof(r));
    r.bss_idx = 0U;
    r.omac_idx = (MT7922_FW_U8)gSta.omac;
    r.wcid = (MT7922_FW_U16)wcid;
    r.enable = enable;
    r.newly = newly;
    r.with_basic = !bmc;
    r.with_sta_tlv = (!bmc && enable);
    r.conn_type = MT7922_CONNAC_CONNECTION_INFRA_AP;
    r.aid = (MT7922_FW_U16)aid;
    memcpy(r.peer, gSta.bssid, 6U);
    r.phy_type = gSta.is5g ? 0x08U : 0x03U;          /* OFDM | HR_DSSS+ERP */
    r.basic_rate = gSta.is5g ? 0x0015U : 0x000FU;
    r.legacy = gSta.is5g ? 0x0FF0U : 0x0FFFU;         /* RA_LEGACY_OFDM/CCK */
    r.rcpi = (MT7922_FW_U8)rcpi;
    r.state = (MT7922_FW_U8)state;
    r.bmc = bmc;
    if (!bmc && gBa.ies) {
        /* R0.9.9.7: what the AP offered in its Association Response */
        r.qos = (MT7922_FW_U8)(gBa.qosNeg ? 1U : 0U);
        if (gBa.htNeg) {
            r.ht = 1;
            r.ht_cap = (MT7922_FW_U16)(gBa.ap.ht_cap & 0x1BEFU);
            if (gBa.bw == 0UL) r.ht_cap &= (MT7922_FW_U16)~0x1042U;   /* 20 MHz only */
            r.rx_mcs[0] = gBa.ap.ht_mcs[0] ? gBa.ap.ht_mcs[0] : 0xFFU;
            r.rx_mcs[1] = (gBa.nss > 1UL) ? gBa.ap.ht_mcs[1] : 0U;
            r.ampdu = (MT7922_FW_U8)(gBa.ap.ht_ampdu & 0x1FU);
            r.ampdu_valid = 1U;
            r.wtbl_ht = 1;
            r.ldpc = (MT7922_FW_U8)(gBa.ap.ht_cap & 1U);
        }
        if (gBa.vhtNeg) {
            r.vht = 1;
            r.vht_cap = gBa.ap.vht_cap & 0x038007B3UL;
            r.vht_rx_map = (MT7922_FW_U16)(gBa.ap.vht_rx_map | 0xFFF0U);   /* at most 2 streams */
            r.vht_tx_map = (MT7922_FW_U16)(gBa.ap.vht_tx_map | 0xFFF0U);
            r.vht_ldpc = (MT7922_FW_U8)((gBa.ap.vht_cap & 0x10UL) ? 1U : 0U);
            r.bw = (MT7922_FW_U8)gBa.bw;
            r.nss = (MT7922_FW_U8)gBa.nss;
        }
        if (gBa.heNeg) {                     /* R0.9.13.0: 802.11ax */
            r.he = 1;
            memcpy(r.he_mac, gBa.ap.he_mac, 6U);
            memcpy(r.he_phy, gBa.ap.he_phy, 11U);
            if (gBa.bw < 2UL) r.he_phy[0] &= 0x03U;     /* no 80 MHz BSS: no 40/80 in 5 GHz */
            if (gBa.bw == 0UL) r.he_phy[0] = 0U;
            r.he_mcs80 = mt7922_connac_he_mcs_min(gBa.ap.he_rx80, MT7922_CONNAC_HE_MAP_2SS);
            r.bw = (MT7922_FW_U8)gBa.bw;
            r.nss = (MT7922_FW_U8)gBa.nss;
        }
    } else if (gStaHt && !bmc) {             /* R0.9.9.2: HT20, 2 streams, SGI20, RX-STBC 1 */
        r.ht = 1;
        r.ht_cap = 0x012CU;
        r.rx_mcs[0] = 0xFFU;
        r.rx_mcs[1] = 0xFFU;
    }
    if (mt7922_connac_build_sta_rec(rec, sizeof(rec), &r, &len) != 0) return -1;
#ifdef MT7922_HOST_TEST
    memcpy(g_mt7922_test_last_sta_rec, rec, len);
    g_mt7922_test_last_sta_rec_len = len;
    ++g_mt7922_test_sta_rec_seen;
    if (!bmc) { memcpy(g_mt7922_test_last_sta_rec_ap, rec, len); g_mt7922_test_last_sta_rec_ap_len = len; }
#endif
    return DmaRxProbeSend(p, MT7922_FW_CMD_UNI_STA_REC, rec, len, 1, p->ulRxProbeStage);
}

static ULONG gBssFixOff, gBssFixSent, gEdcaSent, gEdcaRc, gHeBssSent;   /* R0.9.13.0 */
static int DmaStaBssInfo(MT7922_FW_IOCTL_PACKET *p, int enable)
{
    UCHAR payload[48];
    ULONG len;
    int rc;
    rc = mt7922_connac_build_uni_bss_basic(payload, sizeof(payload), 0U,
            (MT7922_FW_U8)gSta.omac, 0U, 0U, MT7922_CONNAC_CONNECTION_INFRA_STA,
            (MT7922_FW_U16)gSta.bssWcid, enable, &len);
    if (rc == 0 && enable) {
        rc = mt7922_connac_set_uni_bss_basic_bssid(payload, len, gSta.bssid, 100U, 1U, 1);
        payload[4 + 26] = (UCHAR)(gSta.apWcid & 0xFFU);   /* sta_idx = AP wcid */
        payload[4 + 27] = (UCHAR)(gSta.apWcid >> 8);
        if (rc == 0 && !gBssFixOff) {   /* R0.9.13.0: phymode + QBSS like Linux */
            rc = mt7922_connac_set_uni_bss_basic_phymode(payload, len, gSta.is5g, gBa.heNeg);
            if (rc == 0) rc = mt7922_connac_append_uni_bss_qbss(payload, sizeof(payload), &len,
                                                                gBa.qosNeg || gBa.qos);
            if (rc == 0) ++gBssFixSent;
        }
    }
    if (rc == 0) rc = DmaTxProbeSendUni(p, MT7922_FW_CMD_UNI_BSS_INFO, payload, len, 1);
    if (rc == 0 && enable && gBa.heNeg) {    /* R0.9.13.0: HE_BASIC + BSS_COLOR (HE Operation of the AP) */
        ULONG prm = gBa.ap.he_params, col = gBa.ap.he_color;
        rc = mt7922_connac_build_uni_bss_he(payload, sizeof(payload), 0U,
                (MT7922_FW_U16)((prm >> 4) & 0x3FFUL), (MT7922_FW_U8)(prm & 7UL), MT7922_CONNAC_HE_MAP_2SS,
                gBa.ap.he_op && (col & 0x80UL) == 0UL, (MT7922_FW_U8)(col & 0x3FUL), &len);
        if (rc == 0) rc = DmaTxProbeSendUni(p, MT7922_FW_CMD_UNI_BSS_INFO, payload, len, 1);
        if (rc == 0) ++gHeBssSent;
    }
    if (rc == 0 && enable) {
        rc = mt7922_connac_build_uni_bss_rlm(payload, sizeof(payload), 0U,
                (MT7922_FW_U8)gSta.channel, gSta.is5g, 2U, 3U, &len);
        if (rc == 0 && gBa.bw != 0UL &&                    /* R0.9.9.7: 40/80 MHz BSS */
            mt7922_connac_set_uni_bss_rlm_width(payload, len, (MT7922_FW_U8)gBa.bw,
                                                (MT7922_FW_U8)gBa.center) != 0) {
            gBa.bw = 0UL;
            gBa.center = gSta.channel;
        }
        if (rc == 0) rc = DmaTxProbeSendUni(p, MT7922_FW_CMD_UNI_BSS_INFO, payload, len, 1);
    }
    return rc;
}

static int DmaStaSubmit(const UCHAR *frame, ULONG len, ULONG lmacQueue)
{
    int rc;
    rc = DmaSubmitTx0Frame(frame, len, gSta.apWcid, gSta.omac, gSta.is5g,
                           MT7922_CONNAC_TXD_PID_FIRST + (gStaResult.ulTxFrames % 120UL),
                           lmacQueue);
    if (rc == 0 || rc == -4) ++gStaResult.ulTxFrames;
    return (rc == -4) ? 0 : rc;
}

/* R0.9.9.7: STA_REC_BA without waiting for the firmware answer (link
 * service context); the answer is collected as an unsolicited event. */
static int DmaStaBaCommand(ULONG tid, ULONG type, int enable, ULONG ssn, ULONG win)
{
    ULONG len;
    int rc;
    if (mt7922_connac_build_sta_ba(gBaCmd, sizeof(gBaCmd), 0U, (MT7922_FW_U8)gSta.omac,
            (MT7922_FW_U16)gSta.apWcid, (MT7922_FW_U8)tid, (MT7922_FW_U8)type, enable,
            (MT7922_FW_U16)ssn, (MT7922_FW_U16)win, &len) != 0) return -1;
#ifdef MT7922_HOST_TEST
    memcpy(g_mt7922_test_last_sta_ba, gBaCmd, len);
    ++g_mt7922_test_sta_ba_seen;
#endif
    gQ17NoWait = 1;
    rc = DmaRxProbeSend(0, MT7922_FW_CMD_UNI_STA_REC, gBaCmd, len, 0, 0UL);
    gQ17NoWait = 0;
    return rc;
}

/* R0.9.9.7: management frame from the link service (no DevHlp_Yield) */
static int DmaStaSubmitMgmtNow(ULONG flen)
{
    int rc, oldNoYield = gDmaNoYield;
    if (gStaPmf && (gSta.keys & MT7922_STA_KEY_PTK) != 0UL) gBaFrame[1] |= 0x40U;   /* robust action */
    gDmaNoYield = 1;
    rc = DmaStaSubmit(gBaFrame, flen, MT7922_CONNAC_LMAC_ALTX0);
    gDmaNoYield = oldNoYield;
    return rc;
}

/* R0.9.9.7: Block-Ack work queued by DmaStaAction, our own ADDBA for TID 0.
 * Link lock held; never waits (timer, interrupt or IOCTL context). */
static void DmaBaService(void)
{
    ULONG k, tid, win, param, flen, kind, init;
    int rc, accept;
    if (!gSta.active || gSta.linkState != MT7922_STA_LINK_UP || gDmaRuntime.firmware_asserted) return;
    for (k = 0UL; k < gBa.pendCount; ++k) {
        kind = gBa.pendKind[k];
        param = gBa.pendParam[k];
        if (kind == 0UL) {                                   /* ADDBA Request from the AP */
            tid = (param >> 2) & 0x0FUL;
            win = param >> 6;
            if (win == 0UL || win > MT7922_BA_RX_WIN) win = MT7922_BA_RX_WIN;
            accept = (gBa.ba && gBa.qosNeg && tid < 8UL && (param & 0x0002UL) != 0UL && gReorder != 0);
            if (accept) {
                if ((gBa.rxMask & (1UL << tid)) != 0UL) DmaReoDrain(tid);   /* renewed session */
                mtba_init(&gReorder[tid], gBa.pendSsn[k], win);
                gBa.heldSince[tid] = gSta.svcTicks;
                rc = DmaStaBaCommand(tid, MT7922_CONNAC_BA_RECIPIENT, 1, gBa.pendSsn[k], win);
                gSpeed.ulBaRxCmdRc = (ULONG)rc;
                if (rc != 0) accept = 0;
            }
            if (mt7922_connac_build_addba_resp(gBaFrame, sizeof(gBaFrame), gSta.ownMac, gSta.bssid,
                    gBa.pendDialog[k], (MT7922_FW_U16)(accept ? 0U : MT7922_BA_STATUS_DECLINED),
                    (MT7922_FW_U16)(accept ? (0x0002UL | (tid << 2) | (win << 6)) : (param & ~1UL)),
                    gBa.pendTimeout[k], &flen) == 0)
                rc = DmaStaSubmitMgmtNow(flen);
            else rc = -1;
            gSpeed.ulBaRxRespRc = (ULONG)rc;
            if (accept && rc == 0) {
                gBa.rxMask |= 1UL << tid;
                ++gSpeed.ulBaRxAccepted;
                gSpeed.ulBaRxWin = win;
            } else {
                if (accept) (void)DmaStaBaCommand(tid, MT7922_CONNAC_BA_RECIPIENT, 0, 0UL, win);
                ++gSpeed.ulBaRxRefused;
            }
        } else if (kind == 1UL) {                            /* DELBA */
            init = (param >> 11) & 1UL;
            tid = (param >> 12) & 0x0FUL;
            if (init && tid < 8UL && (gBa.rxMask & (1UL << tid)) != 0UL) {   /* AP ends its sending */
                DmaReoDrain(tid);
                gBa.rxMask &= ~(1UL << tid);
                (void)DmaStaBaCommand(tid, MT7922_CONNAC_BA_RECIPIENT, 0, 0UL, MT7922_BA_RX_WIN);
            } else if (!init && tid == 0UL && gBa.txState == 2UL) {           /* our TX session */
                gBa.txState = 3UL;
                (void)DmaStaBaCommand(0UL, MT7922_CONNAC_BA_ORIGINATOR, 0, 0UL, gBa.txWin);
            }
        } else if (kind == 2UL && gBa.txState == 1UL && gBa.pendDialog[k] == (UCHAR)gBa.txDialog) {
            gSpeed.ulBaTxStatus = gBa.pendStatus[k];         /* ADDBA Response to our request */
            if (gBa.pendStatus[k] == 0U && ((param >> 2) & 0x0FUL) == 0UL) {
                win = param >> 6;
                if (win == 0UL || win > MT7922_BA_TX_WIN) win = MT7922_BA_TX_WIN;
                gBa.txWin = win;
                rc = DmaStaBaCommand(0UL, MT7922_CONNAC_BA_ORIGINATOR, 1, gBa.txSsn, win);
                gSpeed.ulBaTxCmdRc = (ULONG)rc;
                gBa.txState = (rc == 0) ? 2UL : 4UL;
            } else {
                gBa.txState = 3UL;
            }
        }
    }
    gBa.pendCount = 0UL;
    /* own Block-Ack session for TID 0 once data flows */
    if (gBa.batx && gBa.qosNeg && gBa.htNeg && gBa.txState == 0UL && gStaResult.ulDataTxFrames != 0UL) {
        gBa.txDialog = (gBa.txDialog + 1UL) & 0xFFUL;
        if (gBa.txDialog == 0UL) gBa.txDialog = 1UL;
        gBa.txSsn = gBa.txSn & 0x0FFFUL;
        if (mt7922_connac_build_addba_req(gBaFrame, sizeof(gBaFrame), gSta.ownMac, gSta.bssid,
                (MT7922_FW_U8)gBa.txDialog, (MT7922_FW_U16)(0x0002UL | (MT7922_BA_TX_WIN << 6)),
                0U, (MT7922_FW_U16)gBa.txSsn, &flen) == 0 && DmaStaSubmitMgmtNow(flen) == 0) {
            gBa.txState = 1UL;
            gBa.txTick = gSta.svcTicks;
            ++gSpeed.ulBaTxReqSent;
        } else {
            gBa.txState = 4UL;
        }
    } else if (gBa.txState == 1UL && gSta.svcTicks - gBa.txTick > MT7922_BA_TX_WAIT_TICKS) {
        gBa.txState = 4UL;                                   /* no answer */
    }
}

static int DmaStaWait(ULONG ms, const ULONG *flag)
{
    ULONG t;
    int rc;
    for (t = 0UL; t < ms; t += 32UL) {
        rc = DmaTxProbePoll(32UL);
        if (rc != 0) return rc;
        if (flag != 0 && *flag != 0UL) return 0;
        if (gStaResult.ulDeauthSeen) return -7;
    }
    return (flag != 0) ? -5 : 0;
}

static int DmaStaCleanup(MT7922_FW_IOCTL_PACKET *p)
{
    UCHAR payload[40];
    ULONG len;
    int r, rc = 0;
    DmaLinkStopService();
    /* R0.9.5.5: the station session changed the firmware state (sniffer off,
       DEV/BSS/STA_REC, ROC); the next monitor use (scan, join) sets the whole
       monitor up again instead of only retuning the channel. */
    gDmaRuntime.rx_monitor_session_ready = 0;
    {
        UCHAR *rk = DmaHostArea(MT7922_HOST_OFF_REKEY);
        if (rk != 0) memset(rk, 0, MT7922_HOST_REKEY_BYTES);   /* R0.9.5.2 */
    }
    if (gDmaRuntime.firmware_asserted) { gSta.active = 0; return -50; }
    if (gSta.rocActive &&
        mt7922_connac_build_uni_roc_abort(payload, sizeof(payload), 0U, 1U, &len) == 0) {
        r = DmaTxProbeSendUni(p, MT7922_FW_CMD_UNI_ROC, payload, len, 0);
        if (r != 0 && rc == 0) rc = r;
        gSta.rocActive = 0;
        (void)DmaTxProbePoll(64UL);
    }
    if (gSta.apRecActive) {
        r = DmaStaSendStaRec(p, gSta.apWcid, 0, 0, 0UL, MT7922_CONNAC_STA_STATE_NONE, 0, 0UL);
        if (r != 0 && rc == 0) rc = r;
        gSta.apRecActive = 0;
    }
    if (gSta.bssActive) {
        r = DmaStaBssInfo(p, 0);
        if (r != 0 && rc == 0) rc = r;
        gSta.bssActive = 0;
    }
    if (gSta.devActive &&
        mt7922_connac_build_uni_dev_info(payload, sizeof(payload),
            (MT7922_FW_U8)gSta.omac, 0U, gSta.ownMac, 0, &len) == 0) {
        r = DmaTxProbeSendUni(p, MT7922_FW_CMD_UNI_DEV_INFO, payload, len, 1);
        if (r != 0 && rc == 0) rc = r;
        gSta.devActive = 0;
    }
    (void)DmaTxProbePoll(64UL);
    gBa.rxMask = 0UL;                    /* R0.9.9.7: Block-Ack sessions end with the STA record */
    gBa.txState = 0UL;
    gBa.pendCount = 0UL;
    gBa.qosNeg = gBa.htNeg = gBa.vhtNeg = 0;
    gStaHt = 0;                          /* R0.9.9.8: no stale "802.11n" after STOP */
    DmaLinkFlush();
    gSta.linkState = MT7922_STA_LINK_DOWN;
    gSta.keys = 0UL;
    gSta.active = 0;
    return rc;
}

static void DmaStaStage(ULONG stage, int rc)
{
    gStaResult.ulStage = stage;
    gStaResult.ulStageRc = (ULONG)rc;
}

static int DmaStaAssoc(MT7922_FW_IOCTL_PACKET *p, const MT7922_STA_REQUEST *req);

static int DmaStaStart(MT7922_FW_IOCTL_PACKET *p, const MT7922_STA_REQUEST *req)
{
    UCHAR payload[40];
    ULONG len, k, flen;
    int rc, is5g;
    is5g = DmaRxProbeChannelBand(req->ulChannel);
    if (is5g < 0 || req->ulApWcid == 0UL || req->ulApWcid > 0x3FFUL ||
        req->ulBssWcid > 0x3FFUL || req->ulApWcid == req->ulBssWcid ||
        req->ulOmac > 3UL || req->ulSsidLength > 32UL || req->ulDataLength > 64UL ||
        req->ulTimeoutMs < 100UL || req->ulTimeoutMs > 10000UL ||
        req->ulRocMs < 1000UL || req->ulRocMs > 120000UL)
        return -1;
    if (gSta.active || !gDmaRuntime.rx_monitor_context_valid ||
        gDmaRuntime.firmware_asserted || DmaTx0FreeSlots() < 4UL)
        return -9;
    memset(&gSta, 0, sizeof(gSta));
    memset(&gStaResult, 0, sizeof(gStaResult));
    gSta.active = 1;
    gSta.is5g = is5g;
    gStaHt = (req->ulFlags & MT7922_STA_FLAG_HT) ? 1 : 0;     /* R0.9.9.2 */
    {   /* R0.9.9.7: opt-in speed session */
        ULONG i, hasHtIe = 0UL;
        if (gReorder != 0) memset(gReorder, 0, 8UL * sizeof(MTBA_REORDER));
        memset(&gBa, 0, sizeof(gBa));
        memset(&gSpeed, 0, sizeof(gSpeed));
        for (i = 0UL; i + 2UL <= req->ulDataLength && i + 2UL + req->data[i + 1] <= req->ulDataLength;
             i += 2UL + req->data[i + 1])
            if (req->data[i] == 45U) hasHtIe = 1UL;
        gBa.vht = (req->ulFlags & MT7922_STA_FLAG_VHT) ? 1 : 0;
        gBa.ht = (gBa.vht || (req->ulFlags & MT7922_STA_FLAG_HT)) ? 1 : 0;
        gBa.qos = (gBa.ht || (req->ulFlags & MT7922_STA_FLAG_WMM)) ? 1 : 0;
        gBa.ba = (req->ulFlags & MT7922_STA_FLAG_BA) ? 1 : 0;
        gBa.batx = (req->ulFlags & MT7922_STA_FLAG_BATX) ? 1 : 0;
        gBa.bw20 = (req->ulFlags & MT7922_STA_FLAG_BW20) ? 1 : 0;
        gBssFixOff = (req->ulFlags & MT7922_STA_FLAG_OLDBSS) ? 1UL : 0UL;   /* R0.9.13.0 */
        gBa.he = (gBa.ht && (req->ulFlags & MT7922_STA_FLAG_HE)) ? 1 : 0;  /* R0.9.13.0 */
        gHeBssSent = 0UL;
        gBssFixSent = gEdcaSent = 0UL;
        gEdcaRc = 0xFFFFFFFFUL;
        /* an HT element from an R0.9.9.2-style MT7922FWLOAD keeps the old HT20 path */
        gBa.ies = ((req->ulFlags & (MT7922_STA_FLAG_VHT | MT7922_STA_FLAG_WMM | MT7922_STA_FLAG_BA |
                                    MT7922_STA_FLAG_BATX | MT7922_STA_FLAG_HE)) != 0UL || (gBa.ht && !hasHtIe)) ? 1 : 0;
        if (!gBa.ies) gBa.qos = gBa.ht = gBa.vht = gBa.ba = gBa.batx = gBa.he = 0;
        gBa.center = req->ulChannel;
    }
    gStaPmf = (req->ulFlags & MT7922_STA_FLAG_PMF) ? 1 : 0;   /* R0.9.9.3 */
    gStaAkm = req->ulReserved[0] & 0xFUL;
    gStaSaeH2e = 0;
    gSta.channel = req->ulChannel;
    gSta.apWcid = req->ulApWcid;
    gSta.bssWcid = req->ulBssWcid;
    gSta.omac = req->ulOmac;
    memcpy(gSta.bssid, req->bssid, 6U);
    memcpy(gSta.ownMac, req->ownMac, 6U);
    gSta.ssidLen = (req->ulSsidLength > 32UL) ? 32UL : req->ulSsidLength;
    memcpy(gSta.ssid, req->ssid, gSta.ssidLen);
    memcpy(gTxProbe.ownMac, req->ownMac, 6U);
    memcpy(gTxProbe.bssid, req->bssid, 6U);
    gStaResult.ulAuthStatus = gStaResult.ulAssocStatus = 0xFFFFUL;
    gStaResult.ulDeauthReason = 0xFFFFUL;

    /* mt7921_mcu_set_sniffer(false) */
    memset(payload, 0, sizeof(payload));
    payload[6] = 8U;
    rc = DmaRxProbeSend(p, MT7922_FW_CMD_SNIFFER_ENABLE, payload, 12UL, 1,
                        MT7922_RX_PROBE_STAGE_SNIFFER_ENABLE);
    DmaStaStage(MT7922_STA_STAGE_SNIFFER_OFF, rc);
    if (rc != 0) goto fail;
    gDmaRuntime.rx_monitor_context_valid = 0;

    /* uni_add_dev + uni_add_bss(BSSID, RLM) */
    rc = mt7922_connac_build_uni_dev_info(payload, sizeof(payload),
            (MT7922_FW_U8)gSta.omac, 0U, gSta.ownMac, 1, &len);
    if (rc == 0) rc = DmaTxProbeSendUni(p, MT7922_FW_CMD_UNI_DEV_INFO, payload, len, 1);
    if (rc == 0) gSta.devActive = 1;
    if (rc == 0) rc = DmaStaBssInfo(p, 1);
    if (rc == 0) gSta.bssActive = 1;
    DmaStaStage(MT7922_STA_STAGE_DEV_BSS, rc);
    if (rc != 0) goto fail;

    /* STA_REC for the AP (mt7921_mac_sta_add, state NONE) */
    rc = DmaStaSendStaRec(p, gSta.apWcid, 1, 1, 0UL, MT7922_CONNAC_STA_STATE_NONE, 0,
                          req->ulRcpi);
    DmaStaStage(MT7922_STA_STAGE_STA_REC, rc);
    if (rc != 0) goto fail;
    gSta.apRecActive = 1;

    /* ROC JOIN for the whole connect + handshake window */
    rc = mt7922_connac_build_uni_roc_acquire(payload, sizeof(payload), 0U, 1U,
            (MT7922_FW_U8)gSta.channel, is5g, req->ulRocMs, MT7922_CONNAC_ROC_REQ_JOIN, &len);
    if (rc == 0) rc = DmaTxProbeSendUni(p, MT7922_FW_CMD_UNI_ROC, payload, len, 0);
    if (rc != 0) { DmaStaStage(MT7922_STA_STAGE_ROC, rc); goto fail; }
    gSta.rocActive = 1;
#ifdef MT7922_HOST_TEST
    {
        static UCHAR grant[64];
        memset(grant, 0, sizeof(grant));
        DmaTestPutLe32(grant, 56UL | (MT7922_CONNAC_PKT_TYPE_RX_EVENT << 27));
        grant[28] = MT7922_CONNAC_UNI_EVENT_ROC;
        grant[36 + 11] = (UCHAR)gSta.channel;
        (void)DmaTestInjectRx(4UL, grant, 56UL);
    }
#endif
    gTxProbeResult.ulRocAttempts = 1UL;
    rc = DmaStaWait(1600UL, &gTxProbeResult.ulRocGrantSeen);
    if (!gTxProbeResult.ulRocGrantSeen && (rc == 0 || rc == -5)) {
        /* R0.9.5.3: without a grant the firmware need not stay on the AP's
         * channel, so the AP's answer can be missed although our frame was
         * acknowledged. Abort and request the channel once more. */
        if (mt7922_connac_build_uni_roc_abort(payload, sizeof(payload), 0U, 1U, &len) == 0)
            (void)DmaTxProbeSendUni(p, MT7922_FW_CMD_UNI_ROC, payload, len, 0);
        (void)DmaStaWait(100UL, 0);
        rc = mt7922_connac_build_uni_roc_acquire(payload, sizeof(payload), 0U, 1U,
                (MT7922_FW_U8)gSta.channel, is5g, req->ulRocMs, MT7922_CONNAC_ROC_REQ_JOIN, &len);
        if (rc == 0) rc = DmaTxProbeSendUni(p, MT7922_FW_CMD_UNI_ROC, payload, len, 0);
        if (rc != 0) { DmaStaStage(MT7922_STA_STAGE_ROC, rc); goto fail; }
        ++gTxProbeResult.ulRocAttempts;
        rc = DmaStaWait(1600UL, &gTxProbeResult.ulRocGrantSeen);
    }
    gStaResult.ulRocGrant = gTxProbeResult.ulRocGrantSeen;
    DmaStaStage(MT7922_STA_STAGE_ROC, (rc == -5) ? 0 : rc);
    if (rc != 0 && rc != -5) goto fail;

    if ((req->ulFlags & MT7922_STA_FLAG_EXT_AUTH) != 0UL) {
        /* R0.9.9.3: SAE - MT7922FWLOAD exchanges Commit/Confirm with OP_AUTH
           and then calls OP_ASSOC; the session (ROC) stays up. */
        gSta.authLen[0] = gSta.authLen[1] = 0UL;
        DmaStaStage(MT7922_STA_STAGE_EXT_AUTH, 0);
        return 0;
    }

    /* Open System Authentication */
    for (k = 0UL; k < 3UL && !gStaResult.ulAuthSeen; ++k) {
        ++gStaResult.ulAuthTries;
        rc = mt7922_connac_build_auth(gTxProbeFrame, sizeof(gTxProbeFrame),
                                      gSta.ownMac, gSta.bssid, &flen);
        if (rc == 0) rc = DmaStaSubmit(gTxProbeFrame, flen, MT7922_CONNAC_LMAC_ALTX0);
        if (rc != 0) break;
        rc = DmaStaWait(req->ulTimeoutMs, &gStaResult.ulAuthSeen);
        if (rc != 0 && rc != -5) break;
    }
    if (!gStaResult.ulAuthSeen || gStaResult.ulAuthStatus != 0UL) {
        DmaStaStage(MT7922_STA_STAGE_AUTH, gStaResult.ulAuthSeen ? -6 : (rc != 0 ? rc : -5));
        goto fail;
    }
    DmaStaStage(MT7922_STA_STAGE_AUTH, 0);
    rc = DmaStaAssoc(p, req);
    if (rc == 0) return 0;

fail:
    gStaResult.ulCleanupRc = (ULONG)DmaStaCleanup(p);
    return (rc != 0) ? rc : -6;
}

/* R0.9.9.7: what the AP accepted (WMM, HT, VHT) and the channel width of
 * the BSS from its HT/VHT Operation elements (Association Response). */
static void DmaSpeedNegotiate(int is5g)
{
    ULONG ch = gSta.channel, c;
    gBa.qosNeg = (gBa.qos && gBa.apSeen && gBa.ap.wmm) ? 1 : 0;
    gBa.htNeg = (gBa.ht && gBa.apSeen && gBa.ap.ht) ? 1 : 0;
    gBa.vhtNeg = (gBa.vht && is5g && gBa.htNeg && gBa.ap.vht) ? 1 : 0;
    gBa.nss = 1UL;
    if (gBa.htNeg && gBa.ap.ht_mcs[1] != 0U) gBa.nss = 2UL;
    if (gBa.vhtNeg && ((gBa.ap.vht_rx_map >> 2) & 3U) != 3U) gBa.nss = 2UL;
    gBa.bw = 0UL;
    gBa.center = ch;
    if (!gBa.bw20 && is5g) {
        c = gBa.ap.vht_seg0;
        if (gBa.vhtNeg && gBa.ap.vht_op && gBa.ap.vht_width >= 1U && c != 0U &&
            c + 6UL >= ch && ch + 6UL >= c) {
            gBa.bw = 2UL;
            gBa.center = c;
        } else if (gBa.htNeg && gBa.ap.ht_op && gBa.ap.ht_any_width &&
                   (gBa.ap.ht_cap & 0x0002U) != 0U &&
                   (gBa.ap.ht_sco == 1U || gBa.ap.ht_sco == 3U)) {
            gBa.bw = 1UL;
            gBa.center = (gBa.ap.ht_sco == 1U) ? ch + 2UL : ch - 2UL;
        }
    }
    gBa.heNeg = (gBa.he && gBa.htNeg && gBa.apSeen && gBa.ap.he &&     /* R0.9.13.0 */
                 mt7922_connac_he_mcs_min(gBa.ap.he_rx80, MT7922_CONNAC_HE_MAP_2SS) != 0xFFFFU) ? 1 : 0;
    if (gBa.heNeg && ((mt7922_connac_he_mcs_min(gBa.ap.he_rx80, MT7922_CONNAC_HE_MAP_2SS) >> 2) & 3U) != 3U)
        gBa.nss = 2UL;
    gStaHt = gBa.htNeg;                  /* status: HT session */
    if (!gBa.qosNeg) gBa.ba = gBa.batx = 0;   /* Block Ack needs QoS */
}

/* Association Request (legacy rates, RSN IE and HT IE from FWLOAD), then
 * mt7921_mac_sta_assoc. R0.9.9.3: own function for OP_ASSOC after SAE;
 * no cleanup here (status 30 "try again later" keeps the session). */
static int DmaStaAssoc(MT7922_FW_IOCTL_PACKET *p, const MT7922_STA_REQUEST *req)
{
    ULONG k, flen;
    int rc = 0, is5g = gSta.is5g;
    gStaResult.ulAssocSeen = 0UL;
    gStaResult.ulAssocStatus = 0xFFFFUL;
    if (gBa.ies) {                       /* R0.9.9.7: HT/VHT/WMM elements of our own */
        static UCHAR ies[MT7922_CONNAC_RATE_IES_MAX];
        ULONG which = 0UL, ilen = 0UL;
        if (gBa.ht) which |= MT7922_CONNAC_IE_HT;
        if (gBa.ht && is5g && !gBa.bw20) which |= MT7922_CONNAC_IE_HT40;
        if (gBa.vht && is5g) which |= MT7922_CONNAC_IE_VHT;
        if (gBa.qos) which |= MT7922_CONNAC_IE_WMM;
        if (gBa.he) which |= MT7922_CONNAC_IE_HE | ((is5g && !gBa.bw20) ? MT7922_CONNAC_IE_HE5G : 0UL);
        rc = mt7922_connac_build_rate_ies(ies, sizeof(ies), req->data, req->ulDataLength, which, &ilen);
        gBa.apSeen = 0UL;
        for (k = 0UL; rc == 0 && k < 3UL && !gStaResult.ulAssocSeen; ++k) {
            ++gStaResult.ulAssocTries;
            rc = mt7922_connac_build_assoc_req_ex(gTxProbeFrame, sizeof(gTxProbeFrame),
                    gSta.ownMac, gSta.bssid, req->ssid, req->ulSsidLength, is5g,
                    ies, ilen, &flen);
            if (rc == 0) rc = DmaStaSubmit(gTxProbeFrame, flen, MT7922_CONNAC_LMAC_ALTX0);
            if (rc != 0) break;
            rc = DmaStaWait(req->ulTimeoutMs, &gStaResult.ulAssocSeen);
            if (rc != 0 && rc != -5) break;
        }
    }
    for (k = 0UL; !gBa.ies && k < 3UL && !gStaResult.ulAssocSeen; ++k) {
        ++gStaResult.ulAssocTries;
        rc = mt7922_connac_build_assoc_req(gTxProbeFrame, sizeof(gTxProbeFrame),
                gSta.ownMac, gSta.bssid, req->ssid, req->ulSsidLength, is5g,
                req->data, req->ulDataLength, &flen);
        if (rc == 0) rc = DmaStaSubmit(gTxProbeFrame, flen, MT7922_CONNAC_LMAC_ALTX0);
        if (rc != 0) break;
        rc = DmaStaWait(req->ulTimeoutMs, &gStaResult.ulAssocSeen);
        if (rc != 0 && rc != -5) break;
    }
    if (!gStaResult.ulAssocSeen || gStaResult.ulAssocStatus != 0UL) {
        rc = gStaResult.ulAssocSeen ? -6 : (rc != 0 ? rc : -5);
        DmaStaStage(MT7922_STA_STAGE_ASSOC, rc);
        return rc;
    }
    DmaStaStage(MT7922_STA_STAGE_ASSOC, 0);
    gSta.aid = gStaResult.ulAid;
    if (gBa.ies) DmaSpeedNegotiate(is5g);   /* R0.9.9.7 */

    /* mt7921_mac_sta_assoc + bss_info_changed(ASSOC) */
    rc = DmaStaBssInfo(p, 1);
    if (rc == 0) rc = DmaStaSendStaRec(p, gSta.apWcid, 1, 0, gSta.aid,
                                       MT7922_CONNAC_STA_STATE_ASSOC, 0, req->ulRcpi);
    if (rc == 0) rc = DmaStaSendStaRec(p, gSta.bssWcid, 1, 0, 0UL,
                                       MT7922_CONNAC_STA_STATE_ASSOC, 1, 0UL);
    DmaStaStage(MT7922_STA_STAGE_ASSOC_UPDATE, rc);
    if (rc != 0) return rc;
    if (!gBssFixOff) {                   /* R0.9.13.0: bss_info_changed(QOS) -> mt7921_mcu_set_tx */
        UCHAR edca[MT7922_CONNAC_EDCA_BYTES];
        ULONG elen;
        if (mt7922_connac_build_edca(edca, sizeof(edca), 0U, gBa.qosNeg, 0U, &elen) == 0) {
            gEdcaRc = (ULONG)DmaRxProbeSend(p, MT7922_FW_CMD_SET_EDCA_PARMS, edca, elen, 0,
                                            p->ulRxProbeStage);
            if (gEdcaRc == 0UL) ++gEdcaSent;
        }
    }
    (void)DmaTxProbePoll(64UL);
    gSta.linkState = MT7922_STA_LINK_ASSOCIATED;
    DmaStaStage(MT7922_STA_STAGE_CONNECTED, 0);
    return 0;
}

/* R0.9.9.3: OP_AUTH - send one SAE Authentication frame (body from
 * MT7922FWLOAD) and/or wait for the AP's frame with sequence wantSeq. */
static int DmaStaAuthStep(const MT7922_STA_REQUEST *req, UCHAR *out, ULONG *outLen)
{
    ULONG k, flen, want = req->ulKeyIndex;
    int rc = 0;
    *outLen = 0UL;
    if (gSta.linkState != MT7922_STA_LINK_DOWN || want > 2UL ||
        req->ulDataLength > MT7922_STA_AUTH_MAX - 24UL) return -1;
    if (req->ulDataLength != 0UL) {
        if (req->ulDataLength < 6UL) return -1;
        if (req->data[2] == 1U) gSta.authLen[0] = gSta.authLen[1] = 0UL;   /* new Commit */
        memset(gTxProbeFrame, 0, 24U);
        gTxProbeFrame[0] = 0xB0U;
        memcpy(gTxProbeFrame + 4, gSta.bssid, 6U);
        memcpy(gTxProbeFrame + 10, gSta.ownMac, 6U);
        memcpy(gTxProbeFrame + 16, gSta.bssid, 6U);
        memcpy(gTxProbeFrame + 24, req->data, req->ulDataLength);
        flen = 24UL + req->ulDataLength;
        ++gStaResult.ulAuthTries;
        rc = DmaStaSubmit(gTxProbeFrame, flen, MT7922_CONNAC_LMAC_ALTX0);
        if (rc != 0) return rc;
    }
    if (want == 0UL) return DmaStaWait(64UL, 0);
    k = want - 1UL;
    if (gSta.authLen[k] == 0UL) {
        rc = DmaStaWait(req->ulTimeoutMs, &gSta.authLen[k]);
        if (rc == -5) rc = 0;
    }
    if (gSta.authLen[k] > 24UL) {
        *outLen = gSta.authLen[k] - 24UL;
        memcpy(out, gSta.authFrame[k] + 24, *outLen);
        gSta.authLen[k] = 0UL;
        gStaResult.ulAuthSeen = 1UL;
    }
    return rc;
}

/* R0.9.9.7: QoS Data (TID 0) when WMM was negotiated; with our own
 * Block-Ack session the sequence number comes from the driver. Sets the
 * TXWI extras for the next TX0 frame; DmaSpeedTxDone() clears them. */
static ULONG DmaSpeedTxFlags(void)
{
    ULONG txf = MTPKT_TXF_PROTECT, sn;
    gTxWiExtraNow = 0UL;
    if (gBa.qosNeg) {
        txf |= MTPKT_TXF_QOS;
        if (gBa.batx) {
            sn = gBa.txSn & 0x0FFFUL;
            txf |= sn << MTPKT_TXF_SN_SHIFT;
            gTxWiExtraNow = MT7922_CONNAC_TXWI_SN | (sn << MT7922_CONNAC_TXWI_SN_SHIFT);
            if (gBa.txState == 2UL) gTxWiExtraNow |= MT7922_CONNAC_TXWI_BA;
        }
    }
    return txf;
}

static void DmaSpeedTxDone(int rc)
{
    if (rc == 0 && gBa.qosNeg) {
        ++gSpeed.ulTxQos;
        if ((gTxWiExtraNow & MT7922_CONNAC_TXWI_BA) != 0UL) ++gSpeed.ulTxAgg;
        if (gBa.batx) gBa.txSn = (gBa.txSn + 1UL) & 0x0FFFUL;
    }
    gTxWiExtraNow = 0UL;
}

/* R0.9.3.0: Ethernet II frame -> NDIS TransmitChain copy -> 802.11 data
 * (ToDS, Protected) -> TX ring 0, LMAC AC_BE, the MAC encrypts with the PTK
 * (TXD3 PROTECT_FRAME). TransmitConfirm follows the copy into the owned TX0
 * slot; slot ownership returns with the TX-free token. */
static int DmaStaDataTx(const MT7922_STA_REQUEST *req)
{
    const MTNET_U8 *seg[1];
    MTNET_U32 lens[1], token, flen;
    int rc, tries;
    MTPKT_SLOT *slot;
    if (gSta.linkState != MT7922_STA_LINK_UP || !gSta.ndisOpen) return -9;
    if (req->ulDataLength < 14UL || req->ulDataLength > MTPKT_ETH_MAX) return -1;
    seg[0] = req->data;
    lens[0] = req->ulDataLength;
    rc = mtndis_tx_chain(&gNetworkContext.ndis, seg, lens, 1UL, &token);
    if (rc != 0) { ++gStaResult.ulDataTxErrors; return -3; }
    slot = &((MTPKT_SLOT *)DmaHostArea(MT7922_HOST_OFF_SLOTS))[token & 0xFFFFUL];
    rc = mtpkt_eth_to_80211_sta(slot->data, slot->length, gSta.ownMac, gSta.bssid,
                                DmaSpeedTxFlags(), gStaDataFrame, MT7922_CONNAC_DATA_FRAME_MAX, &flen);
    if (rc == 0) {
        for (tries = 0; tries < 4; ++tries) {
            rc = DmaStaSubmit(gStaDataFrame, flen, 1UL /* LMAC AC01 = BE */);
            if (rc != -3) break;
            (void)DmaTxProbePoll(32UL);       /* wait for TX-free to return a slot */
        }
    }
    DmaSpeedTxDone(rc);
    (void)mtndis_tx_confirm(&gNetworkContext.ndis, token);
    if (rc == 0) ++gStaResult.ulDataTxFrames; else ++gStaResult.ulDataTxErrors;
    if (rc == 0 && req->ulTimeoutMs != 0UL)
        rc = DmaStaWait(req->ulTimeoutMs > 2000UL ? 2000UL : req->ulTimeoutMs, 0);
    return rc;
}

/* Linux mt7921_mgd_complete_tx() -> mt7921_abort_roc(): after joining, the
 * channel is held by the BSS (chanctx), not by the ROC. */
static int DmaStaRocRelease(MT7922_FW_IOCTL_PACKET *p)
{
    UCHAR payload[40];
    ULONG len;
    int rc = 0;
    if (gSta.rocActive &&
        mt7922_connac_build_uni_roc_abort(payload, sizeof(payload), 0U, 1U, &len) == 0) {
        rc = DmaTxProbeSendUni(p, MT7922_FW_CMD_UNI_ROC, payload, len, 0);
        gSta.rocActive = 0;
    }
    if (rc == 0) rc = DmaStaWait(200UL, 0);
    return rc;
}

/* ======================================================================
 * R0.9.4.0 NDIS 2.0.1 MAC frontend on the DRV32 NDIS module (Dev32ndis.h).
 * Opt-in with MT7922.SYS /NDIS. The DRV32 module owns the Common
 * Characteristics, the PROTMAN$ registration, binding and the 16:16 thunks;
 * this driver fills the MAC tables (AdapterSC/AdapterSS, public in Drv32.lib)
 * and implements the Ndis* callbacks.
 *  - TransmitChain: the TxBufDesc (immediate data + up to 8 blocks; GDT or
 *    physical pointers) is gathered into a link-pool slot, sent like
 *    DATA_TX (802.11 ToDS, hardware CCMP) and completed synchronously.
 *  - Receive: frames queued by the ring service are indicated from the
 *    timer with ReceiveLookahead (lookahead copied to a DGROUP buffer, the
 *    rest via TransferData), never while the link lock is held, so the
 *    protocol may transmit from inside the indication.
 * The station address comes from NETADDRESS in PROTOCOL.INI (it must be the
 * chip MAC that FWLOAD prints) or, if absent, from the link at LINK_KEEP.
 * ====================================================================== */
#ifdef MT7922_HOST_TEST
#define MT7922_NDISCALL
#else
#define MT7922_NDISCALL __syscall
#endif
extern struct MACSpecChar AdapterSC;   /* defined in the DRV32 NDIS module */
extern struct MACSpecStat AdapterSS;
extern struct CommChar AdapterCC;    /* Common Characteristics of the DRV32 NDIS module */
static ULONG gNdisParmsCalls, gNdisOpenCalls, gNdisCfgFlags;
static char gNdisModName[16];        /* R0.9.4.1: PROTOCOL.INI section seen by ProcessParms */
static char gNdisCcName[16];         /* R0.9.4.1: module name registered with PROTMAN$ */
static char gNdisRawAddr[20];        /* R0.9.4.1: NETADDRESS text as received (no secret) */
static ULONG gNdisPhase;             /* R0.9.4.2: 1 during NdisInit, 2 during NdisRegisterDriver */
#define MT7922_NDIS_DRIVERNAME "MT7922$"
static void NdisFillResult(void);
static struct ModCfg *NdisFindOwnModule(struct ModCfg *head);

#define MT7922_NDIS_LOOKAHEAD 256UL
static int gNdisEnabled;               /* /NDIS on the DEVICE= line (or R0.9.9.1 automatic) */
static int gNdisAuto;                  /* R0.9.9.1: no /NDIS, no /NONDIS -> try PROTOCOL.INI */
/* R0.9.5.0: XWLAN (GenMAC-compatible interface, device WRND32$, IOCTL 0x99) */
static int gXwlanEnabled;              /* /XWLAN on the DEVICE= line */
static int gXwlanReady;                /* MT7922FWLOAD /XWLANINIT finished (firmware + MAC) */
static MTXW_STATE gXw;
static ULONG gXwIoctlBad, gXwIoctlOk;
static ULONG gXwFailIo, gXwFailParmLen, gXwGetFullBuffer;   /* R0.9.5.6 */
static UCHAR gXwMac[6];
static void XwFillResult(void);
static USHORT XwReadyOp(MT7922_FW_IOCTL_PACKET *p);
static void XwClockStop(void);
static USHORT XwWorkOp(MT7922_FW_IOCTL_PACKET *p);
static int XwRekeyStep(void);
static volatile int gLinkLockLong;     /* R0.9.5.1: an IOCTL that may take seconds holds the lock */
static void XwFindLanNumber(struct ModCfg *head, struct ModCfg *own);
static int gNdisRegistered;
static int gNdisOpened;
static int gNdisStationSet;
static ULONG gNdisInitRc = 0xFFFFFFFFUL, gNdisRegRc = 0xFFFFFFFFUL;
static ULONG gNdisRx, gNdisRxNotOn, gNdisXfer, gNdisTx, gNdisTxDropped, gNdisTxBusy;
static ULONG gNdisRxCount(void) { return gNdisRx; }            /* 1.0 Test 2 */
static ULONG gNdisRxNotOnCount(void) { return gNdisRxNotOn; }
static ULONG gNdisRxBytes, gNdisTxBytes;
static UCHAR gNdisLook[MTPKT_ETH_MAX];   /* R0.9.9.7: whole frame with /GANZRAHMEN; DGROUP: FlatToFar16-convertible */
static UCHAR gNdisInd;
static ULONG gNdisCompleteEarly;     /* R0.9.4.4: IndicationComplete inside the loop (re-enable) */
/* R0.9.4.4: DRV32 NdisRcvLkAhead(pInd, buf, ulLen1 = BytesAvail, ulLen2 = FrameSize).
   G14 R0.9.4.3: only this order made TCP/IP call TransferData (DHCP lease obtained). */
static ULONG gNdisLkSwap = 1UL;
static void NdisApplyFlags(ULONG flags)
{
    if (flags & MT7922_STA_FLAG_NDIS_LK_STANDARD) gNdisLkSwap = 1UL;
    if (flags & MT7922_STA_FLAG_NDIS_LK_ALT) gNdisLkSwap = 0UL;
}
/* R0.9.4.3: classify an Ethernet frame: 1 ARP, 2 IPv4, 3 IPv6, 0 other; *dhcp = UDP port match */
static int NdisClassify(const UCHAR *f, ULONG len, int tx, int *dhcp)
{
    ULONG ihl;
    *dhcp = 0;
    if (len < 14UL) return 0;
    if (f[12] == 0x08U && f[13] == 0x06U) return 1;
    if (f[12] == 0x86U && f[13] == 0xDDU) return 3;
    if (f[12] != 0x08U || f[13] != 0x00U) return 0;
    if (len >= 34UL && f[23] == 17U) {
        ihl = (ULONG)(f[14] & 0x0FU) * 4UL;
        if (len >= 14UL + ihl + 4UL) {
            const UCHAR *u = f + 14UL + ihl;
            ULONG sp = ((ULONG)u[0] << 8) | u[1], dp = ((ULONG)u[2] << 8) | u[3];
            if (tx) *dhcp = (sp == 68UL && dp == 67UL);
            else *dhcp = (sp == 67UL && dp == 68UL);
        }
    }
    return 2;
}
static void NdisSnap(unsigned char *dst, ULONG cap, MT7922_U32 *plen, const UCHAR *f, ULONG len)
{
    *plen = len;
    memcpy(dst, f, (len < cap) ? len : cap);
}
static const UCHAR *gNdisCurFrame;
static ULONG gNdisCurLen;
static volatile ULONG gNdisIndicating;
static ULONG gNdisFreePending = 0xFFFFFFFFUL;   /* token to free when the lock was busy */
static UCHAR gNdisStation[6];
static char gNdisMsgFile[] = "MT7922.MSG";
static char gNdisAdapterDesc[] = "MediaTek MT7922 PCIe WLAN (WPA2/WPA3)";

/* ======================================================================
 * R0.9.12.0: own NDIS receive path, opt-in (Plan PLAN_NDIS_R09120.md, Stufe A).
 *   /NDISEIGEN:1  A1: before TCP/IP is asked again, NdisGetInfo(NDISINFO_Indications)
 *                 tells cheaply whether TCP/IP has switched its indications on
 *                 again; frames left waiting are delivered at once at more
 *                 occasions: after each TransmitChain of TCP/IP and after each
 *                 ReceiveRelease (besides interrupt and timer as before).
 *   /NDISEIGEN    A1 + A2: frames go to TCP/IP by ReceiveChain without a copy
 *                 (NDIS 2.0.1). The RxBufDesc (one block) lives in DGROUP and is
 *                 valid only during the call; its data pointer is a GDT selector
 *                 over the packet pool slot (not convertible by FlatToFar16).
 *                 WAIT_FOR_RELEASE keeps the slot until ReceiveRelease
 *                 (NdisDriverReleaseRx(pos), pos = slot index); any other answer
 *                 frees it at once. At most MT7922_EIGEN_MAX_HELD slots are held,
 *                 beyond that (or without selectors) the frame goes the old
 *                 ReceiveLookahead way (counted as "Rueckfall").
 * Without the switch nothing changes against R0.9.11.0.
 * Design idea after the public NDIS 2.0.1 specification only; no foreign code.
 * ====================================================================== */
#define MT7922_EIGEN_SEL_SLOTS   28UL    /* 28 slots * 2316 bytes = 64848 <= 64 KiB per selector */
#define MT7922_EIGEN_SELS        ((MT7922_LINK_POOL_SLOTS + MT7922_EIGEN_SEL_SLOTS - 1UL) / MT7922_EIGEN_SEL_SLOTS)
#define MT7922_EIGEN_MAX_HELD    24UL    /* pool 96: 62 FIFO entries + reorder + TX headroom stay usable */
#define MT7922_CHAIN_FREE        0U
#define MT7922_CHAIN_IN_CALL     1U      /* ReceiveChain running */
#define MT7922_CHAIN_HELD        2U      /* TCP/IP answered WAIT_FOR_RELEASE */
#define MT7922_CHAIN_DONE        3U      /* TCP/IP copied it: free at the next reap */
static ULONG gEigenLevel;                /* 0 off, 1 A1, 2 A1 + A2 */
static ULONG gEigenSelAlloc;             /* GDT selectors allocated at INIT */
static ULONG gEigenSelReady;             /* selectors map the packet pool of the held link */
static ULONG gEigenSelFail;
static UCHAR *gEigenSelBase;
static USHORT gEigenSel[MT7922_EIGEN_SELS];
static ULONG gEigenInfoMode;             /* 0 not yet, 1 nonzero = on, 2 zero = on, 3 not usable */
static ULONG gEigenInfoRaw;              /* GetInfo while off | while on << 8 (calibration) */
static ULONG gChainFrames, gChainWait, gChainReleased, gChainFallback, gChainStale, gChainHeldAtFlush;
static ULONG gChainBusy, gChainBusyMax, gPollHits, gPollOff;
static volatile UCHAR gChainState[MT7922_LINK_POOL_SLOTS];
static volatile UCHAR gChainRel[MT7922_LINK_POOL_SLOTS];   /* ReceiveRelease seen */
static USHORT gChainGen[MT7922_LINK_POOL_SLOTS];
static struct RxBufDesc gNdisRxDesc;     /* DGROUP: the DRV32 module can convert it */
static void DmaNdisIndicate(void);

/* CONFIG.SYS: /NDISEIGEN (A1 + A2) or /NDISEIGEN:1 (A1 only); exact tokens */
static ULONG EigenParse(const char *args);

/* task time: map the slots of the packet pool, 28 per selector */
static void EigenSelMap(void)
{
    UCHAR *base = DmaHostArea(MT7922_HOST_OFF_SLOTS);
    ULONG j, n, rc = 0UL;
    gEigenSelReady = 0UL;
    if (gEigenLevel < 2UL || !gEigenSelAlloc || base == 0) return;
    for (j = 0UL; j < MT7922_EIGEN_SELS; ++j) {
        n = MT7922_LINK_POOL_SLOTS - j * MT7922_EIGEN_SEL_SLOTS;
        if (n > MT7922_EIGEN_SEL_SLOTS) n = MT7922_EIGEN_SEL_SLOTS;
#ifdef MT7922_HOST_TEST
        rc |= Dev32Help_LinToGDTSelector(gEigenSel[j],          /* host: low 32 bits only */
                  (ULONG)(unsigned long)(base + j * MT7922_EIGEN_SEL_SLOTS * sizeof(MTPKT_SLOT)),
                  n * sizeof(MTPKT_SLOT));
#else
        rc |= Dev32Help_LinToGDTSelector(gEigenSel[j],
                  (ULONG)(base + j * MT7922_EIGEN_SEL_SLOTS * sizeof(MTPKT_SLOT)),
                  n * sizeof(MTPKT_SLOT));
#endif
    }
    if (rc != 0UL) { ++gEigenSelFail; return; }
    gEigenSelBase = base;
    gEigenSelReady = 1UL;
}

/* 16:16 address of the data of slot idx (selector j, offset inside its block) */
static UCHAR FAR16DATA *EigenFar16(ULONG idx)
{
    MTPKT_SLOT *s = &((MTPKT_SLOT *)gEigenSelBase)[idx];
#ifdef MT7922_HOST_TEST
    return s->data;
#else
    ULONG j = idx / MT7922_EIGEN_SEL_SLOTS;
    ULONG off = (idx - j * MT7922_EIGEN_SEL_SLOTS) * sizeof(MTPKT_SLOT) +
                (ULONG)((UCHAR *)s->data - (UCHAR *)s);
    return (UCHAR FAR16DATA *)GDTTOFAR16((ULONG)gEigenSel[j], off);
#endif
}

/* link lock held: free what TCP/IP released or copied; count what it holds */
static void EigenReap(void)
{
    ULONG i, busy = 0UL;
    UCHAR st;
    for (i = 0UL; i < MT7922_LINK_POOL_SLOTS; ++i) {
        st = gChainState[i];
        if (st == MT7922_CHAIN_FREE) continue;
        if (st == MT7922_CHAIN_DONE || (st == MT7922_CHAIN_HELD && gChainRel[i] != 0U)) {
            (void)mtpkt_rx_release(&gNetworkContext.packet_pool, ((ULONG)gChainGen[i] << 16) | i);
            gChainRel[i] = 0U;
            gChainState[i] = MT7922_CHAIN_FREE;
            continue;
        }
        ++busy;
    }
    gChainBusy = busy;
    if (busy > gChainBusyMax) gChainBusyMax = busy;
}

/* link going down: the pool goes back to the static slots. Frames TCP/IP still
 * holds are counted (it normally releases at once); a later ReceiveRelease is
 * then only counted as late. */
static void EigenFlush(void)
{
    ULONG i, busy = 0UL;
    for (i = 0UL; i < MT7922_LINK_POOL_SLOTS; ++i) {
        if (gChainState[i] == MT7922_CHAIN_IN_CALL || gChainState[i] == MT7922_CHAIN_HELD) ++busy;
        gChainState[i] = MT7922_CHAIN_FREE;
        gChainRel[i] = 0U;
    }
    gChainHeldAtFlush += busy;
    gChainBusy = 0UL;
    gEigenSelReady = 0UL;
}

/* A1: once per boot. Indications are off now (TestAndOff answered "were on").
 * Read GetInfo while off and while on, then switch off again for our indication. */
static void EigenCalibrate(void)
{
    ULONG vOff, vOn;
    vOff = NdisGetInfo(NDISINFO_Indications);
    (void)NdisIndicationsOn();
    vOn = NdisGetInfo(NDISINFO_Indications);
    (void)NdisIndicationsTestAndOff();
    gEigenInfoRaw = (vOff & 0xFFUL) | ((vOn & 0xFFUL) << 8);
    if (vOn != 0UL && vOff == 0UL) gEigenInfoMode = 1UL;
    else if (vOn == 0UL && vOff != 0UL) gEigenInfoMode = 2UL;
    else gEigenInfoMode = 3UL;
}

/* A1: are TCP/IP's indications on? Unknown -> yes (TestAndOff decides). */
static int EigenIndOn(void)
{
    ULONG v;
    if (gEigenInfoMode != 1UL && gEigenInfoMode != 2UL) return 1;
    v = NdisGetInfo(NDISINFO_Indications);
    return (gEigenInfoMode == 1UL) ? (v != 0UL) : (v == 0UL);
}

/* A1: a moment when TCP/IP may have switched on again: deliver what waits */
static void DmaNdisPoll(void)
{
    ULONG before;
    if (gEigenLevel == 0UL || !gNdisRegistered || !gNdisOpened || gNdisIndicating) return;
    if (gSta.rxCount == 0UL) return;
    if (!EigenIndOn()) { ++gPollOff; return; }
    before = gNdisRx;
    DmaNdisIndicate();
    gPollHits += gNdisRx - before;
    gSpeed.ulIndXmit += gNdisRx - before;          /* 1.0 Test 2 (only with /NDISEIGEN) */
}

static ULONG EigenSat(ULONG v, ULONG max) { return (v > max) ? max : v; }

/* bits 0-1 level, 2 selectors ready, 3 selectors allocated, 4-5 GetInfo mode,
 * 8-15 held now, 16-23 held max, 24-31 late/foreign releases (all saturating) */
static ULONG EigenModeWord(void)
{
    return (gEigenLevel & 3UL) | (gEigenSelReady ? 4UL : 0UL) | (gEigenSelAlloc ? 8UL : 0UL) |
           ((gEigenInfoMode & 3UL) << 4) | (EigenSat(gChainBusy, 255UL) << 8) |
           (EigenSat(gChainBusyMax, 255UL) << 16) | (EigenSat(gChainStale, 255UL) << 24);
}

static int NdisHex(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* NETADDRESS = "001122334455" (12 hex digits; quotes, ':' and '-' ignored) */
static int NdisParseMac(const char *s, UCHAR mac[6])
{
    ULONG n = 0UL;
    int h;
    if (s == 0) return -1;
    for (; *s != 0 && n < 12UL; ++s) {
        if (*s == '"' || *s == ':' || *s == '-' || *s == ' ') continue;
        h = NdisHex(*s);
        if (h < 0) return -1;
        if ((n & 1UL) == 0UL) mac[n / 2UL] = (UCHAR)(h << 4);
        else mac[n / 2UL] |= (UCHAR)h;
        ++n;
    }
    if (n != 12UL || (mac[0] & 1U) != 0U) return -1;
    return 0;
}

static void NdisSetStation(const UCHAR mac[6])
{
    ULONG i;
    for (i = 0UL; i < 6UL; ++i) {
        AdapterSC.MscPermStnAdr[i] = mac[i];
        AdapterSC.MscCurrStnAdr[i] = mac[i];
        gNdisStation[i] = mac[i];
    }
    AdapterSC.MscStnAdrSz = 6U;
    AdapterSC.MscVenCode[0] = mac[0];
    AdapterSC.MscVenCode[1] = mac[1];
    AdapterSC.MscVenCode[2] = mac[2];
}

static void NdisSetupTables(void)
{
    AdapterSC.MscLinkSpd = 54000000UL;
    AdapterSC.MscService |= BROADCAST_SUPP | MULTICAST_SUPP | GDT_ADDRESS_SUPP;
    AdapterSC.MscMaxFrame = 1514U;
    AdapterSC.MscTBufCap = 2UL * 1514UL;
    AdapterSC.MscTBlkSz = 1514U;
    AdapterSC.MscRBufCap = MT7922_LINK_RX_FIFO * 1514UL;
    AdapterSC.MscRBlkSz = 1514U;
    AdapterSC.MscVenAdapter = 0U;
#ifdef MT7922_HOST_TEST
    AdapterSC.MscVenAdaptDesc = gNdisAdapterDesc;
#else
    AdapterSC.MscVenAdaptDesc = (char FAR16DATA *)FlatToFar16(gNdisAdapterDesc);
#endif
    AdapterSC.MscInterrupt = 0U;
    AdapterSC.MscTxQDepth = 1U;
    AdapterSC.MscMaxDataBlocks = MAX_DATABLK;
    AdapterSS.MssStatus |= HW_OK;
}

/* Linear address of one protocol data block: GDT (type 1) or physical (0). */
static UCHAR *NdisBlock(UCHAR ptrType, UCHAR FAR16DATA *ptr, ULONG len)
{
#ifdef MT7922_HOST_TEST
    (void)ptrType; (void)len;
    return (UCHAR *)ptr;
#else
    void *lin = 0;
    if (ptr == 0 || len == 0UL) return 0;
    if (ptrType == 0U) {
        if (Dev32Help_PhysToLin(CastFar16ToULONG((void FAR16DATA *)ptr), len, &lin) != 0UL)
            return 0;
        return (UCHAR *)lin;
    }
    return (UCHAR *)Far16ToFlat((void FAR16DATA *)ptr);
#endif
}

/* Bounded wait for the link lock (TransmitChain must never block). */
static int LinkLockBounded(void)
{
    ULONG n;
    for (n = 0UL; n < 20000UL; ++n)
        if (LinkTryLock()) return 1;
    return 0;
}

/* R0.9.4.2: case-insensitive compare of a PROTOCOL.INI value (quotes ignored) with ours. */
static int NdisNameIs(const char *v, const char *want)
{
    ULONG i = 0UL;
    if (v == 0) return 0;
    while (*v == ' ' || *v == '"') ++v;
    for (; want[i] != 0; ++i) {
        char a = v[i], b = want[i];
        if (a >= 'a' && a <= 'z') a = (char)(a - 32);
        if (b >= 'a' && b <= 'z') b = (char)(b - 32);
        if (a != b) return 0;
    }
    return v[i] == 0 || v[i] == '"' || v[i] == ' ';
}

/* R0.9.4.2: find our [module] in the PROTOCOL.INI image (bounded walk). */
static struct ModCfg *NdisFindOwnModule(struct ModCfg *head)
{
    struct ModCfg *m = head;
    ULONG n;
    for (n = 0UL; m != 0 && n < 64UL; ++n) {
        struct KeywordEntry *ke = FindKey(m, "DRIVERNAME");
        if (ke != 0 && (NdisNameIs(GetConfigString(ke), MT7922_NDIS_DRIVERNAME) ||
                        NdisNameIs(GetConfigString(ke), "WRND32$"))) return m;   /* R0.9.5.0 */
        if (m->NextModCfg == 0) break;
        m = (struct ModCfg *)Far16ToFlat((void FAR16DATA *)m->NextModCfg);
    }
    return 0;
}

/* R0.9.4.1: copy the registered module name (CcName) for diagnostics. */
static void NdisSnapshotCc(void)
{
    ULONG i;
    for (i = 0UL; i < 15UL; ++i) {
        char c = AdapterCC.CcName[i];
        gNdisCcName[i] = (c >= 0x20 && c < 0x7F) ? c : 0;
        if (c == 0) break;
    }
    gNdisCcName[15] = 0;
}

int MT7922_NDISCALL NdisDriverInitAdapter(void)
{
    return 0;
}

int MT7922_NDISCALL NdisDriverStartIrq(void)
{
    return 0;   /* no IRQ yet: the OS/2 timer service drives RX/TX-free */
}

int MT7922_NDISCALL NdisDriverOpen(void)
{
    ++gNdisOpenCalls;
    gNdisOpened = 1;
    return 0;
}

int MT7922_NDISCALL NdisDriverProcessParms(struct ModCfg *pConfig)
{
    struct KeywordEntry *ke;
    char *value;
    UCHAR mac[6];
    ULONG i;
    struct ModCfg *mod;
    ++gNdisParmsCalls;
    gNdisCfgFlags |= (gNdisPhase & 3UL) << 8;      /* bits 8-9: called during 1=NdisInit 2=Register */
    if (pConfig == 0) return 0;
    /* R0.9.4.2: pConfig is the head of the whole PROTOCOL.INI image ([PROT_MAN] first,
       G14 R0.9.4.1). Walk the list and take the module whose DRIVERNAME is ours. */
    mod = NdisFindOwnModule(pConfig);
    if (mod == 0) {
        gNdisCfgFlags |= 0x10UL;                    /* bit4: no [..] with DRIVERNAME = MT7922$ */
        for (i = 0UL; i < 15UL && pConfig->ModName[i] != 0; ++i) gNdisModName[i] = pConfig->ModName[i];
        gNdisModName[i] = 0;
        return 0;
    }
    XwFindLanNumber(pConfig, mod);                  /* R0.9.5.0: lanN for XWLAN */
    pConfig = mod;
    for (i = 0UL; i < 15UL && pConfig->ModName[i] != 0; ++i) {
        gNdisModName[i] = pConfig->ModName[i];
        AdapterCC.CcName[i] = pConfig->ModName[i];  /* module name NetBind binds against */
    }
    gNdisModName[i] = 0;
    for (; i < 16UL; ++i) AdapterCC.CcName[i] = 0;
    gNdisCfgFlags |= 0x20UL;                        /* bit5: CcName set from own section */
    ke = FindKey(pConfig, "NETADDRESS");
    if (ke != 0) {
        gNdisCfgFlags |= 1UL;
        value = GetConfigString(ke);
        for (i = 0UL; value != 0 && i < 19UL && value[i] != 0; ++i) gNdisRawAddr[i] = value[i];
        gNdisRawAddr[i] = 0;
        if (NdisParseMac(value, mac) == 0) {
            gNdisCfgFlags |= 2UL;
            NdisSetStation(mac);
            gNdisStationSet = 1;
        } else {
            gNdisCfgFlags |= 4UL;
        }
    }
    return 0;
}

void MT7922_NDISCALL NdisDriverSetMcast(ULONG Flags)
{
    (void)Flags;    /* all group frames of the BSS are delivered anyway */
}

void MT7922_NDISCALL NdisDriverGetHwStats(void)
{
    AdapterSS.MssFR = gNdisRx;
    AdapterSS.MssFRByt = gNdisRxBytes;
    AdapterSS.MssFS = gNdisTx;
    AdapterSS.MssFSByt = gNdisTxBytes;
    AdapterSS.MssRFLack = gStaResult.ulRxDropFull;
    AdapterSS.MssRFErr = gStaResult.ulRxSecError + gStaResult.ulRxUndecrypted;
    AdapterSS.MssSFHW = gNdisTxDropped;
}

void MT7922_NDISCALL NdisDriverSetMac(UCHAR *Mac, ULONG ulLen)
{
    (void)Mac; (void)ulLen;   /* the station address is fixed by the association */
}

/* R0.9.12.0: ReceiveRelease of TCP/IP for a frame it held (WAIT_FOR_RELEASE).
 * pos = the ReqHandle we passed to ReceiveChain = slot index. Any context; the
 * slot is freed under the link lock (now, or at the next reap). */
int MT7922_NDISCALL NdisDriverReleaseRx(USHORT pos)
{
    ULONG i = pos;
    if (gEigenLevel < 2UL) return SUCCESS;          /* ReceiveChain not used */
    if (i >= MT7922_LINK_POOL_SLOTS ||
        (gChainState[i] != MT7922_CHAIN_IN_CALL && gChainState[i] != MT7922_CHAIN_HELD)) {
        ++gChainStale;
        return SUCCESS;
    }
    gChainRel[i] = 1U;
    ++gChainReleased;
    if (!gNdisIndicating && LinkTryLock()) {        /* not from inside our own indication */
        EigenReap();
        LinkUnlock();
    }
    DmaNdisPoll();                                  /* A1: TCP/IP finished a frame */
    return SUCCESS;
}

int MT7922_NDISCALL NdisDriverXferRx(USHORT *pcopied, USHORT frameOffset, struct TDBufDesc *pd)
{
    ULONG off, copied = 0UL, i, n;
    UCHAR *dst;
    if (pcopied == 0 || pd == 0) return INVALID_PARAMETER;
    *pcopied = 0U;
    if (gNdisCurFrame == 0) return INVALID_FUNCTION;
    if (pd->TDDataCount > MAX_DATABLK) return INVALID_PARAMETER;
    off = frameOffset;
    for (i = 0UL; i < pd->TDDataCount && off < gNdisCurLen; ++i) {
        n = pd->TDDataBlk[i].TDDataLen;
        if (n > gNdisCurLen - off) n = gNdisCurLen - off;
        if (n == 0UL) continue;
        dst = NdisBlock(pd->TDDataBlk[i].TDPtrType, pd->TDDataBlk[i].TDDataPtr, n);
        if (dst == 0) return INVALID_PARAMETER;
        memcpy(dst, gNdisCurFrame + off, n);
        off += n;
        copied += n;
    }
    *pcopied = (USHORT)copied;
    ++gNdisXfer;
    return SUCCESS;
}

int MT7922_NDISCALL NdisDriverStartXmit(struct TxBufDesc *pDsc, ULONG ProtID_ReqHandle)
{
    MTNET_U32 token, total = 0UL, flen, n, i;
    MTNET_U8 *buf;
    UCHAR *src;
    int rc;
    (void)ProtID_ReqHandle;   /* completed synchronously: no TransmitConfirm */
    if (pDsc == 0 || pDsc->TxDataCount > MAX_DATABLK || pDsc->TxImmedLen > 64U)
        return INVALID_PARAMETER;
    if (!LinkLockBounded()) { ++gNdisTxBusy; ++gSpeed.ulTxBusyLock; return OUT_OF_RESOURCE; }   /* R0.9.9.9: reason */
    if (!gSta.active || gSta.linkState != MT7922_STA_LINK_UP || !gSta.ndisOpen) {
        ++gNdisTxDropped;            /* no link yet: the frame is lost like on a dead cable */
        LinkUnlock();
        return SUCCESS;
    }
    if (mtpkt_acquire(&gNetworkContext.packet_pool, &token, &buf) != 0) {
        ++gNdisTxBusy;
        ++gSpeed.ulTxBusyPool;
        LinkUnlock();
        return OUT_OF_RESOURCE;
    }
    rc = 0;
    if (pDsc->TxImmedLen != 0U) {
        src = NdisBlock(1U, pDsc->TxImmedPtr, pDsc->TxImmedLen);
        if (src == 0) rc = -1;
        else { memcpy(buf, src, pDsc->TxImmedLen); total = pDsc->TxImmedLen; }
    }
    for (i = 0UL; rc == 0 && i < pDsc->TxDataCount; ++i) {
        n = pDsc->TxDataBlk[i].TxDataLen;
        if (n == 0UL) continue;
        if (total + n > MTPKT_ETH_MAX) { rc = -1; break; }
        src = NdisBlock(pDsc->TxDataBlk[i].TxPtrType, pDsc->TxDataBlk[i].TxDataPtr, n);
        if (src == 0) { rc = -1; break; }
        memcpy(buf + total, src, n);
        total += n;
    }
    if (rc == 0 && total < 14UL) rc = -1;
    if (rc == 0) DmaLearnOwnIp(buf, total);          /* R0.9.6.1 */
    if (rc == 0) {
        int dhcp, cls = NdisClassify(buf, total, 1, &dhcp);
        if (cls == 1) ++gStaResult.ulNdisTxArp; else if (cls == 2) ++gStaResult.ulNdisTxIp4;
        else ++gStaResult.ulNdisTxOther;
        if (dhcp) {
            ++gStaResult.ulNdisTxDhcp;
            if ((gStaResult.ulNdisSnapFlags & 1UL) == 0UL) {
                NdisSnap(gStaResult.snapTx, 96UL, &gStaResult.ulSnapTxLen, buf, total);
                gStaResult.ulNdisSnapFlags |= 1UL;
            }
        }
    }
    if (rc == 0)
        rc = mtpkt_eth_to_80211_sta(buf, total, gSta.ownMac, gSta.bssid, DmaSpeedTxFlags(),
                                    gStaDataFrame, MT7922_CONNAC_DATA_FRAME_MAX, &flen);
    if (rc == 0) {
        gDmaNoYield = 1;
        gTxAutoRateNow = gTxAutoRate;            /* R0.9.6.0 */
        rc = DmaStaSubmit(gStaDataFrame, flen, 1UL);
        if (rc == -3 && DmaDrainMcuEventRing(4UL, MT7922_LINK_WA_BUDGET) >= 0)   /* TX-free returns slots */
            rc = DmaStaSubmit(gStaDataFrame, flen, 1UL);
        gTxAutoRateNow = 0UL;
        gDmaNoYield = 0;
    }
    DmaSpeedTxDone(rc);
    (void)mtpkt_cancel(&gNetworkContext.packet_pool, token);
    if (rc == 0) {
        ++gNdisTx;
        gNdisTxBytes += total;
        ++gStaResult.ulDataTxFrames;
    } else if (rc == -3) {
        ++gNdisTxBusy;
        ++gSpeed.ulTxBusyRing;
    } else {
        ++gNdisTxDropped;
    }
    LinkUnlock();
    DmaNdisPoll();                   /* R0.9.12.0 A1 (/NDISEIGEN): no-op inside our indication */
    if (rc == -3) return OUT_OF_RESOURCE;
    return (rc == 0) ? SUCCESS : INVALID_PARAMETER;
}

/* R0.9.11.0: indication helper (opt-in, see MT7922_HELPER_PACKET). While a
 * helper thread is registered, the driver posts its event semaphore when frames
 * are left waiting because TCP/IP had indications switched off. The thread
 * answers with a KICK at task time - after TCP/IP's own context ran. */
static ULONG gHelperSem, gHelperOn, gHelperPosted, gHelperWakes;   /* R0.9.12.0: helper refused, kept for LINKINFO */
/* R0.9.12.0: DmaHelperWake removed (posted the semaphore from interrupt/timer context) */

/* Timer context, link lock NOT held: hand queued frames to the protocol. */
static void DmaNdisIndicate(void)
{
    ULONG token, len, look, count = 0UL, pendingComplete = 0UL, idx;
    int refused = 0, useChain;
    MTPKT_SLOT *slot;
    if (!gNdisRegistered || !gNdisOpened) return;
    if (LinkXchg(&gNdisIndicating, 1UL) != 0UL) return;   /* no re-entry */
    if (gNdisFreePending != 0xFFFFFFFFUL && LinkLockBounded()) {
        (void)mtpkt_cancel(&gNetworkContext.packet_pool, gNdisFreePending);
        gNdisFreePending = 0xFFFFFFFFUL;
        LinkUnlock();
    }
    if (gEigenLevel >= 2UL && LinkTryLock()) {   /* R0.9.12.0: releases since the last pass */
        EigenReap();
        LinkUnlock();
    }
    while (count < MT7922_NDIS_IND_BUDGET && gNdisFreePending == 0xFFFFFFFFUL) {
        if (!LinkTryLock()) break;
        if (!gSta.active || !gSta.persistent || gSta.rxCount == 0UL) { LinkUnlock(); break; }
        LinkUnlock();
        if (!NdisIndicationsTestAndOff()) {
            /* R0.9.4.4: OS/2 TCP/IP leaves indications off after each frame and
               re-enables them in its IndicationComplete handler (G14: one frame
               per tick). Complete what was indicated so far and retry once. */
            if (pendingComplete == 0UL) { ++gNdisRxNotOn; refused = 1; break; }
            (void)NdisIndicationsComplete();
            pendingComplete = 0UL;
            ++gNdisCompleteEarly;
            if (!NdisIndicationsTestAndOff()) { ++gNdisRxNotOn; refused = 1; break; }
        }
        if (gEigenLevel != 0UL && gEigenInfoMode == 0UL) EigenCalibrate();   /* R0.9.12.0 A1 */
        if (!LinkTryLock()) { (void)NdisIndicationsOn(); break; }
        token = gSta.rxFifo[gSta.rxHead];
        DmaLatSample(gRxStamp[gSta.rxHead], &gSpeed.ulRxLatCount, &gSpeed.ulRxLatSum, &gSpeed.ulRxLatMax);
        gSta.rxHead = (gSta.rxHead + 1UL) % MT7922_LINK_RX_FIFO;
        --gSta.rxCount;
        idx = token & 0xFFFFUL;
        slot = &((MTPKT_SLOT *)DmaHostArea(MT7922_HOST_OFF_SLOTS))[idx];
        len = slot->length;
        /* R0.9.12.0 A2: ReceiveChain when the slot can be lent to TCP/IP */
        useChain = 0;
        if (gEigenLevel >= 2UL) {
            if (gEigenSelReady && gEigenSelBase == DmaHostArea(MT7922_HOST_OFF_SLOTS) &&
                idx < MT7922_LINK_POOL_SLOTS && len >= 14UL && len <= MTPKT_ETH_MAX &&
                gChainBusy < MT7922_EIGEN_MAX_HELD && gChainState[idx] == MT7922_CHAIN_FREE &&
                mtpkt_rx_indicate(&gNetworkContext.packet_pool, token, 1) == 0) {
                gChainRel[idx] = 0U;               /* before the state: no stale release */
                gChainGen[idx] = (USHORT)(token >> 16);
                gChainState[idx] = MT7922_CHAIN_IN_CALL;
                ++gChainBusy;
                if (gChainBusy > gChainBusyMax) gChainBusyMax = gChainBusy;
                useChain = 1;
            } else {
                ++gChainFallback;
            }
        }
        LinkUnlock();
        look = (len < MT7922_NDIS_LOOKAHEAD) ? len : MT7922_NDIS_LOOKAHEAD;
        if (!useChain && (gTuneFlags & MT7922_STA_TUNE_FULLLOOK) != 0UL && len <= MTPKT_ETH_MAX) {
            look = len;                  /* R0.9.9.7: TCP/IP can copy without TransferData */
            if (len > MT7922_NDIS_LOOKAHEAD) ++gSpeed.ulFullLookFrames;
        }
        if (!useChain) memcpy(gNdisLook, slot->data, look);
        gNdisCurFrame = slot->data;
        gNdisCurLen = len;
        {
            int dhcp, cls = NdisClassify(slot->data, len, 0, &dhcp);
            if (cls == 1) ++gStaResult.ulNdisRxArp; else if (cls == 2) ++gStaResult.ulNdisRxIp4;
            else if (cls == 3) ++gStaResult.ulNdisRxIp6; else ++gStaResult.ulNdisRxOther;
            if (dhcp) {
                ++gStaResult.ulNdisRxDhcp;
                if ((gStaResult.ulNdisSnapFlags & 2UL) == 0UL) {
                    NdisSnap(gStaResult.snapRx, 96UL, &gStaResult.ulSnapRxLen, slot->data, len);
                    gStaResult.ulNdisSnapFlags |= 2UL;
                }
            }
            if (len > MT7922_NDIS_LOOKAHEAD) {
                ++gStaResult.ulNdisRxBig;
                if ((gStaResult.ulNdisSnapFlags & 4UL) == 0UL) {
                    NdisSnap(gStaResult.snapBig, 64UL, &gStaResult.ulSnapBigLen, slot->data, len);
                    gStaResult.ulNdisSnapFlags |= 4UL;
                }
            }
        }
        gNdisInd = 0xFFU;
        if (useChain) {                   /* R0.9.12.0 A2: no copy, slot lent to TCP/IP */
            ULONG crc;
            gNdisRxDesc.RxDataCount = 1U;
            gNdisRxDesc.RxDataBlk[0].RxDataLen = (USHORT)len;
            gNdisRxDesc.RxDataBlk[0].RxDataPtr = EigenFar16(idx);
            crc = NdisRcvChain(&gNdisInd, &gNdisRxDesc, idx, len);
            ++gChainFrames;
            if ((crc & 0xFFFFUL) == WAIT_FOR_RELEASE) {
                ++gChainWait;
                ++gStaResult.ulNdisRxAccepted;
                gChainState[idx] = MT7922_CHAIN_HELD;   /* ReceiveRelease frees it */
            } else {
                if ((crc & 0xFFFFUL) == SUCCESS) ++gStaResult.ulNdisRxAccepted;
                else { ++gStaResult.ulNdisRxRejected; gStaResult.ulNdisRxLastRc = crc; }
                gChainState[idx] = MT7922_CHAIN_DONE;   /* copied or refused: free */
            }
        } else {
            ULONG lrc = gNdisLkSwap ? NdisRcvLkAhead(&gNdisInd, gNdisLook, look, len)
                                    : NdisRcvLkAhead(&gNdisInd, gNdisLook, len, look);
            if ((lrc & 0xFFFFUL) == 0UL) ++gStaResult.ulNdisRxAccepted;
            else { ++gStaResult.ulNdisRxRejected; gStaResult.ulNdisRxLastRc = lrc; }
        }
        if (gNdisInd != 0U) (void)NdisIndicationsOn();
        gNdisCurFrame = 0;
        gNdisCurLen = 0UL;
        ++gNdisRx;
        gNdisRxBytes += len;
        ++gStaResult.ulRxEthDelivered;
        ++count;
        ++pendingComplete;
        if (useChain) {                   /* R0.9.12.0: DONE now, HELD after ReceiveRelease */
            if (LinkTryLock()) { EigenReap(); LinkUnlock(); }   /* else: next pass */
        } else if (LinkLockBounded()) {   /* timer context: never DevHlp_Yield */
            (void)mtpkt_cancel(&gNetworkContext.packet_pool, token);
            LinkUnlock();
        } else {
            gNdisFreePending = token;     /* freed at the next tick */
        }
    }
    if (pendingComplete != 0UL) (void)NdisIndicationsComplete();
    if (count > gNdisIndMaxTick) gNdisIndMaxTick = count;   /* R0.9.6.0 */
    (void)LinkXchg(&gNdisIndicating, 0UL);
    (void)refused;                        /* R0.9.12.0: no helper post (see HelperOp) */
}

/* LINK_KEEP: use the associated chip MAC when PROTOCOL.INI had no NETADDRESS. */
static void DmaNdisLinkUp(void)
{
    if (!gNdisEnabled || gNdisStationSet) return;
    NdisSetStation(gSta.ownMac);
}

#ifdef MT7922_HOST_TEST
void Mt7922HostTestNdisEnable(int registered, int opened)
{
    gNdisEnabled = registered;
    gNdisRegistered = registered;
    gNdisOpened = opened;
}
int Mt7922HostTestDmaRunning(int on)
{
    int was = gDmaRuntime.running;
    gDmaRuntime.running = on;
    return was;
}
#endif

/* R0.9.9.7: STA op SPEED */
static void DmaSpeedFill(void)
{
    gSpeed.ulMcuCmdIrq = gMcuCmdIrq;           /* 1.0 Test 3 */
    gSpeed.ulWakeRx = gWakeRx;
    gSpeed.ulWakeRxTick = gWakeRxTick;
    gSpeed.ulMcuCmdErr = gMcuCmdErr;
    gSpeed.ulMcuCmdLast = gMcuCmdLast;
    gSpeed.ulRxStallEvents = gRxStallEvents;
    gSpeed.ulRxStallRescued = gRxStallRescued;
    gSpeed.ulRxDead = gRxDead;
    gSpeed.ulRxStallSecs = gRxStallSecs;
    gSpeed.ulLockSkipTimer = gLockSkipTimer;
    gSpeed.ulLockSkipIrq = gLockSkipIrq;
    gSpeed.ulLockStreakMax = gLockStreakMax;
    gSpeed.ulLockStreakOwner = gLockStreakOwner;
    gSpeed.ulIrqFlags = gIrqMode;
    gSpeed.ulPcieLnkCtl = gPcieLnkCtl;
    gSpeed.ulRing5Tail = gDmaRuntime.rx_data_tail;
#ifndef MT7922_HOST_TEST
    if (gDmaRuntime.running && gDmaRuntime.bar0_linear != 0) {
        gSpeed.ulRing5Cpu = DmaMmioRead32(gDmaRuntime.bar0_linear,
            gDmaRuntime.layout.ring[5].register_base + MT7922_RING_REG_CPU_IDX);
        gSpeed.ulRing5Dma = DmaMmioRead32(gDmaRuntime.bar0_linear,
            gDmaRuntime.layout.ring[5].register_base + MT7922_RING_REG_DMA_IDX);
    }
#endif
    gSpeed.ulRxPoolMinFree = gRxPoolMinFree;   /* R0.9.9.8 */
    gSpeed.ulEigenMode = EigenModeWord();      /* R0.9.12.0 */
    gSpeed.ulChainFrames = gChainFrames;
    gSpeed.ulChainWait = gChainWait;
    gSpeed.ulChainReleased = gChainReleased;
    gSpeed.ulPollHits = gPollHits;
    gSpeed.ulEigenMisc = EigenSat(gPollOff, 0xFFFFUL) | (EigenSat(gChainFallback, 0xFFFFUL) << 16);
    gSpeed.ulTx0Slots = MT7922_DMA_TX_TX0_SLOT_COUNT;   /* R0.9.10.0 */
    gSpeed.ulMagic = MT7922_SPEED_MAGIC;
    gSpeed.ulVersion = MT7922_SPEED_VERSION;
    gSpeed.ulSessFlags = (gBa.qosNeg ? MT7922_SPEED_SESS_QOS : 0UL) |
                         (gBa.htNeg ? MT7922_SPEED_SESS_HT : 0UL) |
                         (gBa.vhtNeg ? MT7922_SPEED_SESS_VHT : 0UL) |
                         (gBa.ba ? MT7922_SPEED_SESS_BA : 0UL) |
                         (gBa.batx ? MT7922_SPEED_SESS_BATX : 0UL) |
                         (gBa.ies ? MT7922_SPEED_SESS_IES : 0UL);
    gSpeed.ulApCaps = (gBa.ap.wmm ? MT7922_SPEED_AP_WMM : 0UL) |
                      (gBa.ap.ht ? MT7922_SPEED_AP_HT : 0UL) |
                      (gBa.ap.vht ? MT7922_SPEED_AP_VHT : 0UL) |
                      (gBa.ap.ht_op ? MT7922_SPEED_AP_HTOP : 0UL) |
                      (gBa.ap.vht_op ? MT7922_SPEED_AP_VHTOP : 0UL) |
                      (gBssFixSent ? MT7922_SPEED_BSS_FIX : 0UL) |          /* R0.9.13.0 */
                      (gEdcaSent ? MT7922_SPEED_EDCA_SENT : 0UL) |
                      ((gEdcaRc != 0UL && gEdcaRc != 0xFFFFFFFFUL) ? MT7922_SPEED_EDCA_FAIL : 0UL) |
                      (gBssFixOff ? MT7922_SPEED_BSS_OLD : 0UL) |
                      (gBa.ap.he ? MT7922_SPEED_AP_HE : 0UL) |              /* R0.9.13.0 */
                      (gBa.ap.he_op ? MT7922_SPEED_AP_HEOP : 0UL) |
                      (gBa.he ? MT7922_SPEED_SESS_HE : 0UL) |
                      (gBa.heNeg ? MT7922_SPEED_HE_NEG : 0UL) |
                      (gHeBssSent ? MT7922_SPEED_HE_BSS : 0UL);
    gSpeed.ulBandwidth = gBa.bw;
    gSpeed.ulCenter = gBa.center;
    gSpeed.ulApNss = gBa.nss;
    gSpeed.ulHtCap = gBa.ap.ht_cap;
    gSpeed.ulVhtCap = gBa.ap.vht_cap;
    gSpeed.ulAmpdu = gBa.ap.ht_ampdu;
    gSpeed.ulCoherent = (gSpeed.ulCoherent & ~1UL) | (gDmaCoherent ? 1UL : 0UL);
    gSpeed.ulSyncSkipped = gSyncSkipped;
    gSpeed.ulNdisXfer = gNdisXfer;
    gSpeed.ulBaRxActiveMask = gBa.rxMask;
    gSpeed.ulReoHeldNow = 0UL;
    if (gReorder != 0) {
        ULONG t;
        for (t = 0UL; t < 8UL; ++t)
            if ((gBa.rxMask & (1UL << t)) != 0UL) gSpeed.ulReoHeldNow += mtba_held(&gReorder[t], 0);
    }
    gSpeed.ulBaTxState = gBa.txState;
    gSpeed.ulBaTxWin = gBa.txWin;
    gSpeed.ulBaTxSsn = gBa.txSsn;
    gSpeed.ulQ17NoWait = gQ17NoWaitCount;
}

static int DmaRunSta(MT7922_FW_IOCTL_PACKET *p)
{
    MT7922_STA_REQUEST *rq;
    ULONG extra = 0UL, flen, slot, sub;
    int rc = 0;
    if (p->ulPayloadLength != (ULONG)sizeof(MT7922_STA_REQUEST)) return -1;
    rq = (MT7922_STA_REQUEST *)DmaHostArea(MT7922_HOST_OFF_REQUEST);
    if (rq == 0) return -9;                      /* DMA/host pages not allocated */
    memcpy(rq, p->payload, sizeof(*rq));
    if (rq->ulMagic != MT7922_STA_MAGIC) return -1;
    sub = p->ulFwCommand;
    if (sub == MT7922_STA_OP_LAST_JOIN) {
        /* R0.9.5.3: details of the last START (auth/assoc, ROC, frames,
           captured records) - also for joins made by XWLAN or /GMCONNECT */
        UCHAR *lj = DmaHostArea(MT7922_HOST_OFF_LASTJOIN);
        if (lj == 0 || gLastJoinLength == 0UL) return -9;
        memcpy(p->payload, lj, gLastJoinLength);
        p->ulPayloadLength = gLastJoinLength;
        return 0;
    }
    memset(&gTxProbeResult, 0, sizeof(gTxProbeResult));
    gTxProbeResult.ulMagic = MT7922_TX_PROBE_MAGIC;
    gTxProbeResult.ulVersion = MT7922_TX_PROBE_VERSION;
    gTxProbeResult.ulChannel = rq->ulChannel;
    gTxProbe.tokenCount = 0UL;
    gTxProbe.captureUsed = 0UL;

    if (sub == MT7922_STA_OP_START) {
        ULONG failsBefore = gTimerArmFails;
        gStaRcpi = rq->ulRcpi;               /* R0.9.11.0: signal for the status window */
        /* stale scan traffic is not part of the session */
        gTxProbe.active = 0;
        (void)DmaTxProbeDrainData(1535UL);
        (void)DmaDrainMcuEventRing(4UL, 512UL);
        gTxProbe.active = 1;
        rc = DmaStaStart(p, rq);
        gTimerArmFailsStart = gTimerArmFails - failsBefore;   /* R0.9.5.4 */
    } else if (!gSta.active) {
        if (sub == MT7922_STA_OP_STOP) rc = 0; else rc = -9;
    } else {
        gTxProbe.active = 1;
        if (sub == MT7922_STA_OP_EAPOL_RX) {
            if (gSta.eapolCount == 0UL)
                rc = DmaStaWait(rq->ulTimeoutMs, &gSta.eapolCount);
            if (gSta.eapolCount != 0UL) {
                slot = gSta.eapolHead;
                extra = gSta.eapolLen[slot];
                memcpy(p->payload + sizeof(gTxProbeResult) + sizeof(gStaResult),
                       gSta.eapol[slot], extra);
                gSta.eapolHead = (gSta.eapolHead + 1UL) % MT7922_STA_EAPOL_SLOTS;
                --gSta.eapolCount;
                rc = 0;
            }
            gStaResult.ulEapolLength = extra;
            DmaStaStage(MT7922_STA_STAGE_EAPOL, rc);
        } else if (sub == MT7922_STA_OP_EAPOL_TX) {
            if (rq->ulDataLength < 4UL || rq->ulDataLength > MT7922_STA_EAPOL_DATA_MAX) rc = -1;
            else rc = mt7922_connac_build_eapol_data(gTxProbeFrame, sizeof(gTxProbeFrame),
                        gSta.ownMac, gSta.bssid, rq->data, rq->ulDataLength, &flen);
            if (rc == 0) rc = DmaStaSubmit(gTxProbeFrame, flen, 1UL /* AC01 = BE */);
            if (rc == 0 && (rq->ulFlags & MT7922_STA_FLAG_NO_WAIT) == 0UL)
                rc = DmaStaWait(200UL, 0);     /* XWLAN: the timer service collects the TX status */
            DmaStaStage(MT7922_STA_STAGE_EAPOL, rc);
        } else if (sub == MT7922_STA_OP_AUTH) {                 /* R0.9.9.3 SAE */
            rc = DmaStaAuthStep(rq, p->payload + sizeof(gTxProbeResult) + sizeof(gStaResult), &extra);
            gStaResult.ulEapolLength = extra;
            DmaStaStage(MT7922_STA_STAGE_AUTH, rc);
        } else if (sub == MT7922_STA_OP_ASSOC) {
            if (gSta.linkState != MT7922_STA_LINK_DOWN || rq->ulDataLength > 64UL) rc = -1;
            else {
                gStaSaeH2e = (rq->ulFlags & MT7922_STA_FLAG_SAE_H2E) ? 1 : 0;   /* R0.9.9.4 */
                rc = DmaStaAssoc(p, rq);
            }
        } else if (sub == MT7922_STA_OP_SET_KEY && rq->ulKeyPairwise == 2UL) {
            /* R0.9.9.3 PMF: IGTK together with the group key (bss wcid) */
            static UCHAR igtkReq[MT7922_CONNAC_STA_KEY_BYTES];
            rc = mt7922_connac_build_sta_key_igtk(igtkReq, sizeof(igtkReq), 0U,
                    (MT7922_FW_U8)gSta.omac, (MT7922_FW_U16)gSta.bssWcid,
                    (MT7922_FW_U8)(rq->ulKeyIndex & 3UL), rq->key, rq->key + 16, &flen);
#ifdef MT7922_HOST_TEST
            if (rc == 0) { memcpy(g_mt7922_test_last_sta_key, igtkReq, flen); ++g_mt7922_test_sta_key_seen; }
#endif
            if (rc == 0) rc = DmaRxProbeSend(p, MT7922_FW_CMD_UNI_STA_REC, igtkReq, flen, 1,
                                             p->ulRxProbeStage);
            memset(igtkReq, 0, sizeof(igtkReq));
            if (rc == 0) gSta.keys |= MT7922_STA_KEY_IGTK;
            DmaStaStage(MT7922_STA_STAGE_KEY, rc);
        } else if (sub == MT7922_STA_OP_SET_KEY) {
            static UCHAR keyReq[MT7922_CONNAC_STA_KEY_BYTES];
            rc = mt7922_connac_build_sta_key(keyReq, sizeof(keyReq), 0U,
                    (MT7922_FW_U8)gSta.omac,
                    (MT7922_FW_U16)(rq->ulKeyPairwise ? gSta.apWcid : gSta.bssWcid),
                    (MT7922_FW_U8)rq->ulKeyIndex, rq->key, rq->ulKeyLength, &flen);
#ifdef MT7922_HOST_TEST
            if (rc == 0) { memcpy(g_mt7922_test_last_sta_key, keyReq, flen); ++g_mt7922_test_sta_key_seen; }
#endif
            if (rc == 0) rc = DmaRxProbeSend(p, MT7922_FW_CMD_UNI_STA_REC, keyReq, flen, 1,
                                             p->ulRxProbeStage);
            if (rc == 0) {
                gSta.keys |= rq->ulKeyPairwise ? MT7922_STA_KEY_PTK : MT7922_STA_KEY_GTK;
                if ((gSta.keys & (MT7922_STA_KEY_PTK | MT7922_STA_KEY_GTK)) ==
                        (MT7922_STA_KEY_PTK | MT7922_STA_KEY_GTK) &&
                    gSta.linkState != MT7922_STA_LINK_UP)
                    DmaLinkOpen();
            }
            DmaStaStage(MT7922_STA_STAGE_KEY, rc);
        } else if (sub == MT7922_STA_OP_HOLD || sub == MT7922_STA_OP_STATUS) {
            if (sub == MT7922_STA_OP_STATUS) NdisApplyFlags(rq->ulFlags);
            if (sub == MT7922_STA_OP_STATUS && (rq->ulFlags & MT7922_STA_FLAG_FLUSH_RX) != 0UL)
                DmaLinkFlushQueue();
            rc = DmaStaWait((sub == MT7922_STA_OP_STATUS) ? 32UL : rq->ulTimeoutMs, 0);
        } else if (sub == MT7922_STA_OP_POWER) {
            rc = DmaStaPowerControl(p, rq->ulFlags);   /* R0.9.8.0 */
        } else if (sub == MT7922_STA_OP_IRQ) {
            rc = DmaIrqControl(rq->ulFlags);     /* R0.9.7.0 */
        } else if (sub == MT7922_STA_OP_TUNE) {
            /* R0.9.6.0: ulFlags bit 0 = rate adaptation for unicast data (opt-in) */
            gTuneFlags = rq->ulFlags & (MT7922_STA_TUNE_AUTORATE | MT7922_STA_TUNE_RXFILTER |
                                         MT7922_STA_TUNE_UCPRIO |   /* R0.9.6.1 */
                                         MT7922_STA_TUNE_COHERENT | MT7922_STA_TUNE_FULLLOOK);
            /* R0.9.11.0: bit 0x20 (/NACHMELDEN, R0.9.10.0) removed - no effect on the G14 */
            gTxAutoRate = (gTuneFlags & MT7922_STA_TUNE_AUTORATE) ? 1UL : 0UL;
            rc = 0;
            if ((gTuneFlags & MT7922_STA_TUNE_COHERENT) != 0UL) {   /* R0.9.9.7 */
                if (!gSta.persistent) { gTuneFlags &= ~MT7922_STA_TUNE_COHERENT; rc = -9; }
                else { DmaPcieNoSnoopOff(); gDmaCoherent = 1UL; }
            } else {
                gDmaCoherent = 0UL;
            }
        } else if (sub == MT7922_STA_OP_SPEED) {
            DmaSpeedFill();              /* R0.9.9.7 */
            memcpy(p->payload + sizeof(gTxProbeResult) + sizeof(gStaResult), &gSpeed, sizeof(gSpeed));
            extra = sizeof(gSpeed);
            gStaResult.ulEapolLength = extra;
            rc = 0;
        } else if (sub == MT7922_STA_OP_LINK_KEEP) {
            /* R0.9.4.0: hand the link over to the driver (ROC released first,
             * proven on the G14 in R0.9.3.1). */
            if (gSta.linkState != MT7922_STA_LINK_UP) rc = -9;
            else {
                rc = gSta.rocActive ? DmaStaRocRelease(p) : 0;
                if (rc == 0) rc = DmaLinkStartService();
                if (rc == 0) DmaNdisLinkUp();
                if (rc == 0) {
                    /* R0.9.11.0: the wait statistics cover the held link only (G14
                       R0.9.10.0: frames queued during the connect phase showed up
                       as 76 ms mean / 270 ms maximum right after the handover) */
                    gSpeed.ulRxLatCount = gSpeed.ulRxLatSum = gSpeed.ulRxLatMax = 0UL;
                    gSpeed.ulTxLatCount = gSpeed.ulTxLatSum = gSpeed.ulTxLatMax = 0UL;
                }
            }
        } else if (sub == MT7922_STA_OP_REKEY_KEYS) {
            /* R0.9.5.2: KCK|KEK of the session for group key renewals */
            UCHAR *rk = DmaHostArea(MT7922_HOST_OFF_REKEY);
            if (rk == 0 || gSta.linkState != MT7922_STA_LINK_UP) rc = -9;
            else {
                memset(rk, 0, MT7922_HOST_REKEY_BYTES);
                memcpy(rk, rq->key, 32U);                        /* KCK | KEK */
                if (rq->ulDataLength == 8UL) { memcpy(rk + 48, rq->data, 8U); rk[60] = 1U; }
                /* R0.9.9.3: ulKeyIndex 0x100 | key descriptor version (0 SAE, 3 PSK-SHA256) */
                rk[61] = (UCHAR)(((rq->ulKeyIndex & 0x100UL) != 0UL) ? ((rq->ulKeyIndex & 7UL) | 0x80UL) : 0U);
                rk[56] = 1U;                                     /* armed */
                rc = 0;
            }
        } else if (sub == MT7922_STA_OP_DATA_TX) {
            rc = DmaStaDataTx(rq);
        } else if (sub == MT7922_STA_OP_DATA_RX) {
            rc = 0;
            if (gSta.linkState != MT7922_STA_LINK_UP) rc = -9;
            else if (gSta.rxCount == 0UL && rq->ulTimeoutMs != 0UL) {
                rc = DmaStaWait(rq->ulTimeoutMs > 10000UL ? 10000UL : rq->ulTimeoutMs,
                                &gSta.rxCount);
                if (rc == -5) rc = 0;
            }
            if (gSta.linkState == MT7922_STA_LINK_UP && gSta.rxCount != 0UL) {
                ULONG token = gSta.rxFifo[gSta.rxHead];
                MTPKT_SLOT *slot = &((MTPKT_SLOT *)DmaHostArea(MT7922_HOST_OFF_SLOTS))[token & 0xFFFFUL];
                extra = slot->length;
                memcpy(p->payload + sizeof(gTxProbeResult) + sizeof(gStaResult),
                       slot->data, extra);
                gSta.rxHead = (gSta.rxHead + 1UL) % MT7922_LINK_RX_FIFO;
                --gSta.rxCount;
                /* NDIS ReceiveChain with WAIT_FOR_RELEASE, then ReceiveRelease */
                if (mtndis_rx_indicate(&gNetworkContext.ndis, token, MTNDIS_WAIT_FOR_RELEASE) != 0 ||
                    mtndis_rx_release(&gNetworkContext.ndis, token) != 0)
                    (void)mtpkt_cancel(&gNetworkContext.packet_pool, token);
                ++gStaResult.ulRxEthDelivered;
            }
            gStaResult.ulEthLength = extra;
        } else if (sub == MT7922_STA_OP_ROC_RELEASE) {
            rc = DmaStaRocRelease(p);
        } else if (sub == MT7922_STA_OP_STOP) {
            if (gSta.aid != 0UL &&
                mt7922_connac_build_deauth(gTxProbeFrame, sizeof(gTxProbeFrame),
                    gSta.ownMac, gSta.bssid, 3U, &flen) == 0) {
                /* R0.9.9.3: with PMF the AP only accepts a protected deauth
                   (the MAC encrypts it with the PTK, TXD3 PROTECT_FRAME) */
                if (gStaPmf && (gSta.keys & MT7922_STA_KEY_PTK) != 0UL) gTxProbeFrame[1] |= 0x40U;
                (void)DmaStaSubmit(gTxProbeFrame, flen, MT7922_CONNAC_LMAC_ALTX0);
                (void)DmaTxProbePoll(100UL);
            }
            rc = DmaStaCleanup(p);
            gStaResult.ulCleanupRc = (ULONG)rc;
            DmaStaStage(MT7922_STA_STAGE_STOPPED, rc);
        } else {
            rc = -1;
        }
    }
    gTxProbe.active = 0;
    if (gSta.active && gSta.linkState == MT7922_STA_LINK_UP && sub != MT7922_STA_OP_STOP)
        DmaBaService();                  /* R0.9.9.7: ADDBA received during this IOCTL */
    gStaResult.ulMagic = MT7922_STA_RESULT_MAGIC;
    gStaResult.ulSubOp = sub;
    gStaResult.ulSessionActive = (ULONG)gSta.active;
    gStaResult.ulTx0FreeSlots = DmaTx0FreeSlots();
    gStaResult.ulLinkState = gSta.active ? gSta.linkState : MT7922_STA_LINK_DOWN;
    gStaResult.ulKeysInstalled = gSta.keys;
    gStaResult.ulRocActive = (ULONG)gSta.rocActive;
    gStaResult.ulRxEthPending = gSta.rxCount;
    gStaResult.ulPersistent = (ULONG)gSta.persistent;
    gStaResult.ulServiceTicks = gSta.svcTicks;
    gStaResult.ulServiceSkipped = gSta.svcSkipped;
    gStaResult.ulServiceErrors = gSta.svcErrors;
    gStaResult.ulChannel = gSta.channel;
    memcpy(gStaResult.ownMac, gSta.ownMac, 6U);
    memcpy(gStaResult.bssid, gSta.bssid, 6U);
    NdisFillResult();
    gTxProbeResult.ulFirmwareAsserted = (ULONG)gDmaRuntime.firmware_asserted;
    gTxProbeResult.ulRxShortAux = (gRxShortAux & 0x00FFFFFFUL) |
        ((gRxShortFirstLen >= 4UL) ? ((ULONG)(gRxShortFirst[3] >> 3) << 24) : 0UL);   /* R0.9.5.3 */
    memcpy(p->payload, &gTxProbeResult, sizeof(gTxProbeResult));
    memcpy(p->payload + sizeof(gTxProbeResult), &gStaResult, sizeof(gStaResult));
    if (extra == 0UL) {
        extra = gTxProbe.captureUsed;
        if (sizeof(gTxProbeResult) + sizeof(gStaResult) + extra > MT7922_FW_IOCTL_MAX_PAYLOAD)
            extra = MT7922_FW_IOCTL_MAX_PAYLOAD - sizeof(gTxProbeResult) - sizeof(gStaResult);
        memcpy(p->payload + sizeof(gTxProbeResult) + sizeof(gStaResult), gTxProbeCapture, extra);
    }
    p->ulPayloadLength = (ULONG)(sizeof(gTxProbeResult) + sizeof(gStaResult)) + extra;
    if (sub == MT7922_STA_OP_START && DmaHostArea(MT7922_HOST_OFF_LASTJOIN) != 0 &&
        p->ulPayloadLength <= MT7922_FW_IOCTL_MAX_PAYLOAD) {
        memcpy(DmaHostArea(MT7922_HOST_OFF_LASTJOIN), p->payload, p->ulPayloadLength);
        gLastJoinLength = p->ulPayloadLength;               /* R0.9.5.3 */
    }
    if (gDmaRuntime.firmware_asserted) return -50;
    return rc;
}

/* R0.9.4.2: NDIS part of the STATUS result (also served without WFDMA running). */
static void NdisFillResult(void)
{
    gStaResult.ulNdisState = (gNdisEnabled ? 1UL : 0UL) | (gNdisRegistered ? 2UL : 0UL) |
                             (gNdisOpened ? 4UL : 0UL) | (gNdisStationSet ? 8UL : 0UL);
    gStaResult.ulNdisInitRc = gNdisInitRc;
    gStaResult.ulNdisRegisterRc = gNdisRegRc;
    gStaResult.ulNdisRx = gNdisRx;
    gStaResult.ulNdisRxNotOn = gNdisRxNotOn;
    gStaResult.ulNdisXfer = gNdisXfer;
    gStaResult.ulNdisTx = gNdisTx;
    gStaResult.ulNdisTxDropped = gNdisTxDropped;
    gStaResult.ulNdisTxBusy = gNdisTxBusy;
    gStaResult.ulTuneFlags = gTuneFlags | (gTxAutoRate ? MT7922_STA_TUNE_AUTORATE : 0UL);   /* R0.9.6.0 */
    gStaResult.ulRxFiltered = gRxFiltered;              /* R0.9.6.1 */
    gStaResult.ulRxDropGroupPrio = gRxDropGroupPrio;
    gStaResult.ulOwnIp = gOwnIpValid ? gOwnIp : 0UL;
    gStaResult.ulNdisRxBytes = gNdisRxBytes;
    gStaResult.ulNdisTxBytes = gNdisTxBytes;
    gStaResult.ulRxBackpressure = gRxBackpressure;      /* R0.9.6.2 */
    gStaResult.ulIrqInfo = (gIrqNum & 0xFFUL) | (gIrqMsi << 8) | (gIrqRegistered << 9) |
                           (gIrqActive << 10) | ((gIrqMode & 7UL) << 12);   /* R0.9.7.0 */
    gStaResult.ulIrqCount = gIrqCount;
    gStaResult.ulIrqOurs = gIrqOurs;
    gStaResult.ulIrqForeign = gIrqForeign;
    gStaResult.ulIrqLastSta = gIrqLastSta;
    gStaResult.ulIrqSetRc = gIrqSetRc;
    gStaResult.ulIrqRearm = gIrqRearm;           /* R0.9.8.0 */
    gStaResult.ulPowerInfo = gPowerInfo | (gStaHt ? 4UL : 0UL) |   /* R0.9.9.2: bit2 = HT session */
                             (gStaPmf ? 8UL : 0UL) | (gStaAkm << 4) |  /* R0.9.9.3: bit3 PMF, bits 4..7 AKM */
                             (gStaSaeH2e ? 0x100UL : 0UL);            /* R0.9.9.4: bit8 SAE-H2E */
    gStaResult.ulLinkRounds = gLinkRounds;
    gStaResult.ulTxAutoRateFrames = gTxAutoRateFrames;
    gStaResult.ulNdisIndMaxTick = gNdisIndMaxTick;
    memcpy(gStaResult.ndisStation, gNdisStation, 6U);
    gStaResult.ulNdisParmsCalls = gNdisParmsCalls;
    gStaResult.ulNdisOpenCalls = gNdisOpenCalls;
    gStaResult.ulNdisCfgFlags = gNdisCfgFlags | (gNdisLkSwap ? 0x1000UL : 0UL);
    gStaResult.ulNdisCompleteEarly = gNdisCompleteEarly;
    NdisSnapshotCc();
    memcpy(gStaResult.ndisModName, gNdisModName, 16U);
    memcpy(gStaResult.ndisCcName, gNdisCcName, 16U);
    gStaResult.ulNdisModuleId = AdapterCC.CcModuleID;
    XwFillResult();
}

static int DmaRunRxProbe(MT7922_FW_IOCTL_PACKET *diag, ULONG channel,
                         ULONG timeoutMs, int beaconOnly, int batchMode)
{
    UCHAR payload[76];
    static UCHAR domain[MT7922_CONNAC_CHAN_DOMAIN_BYTES]; /* serialized IOCTL; keep off ring-0 stack */
    static UCHAR powerPayload[MT7922_CONNAC_CHIP_CONFIG_BYTES]; /* R0.9.1.4: 328 B, not on ring-0 stack */
    ULONG i;
    ULONG domainLength;
    int rc;
    int channelBand;
    int setupMonitor;
    UCHAR snifferBand;

    channelBand = DmaRxProbeChannelBand(channel);
    if (diag == 0 || channelBand < 0 ||
        timeoutMs < ((gScanFastDwell != 0UL) ? 100UL : 1000UL) || timeoutMs > 60000UL) return -1;
    diag->ulRxProbeStage = MT7922_RX_PROBE_STAGE_OWNERSHIP;
    diag->ulRxProbeChannel = channel;
    diag->ulRxProbeLastCommand = 0UL;
    diag->ulRxProbeCommandResult = 0UL;
    diag->ulRxProbeCommandSequence = 0UL;
    diag->ulRxProbeCommandResponse = 0UL;
    diag->ulRxProbeCommandQueue = 0UL;
    diag->ulRxProbeMcuWaitTimeoutReason = MT7922_RX_PROBE_TIMEOUT_NONE;
    diag->ulRxProbeMcuWaitPolls = 0UL;
    diag->ulRxProbeTimeoutTicksRequested = 0UL;
    diag->ulRxProbeTimeoutReason = MT7922_RX_PROBE_TIMEOUT_NONE;
    diag->ulRxProbeDataPollIterations = 0UL;
    diag->ulRxProbeDataPollSamples = 0UL;
    diag->ulRxProbeRingDescBase = 0UL;
    diag->ulRxProbeRingSize = 0UL;
    diag->ulRxProbeCpuIndexBefore = 0UL;
    diag->ulRxProbeDmaIndexBefore = 0UL;
    diag->ulRxProbeCpuIndexAfter = 0UL;
    diag->ulRxProbeDmaIndexAfter = 0UL;
    diag->ulRxProbeLastDescIndex = 0UL;
    diag->ulRxProbeLastDescControl = 0UL;
    diag->ulRxProbeLastBufferBus = 0UL;
    diag->ulRxProbeDmaDoneCount = 0UL;
    snifferBand = (UCHAR)(channelBand + 1);
    rc = DmaEnsureFirmwareOwnership(diag);
    if (rc <= 0) return (rc == -2) ? -35 : -34;

    /* R0.9.1.2 lifecycle (Linux, MT7922 CNM firmware):
     *   __mt7921_start(): MAC_ENABLE, SET_CHAN_DOMAIN, SET_RX_PATH
     *   monitor vif:      RX_FILTER, SNIFFER_ENABLE, KeepFullPwr,
     *                     beacon filter off
     *   change_chanctx(): SNIFFER_ENABLE re-assert + SNIFFER_CONFIG for
     *                     every channel (no CHANNEL_SWITCH: chanctx driver).
     * The monitor session is set up once per scan; each later channel sends
     * only the change_chanctx() pair. The raw RX_PROBE keeps a full setup. */
    setupMonitor = (!beaconOnly || !gDmaRuntime.rx_monitor_session_ready);
    if (setupMonitor) {
        payload[0] = 1U; payload[1] = 0U; payload[2] = 0U; payload[3] = 0U;
        rc = DmaRxProbeSend(diag, MT7922_FW_CMD_MAC_ENABLE, payload, 4UL, 1,
                            MT7922_RX_PROBE_STAGE_MAC_ENABLE);
        if (rc != 0) return rc;
        gDmaRuntime.rx_mac_enabled = 1;

        if ((gDmaScanFlags & MT7922_SCAN_FLAG_NO_CHAN_DOMAIN) == 0UL) {
            /* Linux sends SET_CHAN_DOMAIN with wait_resp=false. */
            if (mt7922_connac_build_channel_domain(domain, sizeof(domain),
                                                   &domainLength) != 0)
                return -1;
            rc = DmaRxProbeSend(diag, MT7922_FW_CMD_SET_CHAN_DOMAIN, domain,
                                domainLength, 0,
                                MT7922_RX_PROBE_STAGE_CHAN_DOMAIN);
            if (rc != 0) return rc;
        }

        /* Linux mt7921_mcu_set_chan_info(SET_RX_PATH): rx_streams is the
         * chain mask; nl80211 band 0=2.4 GHz, 1=5 GHz. */
        for (i = 0UL; i < sizeof(payload); ++i) payload[i] = 0U;
        payload[0] = (UCHAR)channel;
        payload[1] = (UCHAR)channel;
        payload[2] = 0U;
        payload[3] = 2U;
        payload[4] = 0x03U;
        payload[10] = (UCHAR)channelBand;
        rc = DmaRxProbeSend(diag, MT7922_FW_CMD_SET_RX_PATH, payload,
                            sizeof(payload), 1, MT7922_RX_PROBE_STAGE_SET_RX_PATH);
        if (rc != 0) return rc;

        /* Linux configure_filter(): FCSFAIL | CONTROL | OTHER_BSS. */
        for (i = 0UL; i < 68UL; ++i) payload[i] = 0U;
        payload[4] = 1U;
        payload[8] = 0x64U;
        payload[9] = 0x00U; payload[10] = 0x00U; payload[11] = 0x80U;
        rc = DmaRxProbeSend(diag, MT7922_FW_CMD_RX_FILTER, payload, 68UL, 0,
                            MT7922_RX_PROBE_STAGE_RX_FILTER);
        if (rc != 0) return rc;

        rc = DmaRxProbeSnifferEnable(diag);
        if (rc != 0) return rc;

        /* mt7921_sniffer_interface_iter() -> mt76_connac_mcu_set_deep_sleep()
         * -> mt76_connac_mcu_chip_config(): id/type/resp_type/data_size/resv
         * stay 0, the command string starts at data[] (offset 8). */
        for (i = 0UL; i < MT7922_CONNAC_CHIP_CONFIG_BYTES; ++i)
            powerPayload[i] = 0U;
        {
            static const UCHAR keepFullPower[] = "KeepFullPwr 1";
            for (i = 0UL; i < sizeof(keepFullPower); ++i)
                powerPayload[MT7922_CONNAC_CHIP_CONFIG_DATA_OFFSET + i] =
                    keepFullPower[i];
        }
        rc = DmaRxProbeSend(diag, MT7922_FW_CMD_CHIP_CONFIG, powerPayload,
                            MT7922_CONNAC_CHIP_CONFIG_BYTES, 0,
                            MT7922_RX_PROBE_STAGE_KEEP_FULL_POWER);
        if (rc != 0) return rc;

        rc = DmaRxProbeConfigureSnifferContext(diag, channel, channelBand,
                                                snifferBand);
        if (rc != 0) return rc;

        /* mt7921_mcu_set_beacon_filter(false): clear DROP_OTHER_BEACON. */
        for (i = 0UL; i < 68UL; ++i) payload[i] = 0U;
        payload[4] = 2U;
        payload[12] = 0x00U; payload[13] = 0x08U;
        payload[14] = 0x00U; payload[15] = 0x00U;
        payload[16] = 2U; /* MT7921_FIF_BIT_CLR */
        rc = DmaRxProbeSend(diag, MT7922_FW_CMD_RX_FILTER, payload, 68UL, 0,
                            MT7922_RX_PROBE_STAGE_RX_FILTER);
        if (rc != 0) return rc;
        if (beaconOnly) gDmaRuntime.rx_monitor_session_ready = 1;
    } else {
        /* mt7921_change_chanctx() for a monitor vif (Linux 2026:
         * set_sniffer(true) followed by config_sniffer(new chandef)). */
        if ((gDmaScanFlags & MT7922_SCAN_FLAG_NO_SNIFFER_REASSERT) == 0UL) {
            rc = DmaRxProbeSnifferEnable(diag);
            if (rc != 0) return rc;
        }
        rc = DmaRxProbeConfigureSnifferContext(diag, channel, channelBand,
                                                snifferBand);
        if (rc != 0) return rc;
    }

    if ((gDmaScanFlags & MT7922_SCAN_FLAG_LEGACY_CHANNEL_SWITCH) != 0UL) {
        rc = DmaRxProbeSendChannelSwitch(diag, channel, channelBand);
        if (rc != 0) return rc;
    }

    return DmaPollRxDataEx(diag, timeoutMs, beaconOnly,
                            beaconOnly ? channel : 0UL, batchMode);
}

static void DmaSweepFillSummary(void)
{
    gDmaSweepSummary.ulFlags = gDmaScanFlags;
    gDmaSweepSummary.ulQ17Submitted = gDmaRuntime.q17_submitted;
    gDmaSweepSummary.ulQ17Head = gDmaRuntime.tx_mcu_queue.head;
    gDmaSweepSummary.ulQ17RebaseCount = gDmaRuntime.q17_rebase_count;
    if (gDmaRuntime.bar0_linear != 0) {
        gDmaSweepSummary.ulRxEventCpuIndex = DmaMmioRead32(
            gDmaRuntime.bar0_linear, MT7922_RX_EVENT0_RING_BASE + MT7922_RING_REG_CPU_IDX);
        gDmaSweepSummary.ulRxEventDmaIndex = DmaMmioRead32(
            gDmaRuntime.bar0_linear, MT7922_RX_EVENT0_RING_BASE + MT7922_RING_REG_DMA_IDX);
        gDmaSweepSummary.ulRxWaCpuIndex = DmaMmioRead32(
            gDmaRuntime.bar0_linear, MT7922_RX_MCU_WA_RING_BASE + MT7922_RING_REG_CPU_IDX);
        gDmaSweepSummary.ulRxWaDmaIndex = DmaMmioRead32(
            gDmaRuntime.bar0_linear, MT7922_RX_MCU_WA_RING_BASE + MT7922_RING_REG_DMA_IDX);
    }
    gDmaSweepSummary.ulUnsolicitedRing3 = gDmaRuntime.rx_event_unsolicited;
    gDmaSweepSummary.ulUnsolicitedRing4 = gDmaRuntime.rx_wa_unsolicited;
    gDmaSweepSummary.ulLastUnsolicitedEvent = gDmaRuntime.rx_last_unsolicited_event;
}

/* Operation-9 payload (R0.9.1.2):
 *   U32 count | count * MT7922_RX_BEACON_INFO | U32 rawLength | raw |
 *   U32 STAT magic | U32 version | MT7922_SCAN_SUMMARY | U32 n | n * stats.
 * The statistics block has priority over the raw frame; BSS records are
 * truncated (and counted in ulBssDropped) only if both cannot fit. */
static void DmaDualBandPackResults(MT7922_FW_IOCTL_PACKET *diag,
                                   ULONG resultCount)
{
    ULONG recordsBytes, rawLength, statsBytes, totalBytes, nStats, maxRecords;
    ULONG word;
    UCHAR *out;
    if (diag == 0) return;
    nStats = gDmaSweepStatsCount;
    if (nStats > MT7922_SCAN_STATS_MAX_CHANNELS) nStats = MT7922_SCAN_STATS_MAX_CHANNELS;
    statsBytes = 12UL + (ULONG)sizeof(MT7922_SCAN_SUMMARY) +
                 nStats * (ULONG)sizeof(MT7922_SCAN_CHANNEL_STATS);
    maxRecords = (sizeof(diag->payload) - 8UL - statsBytes) /
                 (ULONG)sizeof(MT7922_RX_BEACON_INFO);
    if (resultCount > maxRecords) {
        gDmaSweepSummary.ulBssDropped += resultCount - maxRecords;
        resultCount = maxRecords;
    }
    recordsBytes = resultCount * (ULONG)sizeof(MT7922_RX_BEACON_INFO);
    rawLength = gDualBandFirstRawLength;
    if (8UL + recordsBytes + rawLength + statsBytes > sizeof(diag->payload) ||
        gDualBandFirstRaw == 0)
        rawLength = 0UL;
    out = diag->payload;
    memcpy(out, &resultCount, 4UL);
    if (recordsBytes != 0UL)
        memcpy(out + 4UL, gDualBandScanResults, recordsBytes);
    memcpy(out + 4UL + recordsBytes, &rawLength, 4UL);
    if (rawLength != 0UL)
        memcpy(out + 8UL + recordsBytes, gDualBandFirstRaw, rawLength);
    totalBytes = 8UL + recordsBytes + rawLength;
    word = MT7922_SCAN_STATS_MAGIC;
    memcpy(out + totalBytes, &word, 4UL); totalBytes += 4UL;
    word = MT7922_SCAN_STATS_VERSION;
    memcpy(out + totalBytes, &word, 4UL); totalBytes += 4UL;
    memcpy(out + totalBytes, &gDmaSweepSummary, sizeof(MT7922_SCAN_SUMMARY));
    totalBytes += (ULONG)sizeof(MT7922_SCAN_SUMMARY);
    memcpy(out + totalBytes, &nStats, 4UL); totalBytes += 4UL;
    if (nStats != 0UL)
        memcpy(out + totalBytes, gDmaSweepStats,
               nStats * (ULONG)sizeof(MT7922_SCAN_CHANNEL_STATS));
    totalBytes += nStats * (ULONG)sizeof(MT7922_SCAN_CHANNEL_STATS);
    diag->ulPayloadLength = totalBytes;
    diag->ulResult = resultCount;
}

/* R0.9.1.2 host-orchestrated passive dual-band sweep (operation 9).
 * Channel retune follows the Linux CNM monitor path (see DmaRunRxProbe).
 * Each dwell lasts 1 s; quiet channels are normal. A setup/MCU error stops
 * the sweep, but every BSS and every completed channel statistic is kept. */
static int DmaRunDualBandScan(MT7922_FW_IOCTL_PACKET *diag, ULONG scanTimeoutMs)
{
    static const ULONG channels24[13] = {
        1UL, 2UL, 3UL, 4UL, 5UL, 6UL, 7UL, 8UL, 9UL, 10UL, 11UL, 12UL, 13UL
    };
    static const ULONG channels5[24] = {
        36UL, 40UL, 44UL, 48UL, 52UL, 56UL, 60UL, 64UL,
        100UL, 104UL, 108UL, 112UL, 116UL, 120UL,
        128UL, 132UL, 136UL, 140UL, 124UL,
        149UL, 153UL, 157UL, 161UL, 165UL        /* R0.9.9.4: e.g. Android hotspots on 5 GHz */
    };
    static ULONG plan[MT7922_SCAN_STATS_MAX_CHANNELS]; /* serialized IOCTL */
    ULONG planCount, channelIndex, dwellMs, flags, i;
    MT7922_SCAN_CHANNEL_STATS *stats;
    int rc;

    if (gScanFastDwell == 0UL && gScanKeepTable == 0UL &&
        (diag == 0 || scanTimeoutMs < 5000UL || scanTimeoutMs > 60000UL))
        return -1;
    if (DmaHostArea(0) == 0) return -9;      /* R0.9.5.2: workspace in the host pages */
    flags = (diag != 0) ? diag->ulFwCommand : 0UL;
    if ((flags & ~MT7922_SCAN_FLAG_VALID_MASK) != 0UL) return -1;
    planCount = 0UL;
    if ((flags & MT7922_SCAN_FLAG_ONE_CHANNEL) != 0UL) {
        /* 1.0 Test 2: quick connect - listen on the last known channel only */
        ULONG one = (flags & MT7922_SCAN_FLAG_CHANNEL_MASK) >> MT7922_SCAN_FLAG_CHANNEL_SHIFT;
        int known = 0;
        for (i = 0UL; i < 13UL; ++i) if (channels24[i] == one) known = 1;
        for (i = 0UL; i < 24UL; ++i) if (channels5[i] == one) known = 1;
        if (!known) return -1;
        plan[planCount++] = one;
    } else if ((flags & MT7922_SCAN_FLAG_5GHZ_FIRST) != 0UL) {
        for (i = 0UL; i < 24UL; ++i) plan[planCount++] = channels5[i];
        for (i = 0UL; i < 13UL; ++i) plan[planCount++] = channels24[i];
    } else {
        for (i = 0UL; i < 13UL; ++i) plan[planCount++] = channels24[i];
        for (i = 0UL; i < 24UL; ++i) plan[planCount++] = channels5[i];
    }
    dwellMs = 1000UL;
    if (gScanFastDwell != 0UL) dwellMs = gScanFastDwell;          /* R0.9.5.0: XWLAN scan */
    if ((flags & MT7922_SCAN_FLAG_ONE_CHANNEL) != 0UL) dwellMs = 1500UL;  /* 1.0 Test 2: >= 10 beacons */
    gDmaScanFlags = flags;
    if (gScanFastDwell == 0UL && gScanKeepTable == 0UL) {
        memset(gDualBandScanResults, 0, sizeof(gDualBandScanResults));
        gDualBandScanCount = 0UL;
    }
    memset(gBssSeen, 0, sizeof(gBssSeen));          /* R0.9.5.1: XWLAN scans keep the list */
    memset(gDmaSweepStats, 0, sizeof(gDmaSweepStats));
    memset(&gDmaSweepSummary, 0, sizeof(gDmaSweepSummary));
    gDmaSweepStatsCount = 0UL;
    gDualBandFirstRawLength = 0UL;
    gDmaScanDone = 0UL;
    gDmaScanActive = 0UL;
    gDmaSweepSummary.ulChannelsPlanned = planCount;
    gDmaSweepSummary.ulFailedChannel = 0UL;
    rc = 0;
    gDmaSweepActive = 1UL;
    for (channelIndex = 0UL; channelIndex < planCount; ++channelIndex) {
        stats = &gDmaSweepStats[gDmaSweepStatsCount++];
        stats->ulChannel = plan[channelIndex];
        memset(&gDualBandChannelPacket, 0, sizeof(gDualBandChannelPacket));
        gDualBandChannelPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        gDualBandChannelPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        gDualBandChannelPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN_BATCH;
        gDualBandChannelPacket.ulFwCommand = plan[channelIndex];
        gDualBandChannelPacket.ulTimeoutMs = dwellMs;
        rc = DmaRunRxProbe(&gDualBandChannelPacket, plan[channelIndex],
                           dwellMs, 1, 1);
        stats->ulResult = (ULONG)rc;
        stats->ulQ17Submitted = gDmaRuntime.q17_submitted;
        if (rc != 0) {
            gDmaSweepSummary.ulFailedChannel = plan[channelIndex];
            gDmaSweepSummary.ulFailedResult = (ULONG)rc;
            gDmaSweepSummary.ulFailedStage = gDualBandChannelPacket.ulRxProbeStage;
            break;
        }
        ++gDmaSweepSummary.ulChannelsCompleted;
        if (gScanKeepTable && gXwJob == 2UL) { rc = 1; break; }   /* R0.9.5.2: join waits */
    }
    gDmaSweepActive = 0UL;
    DmaSweepFillSummary();
    if (diag == 0) {                           /* R0.9.5.0: internal XWLAN scan, table only */
        if (rc == 0) rc = XwCompactBss();      /* R0.9.5.1: drop networks not seen again; R0.9.5.5: -20 = empty sweep, list kept */
        return (rc == 1) ? 0 : rc;             /* 1 = interrupted for a join, list kept */
    }
    memcpy(diag, &gDualBandChannelPacket, sizeof(*diag));
    diag->ulOperation = MT7922_FW_IOCTL_OP_RX_DUAL_BAND_SCAN;
    diag->ulFwCommand = flags;
    DmaDualBandPackResults(diag, gDualBandScanCount);
    if (rc != 0) {
        diag->ulResult = (ULONG)rc;
        return rc;
    }
    diag->ulStatus = MT7922_FW_IOCTL_STATUS_OK;
    diag->ulRxProbeStage = MT7922_RX_PROBE_STAGE_COMPLETE;
    diag->ulRxProbeChannel = 0UL;
    return 0;
}

#ifdef MT7922_HOST_TEST
int Mt7922HostTestScanDoneEvent(void *bar0, void *descriptorPool,
                                void *rxPool, ULONG rxPhysical,
                                ULONG rxWaBus, ULONG descriptorOffset,
                                ULONG ringCount, ULONG eventEid,
                                ULONG *doneOut, ULONG *tailOut)
{
    MT7922_DMA_RUNTIME savedRuntime;
    MT7922_DMA_DESC *tailDesc;
    MT7922_DMA_DESC *headDesc;
    UCHAR *eventData;
    ULONG savedDone, savedActive;
    int rc;
    if (bar0 == 0 || descriptorPool == 0 || rxPool == 0 ||
        ringCount < 2UL || ringCount > 64UL ||
        doneOut == 0 || tailOut == 0)
        return -100;
    savedRuntime = gDmaRuntime;
    savedDone = gDmaScanDone;
    savedActive = gDmaScanActive;
    memset(&gDmaRuntime, 0, sizeof(gDmaRuntime));
    gDmaRuntime.bar0_linear = bar0;
    gDmaRuntime.descriptor_pool = descriptorPool;
    gDmaRuntime.rx_buffer_pool = rxPool;
    gDmaRuntime.rx_buffer_physical = rxPhysical;
    gDmaRuntime.layout.rx_wa_bus = rxWaBus;
    gDmaRuntime.layout.ring[4].register_base = MT7922_RX_MCU_WA_RING_BASE;
    gDmaRuntime.layout.ring[4].descriptor_count = ringCount;
    gDmaRuntime.layout.ring[4].descriptor_offset = descriptorOffset;
    gDmaRuntime.rx_wa_head = ringCount - 1UL;
    gDmaRuntime.rx_wa_tail = 0UL;
    gDmaRuntime.running = 1;
    gDmaRuntime.dma_address_checked = 1;
    tailDesc = (MT7922_DMA_DESC *)((char *)descriptorPool + descriptorOffset);
    headDesc = (MT7922_DMA_DESC *)((char *)descriptorPool + descriptorOffset +
                                   (ringCount - 1UL) * MT7922_DMA_DESC_BYTES);
    memset(tailDesc, 0, MT7922_DMA_DESC_BYTES);
    memset(headDesc, 0, MT7922_DMA_DESC_BYTES);
    tailDesc->buf0 = rxWaBus;
    tailDesc->ctrl = (MT7922_CONNAC_MCU_RXD_BYTES << 16) |
                     MT7922_DMA_DESC_DMA_DONE;
    eventData = (UCHAR *)rxPool;
    memset(eventData, 0, MT7922_CONNAC_MCU_RXD_BYTES);
    eventData[28] = (UCHAR)eventEid;
    gDmaScanActive = 1UL;
    gDmaScanDone = 0UL;
    rc = DmaPollScanDoneEvent();
    *doneOut = gDmaScanDone;
    *tailOut = gDmaRuntime.rx_wa_tail;
    gDmaRuntime = savedRuntime;
    gDmaScanDone = savedDone;
    gDmaScanActive = savedActive;
    return rc;
}

int Mt7922HostTestPollRxData(void *bar0, void *descriptorPool,
                             void *rxPool, ULONG rxPhysical,
                             ULONG rxDataBus, ULONG descriptorOffset,
                             ULONG ringCount, MT7922_FW_IOCTL_PACKET *packet,
                             ULONG packetLength)
{
    MT7922_DMA_RUNTIME savedRuntime;
    MT7922_DMA_DESC *tailDesc;
    MT7922_DMA_DESC *headDesc;
    int savedPending;
    ULONG savedLength;
    int rc;

    if (bar0 == 0 || descriptorPool == 0 || rxPool == 0 || packet == 0 ||
        ringCount < 2UL || ringCount > 64UL ||
        packetLength > MT7922_DMA_RX_BUFFER_BYTES)
        return -100;
    savedRuntime = gDmaRuntime;
    savedPending = g_mt7922_test_rx_data_pending;
    savedLength = g_mt7922_test_rx_data_length;
    memset(&gDmaRuntime, 0, sizeof(gDmaRuntime));
    gDmaLastGoodChannelSwitchFrameLength = 0UL;
    gDmaRuntime.bar0_linear = bar0;
    gDmaRuntime.descriptor_pool = descriptorPool;
    gDmaRuntime.rx_buffer_pool = rxPool;
    gDmaRuntime.rx_buffer_physical = rxPhysical;
    gDmaRuntime.running = 1;
    gDmaRuntime.dma_address_checked = 1;
    gDmaRuntime.layout.ring[5].register_base = MT7922_RX_DATA0_RING_BASE;
    gDmaRuntime.layout.ring[5].descriptor_count = ringCount;
    gDmaRuntime.layout.ring[5].descriptor_offset = descriptorOffset;
    gDmaRuntime.layout.rx_data_bus = rxDataBus;
    gDmaRuntime.rx_data_head = ringCount - 1UL;
    gDmaRuntime.rx_data_tail = 0UL;
    tailDesc = (MT7922_DMA_DESC *)((char *)descriptorPool +
              descriptorOffset);
    headDesc = (MT7922_DMA_DESC *)((char *)descriptorPool +
              descriptorOffset + (ringCount - 1UL) * MT7922_DMA_DESC_BYTES);
    tailDesc->buf0 = rxDataBus;
    tailDesc->ctrl = (MT7922_DMA_RX_BUFFER_BYTES <<
                      MT7922_DMA_DESC_RX_LEN_SHIFT) |
                     MT7922_DMA_DESC_LAST_SEC0;
    tailDesc->buf1 = 0UL; tailDesc->info = 0UL;
    headDesc->buf0 = 0UL; headDesc->ctrl = MT7922_DMA_DESC_DMA_DONE;
    headDesc->buf1 = 0UL; headDesc->info = 0UL;
    g_mt7922_test_rx_data_pending = (packetLength != 0UL);
    g_mt7922_test_rx_data_length = packetLength;
    packet->ulPayloadLength = 0UL;
    rc = DmaPollRxDataEx(packet, 1000UL, 0, 0UL, 0);
    gDmaRuntime = savedRuntime;
    g_mt7922_test_rx_data_pending = savedPending;
    g_mt7922_test_rx_data_length = savedLength;
    return rc;
}
#endif

/* MT7921/MT7922 Wi-Fi subsystem registers are reached through the HIF L1
 * remap window. The selector is restored and checked after every access. */
/* R0.8.3 diagnostic foundation, extended in R0.8.4. These helpers mirror the existing
 * access sequence, but expose the exact selector/value state to the FWLOAD
 * utility so the first MDP failure can be classified on real G14 hardware. */
static int DmaReadL1RegisterDiag(void *bar0Linear, ULONG physicalAddress,
                                ULONG *value, MT7922_FW_IOCTL_PACKET *diag)
{
    volatile ULONG *remap;
    volatile ULONG *target;
    MT7922_REGMAP_U32 mappedOffset, accessType;
    ULONG original, selected, readback, result;

    if (value != 0) *value = 0UL;
    if (diag != 0) {
        diag->ulMacInitDiagAddress = physicalAddress;
        diag->ulMacInitDiagStage = MT7922_MAC_DIAG_READ_VALIDATE;
        diag->ulMacInitDiagCode = 1UL;
        diag->ulMacInitMappedOffset = 0UL;
        diag->ulMacInitAccessType = MT7922_REGMAP_ACCESS_NONE;
    }
    if (bar0Linear == 0 || value == 0 ||
        !mt7922_regmap_resolve(physicalAddress, &mappedOffset, &accessType) ||
        !IsValidMmio32Offset(mappedOffset))
        return 0;

    if (diag != 0) {
        diag->ulMacInitMappedOffset = mappedOffset;
        diag->ulMacInitAccessType = accessType;
    }

    /* Linux __mt7921_reg_addr() uses direct BAR0 offsets for DIRECT/FIXED.
     * Only the three Linux L1 ranges program the L1 selector. */
    if (accessType != MT7922_REGMAP_ACCESS_L1) {
        target = (volatile ULONG *)((char *)bar0Linear + mappedOffset);
        result = *target;
        DevMfence();
        if (diag != 0) {
            diag->ulMacInitValueAfter = result;
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_READ_OK;
            diag->ulMacInitDiagCode = 0UL;
        }
        *value = result;
        return 1;
    }

    if (!IsValidMmio32Offset(MT7922_HIF_REMAP_L1))
        return 0;
    remap = (volatile ULONG *)((char *)bar0Linear + MT7922_HIF_REMAP_L1);
    original = *remap;
    if (diag != 0) {
        diag->ulMacInitSelectorBefore = original;
        diag->ulMacInitDiagStage = MT7922_MAC_DIAG_READ_SELECTOR;
        diag->ulMacInitDiagCode = 0UL;
    }
    selected = (original & ~MT7922_HIF_REMAP_L1_REG_MASK) |
               ((physicalAddress >> 16) & 0xFFFFUL);
    *remap = selected;
    DevMfence();
    readback = *remap;
    if (diag != 0) diag->ulMacInitSelectorAfterSelect = readback;
    if ((readback & MT7922_HIF_REMAP_L1_REG_MASK) !=
        ((physicalAddress >> 16) & 0xFFFFUL)) {
        if (diag != 0) {
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_READ_SELECTOR_VERIFY;
            diag->ulMacInitDiagCode = 2UL;
        }
        *remap = original;
        DevMfence();
        readback = *remap;
        if (diag != 0) diag->ulMacInitSelectorAfterRestore = readback;
        if (readback != original && diag != 0) {
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_READ_RESTORE_VERIFY;
            diag->ulMacInitDiagCode = 3UL;
        }
        return 0;
    }

    target = (volatile ULONG *)((char *)bar0Linear + mappedOffset);
    result = *target;
    DevMfence();
    if (diag != 0) {
        diag->ulMacInitValueAfter = result;
        diag->ulMacInitDiagStage = MT7922_MAC_DIAG_READ_TARGET;
    }
    *remap = original;
    DevMfence();
    readback = *remap;
    if (diag != 0) {
        diag->ulMacInitSelectorAfterRestore = readback;
        diag->ulMacInitDiagStage = MT7922_MAC_DIAG_READ_RESTORE;
    }
    if (readback != original) {
        if (diag != 0) {
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_READ_RESTORE_VERIFY;
            diag->ulMacInitDiagCode = 3UL;
        }
        return 0;
    }
    *value = result;
    if (diag != 0) {
        diag->ulMacInitDiagStage = MT7922_MAC_DIAG_READ_OK;
        diag->ulMacInitDiagCode = 0UL;
    }
    return 1;
}

static int DmaWriteL1RegisterDiag(void *bar0Linear, ULONG physicalAddress,
                                 ULONG value, MT7922_FW_IOCTL_PACKET *diag)
{
    volatile ULONG *remap;
    volatile ULONG *target;
    MT7922_REGMAP_U32 mappedOffset, accessType;
    ULONG original, selected, readback, before;

    if (diag != 0) {
        diag->ulMacInitDiagAddress = physicalAddress;
        diag->ulMacInitExpected = value;
        diag->ulMacInitDiagStage = MT7922_MAC_DIAG_WRITE_VALIDATE;
        diag->ulMacInitDiagCode = 1UL;
        diag->ulMacInitMappedOffset = 0UL;
        diag->ulMacInitAccessType = MT7922_REGMAP_ACCESS_NONE;
    }
    if (bar0Linear == 0 ||
        !mt7922_regmap_resolve(physicalAddress, &mappedOffset, &accessType) ||
        !IsValidMmio32Offset(mappedOffset))
        return 0;
    if (diag != 0) {
        diag->ulMacInitMappedOffset = mappedOffset;
        diag->ulMacInitAccessType = accessType;
    }

    /* Fixed-map writes are ordinary BAR0 MMIO writes, matching mt7921_wr(). */
    if (accessType != MT7922_REGMAP_ACCESS_L1) {
        target = (volatile ULONG *)((char *)bar0Linear + mappedOffset);
        before = *target;
        if (diag != 0) {
            diag->ulMacInitValueBefore = before;
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_WRITE_TARGET;
            diag->ulMacInitDiagCode = 0UL;
        }
        *target = value;
        DevMfence();
        readback = *target;
        DevMfence();
        if (diag != 0) {
            diag->ulMacInitValueAfter = readback;
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_WRITE_FLUSH;
        }
        return 1;
    }

    if (!IsValidMmio32Offset(MT7922_HIF_REMAP_L1))
        return 0;
    remap = (volatile ULONG *)((char *)bar0Linear + MT7922_HIF_REMAP_L1);
    original = *remap;
    if (diag != 0) {
        diag->ulMacInitSelectorBefore = original;
        diag->ulMacInitDiagStage = MT7922_MAC_DIAG_WRITE_SELECTOR;
        diag->ulMacInitDiagCode = 0UL;
    }
    selected = (original & ~MT7922_HIF_REMAP_L1_REG_MASK) |
               ((physicalAddress >> 16) & 0xFFFFUL);
    *remap = selected;
    DevMfence();
    readback = *remap;
    if (diag != 0)
        diag->ulMacInitSelectorAfterSelect = readback;
    if ((readback & MT7922_HIF_REMAP_L1_REG_MASK) !=
        ((physicalAddress >> 16) & 0xFFFFUL)) {
        if (diag != 0) {
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_WRITE_SELECTOR_VERIFY;
            diag->ulMacInitDiagCode = 2UL;
        }
        *remap = original;
        DevMfence();
        readback = *remap;
        if (diag != 0) diag->ulMacInitSelectorAfterRestore = readback;
        if (readback != original && diag != 0) {
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_WRITE_RESTORE_VERIFY;
            diag->ulMacInitDiagCode = 3UL;
        }
        return 0;
    }

    target = (volatile ULONG *)((char *)bar0Linear + mappedOffset);
    before = *target;
    if (diag != 0) {
        diag->ulMacInitValueBefore = before;
        diag->ulMacInitDiagStage = MT7922_MAC_DIAG_WRITE_TARGET;
    }
    *target = value;
    DevMfence();
    readback = *target;
    if (diag != 0) {
        diag->ulMacInitValueAfter = readback;
        diag->ulMacInitDiagStage = MT7922_MAC_DIAG_WRITE_FLUSH;
    }
    *remap = original;
    DevMfence();
    readback = *remap;
    if (diag != 0) {
        diag->ulMacInitSelectorAfterRestore = readback;
        diag->ulMacInitDiagStage = MT7922_MAC_DIAG_WRITE_RESTORE;
    }
    if (readback != original) {
        if (diag != 0) {
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_WRITE_RESTORE_VERIFY;
            diag->ulMacInitDiagCode = 3UL;
        }
        return 0;
    }
    if (diag != 0) {
        diag->ulMacInitDiagStage = MT7922_MAC_DIAG_WRITE_OK;
        diag->ulMacInitDiagCode = 0UL;
    }
    return 1;
}

/* Linux mt792x_mac_set_timeing() + mt792x_mac_reset_counters(),
 * called only after a successful CHANNEL_SWITCH. The monitor path uses a
 * 9-us short slot (the scan path is OFDM on both bands); SIFS follows band.
 * Register addresses and bit fields are from upstream mt792x_regs.h. */
#define MT7922_LINUX_ARB_SCR             0x820E3080UL
#define MT7922_LINUX_TMAC_CDTR           0x820E4090UL
#define MT7922_LINUX_TMAC_ODTR           0x820E4094UL
#define MT7922_LINUX_TMAC_ICR0           0x820E40A4UL
#define MT7922_LINUX_AGG_ACR0            0x820E2084UL
#define MT7922_LINUX_MIB_SDR9            0x820ED02CUL
#define MT7922_LINUX_MIB_SDR36           0x820ED054UL
#define MT7922_LINUX_MIB_SDR37           0x820ED058UL
#define MT7922_LINUX_TX_AGG_CNT(n)        (0x820ED7DCUL + ((n) * 4UL))
#define MT7922_LINUX_TX_AGG_CNT2(n)       (0x820ED7ECUL + ((n) * 4UL))
#define MT7922_LINUX_RMAC_MIB_TIME0       0x820E53C4UL
#define MT7922_LINUX_RMAC_MIB_AIRTIME0    0x820E5380UL
#define MT7922_LINUX_ARB_TX_DISABLE      (1UL << 8)
#define MT7922_LINUX_ARB_RX_DISABLE      (1UL << 9)
#define MT7922_LINUX_MIB_RXTIME_CLR       (1UL << 31)
#define MT7922_LINUX_CFEND_RATE_MASK      0x00003FFFUL

static int DmaLinuxMacChannelFollowup(ULONG channelBand,
                                      MT7922_FW_IOCTL_PACKET *diag)
{
    ULONG value, expected, i, sifs, regOffset, cck, ofdm, ifs, cfend;
    ULONG arbMask;

    if (channelBand > 1UL || gDmaRuntime.bar0_linear == 0) return -1;

    /* mt792x_mac_set_timeing(): quiesce MAC TX/RX while timing is changed. */
    arbMask = MT7922_LINUX_ARB_TX_DISABLE | MT7922_LINUX_ARB_RX_DISABLE;
    if (!DmaReadL1RegisterDiag(gDmaRuntime.bar0_linear,
                               MT7922_LINUX_ARB_SCR, &value, diag) ||
        !DmaWriteL1RegisterDiag(gDmaRuntime.bar0_linear,
                                MT7922_LINUX_ARB_SCR, value | arbMask, diag))
        return -2;
    /* Linux udelay(1) settling interval; bounded volatile MMIO fence loop. */
    for (i = 0UL; i < 128UL; ++i) DevMfence();

    sifs = (channelBand == 0UL) ? 10UL : 16UL;
    regOffset = 0UL; /* coverage_class is zero for the current monitor scan */
    cck = 231UL | (48UL << 16);
    ofdm = 60UL | (28UL << 16);
    ifs = 360UL | (2UL << 10) | (sifs << 16) | (9UL << 24);
    if (!DmaWriteL1RegisterDiag(gDmaRuntime.bar0_linear,
                                MT7922_LINUX_TMAC_CDTR, cck + regOffset, diag) ||
        !DmaWriteL1RegisterDiag(gDmaRuntime.bar0_linear,
                                MT7922_LINUX_TMAC_ODTR, ofdm + regOffset, diag) ||
        !DmaWriteL1RegisterDiag(gDmaRuntime.bar0_linear,
                                MT7922_LINUX_TMAC_ICR0, ifs, diag))
        return -3;

    /* Linux mt76_rmw_field(MT_AGG_ACR_CFEND_RATE): preserve other fields. */
    if (!DmaReadL1RegisterDiag(gDmaRuntime.bar0_linear,
                               MT7922_LINUX_AGG_ACR0, &value, diag))
        return -4;
    cfend = (9UL < 20UL || channelBand != 0UL) ? 0x49UL : 0x03UL;
    expected = (value & ~MT7922_LINUX_CFEND_RATE_MASK) | cfend;
    if (!DmaWriteL1RegisterDiag(gDmaRuntime.bar0_linear,
                                MT7922_LINUX_AGG_ACR0, expected, diag))
        return -4;
    if (!DmaReadL1RegisterDiag(gDmaRuntime.bar0_linear,
                               MT7922_LINUX_ARB_SCR, &value, diag) ||
        !DmaWriteL1RegisterDiag(gDmaRuntime.bar0_linear,
                                MT7922_LINUX_ARB_SCR, value & ~arbMask, diag))
        return -5;

    /* Linux mt792x_mac_reset_counters(): read-to-clear aggregation and airtime
     * counters, then issue RXTIME_CLR to both RMAC timing accumulators. */
    for (i = 0UL; i < 4UL; ++i) {
        if (!DmaReadL1RegisterDiag(gDmaRuntime.bar0_linear,
                                   MT7922_LINUX_TX_AGG_CNT(i), &value, diag) ||
            !DmaReadL1RegisterDiag(gDmaRuntime.bar0_linear,
                                   MT7922_LINUX_TX_AGG_CNT2(i), &value, diag))
            return -6;
    }
    if (!DmaReadL1RegisterDiag(gDmaRuntime.bar0_linear,
                               MT7922_LINUX_MIB_SDR9, &value, diag) ||
        !DmaReadL1RegisterDiag(gDmaRuntime.bar0_linear,
                               MT7922_LINUX_MIB_SDR36, &value, diag) ||
        !DmaReadL1RegisterDiag(gDmaRuntime.bar0_linear,
                               MT7922_LINUX_MIB_SDR37, &value, diag))
        return -7;
    if (!DmaReadL1RegisterDiag(gDmaRuntime.bar0_linear,
                               MT7922_LINUX_RMAC_MIB_TIME0, &value, diag) ||
        !DmaWriteL1RegisterDiag(gDmaRuntime.bar0_linear,
                                MT7922_LINUX_RMAC_MIB_TIME0,
                                value | MT7922_LINUX_MIB_RXTIME_CLR, diag) ||
        !DmaReadL1RegisterDiag(gDmaRuntime.bar0_linear,
                               MT7922_LINUX_RMAC_MIB_AIRTIME0, &value, diag) ||
        !DmaWriteL1RegisterDiag(gDmaRuntime.bar0_linear,
                                MT7922_LINUX_RMAC_MIB_AIRTIME0,
                                value | MT7922_LINUX_MIB_RXTIME_CLR, diag))
        return -8;
    return 0;
}

static void DmaMacInitResetTestDiag(MT7922_FW_IOCTL_PACKET *diag,
                                    ULONG address)
{
    if (diag == 0) return;
    diag->ulMacInitDiagStage = MT7922_MAC_DIAG_NONE;
    diag->ulMacInitDiagCode = 0UL;
    diag->ulMacInitDiagAddress = address;
    diag->ulMacInitSelectorBefore = 0UL;
    diag->ulMacInitSelectorAfterSelect = 0UL;
    diag->ulMacInitSelectorAfterRestore = 0UL;
    diag->ulMacInitValueBefore = 0UL;
    diag->ulMacInitValueAfter = 0UL;
    diag->ulMacInitExpected = 0UL;
    diag->ulMacInitMappedOffset = 0UL;
    diag->ulMacInitAccessType = MT7922_REGMAP_ACCESS_NONE;
}

static void DmaMacInitRecordTest(MT7922_FW_IOCTL_PACKET *diag,
                                ULONG testIndex, int success,
                                ULONG address)
{
    if (diag == 0 || testIndex >= MT7922_MAC_INIT_TEST_COUNT) return;
    diag->ulMacInitTestStatus[testIndex] = success ?
        MT7922_MAC_INIT_TEST_PASS : MT7922_MAC_INIT_TEST_FAIL;
    diag->ulMacInitTestStage[testIndex] = diag->ulMacInitDiagStage;
    diag->ulMacInitTestCode[testIndex] = diag->ulMacInitDiagCode;
    diag->ulMacInitTestAddress[testIndex] = address;
    diag->ulMacInitTestBefore[testIndex] = diag->ulMacInitValueBefore;
    diag->ulMacInitTestAfter[testIndex] = diag->ulMacInitValueAfter;
    diag->ulMacInitTestExpected[testIndex] = diag->ulMacInitExpected;
    diag->ulMacInitTestSelectorBefore[testIndex] = diag->ulMacInitSelectorBefore;
    diag->ulMacInitTestSelectorSelected[testIndex] = diag->ulMacInitSelectorAfterSelect;
    diag->ulMacInitTestSelectorRestored[testIndex] = diag->ulMacInitSelectorAfterRestore;
    diag->ulMacInitTestMappedOffset[testIndex] = diag->ulMacInitMappedOffset;
    diag->ulMacInitTestAccessType[testIndex] = diag->ulMacInitAccessType;
    if (diag->ulMacInitTestCount <= testIndex)
        diag->ulMacInitTestCount = testIndex + 1UL;
    if (!success) {
        ++diag->ulMacInitFailedCount;
        if (diag->ulMacInitFirstFailedTest == 0xFFFFFFFFUL) {
            diag->ulMacInitFirstFailedTest = testIndex;
            /* Keep the legacy single-error fields pointing at the first
             * failed test, while all later failures remain in the arrays. */
            diag->ulMacInitDiagStage = diag->ulMacInitTestStage[testIndex];
            diag->ulMacInitDiagCode = diag->ulMacInitTestCode[testIndex];
            diag->ulMacInitDiagAddress = address;
            diag->ulMacInitValueBefore = diag->ulMacInitTestBefore[testIndex];
            diag->ulMacInitValueAfter = diag->ulMacInitTestAfter[testIndex];
            diag->ulMacInitExpected = diag->ulMacInitTestExpected[testIndex];
        }
    }
}

/* A Linux mt76 register helper is a void operation: after a valid initial
 * read and successful MMIO write, mt792x_mac_init_band() does not fail or
 * require a final value readback. Keep that result distinct from PASS (which
 * means our optional sample matched) and FAIL (access/transport failure).
 */
static void DmaMacInitRecordWriteIssued(MT7922_FW_IOCTL_PACKET *diag,
                                        ULONG testIndex, ULONG address)
{
    if (diag == 0 || testIndex >= MT7922_MAC_INIT_TEST_COUNT) return;
    diag->ulMacInitDiagStage = MT7922_MAC_DIAG_UPDATE_WRITE_ISSUED;
    if (diag->ulMacInitDiagCode == 0UL)
        diag->ulMacInitDiagCode = 5UL; /* Linux does not require readback */
    DmaMacInitRecordTest(diag, testIndex, 1, address);
    diag->ulMacInitTestStatus[testIndex] = MT7922_MAC_INIT_TEST_WRITE_ONLY;
    diag->ulMacInitTestStage[testIndex] = MT7922_MAC_DIAG_UPDATE_WRITE_ISSUED;
    diag->ulMacInitTestCode[testIndex] = diag->ulMacInitDiagCode;
}

/* Linux mt76_rmw()/mt76_rmw_field()/mt76_set()/mt76_clear() perform a
 * register read-modify-write but do not require a post-write readback to
 * succeed. Keep the diagnostic sample, but do not convert a non-mirroring
 * readback into a fatal MAC-init error. An invalid read/map or failed write
 * remains a hard failure. */
static int DmaMacInitRmwWriteTest(void *bar0Linear,
                                  MT7922_FW_IOCTL_PACKET *diag,
                                  ULONG testIndex, ULONG address,
                                  ULONG clearMask, ULONG setMask,
                                  ULONG verifyMask)
{
    ULONG before, expected, after;
    int writeOk, sampleOk, verified;

    DmaMacInitResetTestDiag(diag, address);
    if (!DmaReadL1RegisterDiag(bar0Linear, address, &before, diag)) {
        if (diag != 0) {
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_READ_VALIDATE;
            diag->ulMacInitDiagCode = 1UL;
        }
        DmaMacInitRecordTest(diag, testIndex, 0, address);
        return 0;
    }
    expected = (before & ~clearMask) | setMask;
    if (diag != 0) {
        diag->ulMacInitValueBefore = before;
        diag->ulMacInitExpected = expected;
    }
    writeOk = DmaWriteL1RegisterDiag(bar0Linear, address, expected, diag);
    if (!writeOk) {
        if (diag != 0) {
            diag->ulMacInitDiagAddress = address;
            if (diag->ulMacInitDiagCode == 0UL)
                diag->ulMacInitDiagCode = 1UL;
        }
        DmaMacInitRecordTest(diag, testIndex, 0, address);
        return 0;
    }

    sampleOk = DmaReadL1RegisterDiag(bar0Linear, address, &after, diag);
    verified = sampleOk && ((after & verifyMask) == (expected & verifyMask));
    if (diag != 0) {
        diag->ulMacInitValueAfter = sampleOk ? after : 0UL;
        diag->ulMacInitExpected = expected;
        if (verified) {
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_UPDATE_OK;
            diag->ulMacInitDiagCode = 0UL;
        } else {
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_UPDATE_WRITE_ISSUED;
            diag->ulMacInitDiagCode = sampleOk ? 5UL : 6UL;
        }
    }
    if (verified)
        DmaMacInitRecordTest(diag, testIndex, 1, address);
    else
        DmaMacInitRecordWriteIssued(diag, testIndex, address);
    return 1;
}

/* Linux mt76_set() is a void write operation: mt792x_mac_init_band() does not
 * fail initialization or validate readback for RMAC_MIB_TIME0. A mismatch in
 * our optional sample is WRITE_ISSUED, not an additional Linux init failure. */
/* Execute two consecutive Linux mt76 RMW operations against one register.
 * Linux uses this pattern for TMAC CTCR0 (field update, then mt76_set) and
 * DMA DCR0 (max RX length update, then mt76_clear RXD_G5_EN). Both writes
 * are issued in order; only access/read/write failures are fatal. The final
 * sample is diagnostic only. The final expected value preserves both RMW
 * fields, preventing a non-visible first write from being masked by the
 * second read-modify-write operation. */
static int DmaMacInitTwoRmwWriteTest(void *bar0Linear,
                                      MT7922_FW_IOCTL_PACKET *diag,
                                      ULONG testIndex, ULONG address,
                                      ULONG clearMask1, ULONG setMask1,
                                      ULONG clearMask2, ULONG setMask2,
                                      ULONG verifyMask)
{
    ULONG before1, expected1, before2, expected2, expectedFinal, after;
    ULONG firstMask;
    int write1Ok, write2Ok, sampleOk, verified;

    DmaMacInitResetTestDiag(diag, address);
    if (!DmaReadL1RegisterDiag(bar0Linear, address, &before1, diag)) {
        if (diag != 0) {
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_READ_VALIDATE;
            diag->ulMacInitDiagCode = 1UL;
        }
        DmaMacInitRecordTest(diag, testIndex, 0, address);
        return 0;
    }
    expected1 = (before1 & ~clearMask1) | setMask1;
    if (diag != 0) {
        diag->ulMacInitValueBefore = before1;
        diag->ulMacInitExpected = expected1;
    }
    write1Ok = DmaWriteL1RegisterDiag(bar0Linear, address, expected1, diag);
    if (!write1Ok) {
        if (diag != 0) {
            diag->ulMacInitDiagAddress = address;
            if (diag->ulMacInitDiagCode == 0UL)
                diag->ulMacInitDiagCode = 1UL;
        }
        DmaMacInitRecordTest(diag, testIndex, 0, address);
        return 0;
    }

    /* The second Linux helper call starts with a fresh register read. */
    if (!DmaReadL1RegisterDiag(bar0Linear, address, &before2, diag)) {
        if (diag != 0) {
            diag->ulMacInitValueBefore = before1;
            diag->ulMacInitExpected = expected1;
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_READ_VALIDATE;
            diag->ulMacInitDiagCode = 1UL;
        }
        DmaMacInitRecordTest(diag, testIndex, 0, address);
        return 0;
    }
    expected2 = (before2 & ~clearMask2) | setMask2;
    /* Verify the complete final state, not only the second RMW's field.
     * R0.8.6 accidentally derived the final expectation solely from before2;
     * when the first write was not visible (notably DMA DCR0 Band 1), that
     * could erase the first field from expected2 and report a false PASS. */
    firstMask = clearMask1 | setMask1;
    expectedFinal = (expected2 & ~firstMask) | (expected1 & firstMask);
    if (diag != 0) {
        diag->ulMacInitValueBefore = before1;
        diag->ulMacInitExpected = expectedFinal;
    }
    write2Ok = DmaWriteL1RegisterDiag(bar0Linear, address, expected2, diag);
    if (!write2Ok) {
        if (diag != 0) {
            diag->ulMacInitValueBefore = before1;
            diag->ulMacInitExpected = expectedFinal;
            diag->ulMacInitDiagAddress = address;
            if (diag->ulMacInitDiagCode == 0UL)
                diag->ulMacInitDiagCode = 1UL;
        }
        DmaMacInitRecordTest(diag, testIndex, 0, address);
        return 0;
    }

    sampleOk = DmaReadL1RegisterDiag(bar0Linear, address, &after, diag);
    verified = sampleOk && ((after & verifyMask) == (expectedFinal & verifyMask));
    if (diag != 0) {
        diag->ulMacInitValueBefore = before1;
        diag->ulMacInitValueAfter = sampleOk ? after : 0UL;
        diag->ulMacInitExpected = expectedFinal;
        if (verified) {
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_UPDATE_OK;
            diag->ulMacInitDiagCode = 0UL;
        } else {
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_UPDATE_WRITE_ISSUED;
            diag->ulMacInitDiagCode = sampleOk ? 5UL : 6UL;
        }
    }
    if (verified)
        DmaMacInitRecordTest(diag, testIndex, 1, address);
    else
        DmaMacInitRecordWriteIssued(diag, testIndex, address);
    return 1;
}

static int DmaMacInitSetOnlyTest(void *bar0Linear,
                                MT7922_FW_IOCTL_PACKET *diag,
                                ULONG testIndex, ULONG address,
                                ULONG setMask, ULONG verifyMask)
{
    ULONG before, after, expected;
    int writeOk;

    DmaMacInitResetTestDiag(diag, address);
    if (!DmaReadL1RegisterDiag(bar0Linear, address, &before, diag)) {
        if (diag != 0) {
            diag->ulMacInitDiagAddress = address;
            diag->ulMacInitDiagCode = 1UL;
        }
        DmaMacInitRecordTest(diag, testIndex, 0, address);
        return 0;
    }
    expected = before | setMask;
    if (diag != 0) {
        diag->ulMacInitValueBefore = before;
        diag->ulMacInitExpected = expected;
    }
    writeOk = DmaWriteL1RegisterDiag(bar0Linear, address, expected, diag);
    if (!writeOk) {
        if (diag != 0) {
            diag->ulMacInitDiagAddress = address;
            if (diag->ulMacInitDiagCode == 0UL)
                diag->ulMacInitDiagCode = 1UL;
        }
        DmaMacInitRecordTest(diag, testIndex, 0, address);
        return 0;
    }

    /* Diagnostic sample only; Linux does not test this readback. */
    if (!DmaReadL1RegisterDiag(bar0Linear, address, &after, diag)) {
        if (diag != 0) {
            diag->ulMacInitValueAfter = 0UL;
            diag->ulMacInitExpected = expected;
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_UPDATE_WRITE_ISSUED;
            diag->ulMacInitDiagCode = 6UL; /* write issued; sample unavailable */
        }
        DmaMacInitRecordWriteIssued(diag, testIndex, address);
        return 1;
    }
    if (diag != 0) {
        diag->ulMacInitValueAfter = after;
        diag->ulMacInitExpected = expected;
    }
    if ((after & verifyMask) == (expected & verifyMask)) {
        if (diag != 0) {
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_UPDATE_OK;
            diag->ulMacInitDiagCode = 0UL;
        }
        DmaMacInitRecordTest(diag, testIndex, 1, address);
        return 1;
    }
    if (diag != 0) {
        diag->ulMacInitDiagStage = MT7922_MAC_DIAG_UPDATE_WRITE_ISSUED;
        diag->ulMacInitDiagCode = 5UL; /* Linux does not require readback */
    }
    DmaMacInitRecordWriteIssued(diag, testIndex, address);
    return 1;
}

/* Linux performs two separate mt76_set() RMW operations on MIB_SCR1.
 * Keep the two writes separate while retaining one result slot per band. */
static int DmaMacInitMibScr1Test(void *bar0Linear,
                                 MT7922_FW_IOCTL_PACKET *diag,
                                 ULONG testIndex, ULONG address)
{
    ULONG firstBefore, firstExpected, secondBefore, secondExpected, finalValue;
    int firstWriteOk, secondReadOk, secondWriteOk, sampleOk, verified;

    DmaMacInitResetTestDiag(diag, address);
    firstBefore = firstExpected = secondBefore = secondExpected = finalValue = 0UL;

    /* First mt76_set(MT_MIB_TXDUR_EN). */
    if (!DmaReadL1RegisterDiag(bar0Linear, address, &firstBefore, diag)) {
        if (diag != 0) {
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_READ_VALIDATE;
            diag->ulMacInitDiagCode = 1UL;
        }
        DmaMacInitRecordTest(diag, testIndex, 0, address);
        return 0;
    }
    firstExpected = firstBefore | (1UL << 8);
    firstWriteOk = DmaWriteL1RegisterDiag(bar0Linear, address,
                                           firstExpected, diag);
    if (!firstWriteOk) {
        if (diag != 0) {
            diag->ulMacInitValueBefore = firstBefore;
            diag->ulMacInitExpected = firstExpected;
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_WRITE_TARGET;
            if (diag->ulMacInitDiagCode == 0UL)
                diag->ulMacInitDiagCode = 1UL;
        }
        DmaMacInitRecordTest(diag, testIndex, 0, address);
        return 0;
    }

    /* Second mt76_set(MT_MIB_RXDUR_EN) is a separate RMW, as in Linux. */
    secondReadOk = DmaReadL1RegisterDiag(bar0Linear, address,
                                          &secondBefore, diag);
    if (!secondReadOk) {
        if (diag != 0) {
            diag->ulMacInitValueBefore = firstBefore;
            diag->ulMacInitExpected = firstExpected | (1UL << 9);
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_READ_VALIDATE;
            diag->ulMacInitDiagCode = 1UL;
        }
        DmaMacInitRecordTest(diag, testIndex, 0, address);
        return 0;
    }
    secondExpected = secondBefore | (1UL << 9);
    secondWriteOk = DmaWriteL1RegisterDiag(bar0Linear, address,
                                            secondExpected, diag);
    if (!secondWriteOk) {
        if (diag != 0) {
            diag->ulMacInitValueBefore = firstBefore;
            diag->ulMacInitExpected = firstExpected | (1UL << 9);
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_WRITE_TARGET;
            if (diag->ulMacInitDiagCode == 0UL)
                diag->ulMacInitDiagCode = 1UL;
        }
        DmaMacInitRecordTest(diag, testIndex, 0, address);
        return 0;
    }

    sampleOk = DmaReadL1RegisterDiag(bar0Linear, address, &finalValue, diag);
    verified = sampleOk &&
        ((finalValue & ((1UL << 8) | (1UL << 9))) ==
         ((1UL << 8) | (1UL << 9)));
    if (diag != 0) {
        diag->ulMacInitValueBefore = firstBefore;
        diag->ulMacInitValueAfter = sampleOk ? finalValue : 0UL;
        diag->ulMacInitExpected = firstExpected | (1UL << 9);
        if (verified) {
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_UPDATE_OK;
            diag->ulMacInitDiagCode = 0UL;
        } else {
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_UPDATE_WRITE_ISSUED;
            diag->ulMacInitDiagCode = sampleOk ? 5UL : 6UL;
        }
    }
    if (verified)
        DmaMacInitRecordTest(diag, testIndex, 1, address);
    else
        DmaMacInitRecordWriteIssued(diag, testIndex, address);
    return 1;
}

static int DmaWaitL1RegisterDiag(void *bar0Linear, ULONG address,
                                 ULONG mask, ULONG expected,
                                 ULONG iterations, ULONG phase,
                                 ULONG *lastValue,
                                 MT7922_FW_IOCTL_PACKET *diag)
{
    ULONG i, value;
    if (lastValue != 0) *lastValue = 0UL;
    for (i = 0UL; i < iterations; ++i) {
        if (!DmaReadL1RegisterDiag(bar0Linear, address, &value, diag)) {
            if (diag != 0) {
                diag->ulMacInitDiagStage = phase;
                diag->ulMacInitDiagCode = 1UL; /* L1 read failed */
                diag->ulMacInitDiagAddress = address;
            }
            return 0;
        }
        if (lastValue != 0) *lastValue = value;
        if ((value & mask) == expected) {
            if (diag != 0) {
                diag->ulMacInitDiagStage = phase;
                diag->ulMacInitDiagCode = 0UL;
                diag->ulMacInitDiagAddress = address;
                diag->ulMacInitValueAfter = value;
                diag->ulMacInitExpected = expected;
            }
            return 1;
        }
        if ((i & 0xFFUL) == 0UL) Dev32Help_Yield();
    }
    if (diag != 0) {
        diag->ulMacInitDiagStage = phase;
        diag->ulMacInitDiagCode = 2UL; /* busy bit did not reach expected */
        diag->ulMacInitDiagAddress = address;
        diag->ulMacInitValueAfter = (lastValue != 0) ? *lastValue : 0UL;
        diag->ulMacInitExpected = expected;
    }
    return 0;
}

static int DmaMacInitWtblTest(void *bar0Linear,
                              MT7922_FW_IOCTL_PACKET *diag,
                              ULONG testIndex, ULONG wtblIndex)
{
    const ULONG address = 0x820D4230UL;
    ULONG value, commandValue;
    int success;

    commandValue = 0UL;
    DmaMacInitResetTestDiag(diag, address);
    success = DmaWaitL1RegisterDiag(bar0Linear, address, 1UL << 31,
                                    0UL, 5000UL,
                                    MT7922_MAC_DIAG_WTBL_WAIT_PRE,
                                    &value, diag);
    if (success) {
        if (!DmaReadL1RegisterDiag(bar0Linear, address, &value, diag)) {
            diag->ulMacInitDiagStage = MT7922_MAC_DIAG_WTBL_READ;
            diag->ulMacInitDiagCode = 1UL;
            success = 0;
        } else {
            diag->ulMacInitValueBefore = value;
            value = (value & ~0x000003FFUL) | wtblIndex | (1UL << 12);
            commandValue = value;
            diag->ulMacInitExpected = value;
            if (!DmaWriteL1RegisterDiag(bar0Linear, address, value, diag)) {
                diag->ulMacInitDiagStage = MT7922_MAC_DIAG_WTBL_WRITE;
                if (diag->ulMacInitDiagCode == 0UL)
                    diag->ulMacInitDiagCode = 1UL;
                success = 0;
            } else if (!DmaWaitL1RegisterDiag(bar0Linear, address,
                                              1UL << 31, 0UL, 5000UL,
                                              MT7922_MAC_DIAG_WTBL_WAIT_DONE,
                                              &value, diag)) {
                success = 0;
            }
        }
    }
    if (diag != 0 && diag->ulMacInitDiagStage == MT7922_MAC_DIAG_WTBL_WAIT_DONE)
        diag->ulMacInitExpected = commandValue;
    DmaMacInitRecordTest(diag, testIndex, success, address);
    return success;
}

static int DmaMacInitBand(void *bar0Linear, ULONG band,
                          MT7922_FW_IOCTL_PACKET *diag,
                          ULONG firstTestIndex)
{
    ULONG tmac, rmac, mib, dma, wtblTop;
    ULONG index;
    int failures;
    tmac = band ? 0x820F4000UL : 0x820E4000UL;
    rmac = band ? 0x820F5000UL : 0x820E5000UL;
    mib = band ? 0x820FD000UL : 0x820ED000UL;
    dma = band ? 0x820F7000UL : 0x820E7000UL;
    wtblTop = band ? 0x820F9000UL : 0x820E9000UL;
    index = firstTestIndex;
    failures = 0;

    /* Run all six independent Linux mt792x_mac_init_band() register checks;
     * one failure must not suppress the remaining checks in this band. */
    if (!DmaMacInitTwoRmwWriteTest(bar0Linear, diag, index++, tmac + 0x0F4UL,
                                   0x3FUL, 0x3FUL,
                                   0UL, (1UL << 17) | (1UL << 18),
                                   0x0006003FUL)) ++failures;
    if (!DmaMacInitSetOnlyTest(bar0Linear, diag, index++, rmac + 0x03C4UL,
                               (1UL << 30), (1UL << 30))) ++failures;
    if (!DmaMacInitRmwWriteTest(bar0Linear, diag, index++, rmac + 0x0380UL,
                                0UL, (1UL << 30), (1UL << 30))) ++failures;
    if (!DmaMacInitMibScr1Test(bar0Linear, diag, index++, mib + 0x0004UL))
        ++failures;
    if (!DmaMacInitTwoRmwWriteTest(bar0Linear, diag, index++, dma,
                                   0x0000FFF8UL, (1536UL << 3),
                                   (1UL << 23), 0UL,
                                   0x0080FFF8UL)) ++failures;
    if (!DmaMacInitRmwWriteTest(bar0Linear, diag, index++, wtblTop + 0x0008UL,
                                (3UL << 30) | (3UL << 24), (3UL << 24),
                                (3UL << 30) | (3UL << 24))) ++failures;
    return failures;
}

static int DmaRunMacInitialization(MT7922_FW_IOCTL_PACKET *diag)
{
    void *bar0;
    ULONG index;
    UCHAR payload[12], sequence, response;
    ULONG responseLength;
    int rc, firstError;

    if (!gDmaRuntime.running || !gDmaRuntime.dma_address_checked ||
        gDmaRuntime.bar0_linear == 0) return -1;
    bar0 = gDmaRuntime.bar0_linear;
    firstError = 0;
    if (diag != 0) {
        diag->ulMacInitTestCount = 0UL;
        diag->ulMacInitFailedCount = 0UL;
        diag->ulMacInitFirstFailedTest = 0xFFFFFFFFUL;
        for (index = 0UL; index < MT7922_MAC_INIT_TEST_COUNT; ++index) {
            diag->ulMacInitTestStatus[index] = MT7922_MAC_INIT_TEST_NOT_RUN;
            diag->ulMacInitTestStage[index] = MT7922_MAC_DIAG_NONE;
            diag->ulMacInitTestCode[index] = 0UL;
            diag->ulMacInitTestAddress[index] = 0UL;
            diag->ulMacInitTestBefore[index] = 0UL;
            diag->ulMacInitTestAfter[index] = 0UL;
            diag->ulMacInitTestExpected[index] = 0UL;
            diag->ulMacInitTestSelectorBefore[index] = 0UL;
            diag->ulMacInitTestSelectorSelected[index] = 0UL;
            diag->ulMacInitTestSelectorRestored[index] = 0UL;
            diag->ulMacInitTestMappedOffset[index] = 0UL;
            diag->ulMacInitTestAccessType[index] = MT7922_REGMAP_ACCESS_NONE;
        }
    }

    /* All following groups are attempted in one pass. MDP DCR1 failure is
     * recorded but does not suppress DCR0, WTBL, either band or RTS. */
    if (!DmaMacInitRmwWriteTest(bar0, diag, 0UL, 0x820CD004UL,
                                0x0000FFF8UL, (1536UL << 3),
                                0x0000FFF8UL)) firstError = -11;
    if (!DmaMacInitTwoRmwWriteTest(bar0, diag, 1UL, 0x820CD000UL,
                                   0UL, (1UL << 15),
                                   0UL, (1UL << 19),
                                   (1UL << 15) | (1UL << 19))) {
        if (firstError == 0) firstError = -12;
    }

    /* Each WTBL counter gets its own result slot; a failure on one entry does
     * not terminate the loop or prevent band and MCU tests from running. */
    for (index = 0UL; index < 20UL; ++index) {
        if (!DmaMacInitWtblTest(bar0, diag, 2UL + index, index)) {
            if (firstError == 0) firstError = -20 - (int)index;
        }
    }

    if (DmaMacInitBand(bar0, 0UL, diag, 22UL) != 0 && firstError == 0)
        firstError = -30;
    if (DmaMacInitBand(bar0, 1UL, diag, 28UL) != 0 && firstError == 0)
        firstError = -40;

    /* The MCU RTS command is intentionally attempted even if an MMIO test
     * failed: it uses the already-running MCU transport and is independent. */
    payload[0] = 1U; payload[1] = 0U; payload[2] = 0U; payload[3] = 0U;
    payload[4] = 0x2BU; payload[5] = 0x09U; payload[6] = 0U; payload[7] = 0U;
    payload[8] = 2U; payload[9] = 0U; payload[10] = 0U; payload[11] = 0U;
    response = 0U; sequence = 0U; responseLength = 0UL;
    DmaMacInitResetTestDiag(diag, (ULONG)MT7922_FW_CMD_RTS_THRESHOLD);
    rc = DmaSendMcuCommand(MT7922_FW_CMD_RTS_THRESHOLD, payload, 12UL,
                           &sequence, &response, 0, 0UL,
                           &responseLength, diag);
    if (diag != 0) {
        diag->ulSequence = sequence;
        diag->ulResponseCode = response;
        diag->ulMacInitDiagStage = MT7922_MAC_DIAG_RTS_COMMAND;
        diag->ulMacInitDiagCode = (rc == 0) ? 0UL : (ULONG)(-rc);
        diag->ulMacInitValueBefore = sequence;
        diag->ulMacInitValueAfter = response;
        diag->ulMacInitExpected = 0UL;
        DmaMacInitRecordTest(diag, 34UL, rc == 0,
                             (ULONG)MT7922_FW_CMD_RTS_THRESHOLD);
    }
    if (rc != 0 && firstError == 0) firstError = rc;

    if (diag != 0) {
        diag->ulResult = (ULONG)firstError;
        if (diag->ulMacInitFailedCount == 0UL) {
            diag->ulMacInitFirstFailedTest = 0xFFFFFFFFUL;
        } else if (diag->ulMacInitFirstFailedTest < MT7922_MAC_INIT_TEST_COUNT) {
            index = diag->ulMacInitFirstFailedTest;
            diag->ulMacInitDiagStage = diag->ulMacInitTestStage[index];
            diag->ulMacInitDiagCode = diag->ulMacInitTestCode[index];
            diag->ulMacInitDiagAddress = diag->ulMacInitTestAddress[index];
            diag->ulMacInitValueBefore = diag->ulMacInitTestBefore[index];
            diag->ulMacInitValueAfter = diag->ulMacInitTestAfter[index];
            diag->ulMacInitExpected = diag->ulMacInitTestExpected[index];
            diag->ulMacInitMappedOffset = diag->ulMacInitTestMappedOffset[index];
            diag->ulMacInitAccessType = diag->ulMacInitTestAccessType[index];
            diag->ulMacInitSelectorBefore = diag->ulMacInitTestSelectorBefore[index];
            diag->ulMacInitSelectorAfterSelect = diag->ulMacInitTestSelectorSelected[index];
            diag->ulMacInitSelectorAfterRestore = diag->ulMacInitTestSelectorRestored[index];
        }
    }
    return firstError;
}

static int DmaSendFirmwareScatter(const UCHAR *data, ULONG length,
                                  MT7922_FW_IOCTL_PACKET *diag)
{
    return DmaSubmitTx(16UL, data, length, diag);
}

static int DmaWaitFirmwareReady(ULONG timeoutMs)
{
    ULONG iterations;
    if (!gDmaRuntime.running || gDmaRuntime.bar0_linear == 0 ||
        !IsValidMmio32Offset(MT7922_FW_READY_REGISTER) ||
        timeoutMs == 0UL || timeoutMs > 10000UL) return -1;
    iterations = timeoutMs * 1000UL;
    if (!DmaWaitMmio(gDmaRuntime.bar0_linear, MT7922_FW_READY_REGISTER,
                     MT7922_FW_READY_MASK, MT7922_FW_READY_VALUE, iterations))
        return -2;
    return 0;
}

static USHORT HandleFirmwareIoctl(MT7922_FW_IOCTL_PACKET *p)
{
    int rc;
    UCHAR sequence;
    UCHAR responseCode;
    ULONG responseLength;
    enum MT7922_FW_COMMAND command;
    if (p == 0 || p->ulMagic != MT7922_FW_IOCTL_MAGIC ||
        p->ulVersion != MT7922_FW_IOCTL_VERSION) {
        if (p != 0) p->ulStatus = MT7922_FW_IOCTL_STATUS_BAD_PACKET;
        return RPERR | RPERR_BADCOMMAND;
    }
    p->ulStatus = MT7922_FW_IOCTL_STATUS_OK;
    p->ulResult = 0UL;
    p->ulMacInitDiagStage = MT7922_MAC_DIAG_NONE;
    p->ulMacInitDiagCode = 0UL;
    p->ulMacInitDiagAddress = 0UL;
    p->ulMacInitSelectorBefore = 0UL;
    p->ulMacInitSelectorAfterSelect = 0UL;
    p->ulMacInitSelectorAfterRestore = 0UL;
    p->ulMacInitValueBefore = 0UL;
    p->ulMacInitValueAfter = 0UL;
    p->ulMacInitExpected = 0UL;
    p->ulMacInitMappedOffset = 0UL;
    p->ulMacInitAccessType = MT7922_REGMAP_ACCESS_NONE;
    p->ulSwdefPhysical = 0UL;
    p->ulSwdefBarOffset = 0UL;
    p->ulSwdefBefore = 0UL;
    p->ulSwdefAfter = 0UL;
    p->ulSwdefStatus = MT7922_SWDEF_STATUS_NOT_RUN;
    p->ulMacInitTestCount = 0UL;
    p->ulMacInitFailedCount = 0UL;
    p->ulMacInitFirstFailedTest = 0xFFFFFFFFUL;
    { unsigned int i; for (i = 0; i < MT7922_MAC_INIT_TEST_COUNT; ++i) {
        p->ulMacInitTestStatus[i] = MT7922_MAC_INIT_TEST_NOT_RUN;
        p->ulMacInitTestStage[i] = MT7922_MAC_DIAG_NONE;
        p->ulMacInitTestCode[i] = 0UL;
        p->ulMacInitTestAddress[i] = 0UL;
        p->ulMacInitTestBefore[i] = 0UL;
        p->ulMacInitTestAfter[i] = 0UL;
        p->ulMacInitTestExpected[i] = 0UL;
        p->ulMacInitTestSelectorBefore[i] = 0UL;
        p->ulMacInitTestSelectorSelected[i] = 0UL;
        p->ulMacInitTestSelectorRestored[i] = 0UL;
        p->ulMacInitTestMappedOffset[i] = 0UL;
        p->ulMacInitTestAccessType[i] = MT7922_REGMAP_ACCESS_NONE;
    } }
    p->ulResponseCode = 0UL;
    p->ulSequence = 0UL;
    responseLength = 0UL;
    p->ulQueue = 0UL;
    p->ulTxCpuIndex = 0UL;
    p->ulTxDmaIndexBefore = 0UL;
    p->ulTxDmaIndexAfter = 0UL;
    p->ulTxDescriptorControl = 0UL;
    p->ulTxGlobalConfig = 0UL;
    p->ulTxPrefetchControl = 0UL;
    p->ulWfdmaReset = gDmaRuntime.wfdma_reset_snapshot;
    p->ulWfdmaGloCfgExt0 = gDmaRuntime.wfdma_glo_cfg_ext0_snapshot;
    p->ulDmashdlSwControl = gDmaRuntime.dmashdl_sw_control_snapshot;
    p->ulTxQueueHead = 0UL;
    p->ulTxQueueTail = 0UL;
    p->ulTxQueueQueued = 0UL;
    p->ulTxDescriptorCpuLinear = 0UL;
    p->ulTxBufferCpuLinear = 0UL;
    p->ulTxBufferBusAddress = 0UL;
    p->ulTxDescriptorWord0 = 0UL;
    p->ulTxDescriptorWord1 = 0UL;
    p->ulTxDescriptorWord2 = 0UL;
    p->ulTxDescriptorWord3 = 0UL;
    p->ulTxRingDescriptorBaseReadback = 0UL;
    p->ulTxRingSizeReadback = 0UL;
    p->ulTxDmaIndexAfterDoorbell = 0UL;
    p->ulWfdmaBusyEnable = 0UL;
    p->ulWfdmaHostIntStatus = 0UL;
    p->ulWfdmaResetAfter = 0UL;
    p->ulMcuCommandState = 0UL;
    p->ulMcuInterruptEvent = 0UL;
    p->ulTxPrefetchControlAfter = 0UL;
    p->ulTxCpuIndexFinal = 0UL;
    p->ulTxPciCommand = 0UL; p->ulTxPciStatus = 0UL;
    p->ulTxPciValidMask = 0UL;
    p->ulTxBridgeBdf = 0xFFFFFFFFUL;
    p->ulTxBridgeCommandStatus = 0UL;
    p->ulTxBridgeSecondaryStatus = 0UL;
    p->ulTxBridgeBusNumbers = 0UL;
    p->ulTxBridgeValidMask = 0UL;
    p->ulTxWfdmaHifMisc = 0UL; p->ulTxWfdmaGloCfgExt1 = 0UL;
    p->ulTxPrefetchGlobal = 0UL;
    p->ulTxOwnershipLpcr = 0UL; p->ulTxOwnershipMisc = 0UL;
    p->ulTxFirmwareState = 0UL; p->ulTxOwnershipValidMask = 0UL;
    p->ulTxOwnershipRemapOriginal = 0UL;
    p->ulTxOwnershipRemapSelected = 0UL;
    p->ulTxOwnershipRemapRestoreStatus = 0UL;
    p->ulTxRingCpuIndexBefore = 0UL; p->ulTxRingDmaIndexBefore = 0UL;
    p->ulTxRingCpuIndexAfter = 0UL; p->ulTxRingDmaIndexAfter = 0UL;
    p->ulTxRingExtControlBefore = 0UL; p->ulTxRingExtControlAfter = 0UL;
    p->ulTxPrefetchCfg0 = 0UL; p->ulTxPrefetchCfg1 = 0UL;
    p->ulTxPrefetchCfg2 = 0UL; p->ulTxPrefetchCfg3 = 0UL;
    p->ulTxWfdmaIntRxPri = 0UL; p->ulTxWfdmaIntTxPri = 0UL;
    p->ulTxHostIntEnable = 0UL;
    p->ulTxPauseRxqTh10 = 0UL; p->ulTxPauseRxqTh32 = 0UL;
    p->ulTxPauseRxqTh54 = 0UL; p->ulTxPauseRxqTh76 = 0UL;
    p->ulTxRxEventCpuIndex = 0UL; p->ulTxRxEventDmaIndex = 0UL;
    p->ulTxRxEventDescControl = 0UL; p->ulTxRxEventDescBuffer = 0UL;
    p->ulTxDescriptorDmaDone = 0UL; p->ulTxDescriptorLength = 0UL;
    p->ulTxPcieCapabilityOffset = 0UL; p->ulTxPcieDeviceControl = 0UL;
    p->ulTxPcieLinkControl = 0UL; p->ulTxPcieLinkStatus = 0UL;
    p->ulTxSnapshotValidMask = 0UL;
    p->ulTxPollIterations = 0UL; p->ulTxDmaSampleCount = 0UL;
    p->ulTxPollSampleMask = 0UL;
    { unsigned int i; for (i = 0; i < 8; ++i) {
        p->ulTxTimelineHifMisc[i] = 0UL;
        p->ulTxTimelineGloCfg[i] = 0UL;
        p->ulTxTimelinePrefetch[i] = 0UL;
        p->ulTxTimelineMcuCmd[i] = 0UL;
        p->ulTxTimelineMcuIntEvent[i] = 0UL;
        p->ulTxTimelineCpuIndex[i] = 0UL;
        p->ulRxProbeTimelineDmaIndex[i] = 0UL;
        p->ulRxProbeTimelineCpuIndex[i] = 0UL;
        p->ulRxProbeTimelineHead[i] = 0UL;
        p->ulRxProbeTimelineTail[i] = 0UL;
        p->ulRxProbeTimelineDescControl[i] = 0UL;
        p->ulRxProbeTimelineGloCfg[i] = 0UL;
        p->ulRxProbeTimelineHifMisc[i] = 0UL;
        p->ulTxDmaIndexSamples[i] = 0UL;
        p->ulTxDescriptorControlSamples[i] = 0UL;
        p->ulTxRxEventDescControlAll[i] = 0UL;
        p->ulTxRxEventDescBufferAll[i] = 0UL;
    } }
    p->ulTxPciCommandBefore = 0UL; p->ulTxPciStatusBefore = 0UL;
    p->ulTxBridgeBdfBefore = 0xFFFFFFFFUL;
    p->ulTxBridgeCommandStatusBefore = 0UL;
    p->ulTxBridgeSecondaryStatusBefore = 0UL;
    p->ulTxBridgeBusNumbersBefore = 0UL;
    p->ulTxPciValidMaskBefore = 0UL; p->ulTxBridgeValidMaskBefore = 0UL;
    p->ulTxPcieDeviceControlBefore = 0UL;
    p->ulTxPcieLinkControlBefore = 0UL; p->ulTxPcieLinkStatusBefore = 0UL;
    { unsigned int i; for (i = 0; i < 24; ++i) p->ulTxAllRingRegisters[i] = 0UL; }
    p->ulTxAllRingValidMask = 0UL;
    { unsigned int i; for (i = 0; i < 14; ++i) p->ulTxAllRingExtRegisters[i] = 0UL; }
    p->ulTxAllRingExtValidMask = 0UL;
    p->ulTxFrameLength = 0UL;
    p->ulTxGracePollIterations = 0UL;
    p->ulTxGraceStatus = 0UL;
    p->ulTxPreviousChannelSwitchFrameLength = 0UL;
    p->ulTxPreviousChannelSwitchChannel = 0UL;
    p->ulTxPreviousChannelSwitchBand = 0UL;
    p->ulRxProbeTimelineSampleCount = 0UL;
    p->ulRxProbeRecycleCount = 0UL;
    p->ulRxProbeRecycleFailCount = 0UL;
    { unsigned int i; for (i = 0; i < 35; ++i) {
        p->ulTxFrameWords[i] = 0UL;
        p->ulTxPreviousChannelSwitchFrameWords[i] = 0UL;
    } }
    { unsigned int i; for (i = 0; i < 8; ++i)
        p->ulRxProbeTimelineElapsedTicks[i] = 0UL; }
    if (!gDmaRuntime.running) {
        if (p->ulOperation == MT7922_FW_IOCTL_OP_STA && p->ulFwCommand == MT7922_STA_OP_STATUS &&
            p->ulPayloadLength == (ULONG)sizeof(MT7922_STA_REQUEST)) {
            /* R0.9.4.2: NDIS/binding diagnostics right after boot (no WLAN yet). */
            NdisApplyFlags(((MT7922_STA_REQUEST *)p->payload)->ulFlags);
            memset(&gTxProbeResult, 0, sizeof(gTxProbeResult));
            /* keep the R0.9.4.3 traffic diagnostics (they live behind ulNdisState) */
            memset(&gStaResult, 0, (unsigned)((char *)&gStaResult.ulNdisState - (char *)&gStaResult));
            NdisFillResult();
            memcpy(p->payload, &gTxProbeResult, sizeof(gTxProbeResult));
            memcpy(p->payload + sizeof(gTxProbeResult), &gStaResult, sizeof(gStaResult));
            p->ulPayloadLength = (ULONG)(sizeof(gTxProbeResult) + sizeof(gStaResult));
            p->ulResult = (ULONG)-9L;
            p->ulStatus = MT7922_FW_IOCTL_STATUS_OK;
            return 0;
        }
        p->ulStatus = MT7922_FW_IOCTL_STATUS_NOT_RUNNING;
        return RPERR_NOTREADY;
    }
    if (p->ulOperation == MT7922_FW_IOCTL_OP_QUERY_READY) {
        ULONG readyValue;
        if (!IsValidMmio32Offset(MT7922_FW_READY_REGISTER)) {
            p->ulStatus = MT7922_FW_IOCTL_STATUS_INTERNAL;
            return RPERR | RPERR_GENERAL;
        }
        readyValue = DmaMmioRead32(gDmaRuntime.bar0_linear,
                                   MT7922_FW_READY_REGISTER);
        p->ulResponseCode = readyValue;
        p->ulResult = ((readyValue & MT7922_FW_READY_MASK) ==
                       MT7922_FW_READY_VALUE) ? 1UL : 0UL;
        return 0;
    }
    if (p->ulOperation == MT7922_FW_IOCTL_OP_MAC_INIT) {
        if (p->ulPayloadLength != 0UL) {
            p->ulStatus = MT7922_FW_IOCTL_STATUS_BAD_LENGTH;
            return RPERR | RPERR_BADCOMMAND;
        }
        rc = DmaEnsureFirmwareOwnership(p);
        if (rc <= 0) {
            p->ulStatus = (rc == -3) ? MT7922_FW_IOCTL_STATUS_SWDEF_FAIL :
                          ((rc == -2) ? MT7922_FW_IOCTL_STATUS_PCIE_PM_FAIL :
                                        MT7922_FW_IOCTL_STATUS_OWNERSHIP_FAIL);
            p->ulResult = (ULONG)((rc == -2) ? -35L : -34L);
            return RPERR | RPERR_GENERAL;
        }
        rc = DmaRunMacInitialization(p);
        if (rc != 0) p->ulResult = (ULONG)rc;
        else if (p->ulOperation != MT7922_FW_IOCTL_OP_RX_BEACON_SCAN_BATCH)
            p->ulResult = 0UL;
        if (rc != 0) {
            p->ulStatus = (rc == -4 || rc == -5) ? MT7922_FW_IOCTL_STATUS_RX_TIMEOUT :
                                                   MT7922_FW_IOCTL_STATUS_INTERNAL;
            return RPERR | RPERR_GENERAL;
        }
        p->ulStatus = MT7922_FW_IOCTL_STATUS_OK;
        return 0;
    }
    if (p->ulOperation == MT7922_FW_IOCTL_OP_RX_DUAL_BAND_SCAN) {
        if (p->ulPayloadLength != 0UL || p->ulTimeoutMs < 5000UL ||
            p->ulTimeoutMs > 60000UL) {
            p->ulStatus = MT7922_FW_IOCTL_STATUS_BAD_LENGTH;
            return RPERR | RPERR_BADCOMMAND;
        }
        rc = DmaRunDualBandScan(p, p->ulTimeoutMs);
        if (rc != 0) {
            p->ulResult = (ULONG)rc;
            p->ulStatus = (rc == -5 || rc == -4 || rc == -7) ?
                MT7922_FW_IOCTL_STATUS_RX_TIMEOUT :
                ((rc == -6 || rc == -8) ? MT7922_FW_IOCTL_STATUS_TIMER_FAILURE :
                 ((rc == -2 || rc == -3) ? MT7922_FW_IOCTL_STATUS_BAD_RX_DESC :
                  ((rc == -34) ? MT7922_FW_IOCTL_STATUS_OWNERSHIP_FAIL :
                   ((rc == -35) ? MT7922_FW_IOCTL_STATUS_PCIE_PM_FAIL :
                                  MT7922_FW_IOCTL_STATUS_INTERNAL))));
            return RPERR | RPERR_GENERAL;
        }
        p->ulStatus = MT7922_FW_IOCTL_STATUS_OK;
        return 0;
    }
    if (p->ulOperation == MT7922_FW_IOCTL_OP_Q17_POLICY) {
        static MT7922_Q17_TELEMETRY telemetry; /* serialized IOCTL; keep off ring-0 stack */
        int drained3, drained4;
        if (p->ulPayloadLength != 0UL ||
            (p->ulFwCommand != MT7922_Q17_POLICY_QUERY_ONLY &&
             p->ulFwCommand != 0UL &&
             (p->ulFwCommand < MT7922_Q17_REBASE_MIN_THRESHOLD ||
              p->ulFwCommand > MT7922_Q17_REBASE_MAX_THRESHOLD))) {
            p->ulStatus = MT7922_FW_IOCTL_STATUS_BAD_LENGTH;
            return RPERR | RPERR_BADCOMMAND;
        }
        if (p->ulFwCommand != MT7922_Q17_POLICY_QUERY_ONLY)
            gDmaRuntime.q17_rebase_threshold = p->ulFwCommand;
        /* Query is a quiescent point: no MCU reply is outstanding. */
        drained3 = DmaDrainMcuEventRing(3UL, 8UL);
        drained4 = DmaDrainMcuEventRing(4UL, 512UL);
        memset(&telemetry, 0, sizeof(telemetry));
        telemetry.ulQ17Submitted = gDmaRuntime.q17_submitted;
        telemetry.ulQ17Head = gDmaRuntime.tx_mcu_queue.head;
        telemetry.ulQ17Tail = gDmaRuntime.tx_mcu_queue.tail;
        telemetry.ulQ17Queued = gDmaRuntime.tx_mcu_queue.queued;
        telemetry.ulQ17HwCpuIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
            MT7922_TX_MCU_WM_RING_BASE + MT7922_RING_REG_CPU_IDX);
        telemetry.ulQ17HwDmaIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
            MT7922_TX_MCU_WM_RING_BASE + MT7922_RING_REG_DMA_IDX);
        telemetry.ulQ17RebaseThreshold = gDmaRuntime.q17_rebase_threshold;
        telemetry.ulQ17RebaseCount = gDmaRuntime.q17_rebase_count;
        telemetry.ulQ17LastRebaseResult = gDmaRuntime.q17_last_rebase_result;
        telemetry.ulRxEventCpuIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
            MT7922_RX_EVENT0_RING_BASE + MT7922_RING_REG_CPU_IDX);
        telemetry.ulRxEventDmaIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
            MT7922_RX_EVENT0_RING_BASE + MT7922_RING_REG_DMA_IDX);
        telemetry.ulRxEventTail = gDmaRuntime.rx_event_tail;
        telemetry.ulRxWaCpuIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
            MT7922_RX_MCU_WA_RING_BASE + MT7922_RING_REG_CPU_IDX);
        telemetry.ulRxWaDmaIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
            MT7922_RX_MCU_WA_RING_BASE + MT7922_RING_REG_DMA_IDX);
        telemetry.ulRxWaTail = gDmaRuntime.rx_wa_tail;
        telemetry.ulRxDataCpuIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
            MT7922_RX_DATA0_RING_BASE + MT7922_RING_REG_CPU_IDX);
        telemetry.ulRxDataDmaIndex = DmaMmioRead32(gDmaRuntime.bar0_linear,
            MT7922_RX_DATA0_RING_BASE + MT7922_RING_REG_DMA_IDX);
        telemetry.ulUnsolicitedRing3 = gDmaRuntime.rx_event_unsolicited;
        telemetry.ulUnsolicitedRing4 = gDmaRuntime.rx_wa_unsolicited;
        telemetry.ulLastUnsolicitedEvent = gDmaRuntime.rx_last_unsolicited_event;
        telemetry.ulMcuSequence = gDmaRuntime.mcu_sequence;
        telemetry.ulHifMisc = DmaMmioRead32(gDmaRuntime.bar0_linear,
            MT7922_WFDMA_EXT_CSR_HIF_MISC);
        telemetry.ulGloCfg = DmaMmioRead32(gDmaRuntime.bar0_linear,
            MT7922_WFDMA0_GLO_CFG);
        telemetry.ulDrainedNow =
            ((drained3 < 0) ? 0xFFFFUL : (ULONG)drained3) |
            (((drained4 < 0) ? 0xFFFFUL : (ULONG)drained4) << 16);
        memcpy(p->payload, &telemetry, sizeof(telemetry));
        p->ulPayloadLength = (ULONG)sizeof(telemetry);
        p->ulResult = 0UL;
        if (drained3 < 0 || drained4 < 0) {
            p->ulStatus = MT7922_FW_IOCTL_STATUS_BAD_RX_DESC;
            return RPERR | RPERR_GENERAL;
        }
        p->ulStatus = MT7922_FW_IOCTL_STATUS_OK;
        return 0;
    }
    if (p->ulOperation == MT7922_FW_IOCTL_OP_XWLAN_READY)
        return XwReadyOp(p);                      /* R0.9.5.0 */
    if (p->ulOperation == MT7922_FW_IOCTL_OP_XWLAN_WORK)
        return XwWorkOp(p);                       /* R0.9.5.1 */
    if (p->ulOperation == MT7922_FW_IOCTL_OP_STA) {
        /* R0.9.2.1: opt-in WPA2 connect session (MT7922FWLOAD /CONNECT). */
        rc = DmaRunSta(p);
        p->ulResult = (ULONG)rc;
        if (rc == -1) {
            p->ulStatus = MT7922_FW_IOCTL_STATUS_BAD_LENGTH;
            return RPERR | RPERR_BADCOMMAND;
        }
        if (rc != 0) {
            p->ulStatus = (rc == -5) ? MT7922_FW_IOCTL_STATUS_RX_TIMEOUT :
                          ((rc == -2 || rc == -3) ? MT7922_FW_IOCTL_STATUS_BAD_RX_DESC :
                                                    MT7922_FW_IOCTL_STATUS_INTERNAL);
            return RPERR | RPERR_GENERAL;
        }
        p->ulStatus = MT7922_FW_IOCTL_STATUS_OK;
        return 0;
    }
    if (p->ulOperation == MT7922_FW_IOCTL_OP_TX_PROBE) {
        /* R0.9.2.0: opt-in management TX test; never part of the default path. */
        if (p->ulPayloadLength != (ULONG)sizeof(MT7922_TX_PROBE_REQUEST)) {
            p->ulStatus = MT7922_FW_IOCTL_STATUS_BAD_LENGTH;
            return RPERR | RPERR_BADCOMMAND;
        }
        rc = DmaRunTxProbe(p);
        p->ulResult = (rc != 0) ? (ULONG)rc : p->ulResult;
        if (rc == -1) {
            p->ulStatus = MT7922_FW_IOCTL_STATUS_BAD_LENGTH;
            return RPERR | RPERR_BADCOMMAND;
        }
        if (rc != 0) {
            p->ulStatus = (rc == -5 || rc == -4) ? MT7922_FW_IOCTL_STATUS_RX_TIMEOUT :
                          ((rc == -2 || rc == -3) ? MT7922_FW_IOCTL_STATUS_BAD_RX_DESC :
                                                    MT7922_FW_IOCTL_STATUS_INTERNAL);
            return RPERR | RPERR_GENERAL;
        }
        p->ulStatus = MT7922_FW_IOCTL_STATUS_OK;
        return 0;
    }
    if (p->ulOperation == MT7922_FW_IOCTL_OP_EVENT_CAPTURE) {
        static MT7922_EVENT_CAPTURE_HEADER header; /* serialized IOCTL */
        ULONG chunk, room, n;
        if (p->ulPayloadLength != 0UL) {
            p->ulStatus = MT7922_FW_IOCTL_STATUS_BAD_LENGTH;
            return RPERR | RPERR_BADCOMMAND;
        }
        /* Quiescent point: collect whatever the firmware queued meanwhile. */
        (void)DmaDrainMcuEventRing(3UL, 8UL);
        (void)DmaDrainMcuEventRing(4UL, 512UL);
        memset(&header, 0, sizeof(header));
        header.ulJournalCount = gDmaRuntime.journal_count;
        header.ulUnsolicitedTotal = gDmaRuntime.unsolicited_total;
        header.ulCoredumpEvents = gDmaRuntime.coredump_events;
        header.ulCoredumpBytes = gDmaRuntime.coredump_bytes;
        header.ulCoredumpFirstQ17 = gDmaRuntime.coredump_first_q17;
        header.ulCoredumpFirstChannel = gDmaRuntime.coredump_first_channel;
        header.ulFirmwareAsserted = (ULONG)gDmaRuntime.firmware_asserted;
        room = sizeof(p->payload) - (ULONG)sizeof(header);
        if (p->ulFwCommand == MT7922_EVENT_CAPTURE_JOURNAL) {
            n = gDmaRuntime.journal_count;
            if (n > MT7922_EVENT_JOURNAL_ENTRIES) n = MT7922_EVENT_JOURNAL_ENTRIES;
            header.ulOffset = MT7922_EVENT_CAPTURE_JOURNAL;
            header.ulChunkBytes = n * (ULONG)sizeof(MT7922_EVENT_JOURNAL_ENTRY);
            memcpy(p->payload + sizeof(header), gEventJournal, header.ulChunkBytes);
        } else {
            if (p->ulFwCommand > gDmaRuntime.coredump_bytes) {
                p->ulStatus = MT7922_FW_IOCTL_STATUS_BAD_LENGTH;
                return RPERR | RPERR_BADCOMMAND;
            }
            chunk = gDmaRuntime.coredump_bytes - p->ulFwCommand;
            if (chunk > room) chunk = room;
            header.ulOffset = p->ulFwCommand;
            header.ulChunkBytes = chunk;
            if (chunk != 0UL)
                memcpy(p->payload + sizeof(header),
                       gCoredumpCapture + p->ulFwCommand, chunk);
        }
        memcpy(p->payload, &header, sizeof(header));
        p->ulPayloadLength = (ULONG)sizeof(header) + header.ulChunkBytes;
        p->ulResult = 0UL;
        p->ulStatus = MT7922_FW_IOCTL_STATUS_OK;
        return 0;
    }
    if (p->ulOperation == MT7922_FW_IOCTL_OP_RX_PROBE ||
        p->ulOperation == MT7922_FW_IOCTL_OP_RX_BEACON_SCAN ||
        p->ulOperation == MT7922_FW_IOCTL_OP_RX_BEACON_SCAN_BATCH) {
        ULONG channel;
        ULONG timeoutMs;
        if (p->ulPayloadLength != 0UL) {
            p->ulStatus = MT7922_FW_IOCTL_STATUS_BAD_LENGTH;
            return RPERR | RPERR_BADCOMMAND;
        }
        channel = p->ulFwCommand;
        timeoutMs = p->ulTimeoutMs;
        if (DmaRxProbeChannelBand(channel) < 0 ||
            timeoutMs < 1000UL || timeoutMs > 60000UL) {
            p->ulStatus = MT7922_FW_IOCTL_STATUS_BAD_LENGTH;
            return RPERR | RPERR_BADCOMMAND;
        }
        rc = DmaRunRxProbe(p, channel, timeoutMs,
                           p->ulOperation == MT7922_FW_IOCTL_OP_RX_BEACON_SCAN ||
                           p->ulOperation == MT7922_FW_IOCTL_OP_RX_BEACON_SCAN_BATCH,
                           p->ulOperation == MT7922_FW_IOCTL_OP_RX_BEACON_SCAN_BATCH);
        if (rc != 0) p->ulResult = (ULONG)rc;
        else if (p->ulOperation != MT7922_FW_IOCTL_OP_RX_BEACON_SCAN_BATCH)
            p->ulResult = 0UL;
        if (rc != 0) {
            p->ulStatus = (rc == -5 || rc == -4 || rc == -7) ?
                          MT7922_FW_IOCTL_STATUS_RX_TIMEOUT :
                          ((rc == -6 || rc == -8) ? MT7922_FW_IOCTL_STATUS_TIMER_FAILURE :
                           ((rc == -2 || rc == -3) ?
                            MT7922_FW_IOCTL_STATUS_BAD_RX_DESC :
                            ((rc == -34) ? MT7922_FW_IOCTL_STATUS_OWNERSHIP_FAIL :
                             ((rc == -35) ? MT7922_FW_IOCTL_STATUS_PCIE_PM_FAIL :
                                           MT7922_FW_IOCTL_STATUS_INTERNAL))));
            return RPERR | RPERR_GENERAL;
        }
        p->ulStatus = MT7922_FW_IOCTL_STATUS_OK;
        return 0;
    }
    if (p->ulOperation == MT7922_FW_IOCTL_OP_SEND_MCU) {
        sequence = 0U;
        responseCode = 0U;
        if (p->ulFwCommand < MT7922_FW_CMD_PATCH_SEMAPHORE ||
            p->ulFwCommand > MT7922_FW_CMD_RTS_THRESHOLD) {
            p->ulStatus = MT7922_FW_IOCTL_STATUS_BAD_COMMAND;
            return RPERR | RPERR_BADCOMMAND;
        }
        if (p->ulPayloadLength > 12UL) {
            p->ulStatus = MT7922_FW_IOCTL_STATUS_BAD_LENGTH;
            return RPERR | RPERR_BADCOMMAND;
        }
        /* Acquire TOP driver ownership at the Linux mt7921e_mcu_init()
         * boundary: after WFSYS reset and active DMA ring setup, immediately
         * before the first MCU firmware command. */
        rc = DmaEnsureFirmwareOwnership(p);
        if (rc <= 0) {
            p->ulStatus = (rc == -3) ? MT7922_FW_IOCTL_STATUS_SWDEF_FAIL :
                          ((rc == -2) ? MT7922_FW_IOCTL_STATUS_PCIE_PM_FAIL :
                                        MT7922_FW_IOCTL_STATUS_OWNERSHIP_FAIL);
            p->ulResult = (ULONG)((rc == -2) ? -35L : -34L);
            return RPERR | RPERR_GENERAL;
        }
        command = (enum MT7922_FW_COMMAND)p->ulFwCommand;
        if ((command == MT7922_FW_CMD_GET_NIC_CAPABILITY && p->ulPayloadLength != 0UL) ||
            ((command == MT7922_FW_CMD_EFUSE_BUFFER_MODE ||
              command == MT7922_FW_CMD_EFUSE_ACCESS) && p->ulPayloadLength != 4UL)) {
            p->ulStatus = MT7922_FW_IOCTL_STATUS_BAD_LENGTH;
            return RPERR | RPERR_BADCOMMAND;
        }
        rc = DmaSendMcuCommand(command, p->payload, p->ulPayloadLength,
                               &sequence, &responseCode, p->payload,
                               sizeof(p->payload), &responseLength, p);
        if ((command == MT7922_FW_CMD_GET_NIC_CAPABILITY ||
             command == MT7922_FW_CMD_EFUSE_ACCESS) && rc == 0)
            p->ulPayloadLength = responseLength;
        p->ulQueue = 17UL;
        p->ulSequence = sequence;
        p->ulResponseCode = responseCode;
        p->ulTxQueueHead = gDmaRuntime.tx_mcu_queue.head;
        p->ulTxQueueTail = gDmaRuntime.tx_mcu_queue.tail;
        p->ulTxQueueQueued = gDmaRuntime.tx_mcu_queue.queued;
        p->ulResult = (ULONG)rc;
        if (rc != 0 && rc != MT7922_FW_PATCH_ALREADY_LOADED) {
            p->ulStatus = (rc == -4 || rc == -5) ? MT7922_FW_IOCTL_STATUS_RX_TIMEOUT :
                          (rc == -2 || rc == -3) ? MT7922_FW_IOCTL_STATUS_BAD_RX_DESC :
                          (rc == -6) ? MT7922_FW_IOCTL_STATUS_BAD_RESPONSE :
                          (rc == -10) ? MT7922_FW_IOCTL_STATUS_BAD_COMMAND :
                          (rc == -33) ? MT7922_FW_IOCTL_STATUS_TX_TIMEOUT :
                          (rc == -31 || rc == -32) ? MT7922_FW_IOCTL_STATUS_INTERNAL :
                          (rc <= -21 || rc == -1) ? MT7922_FW_IOCTL_STATUS_BAD_RESPONSE :
                                                   MT7922_FW_IOCTL_STATUS_TX_TIMEOUT;
            return RPERR | RPERR_GENERAL;
        }
        return 0;
    }
    if (p->ulOperation == MT7922_FW_IOCTL_OP_SEND_SCATTER) {
        if (p->ulPayloadLength == 0UL ||
            p->ulPayloadLength > MT7922_FW_IOCTL_MAX_PAYLOAD) {
            p->ulStatus = MT7922_FW_IOCTL_STATUS_BAD_LENGTH;
            return RPERR | RPERR_BADCOMMAND;
        }
        rc = DmaEnsureFirmwareOwnership(p);
        if (rc <= 0) {
            p->ulStatus = (rc == -3) ? MT7922_FW_IOCTL_STATUS_SWDEF_FAIL :
                          ((rc == -2) ? MT7922_FW_IOCTL_STATUS_PCIE_PM_FAIL :
                                        MT7922_FW_IOCTL_STATUS_OWNERSHIP_FAIL);
            p->ulResult = (ULONG)((rc == -2) ? -35L : -34L);
            return RPERR | RPERR_GENERAL;
        }
        rc = DmaSendFirmwareScatter(p->payload, p->ulPayloadLength, p);
        p->ulQueue = 16UL;
        p->ulTxQueueHead = gDmaRuntime.tx_fwdl_queue.head;
        p->ulTxQueueTail = gDmaRuntime.tx_fwdl_queue.tail;
        p->ulTxQueueQueued = gDmaRuntime.tx_fwdl_queue.queued;
        p->ulResult = (ULONG)rc;
        if (rc != 0) {
            p->ulStatus = (rc == -3) ? MT7922_FW_IOCTL_STATUS_TX_TIMEOUT :
                                      MT7922_FW_IOCTL_STATUS_INTERNAL;
            return RPERR | RPERR_GENERAL;
        }
        return 0;
    }
    if (p->ulOperation == MT7922_FW_IOCTL_OP_WAIT_READY) {
        rc = DmaWaitFirmwareReady(p->ulTimeoutMs);
        p->ulResult = (ULONG)rc;
        if (rc != 0) {
            p->ulStatus = MT7922_FW_IOCTL_STATUS_READY_TIMEOUT;
            return RPERR | RPERR_GENERAL;
        }
        return 0;
    }
    p->ulStatus = MT7922_FW_IOCTL_STATUS_BAD_COMMAND;
    return RPERR | RPERR_BADCOMMAND;
}

/* Match the separate PCIe LPCTL power-control sequence in the upstream
 * MT7921E/MT7922 PCI probe: request firmware ownership (SET_OWN, wait for
 * OWN_SYNC=1), then request driver ownership (CLR_OWN, wait for OWN_SYNC=0).
 * The PCI fixed map maps 0x7c060000 to BAR0+0xe0000, so LPCTL is a direct
 * BAR0+0xe0010 access. This is NOT the TOP_LPCR L1-remap window below. */
static int DmaPciePowerControl(void *bar0Linear, MT7922_PCI_DIAG_PACKET *p)
{
    ULONG value;
    ULONG polls;
    ULONG attempt;
    ULONG totalPolls;
    int waitRc;
    int setOwnOk;
    int clrOwnOk;

    if (p == 0 || !IsValidMmio32Offset(MT7922_CONN_ON_LPCTL))
        return 0;

    p->ulPcieLpctlOffset = MT7922_CONN_ON_LPCTL;
    value = DmaMmioRead32(bar0Linear, MT7922_CONN_ON_LPCTL);
    p->ulPcieLpctlBefore = value;
    p->ulPcieLpctlValidMask |= 0x01UL;

    /* Linux mt7921e retries firmware-own SET and driver-own CLR separately;
     * each attempt has a bounded ~50 ms register poll. TOP_LPCR is a distinct
     * ownership domain and is deliberately not folded into this handshake. */
    setOwnOk = 0;
    totalPolls = 0UL;
    for (attempt = 0UL; attempt < MT7922_PCIE_LPCTL_RETRY_COUNT; ++attempt) {
        DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_PCIE_LPCTL_FW_OWN,
                              MT7922_CONN_ON_LPCTL,
                              MT7922_PCIE_LPCR_HOST_SET_OWN);
        DmaMmioWrite32(bar0Linear, MT7922_CONN_ON_LPCTL,
                       MT7922_PCIE_LPCR_HOST_SET_OWN);
#ifdef MT7922_HOST_TEST
        if (g_mt7922_test_lpctl_set_fail_attempts > 0) {
            --g_mt7922_test_lpctl_set_fail_attempts;
        } else if (!g_mt7922_test_fail_lpctl_set) {
            DmaMmioWrite32(bar0Linear, MT7922_CONN_ON_LPCTL,
                           MT7922_PCIE_LPCR_HOST_OWN_SYNC);
        }
#endif
        waitRc = DmaWaitPcieLpctl(bar0Linear, 1UL, &polls, &value);
        totalPolls += polls;
        p->ulPcieLpctlSetPollCount = totalPolls;
        p->ulPcieLpctlAfterSetOwn = value;
        if (waitRc > 0) {
            setOwnOk = 1;
            break;
        }
        if (waitRc < 0) break; /* timer failure: no unbounded retry */
        if (attempt + 1UL < MT7922_PCIE_LPCTL_RETRY_COUNT)
            Dev32Help_Yield();
    }
    p->ulPcieLpctlValidMask |= 0x02UL;
    if (!setOwnOk) {
        p->ulPcieLpctlAfter = DmaMmioRead32(bar0Linear, MT7922_CONN_ON_LPCTL);
        return 0;
    }

    clrOwnOk = 0;
    totalPolls = 0UL;
    for (attempt = 0UL; attempt < MT7922_PCIE_LPCTL_RETRY_COUNT; ++attempt) {
        DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_PCIE_LPCTL_DRV_OWN,
                              MT7922_CONN_ON_LPCTL,
                              MT7922_PCIE_LPCR_HOST_CLR_OWN);
        DmaMmioWrite32(bar0Linear, MT7922_CONN_ON_LPCTL,
                       MT7922_PCIE_LPCR_HOST_CLR_OWN);
#ifdef MT7922_HOST_TEST
        if (g_mt7922_test_lpctl_clear_fail_attempts > 0) {
            --g_mt7922_test_lpctl_clear_fail_attempts;
            DmaMmioWrite32(bar0Linear, MT7922_CONN_ON_LPCTL,
                           MT7922_PCIE_LPCR_HOST_OWN_SYNC);
        } else if (!g_mt7922_test_fail_lpctl_clear) {
            DmaMmioWrite32(bar0Linear, MT7922_CONN_ON_LPCTL, 0UL);
        } else {
            DmaMmioWrite32(bar0Linear, MT7922_CONN_ON_LPCTL,
                           MT7922_PCIE_LPCR_HOST_OWN_SYNC);
        }
#endif
        waitRc = DmaWaitPcieLpctl(bar0Linear, 0UL, &polls, &value);
        totalPolls += polls;
        p->ulPcieLpctlClrPollCount = totalPolls;
        p->ulPcieLpctlAfterClrOwn = value;
        if (waitRc > 0) {
            clrOwnOk = 1;
            break;
        }
        if (waitRc < 0) break;
        if (attempt + 1UL < MT7922_PCIE_LPCTL_RETRY_COUNT)
            Dev32Help_Yield();
    }
    p->ulPcieLpctlAfter = DmaMmioRead32(bar0Linear, MT7922_CONN_ON_LPCTL);
    p->ulPcieLpctlValidMask |= 0x0CUL;
    return clrOwnOk;
}

/* Linux __mt7921_init_hardware() sets MT_SWDEF_MODE to NORMAL before MCU/FW
 * initialization. Linux fixed_map maps 0x0041F23C to BAR0+0x9F23C.
 */
static int DmaSetFirmwareNormalMode(void *bar0Linear,
                                   MT7922_FW_IOCTL_PACKET *diag)
{
    volatile ULONG *reg;
    MT7922_REGMAP_U32 offset, accessType;
    ULONG before, after;

    if (diag != 0) {
        diag->ulSwdefPhysical = MT7922_SWDEF_MODE_REG;
        diag->ulSwdefBarOffset = 0UL;
        diag->ulSwdefBefore = 0UL;
        diag->ulSwdefAfter = 0UL;
        diag->ulSwdefStatus = MT7922_SWDEF_STATUS_ACCESS_FAIL;
    }
    if (bar0Linear == 0 ||
        !mt7922_regmap_resolve(MT7922_SWDEF_MODE_REG, &offset, &accessType) ||
        accessType != MT7922_REGMAP_ACCESS_FIXED ||
        !IsValidMmio32Offset(offset))
        return 0;

    reg = (volatile ULONG *)((char *)bar0Linear + offset);
    before = *reg;
    if (diag != 0) {
        diag->ulSwdefBarOffset = offset;
        diag->ulSwdefBefore = before;
    }
    *reg = MT7922_SWDEF_NORMAL_MODE;
    DevMfence();
    after = *reg;
    DevMfence();
    if (diag != 0) {
        diag->ulSwdefAfter = after;
        diag->ulSwdefStatus = (after == MT7922_SWDEF_NORMAL_MODE) ?
                              MT7922_SWDEF_STATUS_PASS :
                              MT7922_SWDEF_STATUS_READBACK_MISMATCH;
    }
    /* Upstream Linux issues mt76_wr() here without requiring a readback gate.
     * Retain the observed value for diagnostics but do not block the firmware
     * path solely because this register does not mirror the write. */
    return 1;
}

/* Driver-own handover for the TOP host/firmware control block uses a separate
 * LPCR register and L1 remap window. Preserve and verify the exact selector. */
static int DmaAcquireOwnership(void *bar0Linear, MT7922_PCI_DIAG_PACKET *p)
{
    volatile ULONG *remapAddress;
    volatile ULONG *lpcrAddress;
    ULONG original;
    ULONG programmed;
    ULONG readback;
    ULONG lpcr;
    ULONG pollLimit;
    int restoreOk;

    if (bar0Linear == 0 || p == 0) return 0;
#ifdef MT7922_HOST_TEST
    pollLimit = 32UL;
#else
    pollLimit = 500000UL;
#endif
    remapAddress = (volatile ULONG *)((char *)bar0Linear + MT7922_HIF_REMAP_L1);
    original = *remapAddress;
    programmed = (original & ~MT7922_HIF_REMAP_L1_REG_MASK) |
                 MT7922_HIF_REMAP_BASE_TOP;
    *remapAddress = programmed;
    DevMfence();
    readback = *remapAddress;
    p->ulL1RemapOffset = MT7922_HIF_REMAP_L1;
    p->ulL1RemapOriginal = original;
    p->ulL1RemapProgrammed = programmed;
    p->ulL1RemapFlushReadback = readback;
    if ((readback & MT7922_HIF_REMAP_L1_REG_MASK) != MT7922_HIF_REMAP_BASE_TOP) {
        restoreOk = 0;
    } else {
        lpcrAddress = (volatile ULONG *)((char *)bar0Linear + MT7922_TOP_LPCR_WIN_OFFSET);
        *lpcrAddress = MT7922_TOP_LPCR_HOST_DRV_OWN;
        DevMfence();
#ifdef MT7922_HOST_TEST
        if (g_mt7922_test_fail_top_ownership) {
            *lpcrAddress = MT7922_TOP_LPCR_HOST_DRV_OWN |
                           MT7922_TOP_LPCR_HOST_FW_OWN;
        } else {
            /* Match the real G14 readback: the request bit need not remain
             * latched; FW_OWN=0 is the Linux completion condition. */
            *lpcrAddress = 0UL;
        }
#endif
        restoreOk = DmaWaitMmio(bar0Linear, MT7922_TOP_LPCR_WIN_OFFSET,
                                MT7922_TOP_LPCR_HOST_FW_OWN, 0UL, pollLimit);
        lpcr = *lpcrAddress;
        /* Match Linux mt7921e_driver_own(): HOST_DRV_OWN is the write
         * request; completion is defined by HOST_FW_OWN becoming clear.
         * Do NOT require HOST_DRV_OWN to remain set in readback. The G14
         * reports LPCR=0 after this write, which satisfies the Linux poll.
         * Requiring bit 1 to latch was an R0.6.4 false-negative gate. */
        if ((lpcr & MT7922_TOP_LPCR_HOST_FW_OWN) != 0UL)
            restoreOk = 0;
        p->ulTopLpcrValue = lpcr;
        p->ulHostFwOwn = (lpcr & MT7922_TOP_LPCR_HOST_FW_OWN) ? 1UL : 0UL;
        p->ulHostDrvOwn = (lpcr & MT7922_TOP_LPCR_HOST_DRV_OWN) ? 1UL : 0UL;
        p->ulTopMiscValue = DmaMmioRead32(bar0Linear, MT7922_TOP_MISC_WIN_OFFSET);
        p->ulFirmwareState = p->ulTopMiscValue & MT7922_TOP_MISC_FW_STATE_MASK;
        p->ulOwnershipValidMask |= 0x03UL;
    }

    *remapAddress = original;
    DevMfence();
    p->ulL1RemapRestoreReadback = *remapAddress;
    p->ulL1RemapRestoreStatus =
        (p->ulL1RemapRestoreReadback == original) ? MT7922_RESTORE_VERIFIED :
                                                   MT7922_RESTORE_FAILED;
    if (p->ulL1RemapRestoreStatus != MT7922_RESTORE_VERIFIED)
        return 0;
    return restoreOk;
}

/* Linux calls mt7921e_driver_own() from mt7921e_mcu_init(), after
 * mt7921_dma_init() has completed and immediately before run_firmware().
 * Do the same here: WFSYS reset must not run after TOP driver ownership.
 * Cache both success and failure so one firmware transaction performs one
 * explicit, diagnosable ownership attempt. */
static int DmaEnsureFirmwareOwnership(MT7922_FW_IOCTL_PACKET *diag)
{
    MT7922_PCI_DIAG_PACKET ownershipDiag;

    if (!gDmaRuntime.swdef_normal_set) {
        if (!DmaSetFirmwareNormalMode(gDmaRuntime.bar0_linear, diag))
            return -3;
        gDmaRuntime.swdef_normal_set = 1;
    }

    if (!gDmaRuntime.top_ownership_attempted) {
        memset(&ownershipDiag, 0, sizeof(ownershipDiag));
        gDmaRuntime.top_ownership_attempted = 1;
        gDmaRuntime.top_driver_owned = DmaAcquireOwnership(
            gDmaRuntime.bar0_linear, &ownershipDiag);
        gDmaRuntime.top_lpcr_snapshot = ownershipDiag.ulTopLpcrValue;
        gDmaRuntime.top_misc_snapshot = ownershipDiag.ulTopMiscValue;
        gDmaRuntime.top_firmware_state_snapshot = ownershipDiag.ulFirmwareState;
        gDmaRuntime.top_ownership_valid_mask = ownershipDiag.ulOwnershipValidMask;
        gDmaRuntime.top_remap_original = ownershipDiag.ulL1RemapOriginal;
        gDmaRuntime.top_remap_selected = ownershipDiag.ulL1RemapProgrammed;
        gDmaRuntime.top_remap_restore_status =
            ownershipDiag.ulL1RemapRestoreStatus;
        if (gDmaRuntime.top_driver_owned)
            gDmaRuntime.top_ownership_valid_mask |= 0x08UL;
    }

    /* Copy the TOP handover evidence even when ownership fails. This is
     * essential: a failed ownership gate must be diagnosable without ever
     * touching q17 or allowing the loader to infer that a TX timeout occurred. */
    if (diag != 0) {
        diag->ulTxOwnershipLpcr = gDmaRuntime.top_lpcr_snapshot;
        diag->ulTxOwnershipMisc = gDmaRuntime.top_misc_snapshot;
        diag->ulTxFirmwareState = gDmaRuntime.top_firmware_state_snapshot;
        diag->ulTxOwnershipValidMask = gDmaRuntime.top_ownership_valid_mask;
        diag->ulTxOwnershipRemapOriginal = gDmaRuntime.top_remap_original;
        diag->ulTxOwnershipRemapSelected = gDmaRuntime.top_remap_selected;
        diag->ulTxOwnershipRemapRestoreStatus =
            (gDmaRuntime.top_remap_restore_status == MT7922_RESTORE_VERIFIED) ?
            1UL : (gDmaRuntime.top_ownership_attempted ? 2UL : 0UL);
    }

    if (!gDmaRuntime.top_driver_owned)
        return -1;

    /* Linux mt7921e_mcu_init() disables PCIe L0s only after TOP driver-own,
     * and only once DMA queues have already been initialized. Keep the
     * ArcaOS order identical and retain the original value for DMA_STOP. */
    if (!IsValidMmio32Offset(MT7922_PCIE_MAC_PM))
        return -2;
    if (!gDmaRuntime.pcie_mac_pm_saved) {
        gDmaRuntime.original_pcie_mac_pm =
            DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_PCIE_MAC_PM);
        gDmaRuntime.pcie_mac_pm_saved = 1;
    }
    if ((DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_PCIE_MAC_PM) &
         MT7922_PCIE_MAC_PM_L0S_DIS) == 0UL) {
        DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_PCIE_MAC_PM,
                       gDmaRuntime.original_pcie_mac_pm |
                       MT7922_PCIE_MAC_PM_L0S_DIS);
    }
    if ((DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_PCIE_MAC_PM) &
         MT7922_PCIE_MAC_PM_L0S_DIS) == 0UL)
        return -2;

    return 1;
}

static void DmaReportState(MT7922_PCI_DIAG_PACKET *p)
{
    p->ulDmaState = gDmaRuntime.running ? MT7922_DMA_STATE_RUNNING :
                    ((gDmaRuntime.bar0_linear != 0 || gDmaRuntime.descriptor_pool != 0 ||
                      gDmaRuntime.rx_buffer_pool != 0 || gDmaRuntime.tx_buffer_pool != 0) ?
                     MT7922_DMA_STATE_RESOURCES_HELD : MT7922_DMA_STATE_STOPPED);
    p->ulDmaRingMask = gDmaRuntime.running ? MT7922_DMA_RING_MASK_ALL : 0UL;
    p->ulDmaPciCommandAfter = 0UL;
    if (gDmaRuntime.bdf != 0 &&
        PciReadConfig(gDmaRuntime.bdf, PCI_COMMAND, 2,
                      &p->ulDmaPciCommandAfter) != 0)
        p->ulDmaPciCommandAfter = 0xFFFFFFFFUL;
    if (gDmaRuntime.bar0_linear != 0)
        p->ulDmaGloCfg = DmaMmioRead32(gDmaRuntime.bar0_linear,
                                       MT7922_WFDMA0_GLO_CFG);
}

/* Safe preflight: allocate the exact pools, compare their linear-to-physical
 * mappings page by page, then free them. No BAR mapping, PCI command write,
 * Bus Master enable, WFDMA register write or device DMA is performed here. */
static ULONG DmaVerifyOnly(MT7922_PCI_DIAG_PACKET *p)
{
    MT7922_DMA_LAYOUT verifyLayout;
    ULONG status;
    int freeFailed;

    if (gDmaRuntime.running || gDmaRuntime.bar0_linear != 0)
        return MT7922_IOCTL_STATUS_DEVICE_ACTIVE;
    if (gDmaRuntime.descriptor_pool != 0 || gDmaRuntime.rx_buffer_pool != 0 ||
        gDmaRuntime.tx_buffer_pool != 0)
        return MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL;

    /* Refuse to run a probe while another owner has the endpoint enabled. */
    status = ReadPciDiagnostics(p);
    if (status != MT7922_IOCTL_STATUS_OK)
        return status;
    if ((p->ulPciCommand & (PCI_COMMAND_IO | PCI_COMMAND_MEMORY |
                            PCI_COMMAND_MASTER)) != 0UL)
        return MT7922_IOCTL_STATUS_DEVICE_ACTIVE;

    /* Read-only AMD-Vi hardware status; DMA_VERIFY still completes its CPU
     * mapping checks, but reports ACTIVE/UNKNOWN so the loader can stop. */
    DmaProbeAmdIommu(p);

    memset(&gDmaRuntime, 0, sizeof(gDmaRuntime));
    gDmaLastGoodChannelSwitchFrameLength = 0UL;
    gDmaLastGoodChannelSwitchChannel = 0UL;
    gDmaLastGoodChannelSwitchBand = 0UL;
    status = MT7922_IOCTL_STATUS_OK;
    freeFailed = 0;

    gDmaRuntime.descriptor_pool = D32AllocMem(MT7922_DMA_DESC_POOL_BYTES,
                                              &gDmaRuntime.descriptor_physical, 0);
    p->ulDescAllocRc = (gDmaRuntime.descriptor_pool != 0) ? 0UL : 0xFFFFFFFFUL;
    p->ulDescPoolPhysical = gDmaRuntime.descriptor_physical;
    p->ulDescPoolBytes = MT7922_DMA_DESC_POOL_BYTES;
    if (gDmaRuntime.descriptor_pool == 0) status = MT7922_IOCTL_STATUS_DMA_ALLOC_FAIL;

    if (status == MT7922_IOCTL_STATUS_OK) {
        gDmaRuntime.rx_buffer_pool = D32AllocMem(MT7922_DMA_RX_POOL_BYTES,
                                                  &gDmaRuntime.rx_buffer_physical, 0);
        p->ulRxBufferAllocRc = (gDmaRuntime.rx_buffer_pool != 0) ? 0UL : 0xFFFFFFFFUL;
        p->ulRxBufferPoolPhysical = gDmaRuntime.rx_buffer_physical;
        p->ulRxBufferPoolBytes = MT7922_DMA_RX_POOL_BYTES;
        if (gDmaRuntime.rx_buffer_pool == 0) status = MT7922_IOCTL_STATUS_DMA_ALLOC_FAIL;
    }
    if (status == MT7922_IOCTL_STATUS_OK) {
        gDmaRuntime.tx_buffer_pool = D32AllocMem(MT7922_DMA_TX_POOL_BYTES,
                                                  &gDmaRuntime.tx_buffer_physical, 0);
        p->ulTxBufferPoolPhysical = gDmaRuntime.tx_buffer_physical;
        if (gDmaRuntime.tx_buffer_pool == 0) status = MT7922_IOCTL_STATUS_DMA_ALLOC_FAIL;
    }

    if (status == MT7922_IOCTL_STATUS_OK &&
        !DmaVerifyAddressSet(gDmaRuntime.descriptor_pool,
                             gDmaRuntime.descriptor_physical,
                             gDmaRuntime.rx_buffer_pool,
                             gDmaRuntime.rx_buffer_physical,
                             gDmaRuntime.tx_buffer_pool,
                             gDmaRuntime.tx_buffer_physical, p))
        status = MT7922_IOCTL_STATUS_DMA_ADDRESS_FAIL;

    /* Apply the same physical-range separation rules used by DMA_INITIALIZE. */
    if (status == MT7922_IOCTL_STATUS_OK &&
        (mt7922_dma_build_layout(gDmaRuntime.descriptor_physical,
                                 gDmaRuntime.rx_buffer_physical,
                                 &verifyLayout) != 0 ||
         (gDmaRuntime.tx_buffer_physical <
              gDmaRuntime.descriptor_physical + MT7922_DMA_DESC_POOL_BYTES &&
          gDmaRuntime.descriptor_physical <
              gDmaRuntime.tx_buffer_physical + MT7922_DMA_TX_POOL_BYTES) ||
         (gDmaRuntime.tx_buffer_physical <
              gDmaRuntime.rx_buffer_physical + MT7922_DMA_RX_POOL_BYTES &&
          gDmaRuntime.rx_buffer_physical <
              gDmaRuntime.tx_buffer_physical + MT7922_DMA_TX_POOL_BYTES)))
        status = MT7922_IOCTL_STATUS_DMA_LAYOUT_FAIL;

    if (gDmaRuntime.tx_buffer_pool != 0) {
        if (D32FreeMem(gDmaRuntime.tx_buffer_pool) == 0)
            gDmaRuntime.tx_buffer_pool = 0;
        else freeFailed = 1;
    }
    if (gDmaRuntime.rx_buffer_pool != 0) {
        p->ulRxBufferFreeRc = (ULONG)D32FreeMem(gDmaRuntime.rx_buffer_pool);
        if (p->ulRxBufferFreeRc == 0UL)
            gDmaRuntime.rx_buffer_pool = 0;
        else freeFailed = 1;
    }
    if (gDmaRuntime.descriptor_pool != 0) {
        p->ulDescFreeRc = (ULONG)D32FreeMem(gDmaRuntime.descriptor_pool);
        if (p->ulDescFreeRc == 0UL)
            gDmaRuntime.descriptor_pool = 0;
        else freeFailed = 1;
    }
    if (freeFailed) status = MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL;
    if (gDmaRuntime.descriptor_pool == 0 && gDmaRuntime.rx_buffer_pool == 0 &&
        gDmaRuntime.tx_buffer_pool == 0)
        memset(&gDmaRuntime, 0, sizeof(gDmaRuntime));

    p->ulDmaLastError = status;
    DmaReportState(p);
    return status;
}

/* Stop DMA before releasing any memory that the endpoint may still address. */
static ULONG DmaStopHardware(MT7922_PCI_DIAG_PACKET *p)
{
    ULONG glo;
    USHORT commandReadback;
    ULONG i;
    ULONG ringBase;
    ULONG reg;
    int freeRc;

    gXwlanReady = 0;                          /* R0.9.5.0: XWLAN sees NOT_READY again */
    XwClockStop();
    if (DmaHostArea(0) != 0)                  /* R0.9.5.2: no key material outlives the pool */
        memset(DmaHostArea(MT7922_HOST_OFF_REKEY), 0, MT7922_HOST_REKEY_BYTES);
    gLastJoinLength = 0UL;                    /* R0.9.5.3: snapshot lives in the pool */

    if (gDmaRuntime.bar0_linear != 0 && gDmaRuntime.pci_memory_enabled &&
        gDmaRuntime.wfdma_touched) {
        glo = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG);
        glo &= ~MT7922_WFDMA0_PCI_DMA_ENABLE_MASK;
        DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG, glo);
        if ((DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG) &
             MT7922_WFDMA0_PCI_DMA_ENABLE_MASK) != 0UL) {
            p->ulDmaLastError = MT7922_IOCTL_STATUS_DMA_STOP_FAIL;
            DmaReportState(p);
            return MT7922_IOCTL_STATUS_DMA_STOP_FAIL;
        }
        if (!DmaWaitMmio(gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG,
                         MT7922_WFDMA0_GLO_CFG_TX_DMA_BUSY |
                         MT7922_WFDMA0_GLO_CFG_RX_DMA_BUSY, 0UL, 500000UL)) {
            p->ulDmaLastError = MT7922_IOCTL_STATUS_DMA_BUSY_TIMEOUT;
            DmaReportState(p);
            return MT7922_IOCTL_STATUS_DMA_BUSY_TIMEOUT;
        }
        gDmaRuntime.dma_enabled = 0;
        gDmaRuntime.running = 0;
        /* Firmware timeout recovery: after WFDMA is confirmed idle, reset
         * WFSYS while BAR access and driver ownership are still valid. This
         * mirrors the Linux failure recovery sequence and prevents an aborted
         * monitor session from leaving stale MCU/WFSYS state for warm re-entry.
         * Fail closed: on reset failure retain BAR and DMA pools for diagnosis. */
        if (gDmaRuntime.top_driver_owned &&
            !DmaResetWfsys(gDmaRuntime.bar0_linear)) {
            p->ulDmaLastError = MT7922_IOCTL_STATUS_WFSYS_RESET_FAIL;
            DmaReportState(p);
            return MT7922_IOCTL_STATUS_WFSYS_RESET_FAIL;
        }
        /* Clear descriptor bases/sizes only after WFDMA is idle and WFSYS reset. */
        for (i = 0; i < MT7922_DMA_RING_COUNT; ++i) {
            if (i == 0) ringBase = MT7922_TX_BAND0_RING_BASE;
            else if (i == 1) ringBase = MT7922_TX_FWDL_RING_BASE;
            else if (i == 2) ringBase = MT7922_TX_MCU_WM_RING_BASE;
            else if (i == 3) ringBase = MT7922_RX_EVENT0_RING_BASE;
            else if (i == 4) ringBase = MT7922_RX_MCU_WA_RING_BASE;
            else ringBase = MT7922_RX_DATA0_RING_BASE;
            DmaMmioWrite32(gDmaRuntime.bar0_linear, ringBase + MT7922_RING_REG_DESC_BASE, 0UL);
            DmaMmioWrite32(gDmaRuntime.bar0_linear, ringBase + MT7922_RING_REG_SIZE, 0UL);
            DmaMmioWrite32(gDmaRuntime.bar0_linear, ringBase + MT7922_RING_REG_CPU_IDX, 0UL);
            DmaMmioWrite32(gDmaRuntime.bar0_linear, ringBase + MT7922_RING_REG_DMA_IDX, 0UL);
            reg = ringBase + MT7922_RING_REG_DESC_BASE;
            if (DmaMmioRead32(gDmaRuntime.bar0_linear, reg) != 0UL) {
                p->ulDmaLastError = MT7922_IOCTL_STATUS_DMA_STOP_FAIL;
                DmaReportState(p);
                return MT7922_IOCTL_STATUS_DMA_STOP_FAIL;
            }
        }
    }

    /* Restore the PCIe L0s policy while BAR memory decoding is still enabled.
     * Linux disables L0s before mt7921_run_firmware(); preserve and restore the
     * original register value when this firmware session is stopped. */
    if (gDmaRuntime.bar0_linear != 0 && gDmaRuntime.pcie_mac_pm_saved) {
        DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_PCIE_MAC_PM,
                       gDmaRuntime.original_pcie_mac_pm);
        if (DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_PCIE_MAC_PM) !=
            gDmaRuntime.original_pcie_mac_pm) {
            p->ulDmaLastError = MT7922_IOCTL_STATUS_PCIE_PM_RESTORE_FAIL;
            DmaReportState(p);
            return MT7922_IOCTL_STATUS_PCIE_PM_RESTORE_FAIL;
        }
        gDmaRuntime.pcie_mac_pm_saved = 0;
    }

    /* Disable PCI bus mastering before freeing either physical pool. */
    if (gDmaRuntime.bdf != 0 &&
        (gDmaRuntime.bus_master_enabled || gDmaRuntime.pci_memory_enabled)) {
        if (PciWriteConfig(gDmaRuntime.bdf, PCI_COMMAND, 2,
                           (ULONG)gDmaRuntime.original_pci_command) != 0 ||
            PciReadConfig(gDmaRuntime.bdf, PCI_COMMAND, 2, &commandReadback) != 0 ||
            commandReadback != (ULONG)gDmaRuntime.original_pci_command) {
            p->ulDmaLastError = MT7922_IOCTL_STATUS_DMA_STOP_FAIL;
            DmaReportState(p);
            return MT7922_IOCTL_STATUS_DMA_STOP_FAIL;
        }
        gDmaRuntime.bus_master_enabled = 0;
        gDmaRuntime.pci_memory_enabled = 0;
    }

    /* R0.9.3.1: a connect session still open (FWLOAD ended without STOP)
     * releases the link pool before its host pages are freed. */
    DmaLinkStopService();
    if (gSta.active) {
        gSta.active = 0;
        gSta.rocActive = 0;
        gSta.linkState = MT7922_STA_LINK_DOWN;
        DmaLinkFlush();
    }
    if (gDmaRuntime.rx_buffer_pool != 0) {
        freeRc = D32FreeMem(gDmaRuntime.rx_buffer_pool);
        if (freeRc != 0) {
            p->ulDmaLastError = MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL;
            DmaReportState(p);
            return MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL;
        }
        gDmaRuntime.rx_buffer_pool = 0;
    }
    if (gDmaRuntime.tx_buffer_pool != 0) {
        freeRc = D32FreeMem(gDmaRuntime.tx_buffer_pool);
        if (freeRc != 0) {
            p->ulDmaLastError = MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL;
            DmaReportState(p);
            return MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL;
        }
        gDmaRuntime.tx_buffer_pool = 0;
    }
    if (gDmaRuntime.descriptor_pool != 0) {
        freeRc = D32FreeMem(gDmaRuntime.descriptor_pool);
        if (freeRc != 0) {
            p->ulDmaLastError = MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL;
            DmaReportState(p);
            return MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL;
        }
        gDmaRuntime.descriptor_pool = 0;
    }
    if (gDmaRuntime.bar0_linear != 0) {
        if (D32UnMap(gDmaRuntime.bar0_linear) != 0) {
            p->ulDmaLastError = MT7922_IOCTL_STATUS_UNMAP_FAIL;
            DmaReportState(p);
            return MT7922_IOCTL_STATUS_UNMAP_FAIL;
        }
        gDmaRuntime.bar0_linear = 0;
    }
    /* Linux pci_dev/resource inventory has device lifetime, not queue
     * lifetime. Keep the RM adapter and BAR/IRQ claims until DEINSTALL.
     * Only DMA buffers, BAR mapping and PCI bus mastering are stopped here. */
    gDmaRuntime.rm_created = 0;
    memset(&gDmaRuntime, 0, sizeof(gDmaRuntime));
    gDmaLastGoodChannelSwitchFrameLength = 0UL;
    gDmaLastGoodChannelSwitchChannel = 0UL;
    gDmaLastGoodChannelSwitchBand = 0UL;
    p->ulDmaLastError = MT7922_IOCTL_STATUS_OK;
    DmaReportState(p);
    return MT7922_IOCTL_STATUS_OK;
}

static ULONG DmaInitializeHardware(MT7922_PCI_DIAG_PACKET *p)
{
    MT7922_DMA_LAYOUT layout;
    ULONG status;
    ULONG bar0Base;
    USHORT commandReadback;
    ULONG glo;
    ULONG i;
    ULONG prefetchOffset[14];
    ULONG prefetchValue[14];
    USHORT bdf;
    USHORT originalCommand;
    UCHAR headerType;
    ULONG hwBound;
    ULONG hwChipId;
    ULONG hwChipIdRaw;
    ULONG hwRevision;
    ULONG l1Original;
    ULONG l1Restored;

    if (gDmaRuntime.running) {
        DmaReportState(p);
        return MT7922_IOCTL_STATUS_OK;
    }
    if (gDmaRuntime.bar0_linear != 0 || gDmaRuntime.descriptor_pool != 0 ||
        gDmaRuntime.rx_buffer_pool != 0 || gDmaRuntime.tx_buffer_pool != 0 ||
                      gDmaRuntime.rm_created) {
        status = DmaStopHardware(p);
        if (status != MT7922_IOCTL_STATUS_OK) return status;
    }

    status = ReadPciDiagnostics(p);
    if (status != MT7922_IOCTL_STATUS_OK) return status;
    /* ReadPciDiagnostics() intentionally reads configuration only. Probe the
     * BAR size with the existing reversible all-ones sizing transaction,
     * restore both BAR dwords, and verify the original values before MMIO. */
    status = ProbeBar0Size(p);
    if (status != MT7922_IOCTL_STATUS_OK) return status;
    /* Linux pcim_iomap_region() maps only the BAR resource actually assigned
     * by PCI. Our DRV32 mapping is a fixed 1 MiB aperture; refuse to touch
     * Band-1 windows unless the probed resource really covers them. */
    if (p->ulBar0SizeHigh != 0UL ||
        p->ulBar0SizeLow < MT7922_BAR0_MEASURED_SIZE ||
        p->ulBar0SizeLow < MT7922_REGMAP_REQUIRED_BAR0_SIZE)
        return MT7922_IOCTL_STATUS_BAD_MMIO_RANGE;
    if (DmaProbeAmdIommu(p) != MT7922_DMA_IOMMU_STATE_DISABLED)
        return MT7922_IOCTL_STATUS_DMA_IOMMU_UNSAFE;
    bdf = (USHORT)p->ulBdf;
    originalCommand = (USHORT)p->ulPciCommand;
    if ((originalCommand & (PCI_COMMAND_IO | PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER)) != 0)
        return MT7922_IOCTL_STATUS_DEVICE_ACTIVE;
    if ((p->ulBar0Flags & MT7922_PCI_FLAG_BAR0_64BIT) == 0 ||
        (p->ulBar0Flags & MT7922_PCI_FLAG_BAR0_IO) != 0 || p->ulBar0High != 0)
        return MT7922_IOCTL_STATUS_NOT_64BIT_MEMORY;
    status = CheckPciPowerD0(bdf, p);
    if (status != MT7922_IOCTL_STATUS_OK)
        return status;
    /* R0.9.9.4: after a session with MSI (default since R0.9.9.0) the INTx
       route in config space is no longer valid, yet the MSI vector stays
       registered for this boot. G14 21.11.2026: /LINKDOWN followed by a new
       connect failed here with status 12. INTx is only required without MSI. */
    if ((p->ulInterruptLine == 0 || p->ulInterruptLine == 0xFFUL ||
         p->ulInterruptPin < RS_PCI_INT_A || p->ulInterruptPin > RS_PCI_INT_D) &&
        !(gIrqRegistered && gIrqMsi))
        return MT7922_IOCTL_STATUS_BAD_IRQ_ROUTE;
    if (PciReadConfig(bdf, PCI_HEADER_TYPE, 1, &headerType) != 0 ||
        (headerType & 0x7FUL) != PCI_HEADER_TYPE_NORMAL)
        return MT7922_IOCTL_STATUS_BAD_HEADER_TYPE;

    bar0Base = p->ulBar0Raw & MT7922_BAR0_ADDRESS_MASK;
    if (bar0Base == 0 ||
        (bar0Base & (MT7922_BAR0_MEASURED_SIZE - 1UL)) != 0 ||
        bar0Base > (0xFFFFFFFFUL - MT7922_BAR0_MEASURED_SIZE))
        return MT7922_IOCTL_STATUS_BAD_BAR0;

    memset(&gDmaRuntime, 0, sizeof(gDmaRuntime));
    gDmaLastGoodChannelSwitchFrameLength = 0UL;
    gDmaLastGoodChannelSwitchChannel = 0UL;
    gDmaLastGoodChannelSwitchBand = 0UL;
    gDmaRuntime.bdf = bdf;
    gDmaRuntime.bar0_base = bar0Base;
    gDmaRuntime.original_pci_command = originalCommand;

    p->ulStage = MT7922_PCI_STAGE_RM_CREATE_DRIVER;
    /* R0.9.9.4: with the INTx line invalidated by an MSI session, the RM
       entry (only created if it is not already there from INIT) names the
       registered MSI vector instead. */
    status = EnsurePersistentRmEntry(bdf, p->ulBar0Raw, p->ulBar0High,
                                     (p->ulInterruptLine == 0 || p->ulInterruptLine == 0xFFUL) &&
                                     gIrqRegistered && gIrqMsi ? gIrqNum : p->ulInterruptLine,
                                     p->ulInterruptPin, p);
    if (status != MT7922_IOCTL_STATUS_OK)
        goto fail;
    gDmaRuntime.rm_created = 1;

    p->ulStage = MT7922_PCI_STAGE_MAP_BAR0;
    gDmaRuntime.bar0_linear = MapPhysToLin(bar0Base, MT7922_BAR0_MEASURED_SIZE);
    if (gDmaRuntime.bar0_linear == 0) {
        status = MT7922_IOCTL_STATUS_MAP_FAIL;
        goto fail;
    }
    p->ulMapStatus = MT7922_RM_RESULT_OK;
    p->ulResourceFlags |= MT7922_RM_FLAG_BAR0_MAPPED;

    /* Enable memory decoding only; bus mastering is held off until descriptors,
     * bus addresses and all ring registers have passed validation. */
    if (PciWriteConfig(bdf, PCI_COMMAND, 2,
                       (ULONG)(originalCommand | PCI_COMMAND_MEMORY)) != 0) {
        status = MT7922_IOCTL_STATUS_COMMAND_ENABLE_FAIL;
        goto fail;
    }
    if (PciReadConfig(bdf, PCI_COMMAND, 2, &commandReadback) != 0 ||
        commandReadback != (ULONG)(originalCommand | PCI_COMMAND_MEMORY)) {
        /* Try to undo a possibly successful write whose readback failed. */
        if (PciWriteConfig(bdf, PCI_COMMAND, 2, (ULONG)originalCommand) == 0 &&
            PciReadConfig(bdf, PCI_COMMAND, 2, &commandReadback) == 0 &&
            commandReadback == (ULONG)originalCommand) {
            status = MT7922_IOCTL_STATUS_COMMAND_ENABLE_FAIL;
        } else {
            gDmaRuntime.pci_memory_enabled = 1;
            status = MT7922_IOCTL_STATUS_COMMAND_RESTORE_FAIL;
        }
        goto fail;
    }
    gDmaRuntime.pci_memory_enabled = 1;
    p->ulPciCommandAfterEnable = commandReadback;

    /* First perform the PCIe LPCTL handoff used by the upstream PCI probe;
     * TOP_LPCR is a distinct second ownership block and is acquired afterward. */
    if (!DmaPciePowerControl(gDmaRuntime.bar0_linear, p)) {
        status = MT7922_IOCTL_STATUS_PCIE_LPCTL_OWNERSHIP_FAIL;
        goto fail;
    }
    /* Linux mt7921_pci_probe() reads MT_HW_CHIPID, MT_HW_BOUND and
     * MT_HW_REV after firmware/driver power-control handoff and before
     * WFSYS reset.  Mirror that exact point in the ArcaOS sequence. */
    hwChipId = 0UL;
    hwChipIdRaw = 0UL;
    hwRevision = 0UL;
    hwBound = 0UL;
    l1Original = 0UL;
    l1Restored = 0UL;
    DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_ASIC_ID_READ,
                          MT7922_HW_CHIPID, 0UL);
    if (!DmaReadL1Register(gDmaRuntime.bar0_linear, MT7922_HW_CHIPID,
                          &hwChipIdRaw, &l1Original, &l1Restored)) {
        status = MT7922_IOCTL_STATUS_ASIC_ID_READ_FAIL;
        goto fail;
    }
    /* Linux stores this register in a u16 chipid.  Keep only the low 16 bits. */
    hwChipId = hwChipIdRaw & 0xFFFFUL;
    p->ulHwChipId = hwChipId;
    p->ulHwIdentityValidMask |= 0x01UL;

    /* Exact Linux compatibility special case: 0x7961 + HW_BOUND[7]
     * identifies the MT7920-derived variant and is normalized to 0x7920. */
    if (hwChipId == MT7922_HW_CHIPID_MT7920_COMPAT) {
        DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_ASIC_ID_READ,
                              MT7922_HW_BOUND, hwChipId);
        if (!DmaReadL1Register(gDmaRuntime.bar0_linear, MT7922_HW_BOUND,
                               &hwBound, 0, 0)) {
            status = MT7922_IOCTL_STATUS_ASIC_ID_READ_FAIL;
            goto fail;
        }
        p->ulHwBound = hwBound;
        p->ulHwIdentityValidMask |= 0x04UL;
        if ((hwBound & MT7922_HW_BOUND_MT7920_BIT) != 0UL) {
            hwChipId = MT7922_HW_CHIPID_MT7920;
            p->ulHwChipId = hwChipId;
        }
    }

    DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_ASIC_ID_READ,
                          MT7922_HW_REV, hwChipId);
    if (!DmaReadL1Register(gDmaRuntime.bar0_linear, MT7922_HW_REV,
                           &hwRevision, 0, 0)) {
        status = MT7922_IOCTL_STATUS_ASIC_ID_READ_FAIL;
        goto fail;
    }
    p->ulHwRevision = hwRevision & 0xFFUL;
    p->ulHwIdentityValidMask |= 0x02UL;
    /* Bit 3 means the complete Linux-style ASIC revision tuple is valid.
     * HW_BOUND is conditionally valid only for the 0x7961 compatibility ID. */
    p->ulHwIdentityValidMask |= 0x08UL;

    /* Match the PCI probe sequence: PCIe LPCTL power-control handoff,
     * ASIC identity readback, WFSYS reset, then WFDMA setup. TOP driver
     * ownership is intentionally deferred to the first firmware command,
     * matching mt7921e_mcu_init() after mt7921_dma_init(). */
    DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_WFSYS_RESET,
                          MT7922_WFSYS_RESET_REGISTER,
                          MT7922_WFSYS_RESET_BIT);
    if (!DmaResetWfsys(gDmaRuntime.bar0_linear)) {
        status = MT7922_IOCTL_STATUS_WFSYS_RESET_FAIL;
        goto fail;
    }

    /* PCIe L0s is intentionally not changed here. Linux disables it in
     * mt7921e_mcu_init(), after mt7921_dma_init() and TOP driver ownership;
     * DmaEnsureFirmwareOwnership() performs that step at the same boundary. */

    gDmaRuntime.descriptor_pool = D32AllocMem(MT7922_DMA_DESC_POOL_BYTES,
                                              &gDmaRuntime.descriptor_physical, 0);
    p->ulDescAllocRc = (gDmaRuntime.descriptor_pool != 0) ? 0UL : 0xFFFFFFFFUL;
    p->ulDescPoolPhysical = gDmaRuntime.descriptor_physical;
    p->ulDescPoolBytes = MT7922_DMA_DESC_POOL_BYTES;
    if (gDmaRuntime.descriptor_pool == 0) {
        status = MT7922_IOCTL_STATUS_DMA_ALLOC_FAIL;
        goto fail;
    }
    gDmaRuntime.rx_buffer_pool = D32AllocMem(MT7922_DMA_RX_POOL_BYTES,
                                              &gDmaRuntime.rx_buffer_physical, 0);
    p->ulRxBufferAllocRc = (gDmaRuntime.rx_buffer_pool != 0) ? 0UL : 0xFFFFFFFFUL;
    p->ulRxBufferPoolPhysical = gDmaRuntime.rx_buffer_physical;
    p->ulRxBufferPoolBytes = MT7922_DMA_RX_POOL_BYTES;
    if (gDmaRuntime.rx_buffer_pool == 0) {
        status = MT7922_IOCTL_STATUS_DMA_ALLOC_FAIL;
        goto fail;
    }
    gDmaRuntime.tx_buffer_pool = D32AllocMem(MT7922_DMA_TX_POOL_BYTES,
                                              &gDmaRuntime.tx_buffer_physical, 0);
    p->ulTxBufferPoolPhysical = gDmaRuntime.tx_buffer_physical;
    if (gDmaRuntime.tx_buffer_pool == 0) {
        status = MT7922_IOCTL_STATUS_DMA_ALLOC_FAIL;
        goto fail;
    }
    if (gDmaRuntime.tx_buffer_physical == 0UL ||
        (gDmaRuntime.tx_buffer_physical & 0x0FUL) != 0UL ||
        gDmaRuntime.tx_buffer_physical >
            (0xFFFFFFFFUL - MT7922_DMA_TX_BUFFER_BYTES) ||
        (gDmaRuntime.tx_buffer_physical <
            gDmaRuntime.descriptor_physical + MT7922_DMA_DESC_POOL_BYTES &&
         gDmaRuntime.descriptor_physical <
            gDmaRuntime.tx_buffer_physical + MT7922_DMA_TX_POOL_BYTES) ||
        (gDmaRuntime.tx_buffer_physical <
            gDmaRuntime.rx_buffer_physical + MT7922_DMA_RX_POOL_BYTES &&
         gDmaRuntime.rx_buffer_physical <
            gDmaRuntime.tx_buffer_physical + MT7922_DMA_TX_POOL_BYTES)) {
        status = MT7922_IOCTL_STATUS_DMA_LAYOUT_FAIL;
        goto fail;
    }

    /* Check every 4 KiB page of all three allocations against the physical
     * addresses returned by D32AllocMem. This must pass before descriptors,
     * ring bases or Bus Master are exposed to the endpoint. */
    if (!DmaVerifyAddressSet(gDmaRuntime.descriptor_pool,
                             gDmaRuntime.descriptor_physical,
                             gDmaRuntime.rx_buffer_pool,
                             gDmaRuntime.rx_buffer_physical,
                             gDmaRuntime.tx_buffer_pool,
                             gDmaRuntime.tx_buffer_physical, p)) {
        status = MT7922_IOCTL_STATUS_DMA_ADDRESS_FAIL;
        goto fail;
    }
    gDmaRuntime.dma_address_checked = 1;

    if (mt7922_dma_build_layout(gDmaRuntime.descriptor_physical,
                                gDmaRuntime.rx_buffer_physical, &layout) != 0 ||
        mt7922_dma_init_descriptors(&layout, gDmaRuntime.descriptor_pool,
                                    MT7922_DMA_DESC_POOL_BYTES,
                                    gDmaRuntime.rx_buffer_pool,
                                    MT7922_DMA_RX_POOL_BYTES) != 0) {
        status = MT7922_IOCTL_STATUS_DMA_LAYOUT_FAIL;
        goto fail;
    }
    gDmaRuntime.layout = layout;
    gDmaRuntime.rx_event_head = MT7922_RX_EVENT_DESC_COUNT - 1UL;
    gDmaRuntime.rx_event_tail = 0UL;
    gDmaRuntime.rx_wa_head = layout.ring[4].descriptor_count - 1UL;
    gDmaRuntime.rx_wa_tail = 0UL;
    gDmaRuntime.rx_data_head = layout.ring[5].descriptor_count - 1UL;
    gDmaRuntime.rx_data_tail = 0UL;
    gDmaRuntime.rx_wait_ring = 3UL;
    gDmaRuntime.mcu_sequence = 0U;
    p->ulDmaPlanValidMask = 0x0FUL;
    p->ulDmaPlanStatus = 4UL;
    p->ulCandidateDescPhys[0] = layout.ring[0].bus_address;
    p->ulCandidateDescPhys[1] = layout.ring[1].bus_address;
    p->ulCandidateDescPhys[2] = layout.ring[2].bus_address;
    p->ulCandidateDescPhys[3] = layout.ring[3].bus_address;
    p->ulCandidateDescPhys[4] = layout.ring[4].bus_address;
    p->ulCandidateDescPhys[5] = layout.ring[5].bus_address;
    p->ulCandidateRxBufferPhys[0] = layout.rx_event_bus;
    p->ulCandidateRxBufferPhys[1] = layout.rx_wa_bus;
    p->ulCandidateRxBufferPhys[2] = layout.rx_data_bus;

    /* Perform the WFDMA/DMASHDL reset and bypass sequence used by the
     * upstream mt7921 PCI path before programming any queue descriptors. */
    if (!DmaPrepareWfdma(gDmaRuntime.bar0_linear, p)) {
        status = MT7922_IOCTL_STATUS_DMA_PROGRAM_FAIL;
        goto fail;
    }
    /* Re-check quiescence after the scheduler has entered bypass mode. */
    glo = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG);
    DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_QUIESCENT_VERIFY,
                          MT7922_WFDMA0_GLO_CFG, glo);
    if ((glo & (MT7922_WFDMA0_GLO_CFG_TX_DMA_EN |
                MT7922_WFDMA0_GLO_CFG_RX_DMA_EN |
                MT7922_WFDMA0_GLO_CFG_CSR_DISP_BASE_PTR_CHAIN_EN |
                MT7922_WFDMA0_GLO_CFG_OMIT_TX_INFO |
                MT7922_WFDMA0_GLO_CFG_OMIT_RX_INFO |
                MT7922_WFDMA0_GLO_CFG_OMIT_RX_INFO_PFET2)) != 0UL) {
        status = MT7922_IOCTL_STATUS_DMA_PROGRAM_FAIL;
        goto fail;
    }

    DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_RING_PROGRAM,
                          layout.ring[0].register_base + MT7922_RING_REG_DESC_BASE,
                          0UL);
    if (mt7922_dma_program_rings(&layout, gDmaRuntime.dma_address_checked, DmaWrite32Callback,
                                 gDmaRuntime.bar0_linear) != 0) {
        status = MT7922_IOCTL_STATUS_DMA_PROGRAM_FAIL;
        goto fail;
    }
    for (i = 0; i < MT7922_DMA_RING_COUNT; ++i) {
        ULONG base;
        ULONG actual;
        ULONG expected;
        if (i == 0) base = MT7922_TX_BAND0_RING_BASE;
        else if (i == 1) base = MT7922_TX_FWDL_RING_BASE;
        else if (i == 2) base = MT7922_TX_MCU_WM_RING_BASE;
        else if (i == 3) base = MT7922_RX_EVENT0_RING_BASE;
        else if (i == 4) base = MT7922_RX_MCU_WA_RING_BASE;
        else base = MT7922_RX_DATA0_RING_BASE;

        DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_RING_VERIFY_BASE + i,
                              base + MT7922_RING_REG_DESC_BASE, 0UL);
        actual = DmaMmioRead32(gDmaRuntime.bar0_linear,
                               base + MT7922_RING_REG_DESC_BASE);
        if (p != 0) {
            p->ulMmioValue = actual;
            p->ulMmioValue2 = layout.ring[i].bus_address;
        }
        expected = layout.ring[i].bus_address;
        if (actual != expected) {
            status = MT7922_IOCTL_STATUS_DMA_PROGRAM_FAIL;
            goto fail;
        }

        DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_RING_VERIFY_BASE + i,
                              base + MT7922_RING_REG_SIZE, 0UL);
        actual = DmaMmioRead32(gDmaRuntime.bar0_linear,
                               base + MT7922_RING_REG_SIZE);
        if (p != 0) {
            p->ulMmioValue = actual;
            p->ulMmioValue2 = layout.ring[i].descriptor_count;
        }
        expected = layout.ring[i].descriptor_count;
        if (actual != expected) {
            status = MT7922_IOCTL_STATUS_DMA_PROGRAM_FAIL;
            goto fail;
        }

        DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_RING_VERIFY_BASE + i,
                              base + MT7922_RING_REG_CPU_IDX, 0UL);
        actual = DmaMmioRead32(gDmaRuntime.bar0_linear,
                               base + MT7922_RING_REG_CPU_IDX);
        if (p != 0) {
            p->ulMmioValue = actual;
            p->ulMmioValue2 = (i >= 3UL) ?
                (layout.ring[i].descriptor_count - 1UL) : 0UL;
        }
        expected = (i >= 3UL) ?
                   (layout.ring[i].descriptor_count - 1UL) : 0UL;
        if (actual != expected) {
            status = MT7922_IOCTL_STATUS_DMA_PROGRAM_FAIL;
            goto fail;
        }

        /* The Linux mt76 queue sync helper reads DMA_IDX after desc_base and
         * ring_size have been installed. Before WFDMA is enabled all six
         * freshly reset consumer indices must still be zero. */
        DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_RING_VERIFY_BASE + 10UL + i,
                              base + MT7922_RING_REG_DMA_IDX, 0UL);
        actual = DmaMmioRead32(gDmaRuntime.bar0_linear,
                               base + MT7922_RING_REG_DMA_IDX);
        if (p != 0) {
            p->ulMmioValue = actual;
            p->ulMmioValue2 = 0UL;
        }
        if (actual != 0UL) {
            status = MT7922_IOCTL_STATUS_DMA_PROGRAM_FAIL;
            goto fail;
        }
    }

    /* mt76 queue reset/sync reads the device's DMA_IDX after ring_base and
     * ring_size are installed. Seed software head/tail from those hardware
     * indices, rather than assuming an arbitrary CPU-side starting point. */
    if (mt7922_mt76_txq_init(&gDmaRuntime.tx_mcu_queue,
            layout.ring[2].descriptor_count,
            DmaMmioRead32(gDmaRuntime.bar0_linear,
                MT7922_TX_MCU_WM_RING_BASE + MT7922_RING_REG_DMA_IDX)) != 0 ||
        mt7922_mt76_txq_init(&gDmaRuntime.tx_fwdl_queue,
            layout.ring[1].descriptor_count,
            DmaMmioRead32(gDmaRuntime.bar0_linear,
                MT7922_TX_FWDL_RING_BASE + MT7922_RING_REG_DMA_IDX)) != 0 ||
        mt7922_mt76_txq_init(&gDmaRuntime.tx_data_queue,
            layout.ring[0].descriptor_count,
            DmaMmioRead32(gDmaRuntime.bar0_linear,
                MT7922_TX_BAND0_RING_BASE + MT7922_RING_REG_DMA_IDX)) != 0) {
        status = MT7922_IOCTL_STATUS_DMA_PROGRAM_FAIL;
        goto fail;
    }

    /* Linux mt792x_dma_enable() calls mt792x_dma_prefetch(). For the MT7921/
     * MT7922 family the dispatcher falls through to its default profile (the
     * special branches are MT7902, MT7925 and MT7927). That default writes the
     * five RX and nine TX ring extension controls below. Preserve this profile
     * exactly; the earlier TX_RING0_EXT_CTRL=0x4 write after TX0 queue creation
     * is also part of mt7921_dma_init(). */
    prefetchOffset[0] = MT7922_RX_RING0_EXT_CTRL;
    prefetchValue[0] = 0x00000004UL;
    prefetchOffset[1] = MT7922_RX_RING2_EXT_CTRL;
    prefetchValue[1] = 0x00400004UL;
    prefetchOffset[2] = MT7922_RX_RING3_EXT_CTRL;
    prefetchValue[2] = 0x00800004UL;
    prefetchOffset[3] = MT7922_RX_RING4_EXT_CTRL;
    prefetchValue[3] = 0x00C00004UL;
    prefetchOffset[4] = MT7922_RX_RING5_EXT_CTRL;
    prefetchValue[4] = 0x01000004UL;
    prefetchOffset[5] = MT7922_TX_RING0_EXT_CTRL;
    prefetchValue[5] = 0x01400004UL;
    prefetchOffset[6] = MT7922_TX_RING1_EXT_CTRL;
    prefetchValue[6] = 0x01800004UL;
    prefetchOffset[7] = MT7922_TX_RING2_EXT_CTRL;
    prefetchValue[7] = 0x01C00004UL;
    prefetchOffset[8] = MT7922_TX_RING3_EXT_CTRL;
    prefetchValue[8] = 0x02000004UL;
    prefetchOffset[9] = MT7922_TX_RING4_EXT_CTRL;
    prefetchValue[9] = 0x02400004UL;
    prefetchOffset[10] = MT7922_TX_RING5_EXT_CTRL;
    prefetchValue[10] = 0x02800004UL;
    prefetchOffset[11] = MT7922_TX_RING6_EXT_CTRL;
    prefetchValue[11] = 0x02C00004UL;
    prefetchOffset[12] = MT7922_TX_RING16_EXT_CTRL;
    prefetchValue[12] = 0x03400004UL;
    prefetchOffset[13] = MT7922_TX_RING17_EXT_CTRL;
    prefetchValue[13] = 0x03800004UL;
    for (i = 0; i < 14UL; ++i) {
        ULONG actual;
        DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_PREFETCH_PROGRAM,
                              prefetchOffset[i], prefetchValue[i]);
        DmaMmioWrite32(gDmaRuntime.bar0_linear, prefetchOffset[i], prefetchValue[i]);
        actual = DmaMmioRead32(gDmaRuntime.bar0_linear, prefetchOffset[i]);
        if (p != 0) {
            p->ulMmioValue = actual;
            p->ulMmioValue2 = prefetchValue[i];
        }
        if (actual != prefetchValue[i]) {
            status = MT7922_IOCTL_STATUS_DMA_PROGRAM_FAIL;
            goto fail;
        }
    }

    /* Linux resets the TX DMA pointers and delay-interrupt register after
     * queue creation/prefetch configuration and immediately before enabling. */
    DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_DTX_POINTER_RESET,
                          MT7922_WFDMA0_RST_DTX_PTR, 0xFFFFFFFFUL);
    DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_RST_DTX_PTR,
                   MT7922_WFDMA0_RST_DTX_PTR_ALL);
    DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_PRI_DLY_INT_CFG0, 0UL);

    /* Linux mt7921_dma_enable() applies the WFDMA format/byte-order settings
     * only after prefetch and TX-pointer reset, then enables TX/RX DMA below. */
    glo = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG);
    DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_GLO_CFG_FORMAT,
                          MT7922_WFDMA0_GLO_CFG, glo);
    glo = (glo & ~MT7922_WFDMA0_GLO_CFG_INIT_MASK) |
          MT7922_WFDMA0_GLO_CFG_INIT_VALUE;
    glo &= ~MT7922_WFDMA0_PCI_DMA_ENABLE_MASK;
    DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG, glo);
    glo = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG);
    DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_GLO_CFG_FORMAT,
                          MT7922_WFDMA0_GLO_CFG, glo);
    if ((glo & MT7922_WFDMA0_GLO_CFG_INIT_MASK) !=
         MT7922_WFDMA0_GLO_CFG_INIT_VALUE) {
        status = MT7922_IOCTL_STATUS_DMA_PROGRAM_FAIL;
        goto fail;
    }

    /* Flush CPU writes before bus mastering. This is a last-resort x86 cache
     * flush, not an IOMMU mapping API. AMD-Vi has just been sampled directly. */
    DevWbinvd();
    DevMfence();
    /* Re-read AMD-Vi at the final bus-master boundary. Never convert an
     * operator token into permission for device DMA. */
    if (DmaProbeAmdIommu(p) != MT7922_DMA_IOMMU_STATE_DISABLED) {
        status = MT7922_IOCTL_STATUS_DMA_IOMMU_UNSAFE;
        goto fail;
    }
    DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_BUS_MASTER_ENABLE,
                          PCI_COMMAND, originalCommand | PCI_COMMAND_MEMORY);
    if (PciWriteConfig(bdf, PCI_COMMAND, 2,
                       (ULONG)(originalCommand | PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER)) != 0 ||
        PciReadConfig(bdf, PCI_COMMAND, 2, &commandReadback) != 0 ||
        commandReadback != (ULONG)(originalCommand | PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER)) {
        status = MT7922_IOCTL_STATUS_DMA_START_FAIL;
        goto fail;
    }
    gDmaRuntime.bus_master_enabled = 1;

    DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_WFDMA_ENABLE,
                          MT7922_WFDMA0_GLO_CFG, glo);
    glo |= MT7922_WFDMA0_PCI_DMA_ENABLE_MASK;
    DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG, glo);
    glo = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG);
    if (p != 0) p->ulMmioValue = glo;
    if ((glo & MT7922_WFDMA0_PCI_DMA_ENABLE_MASK) !=
         MT7922_WFDMA0_PCI_DMA_ENABLE_MASK) {
        status = MT7922_IOCTL_STATUS_DMA_START_FAIL;
        goto fail;
    }
    gDmaRuntime.dma_enabled = 1;

    /* The shared mt792x Linux path marks WFDMA as initialized through the
     * PCI fixed-map window for MCU WPDMA0 (0x54000000 -> BAR0+0x2000).
     * Keep the existing bits and verify NEED_REINIT was set. */
    DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_DUMMY_REINIT,
                          MT7922_WFDMA_DUMMY_CR, 0UL);
    if (!IsValidMmio32Offset(MT7922_WFDMA_DUMMY_CR)) {
        status = MT7922_IOCTL_STATUS_DMA_PROGRAM_FAIL;
        goto fail;
    }
    glo = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA_DUMMY_CR);
    DmaMmioWrite32(gDmaRuntime.bar0_linear, MT7922_WFDMA_DUMMY_CR,
                   glo | MT7922_WFDMA_NEED_REINIT);
    if ((DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA_DUMMY_CR) &
         MT7922_WFDMA_NEED_REINIT) == 0UL) {
        if (p != 0) p->ulMmioValue =
            DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA_DUMMY_CR);
        status = MT7922_IOCTL_STATUS_DMA_PROGRAM_FAIL;
        goto fail;
    }

    gDmaRuntime.running = 1;
    p->ulDmaRingMask = MT7922_DMA_RING_MASK_ALL;
    p->ulDmaGloCfg = DmaMmioRead32(gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG);
    p->ulDmaLastError = MT7922_IOCTL_STATUS_OK;
    p->ulStage = MT7922_PCI_STAGE_NONE;
    DmaReportState(p);
    return MT7922_IOCTL_STATUS_OK;

fail:
    p->ulDmaLastError = status;
    if (gDmaRuntime.bar0_linear != 0) {
        p->ulWfdma0RstValue = DmaMmioRead32(gDmaRuntime.bar0_linear,
                                           MT7922_WFDMA0_RST);
        p->ulWfdma0GloCfgExt0 = DmaMmioRead32(gDmaRuntime.bar0_linear,
                                              MT7922_WFDMA0_GLO_CFG_EXT0);
        p->ulDmaGloCfg = DmaMmioRead32(gDmaRuntime.bar0_linear,
                                       MT7922_WFDMA0_GLO_CFG);
        p->ulDmaPciCommandAfter = 0UL;
        if (PciReadConfig(gDmaRuntime.bdf, PCI_COMMAND, 2,
                          &p->ulDmaPciCommandAfter) != 0)
            p->ulDmaPciCommandAfter = 0xFFFFFFFFUL;
    }
    /* If any resource was acquired, try to make the engine inert before freeing.
     * On any failed stop/free the global state is deliberately retained. */
    if (status == MT7922_IOCTL_STATUS_DMA_OWNERSHIP_FAIL &&
        p->ulL1RemapRestoreStatus != MT7922_RESTORE_VERIFIED) {
        DmaReportState(p);
        return status;
    }
    if (gDmaRuntime.bar0_linear != 0 || gDmaRuntime.descriptor_pool != 0 ||
        gDmaRuntime.rx_buffer_pool != 0 || gDmaRuntime.tx_buffer_pool != 0 ||
                      gDmaRuntime.rm_created) {
        ULONG cleanupStatus;
        cleanupStatus = DmaStopHardware(p);
        if (cleanupStatus != MT7922_IOCTL_STATUS_OK) {
            p->ulDmaLastError = status;
            DmaReportState(p);
            return status;
        }
    }
    p->ulDmaLastError = status;
    DmaReportState(p);
    return status;
}


static USHORT HandlePciIoctl(MT7922_PCI_DIAG_PACKET *p)
{
    ULONG status;
    ULONG dmaConfirm;

    if (p == 0)
        return RPERR | RPERR_BADCOMMAND;

    if (p->ulMagic != MT7922_IOCTL_MAGIC ||
        p->ulVersion != MT7922_IOCTL_VERSION) {
        p->ulStatus = MT7922_IOCTL_STATUS_BAD_PACKET;
        return RPERR | RPERR_BADCOMMAND;
    }

    if (p->ulCommand != MT7922_IOCTL_COMMAND_READ_PCI_INFO &&
        p->ulCommand != MT7922_IOCTL_COMMAND_PROBE_BAR0_SIZE &&
        p->ulCommand != MT7922_IOCTL_COMMAND_TEST_RM_MAP &&
        p->ulCommand != MT7922_IOCTL_COMMAND_TEST_MMIO_READ &&
        p->ulCommand != MT7922_IOCTL_COMMAND_DMA_INITIALIZE &&
        p->ulCommand != MT7922_IOCTL_COMMAND_DMA_STOP &&
        p->ulCommand != MT7922_IOCTL_COMMAND_DMA_VERIFY) {
        p->ulStatus = MT7922_IOCTL_STATUS_BAD_COMMAND;
        return RPERR | RPERR_BADCOMMAND;
    }

    dmaConfirm = p->ulDmaConfirm;
    ClearPacketOutputs(p);
    p->ulDmaConfirm = dmaConfirm;
    if (p->ulCommand == MT7922_IOCTL_COMMAND_READ_PCI_INFO)
        status = ReadPciDiagnostics(p);
    else if (p->ulCommand == MT7922_IOCTL_COMMAND_PROBE_BAR0_SIZE)
        status = ProbeBar0Size(p);
    else if (p->ulCommand == MT7922_IOCTL_COMMAND_TEST_RM_MAP)
        status = TestResourceManagerMap(p);
    else if (p->ulCommand == MT7922_IOCTL_COMMAND_TEST_MMIO_READ)
        status = TestMmioRead(p);
    else if (p->ulCommand == MT7922_IOCTL_COMMAND_DMA_INITIALIZE)
        status = DmaInitializeHardware(p);
    else if (p->ulCommand == MT7922_IOCTL_COMMAND_DMA_VERIFY)
        status = DmaVerifyOnly(p);
    else
        status = DmaStopHardware(p);

    p->ulStatus = status;
    return (status == MT7922_IOCTL_STATUS_OK) ? 0 : (RPERR | RPERR_GENERAL);
}

/* ---- R0.9.5.0: XWLAN / GenMAC-compatible interface --------------------- */
/* LANNUMBER: position of our module in BINDINGS of the TCP/IP section
   (DRIVERNAME = TCPIP$). Param records: USHORT type, USHORT length, data. */
static void XwFindLanNumber(struct ModCfg *head, struct ModCfg *own)
{
    struct ModCfg *m = head;
    ULONG n, k;
    for (n = 0UL; m != 0 && n < 64UL; ++n) {
        struct KeywordEntry *ke = FindKey(m, "DRIVERNAME");
        if (ke != 0 && NdisNameIs(GetConfigString(ke), "TCPIP$")) {
            struct KeywordEntry *b = FindKey(m, "BINDINGS");
            const UCHAR *p;
            if (b == 0) return;
            p = (const UCHAR *)&b->Params[0];
            for (k = 0UL; k < (ULONG)b->NumParams && k < 8UL; ++k) {
                const struct Param *pr = (const struct Param *)p;
                if (pr->ParamType == 1U && NdisNameIs((const char *)(p + sizeof(struct Param)), own->ModName)) {
                    gXw.lan_number = k;
                    return;
                }
                if (pr->ParamLen > 64U) return;      /* defensive: malformed image */
                p += sizeof(struct Param) + pr->ParamLen;
            }
            return;
        }
        if (m->NextModCfg == 0) break;
        m = (struct ModCfg *)Far16ToFlat((void FAR16DATA *)m->NextModCfg);
    }
}

/* R0.9.5.1: XWLAN clock (about one tick per second while XWLAN is ready),
 * used to rate-limit scans requested by the Wireless LAN Monitor. */
#define MT7922_XW_SCAN_MIN_SECONDS 120UL   /* R0.9.5.2: a full sweep takes about 35 s */
static volatile ULONG gXwClock;
static ULONG gXwLastScan;
static int gXwClockArmed;
static volatile int gXwScanning;
static ULONG gXwLight, gXwScanSkipped;
static const UCHAR kXwRsnIe[22] = {
    0x30, 0x14, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00,
    0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x02, 0x00, 0x00 };

/* R0.9.5.4: no timer of its own any more. G14 R0.9.5.2/R0.9.5.3: while the
 * 1-s XWLAN clock timer was registered, every other Dev32Help_TickCount was
 * refused, so all waits of the join returned at once (ROC grant and the AP's
 * auth answer arrived after the attempt had already failed; XWLAN scans
 * ended with rc -6 timer failure). The worker (MT7922FWLOAD /XWLAND, /GMTEST,
 * /GMCONNECT) passes its wall-clock time in seconds (ulTimeoutMs field)
 * with operations 14 and 15. */
static ULONG gXwSecBase;
static void XwClockSet(ULONG sec)
{
    if (sec == 0UL) return;
    if (!gXwClockArmed) { gXwSecBase = sec; gXwClockArmed = 1; }
    gXwClock = (sec >= gXwSecBase) ? sec - gXwSecBase : 0UL;
}

static void XwClockStop(void)
{
    gXwClockArmed = 0;
}

/* BSSID_LIST_SCAN: sweep with a short dwell; the list stays until the scan
 * has completed (XwCompactBss). At most one scan every 30 s, never while a
 * session exists (the AP's channel is kept). */
/* R0.9.5.1: long jobs never run in the XWLAN thread (the widget lives in the
 * Workplace Shell: a request that waits for seconds freezes the desktop).
 * XWLAN only queues them; MT7922FWLOAD /XWLAND (or /GMTEST, /GMCONNECT)
 * executes them with operation 15 in its own thread. */
#define MT7922_XW_JOB_NONE 0UL
#define MT7922_XW_JOB_SCAN 1UL
#define MT7922_XW_JOB_JOIN 2UL
static UCHAR gXwJobSsid[32], gXwJobBssid[6];
static ULONG gXwJobSsidLen;
static ULONG gXwWorkCalls, gXwJobsDone;
static ULONG gXwJoinRetries;           /* R0.9.5.3 */
#define gJoinAbort (gXwJob == MT7922_XW_JOB_NONE ? 0UL : 1UL)   /* a new request is queued */

static int XwScanNow(void)
{
    int rc;
    if (!gDmaRuntime.running) return -1;
    if (gSta.active) return 0;
    /* R0.9.5.2: the proven 1-s dwell (G14 R0.9.5.1: the 120 ms dwell ended
       with a bad RX descriptor, rc -2, and the receive path stalled) */
    gXwScanning = 1;
    gScanKeepTable = 1UL;
    rc = DmaRunDualBandScan(0, 0UL);
    gScanKeepTable = 0UL;
    gXwScanning = 0;
    gXwLastScan = gXwClock;
    return rc;
}

static int XwScanRequest(void)
{
    if (!gDmaRuntime.running) return -1;
    if (gSta.active) return 0;
    if (gXwJob != MT7922_XW_JOB_NONE) return 0;     /* a job is already queued */
    if (gXwClockArmed && gXwClock - gXwLastScan < MT7922_XW_SCAN_MIN_SECONDS) {
        ++gXwScanSkipped;
        return 0;
    }
    gXwJob = MT7922_XW_JOB_SCAN;
    return 0;
}

/* One internal operation-13 call with the request built in pkt->payload. */
static int XwStaCall(ULONG sub)
{
    MT7922_FW_IOCTL_PACKET *pk = &gDualBandChannelPacket;
    MT7922_STA_REQUEST *rq = (MT7922_STA_REQUEST *)pk->payload;
    UCHAR *copy;
    int rc;
    rq->ulMagic = MT7922_STA_MAGIC;
    pk->ulMagic = MT7922_FW_IOCTL_MAGIC;
    pk->ulVersion = MT7922_FW_IOCTL_VERSION;
    pk->ulOperation = MT7922_FW_IOCTL_OP_STA;
    pk->ulFwCommand = sub;
    pk->ulPayloadLength = (ULONG)sizeof(MT7922_STA_REQUEST);
    rc = DmaRunSta(pk);
    /* no key material stays behind in the workspace or the host-page copy */
    copy = DmaHostArea(MT7922_HOST_OFF_REQUEST);
    if (copy != 0) memset(((MT7922_STA_REQUEST *)copy)->key, 0, 32U);
    memset(pk, 0, sizeof(*pk));
    return rc;
}

static void XwStaRequestInit(void)
{
    MT7922_STA_REQUEST *rq = (MT7922_STA_REQUEST *)gDualBandChannelPacket.payload;
    memset(&gDualBandChannelPacket, 0, sizeof(gDualBandChannelPacket));
    rq->ulMagic = MT7922_STA_MAGIC;
    rq->ulChannel = gSta.channel;
    rq->ulApWcid = 1UL;
    rq->ulBssWcid = 19UL;
    rq->ulTimeoutMs = 500UL;
    rq->ulRocMs = 120000UL;
}

static int XwLeave(void)
{
    int rc;
    if (!gSta.active || DmaHostArea(0) == 0) return 0;
    XwStaRequestInit();
    rc = XwStaCall(MT7922_STA_OP_STOP);
    gXw.assoc_ie_length = 0UL;
    gXw.aid = 0UL;
    return rc;
}

/* SET SSID: strongest WPA2-PSK/CCMP network with that SSID (BSSID if set),
 * monitor context on its channel, then auth + assoc (operation 13 START).
 * The timer service runs from here on and queues the EAPOL frames for
 * wpa_supplicant (OID 0C/0D). */
static int XwJoin(const MTXW_U8 *ssid, MTXW_U32 n, const MTXW_U8 *bssid)
{
    static const UCHAR zero[6] = { 0, 0, 0, 0, 0, 0 };
    MT7922_STA_REQUEST *rq;
    const MT7922_RX_BEACON_INFO *b = 0;
    ULONG i;
    int attempt;
    ULONG stage = 0UL, authSeen = 0UL;
    int rc, anyBssid = (bssid == 0 || memcmp(bssid, zero, 6U) == 0 ||
                        memcmp(bssid, "\xFF\xFF\xFF\xFF\xFF\xFF", 6U) == 0);
    if (!gXwlanReady || !gDmaRuntime.running || DmaHostArea(0) == 0 || n == 0UL || n > 32UL) return -1;
    if (gSta.active) (void)XwLeave();
    for (i = 0UL; i < gDualBandScanCount && i < MT7922_SCAN_RESULT_CAPACITY; ++i) {
        const MT7922_RX_BEACON_INFO *c = &gDualBandScanResults[i];
        if (c->hidden_ssid || c->ssid_length != n || memcmp(c->ssid, ssid, n) != 0) continue;
        if (!c->rsn_present || !c->wpa2_psk || !c->ccmp_pairwise || c->rsn_mfpr) continue;
        if (!anyBssid && memcmp(c->bssid, bssid, 6U) != 0) continue;
        if (b == 0 || (c->signal_valid && (!b->signal_valid || c->rssi_dbm > b->rssi_dbm))) b = c;
    }
    if (b == 0) return -2;                          /* not in the list / not WPA2-PSK */
    for (attempt = 0; attempt < 2; ++attempt) {
        if (attempt != 0) ++gXwJoinRetries;            /* R0.9.5.3: one more START */
        /* monitor context on the target channel (as MT7922FWLOAD before START) */
        memset(&gDualBandChannelPacket, 0, sizeof(gDualBandChannelPacket));
        gDualBandChannelPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        gDualBandChannelPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        gDualBandChannelPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
        gDualBandChannelPacket.ulFwCommand = b->channel;
        gDualBandChannelPacket.ulTimeoutMs = 1000UL;
        (void)DmaRunRxProbe(&gDualBandChannelPacket, b->channel, 1000UL, 1, 0);
        if (!gDmaRuntime.rx_monitor_context_valid) return -3;
        XwStaRequestInit();
        rq = (MT7922_STA_REQUEST *)gDualBandChannelPacket.payload;
        rq->ulChannel = b->channel;
        rq->ulSsidLength = n;
        rq->ulDataLength = (ULONG)sizeof(kXwRsnIe);
        rq->ulRcpi = b->signal_valid ? b->rcpi : 0UL;
        memcpy(rq->ownMac, gXwMac, 6U);
        memcpy(rq->bssid, b->bssid, 6U);
        memcpy(rq->ssid, ssid, n);
        memcpy(rq->data, kXwRsnIe, sizeof(kXwRsnIe));
        rc = XwStaCall(MT7922_STA_OP_START);
        stage = gStaResult.ulStage;
        authSeen = gStaResult.ulAuthSeen;
        if (rc == 0 && stage == MT7922_STA_STAGE_CONNECTED) break;
        if (gSta.active) (void)XwLeave();
        /* repeat only an authentication without any answer (the AP may have
           been busy or the channel not yet held); everything else is final */
        if (stage != MT7922_STA_STAGE_AUTH || authSeen != 0UL || gJoinAbort != 0UL)
            return (rc != 0) ? rc : -4;
    }
    if (rc != 0 || stage != MT7922_STA_STAGE_CONNECTED)
        return (rc != 0) ? rc : -4;
    /* IEs of our Association Request for ASSOCIATION_INFORMATION */
    gXw.assoc_ie[0] = 0U;
    gXw.assoc_ie[1] = (UCHAR)n;
    memcpy(gXw.assoc_ie + 2, ssid, n);
    memcpy(gXw.assoc_ie + 2 + n, kXwRsnIe, sizeof(kXwRsnIe));
    gXw.assoc_ie_length = 2UL + n + (ULONG)sizeof(kXwRsnIe);
    gXw.aid = gStaResult.ulAid;
    gSta.aid = gStaResult.ulAid;
    rc = DmaLinkStartService();                     /* EAPOL frames now arrive by timer */
    if (rc != 0) { (void)XwLeave(); return rc; }
    return 0;
}

static int XwJoinRequest(const MTXW_U8 *ssid, MTXW_U32 n, const MTXW_U8 *bssid)
{
    if (!gXwlanReady || !gDmaRuntime.running || n == 0UL || n > 32UL) return -1;
    memcpy(gXwJobSsid, ssid, n);
    gXwJobSsidLen = n;
    if (bssid != 0) memcpy(gXwJobBssid, bssid, 6U); else memset(gXwJobBssid, 0, 6U);
    gXwJob = MT7922_XW_JOB_JOIN;                     /* replaces a queued scan */
    return 0;
}

static int XwLeaveRequest(void)
{
    if (gXwJob == MT7922_XW_JOB_JOIN) gXwJob = MT7922_XW_JOB_NONE;
    return XwLeave();                                 /* deauth + cleanup: short */
}

/* OID 0D: next EAPOL frame from the AP in Ethernet form. */
static MTXW_U32 XwEapolGet(MTXW_U8 *out, MTXW_U32 cap)
{
    ULONG slot, len;
    if (!gSta.active || gSta.eapolCount == 0UL) return 0UL;
    slot = gSta.eapolHead;
    len = gSta.eapolLen[slot];
    if (cap < 14UL + len) return 0UL;
    memcpy(out, gSta.ownMac, 6U);
    memcpy(out + 6, gSta.bssid, 6U);
    out[12] = 0x88U; out[13] = 0x8EU;
    memcpy(out + 14, gSta.eapol[slot], len);
    gSta.eapolHead = (gSta.eapolHead + 1UL) % MT7922_STA_EAPOL_SLOTS;
    --gSta.eapolCount;
    return 14UL + len;
}

/* OID 0E: EAPOL frame from wpa_supplicant (Ethernet form) to the AP. */
static int XwEapolSend(const MTXW_U8 *eth, MTXW_U32 len)
{
    MT7922_STA_REQUEST *rq;
    if (!gSta.active || DmaHostArea(0) == 0 || len < 18UL || len - 14UL > MT7922_STA_DATA_MAX) return -1;
    XwStaRequestInit();
    rq = (MT7922_STA_REQUEST *)gDualBandChannelPacket.payload;
    if (gSta.linkState == MT7922_STA_LINK_UP) {
        /* R0.9.5.2: after the handshake EAPOL (group key) is sent encrypted */
        if (len > MT7922_STA_DATA_MAX) return -1;
        rq->ulDataLength = len;
        memcpy(rq->data, eth, len);
        return XwStaCall(MT7922_STA_OP_DATA_TX);
    }
    rq->ulDataLength = len - 14UL;
    rq->ulFlags = gSta.persistent ? MT7922_STA_FLAG_NO_WAIT : 0UL;
    memcpy(rq->data, eth + 14, len - 14UL);
    return XwStaCall(MT7922_STA_OP_EAPOL_TX);
}

/* ADD_KEY: pairwise TK -> AP WCID, group key -> BSS WCID; with both keys the
 * link opens and is handed to NDIS exactly like LINK_KEEP (ROC released). */
static int XwAddKey(int pairwise, MTXW_U32 index, const MTXW_U8 *key, MTXW_U32 keyLength)
{
    MT7922_STA_REQUEST *rq;
    int rc;
    if (!gSta.active || DmaHostArea(0) == 0 || keyLength != 16UL || index > 3UL) return -1;
    XwStaRequestInit();
    rq = (MT7922_STA_REQUEST *)gDualBandChannelPacket.payload;
    rq->ulKeyPairwise = pairwise ? 1UL : 0UL;
    rq->ulKeyIndex = pairwise ? 0UL : index;
    rq->ulKeyLength = keyLength;
    memcpy(rq->key, key, keyLength);
    rc = XwStaCall(MT7922_STA_OP_SET_KEY);
    if (rc == 0 && gSta.linkState == MT7922_STA_LINK_UP) {
        if (gSta.rocActive) {
            memset(&gDualBandChannelPacket, 0, sizeof(gDualBandChannelPacket));
            rc = DmaStaRocRelease(&gDualBandChannelPacket);
        }
        if (rc == 0) rc = DmaLinkStartService();
        if (rc == 0) DmaNdisLinkUp();
    }
    return rc;
}

static void XwRefresh(void)
{
    ULONG i;
    gXw.hw_ready = (gXwlanReady && gDmaRuntime.running) ? 1UL : 0UL;
    gXw.associated = (gSta.active && gStaResult.ulAssocSeen && gStaResult.ulAssocStatus == 0UL &&
                      gStaResult.ulDeauthSeen == 0UL && !gSta.lost) ? 1UL : 0UL;
    gXw.link_up = (gXw.associated && gSta.linkState == MT7922_STA_LINK_UP) ? 1UL : 0UL;
    gXw.mac_valid = gXwlanReady ? 1UL : 0UL;
    memcpy(gXw.mac, gXwMac, 6U);
    gXw.channel = gSta.channel;
    memcpy(gXw.bssid, gSta.bssid, 6U);
    memcpy(gXw.ssid, gSta.ssid, 32U);
    gXw.ssid_length = gSta.ssidLen;
    gXw.tx_rate_100bps = 1440000UL;          /* nominal HT20 MCS15, no rate report yet */
    gXw.rssi_dbm = -60L;
    for (i = 0UL; i < gDualBandScanCount && i < MT7922_SCAN_RESULT_CAPACITY; ++i)
        if (memcmp(gDualBandScanResults[i].bssid, gSta.bssid, 6U) == 0 &&
            gDualBandScanResults[i].signal_valid)
            gXw.rssi_dbm = (long)gDualBandScanResults[i].rssi_dbm;
    gXw.eapol_waiting = gSta.active ? gSta.eapolCount : 0UL;
    gXw.bss = gDualBandScanResults;
    gXw.bss_count = (gDualBandScanCount > MT7922_SCAN_RESULT_CAPACITY) ?
                    MT7922_SCAN_RESULT_CAPACITY : gDualBandScanCount;
    gXw.rsn_ies = DmaHostArea(MT7922_HOST_OFF_RSN);
}

static void XwFillResult(void)
{
    ULONG i;
    XwRefresh();
    gStaResult.ulXwState = (gXwlanEnabled ? 1UL : 0UL) | (gXwlanReady ? 2UL : 0UL) |
                           (gXw.link_up ? 4UL : 0UL) | (gXw.associated ? 8UL : 0UL) |
                           (gXwScanning ? 16UL : 0UL);
    gStaResult.ulXwLanNumber = gXw.lan_number;
    gStaResult.ulXwGets = gXw.gets;
    gStaResult.ulXwSets = gXw.sets;
    gStaResult.ulXwUnsupported = gXw.unsupported;
    gStaResult.ulXwLastUnsupported = gXw.last_unsupported_oid;
    gStaResult.ulXwScans = gXw.scans;
    gStaResult.ulXwScanErrors = gXw.scan_errors;
    gStaResult.ulXwLastScanRc = gXw.last_scan_rc;
    gStaResult.ulXwIoctlOk = gXwIoctlOk;
    gStaResult.ulXwIoctlBad = gXwIoctlBad;
    gStaResult.ulXwWantSsidRequests = gXw.want_ssid_requests;
    gStaResult.ulXwAuthMode = gXw.auth_mode;
    gStaResult.ulXwEncryption = gXw.encryption;
    gStaResult.ulXwTraceNext = gXw.trace_next;
    gStaResult.ulXwBssCount = gDualBandScanCount;
    gStaResult.ulXwJoins = gXw.joins;
    gStaResult.ulXwJoinErrors = gXw.join_errors;
    gStaResult.ulXwLastJoinRc = gXw.last_join_rc;
    gStaResult.ulXwLeaves = gXw.leaves;
    gStaResult.ulXwEapolRx = gXw.eapol_rx;
    gStaResult.ulXwEapolTx = gXw.eapol_tx;
    gStaResult.ulXwEapolErrors = gXw.eapol_errors;
    gStaResult.ulXwKeysSet = gXw.keys_set;
    gStaResult.ulXwKeyErrors = gXw.key_errors;
    gStaResult.ulXwLight = gXwLight;
    gStaResult.ulXwScanSkipped = gXwScanSkipped;
    gStaResult.ulXwClock = gXwClock;
    gStaResult.ulXwWorkCalls = gXwWorkCalls;
    gStaResult.ulXwJoinRetries = gXwJoinRetries;     /* R0.9.5.3 */
    gStaResult.ulXwJobsDone = gXwJobsDone;
    gStaResult.ulXwJobPending = gXwJob;
    gStaResult.ulRxBadTotal = gRxBadCount[0];
    gStaResult.ulRxBadAddr = gRxBadCount[1];
    gStaResult.ulRxBadLength = gRxBadCount[2];
    gStaResult.ulRxBadIndex = gRxBadCount[3];
    memcpy(gStaResult.ulRxBadFirst, gRxBadFirst, sizeof(gRxBadFirst));
    {
        UCHAR *rk = DmaHostArea(MT7922_HOST_OFF_REKEY);
        gStaResult.ulRekeyArmed = (rk != 0 && rk[56] != 0U) ? 1UL : 0UL;
    }
    gStaResult.ulRekeyEapolRx = gSta.rekeyEapolRx;
    gStaResult.ulRekeyOk = gSta.rekeyOk;
    gStaResult.ulRekeyErrors = gSta.rekeyErrors;
    gStaResult.ulRekeyLastRc = gSta.rekeyLastRc;
    gStaResult.ulLinkLost = gSta.lost;
    gStaResult.ulLinkLostEvents = gSta.lostEvents;
    gStaResult.ulTxFailRun = gSta.failRun;
    gStaResult.ulXwOidCount = (gXw.oid_count > 22UL) ? 22UL : gXw.oid_count;
    gStaResult.ulTimerArmFails = gTimerArmFails;        /* R0.9.5.4 */
    gStaResult.ulTimerArmFailsStart = gTimerArmFailsStart;
    gStaResult.ulTimerPersistent = gSta.persistent ? 1UL : 0UL;
    gStaResult.ulXwFailCount = gXw.fail_count;          /* R0.9.5.6 */
    gStaResult.ulXwFailOid = gXw.fail_oid;
    gStaResult.ulXwFailInfo = gXw.fail_info;
    gStaResult.ulXwVersionShort = gXw.version_short;
    gStaResult.ulXwSsidRaw = gXw.ssid_raw;
    gStaResult.ulXwSsidFlags = gXw.ssid_flags;
    gStaResult.ulXwFailIo = gXwFailIo;
    gStaResult.ulXwFailParmLen = gXwFailParmLen;
    gStaResult.ulXwGetFullBuffer = gXwGetFullBuffer;
    for (i = 0UL; i < MTXW_OID_TABLE && i < 22UL; ++i) {
        ULONG ge = gXw.oids[i].gets > 0xFFFFUL ? 0xFFFFUL : gXw.oids[i].gets;
        ULONG se = gXw.oids[i].sets > 0xFFFFUL ? 0xFFFFUL : gXw.oids[i].sets;
        gStaResult.ulXwOid[i][0] = gXw.oids[i].oid;
        gStaResult.ulXwOid[i][1] = (ge << 16) | se;
        gStaResult.ulXwOid[i][2] = gXw.oids[i].last_status;
    }
    memcpy(gStaResult.xwWantSsid, gXw.want_ssid, 32U);
    for (i = 0UL; i < 8UL; ++i) {
        const MTXW_TRACE *t = &gXw.trace[(gXw.trace_next + MTXW_TRACE_ENTRIES - 8UL + i) % MTXW_TRACE_ENTRIES];
        gStaResult.xwTrace[i * 2UL] = t->oid;
        gStaResult.xwTrace[i * 2UL + 1UL] = t->info;
    }
}

static ULONG XwFromNdisStatus(MTXW_U32 s) { return (ULONG)s; }
static int XwBusyScan(void) { return 0; }

/* Category 0x99, function 0x40 (query) / 0x41 (set).
   Parameter: ULONG[4] = OID, data length, bytes returned, status.
   R0.9.5.1: while a scan holds the lock, requests are answered from the
   current state without waiting (no spinning in the monitor's thread). */
static void XwlanIoctl(REQPACKET *prp)
{
    static MTXW_HOOKS hooks, light;
    ULONG *par;
    MTXW_U32 st, bytes = 0UL, len;
    int locked;
    if ((prp->ioctl.bFunction != MTXW_IOCTL_GET && prp->ioctl.bFunction != MTXW_IOCTL_SET) ||
        prp->ioctl.pvParm == 0 || prp->ioctl.usParmLen < 8U) {
        ++gXwIoctlBad;
        prp->usStatus |= RPERR | RPERR_BADCOMMAND;
        return;
    }
    par = (ULONG *)prp->ioctl.pvParm;        /* DRV32 thunk: far16 -> flat */
    len = (ULONG)prp->ioctl.usDataLen;
    /* R0.9.5.6: a SET uses the length in parameter word 1; a GET may use the whole
       IOCTL data buffer (the kernel checked it), whatever word 1 says
       (G14 R0.9.5.5: a GENMAC_VERSION query was refused as too short) */
    if (prp->ioctl.bFunction == MTXW_IOCTL_SET) { if (par[1] < len) len = par[1]; }
    else if (par[1] < len) ++gXwGetFullBuffer;
    hooks.scan = XwScanRequest;
    hooks.eapol_get = XwEapolGet;
    hooks.join = XwJoinRequest;
    hooks.leave = XwLeaveRequest;
    hooks.eapol_send = XwEapolSend;
    hooks.add_key = XwAddKey;
    light.scan = XwBusyScan;                 /* scan already running: SUCCESS */
    /* the timer service holds the lock for microseconds: wait for it; a long
       IOCTL (scan, connect, firmware) is not waited for (light answer) */
    locked = LinkTryLock();
    if (!locked && !gLinkLockLong && !gXwScanning) { LinkLock(); locked = 1; }
    if (!locked) ++gXwLight;
    XwRefresh();
    st = mtxw_request(&gXw, locked ? &hooks : &light, prp->ioctl.bFunction == MTXW_IOCTL_SET,
                      par[0], (UCHAR *)prp->ioctl.pvData, (prp->ioctl.pvData != 0) ? len : 0UL, &bytes);
    if (locked) LinkUnlock();
    if (st != MTXW_ST_SUCCESS && st != MTXW_ST_ADAPTER_NOT_READY) {
        gXwFailIo = (par[1] & 0xFFFFUL) | ((ULONG)prp->ioctl.usDataLen << 16);
        gXwFailParmLen = (ULONG)prp->ioctl.usParmLen;
    }
    ++gXwIoctlOk;
    par[1] = XwFromNdisStatus(st);            /* GenMAC also reports the status in word 1 */
    if (prp->ioctl.usParmLen >= 16U) { par[2] = bytes; par[3] = XwFromNdisStatus(st); }
}

#ifdef MT7922_HOST_TEST
/* Host test: put one network into the BSS table (with its RSN IE). */
void Mt7922HostTestAddBss(const MT7922_RX_BEACON_INFO *info, const UCHAR *rsn, ULONG rsnLength)
{
    UCHAR *area = DmaHostArea(MT7922_HOST_OFF_RSN);
    if (gDualBandScanCount >= MT7922_SCAN_RESULT_CAPACITY) return;
    if (area != 0) {
        area += gDualBandScanCount * MTXW_RSN_STRIDE;
        area[0] = (UCHAR)rsnLength;
        memcpy(area + 1, rsn, rsnLength);
    }
    gBssSeen[gDualBandScanCount] = 1U;
    gDualBandScanResults[gDualBandScanCount++] = *info;
}
void Mt7922HostTestXwScanning(int on) { gXwScanning = on; }
void Mt7922HostTestXwClock(ULONG seconds) { gXwClock += seconds; }
void Mt7922HostTestClearJournal(void) { gDmaRuntime.journal_count = 0UL; }
#endif

/* R0.9.5.2: group key renewal for sessions set up by MT7922FWLOAD (driver
 * holds KCK|KEK, operation 13 sub 12). With XWLAN the frames stay queued
 * for wpa_supplicant instead. Returns 1 when a frame was handled. */
static int XwRekeyStep(void)
{
    static UCHAR frame[MT7922_STA_EAPOL_MAX], reply[160], gtk[32];
    UCHAR *rk = DmaHostArea(MT7922_HOST_OFF_REKEY);
    MT7922_STA_REQUEST *rq;
    ULONG slot, len, olen = 0UL, glen = 0UL, gidx = 0UL;
    int have, r, rc;
    if (rk == 0 || rk[56] == 0U || !gSta.active || gSta.linkState != MT7922_STA_LINK_UP ||
        gSta.eapolCount == 0UL) return 0;
    slot = gSta.eapolHead;
    len = gSta.eapolLen[slot];
    memcpy(frame, gSta.eapol[slot], len);
    gSta.eapolHead = (gSta.eapolHead + 1UL) % MT7922_STA_EAPOL_SLOTS;
    --gSta.eapolCount;
    have = rk[60] != 0U;
    r = mt7922_wpa_group_rx_ver((MT7922_FW_U16)((rk[61] & 0x80U) ? (rk[61] & 7U) : 2U),
                                rk, rk + 48, &have, frame, len, reply, sizeof(reply), &olen,
                                gtk, &glen, &gidx);   /* R0.9.9.3: SAE / PSK-SHA256 use CMAC */
    rk[60] = (UCHAR)(have ? 1U : 0U);
    gSta.rekeyLastRc = (ULONG)r;
    if (r != 1) {
        if (r < 0) ++gSta.rekeyErrors;
        memset(gtk, 0, sizeof(gtk));
        return 1;
    }
    /* message 2/2, encrypted like every data frame */
    XwStaRequestInit();
    rq = (MT7922_STA_REQUEST *)gDualBandChannelPacket.payload;
    memcpy(rq->data, gSta.bssid, 6U);
    memcpy(rq->data + 6, gSta.ownMac, 6U);
    rq->data[12] = 0x88U; rq->data[13] = 0x8EU;
    memcpy(rq->data + 14, reply, olen);
    rq->ulDataLength = 14UL + olen;
    rc = XwStaCall(MT7922_STA_OP_DATA_TX);
    if (rc == 0 && glen == 16UL) {
        XwStaRequestInit();
        rq = (MT7922_STA_REQUEST *)gDualBandChannelPacket.payload;
        rq->ulKeyPairwise = 0UL;
        rq->ulKeyIndex = gidx;
        rq->ulKeyLength = 16UL;
        memcpy(rq->key, gtk, 16U);
        rc = XwStaCall(MT7922_STA_OP_SET_KEY);
    } else if (rc == 0) rc = -10;
    memset(gtk, 0, sizeof(gtk));
    if (rc == 0) ++gSta.rekeyOk; else { ++gSta.rekeyErrors; gSta.rekeyLastRc = (ULONG)rc; }
    return 1;
}

/* FW IOCTL op 15: run the queued XWLAN job in the caller's thread. */
static USHORT XwWorkOp(MT7922_FW_IOCTL_PACKET *p)
{
    ULONG job = gXwJob;
    int rc = 0;
    ++gXwWorkCalls;
    XwClockSet(p->ulTimeoutMs);                         /* R0.9.5.4 */
    if (job == MT7922_XW_JOB_NONE) gLinkLockLong = 0;   /* idle poll of the worker: short */
    p->ulResult = 0UL;
    if (!gDmaRuntime.running || (!gXwlanReady && !gSta.persistent)) {
        p->ulStatus = MT7922_FW_IOCTL_STATUS_INTERNAL;   /* worker ends (after /LINKDOWN) */
        return RPERR | RPERR_GENERAL;
    }
    gXwJob = MT7922_XW_JOB_NONE;
    if (job == MT7922_XW_JOB_SCAN) {
        rc = XwScanNow();
        gXw.last_scan_rc = (MTXW_U32)rc;
        if (rc != 0) ++gXw.scan_errors;
    } else if (job == MT7922_XW_JOB_JOIN) {
        rc = XwJoin(gXwJobSsid, gXwJobSsidLen, gXwJobBssid);
        gXw.last_join_rc = (MTXW_U32)rc;
        if (rc != 0) ++gXw.join_errors;
    }
    if (job != MT7922_XW_JOB_NONE) ++gXwJobsDone;
    if (job == MT7922_XW_JOB_NONE && XwRekeyStep()) job = 3UL;   /* R0.9.5.2 */
    p->ulResult = job;
    p->ulRxProbeStage = (ULONG)rc;
    p->ulStatus = MT7922_FW_IOCTL_STATUS_OK;
    return 0;
}

/* FW IOCTL op 14: MT7922FWLOAD /XWLANINIT reports firmware + MAC ready. */
static USHORT XwReadyOp(MT7922_FW_IOCTL_PACKET *p)
{
    if (p->ulPayloadLength < 6UL) {
        gXwlanReady = 0;
        p->ulStatus = (p->ulPayloadLength == 0UL) ? MT7922_FW_IOCTL_STATUS_OK : MT7922_FW_IOCTL_STATUS_BAD_LENGTH;
        return (p->ulPayloadLength == 0UL) ? 0 : (RPERR | RPERR_BADCOMMAND);
    }
    if (!gDmaRuntime.running) {
        p->ulStatus = MT7922_FW_IOCTL_STATUS_INTERNAL;
        return RPERR | RPERR_GENERAL;
    }
    memcpy(gXwMac, p->payload, 6U);
    gXwlanReady = 1;
    if (!gNdisStationSet) NdisSetStation(gXwMac);
    gXwClockArmed = 0;                        /* R0.9.5.4: clock from the worker, no timer */
    gXwClock = 0UL;
    XwClockSet(p->ulTimeoutMs);
    gXwLastScan = gXwClock;                   /* the list from /XWLANINIT is fresh */
    p->ulResult = 0UL;
    p->ulStatus = MT7922_FW_IOCTL_STATUS_OK;
    return 0;
}

/* R0.9.11.0: link snapshot for the status window - no link lock taken */
static void LinkInfoFill(MT7922_LINK_INFO *li)
{
    memset(li, 0, sizeof(*li));
    li->ulMagic = MT7922_LINK_INFO_MAGIC;
    li->ulVersion = MT7922_LINK_INFO_VERSION;
    if (!gDmaRuntime.running) li->ulState = MT7922_LINK_STATE_NO_FIRMWARE;
    else if (gSta.active && gSta.persistent && gSta.linkState == MT7922_STA_LINK_UP)
        li->ulState = MT7922_LINK_STATE_CONNECTED;
    else if (gSta.active) li->ulState = MT7922_LINK_STATE_CONNECTING;
    else li->ulState = MT7922_LINK_STATE_RADIO_ON;
    if (gSta.active) {
        li->ulChannel = gSta.channel;
        li->ulBandwidth = gBa.bw;
        li->ulStd = gBa.heNeg ? MT7922_LINK_STD_HE : gBa.vhtNeg ? MT7922_LINK_STD_VHT :
                    ((gBa.htNeg || gStaHt) ? MT7922_LINK_STD_HT : MT7922_LINK_STD_AG);
        li->ulNss = gBa.nss;
        li->ulRcpi = gStaRcpi;
        li->ulAkm = gStaAkm;
        li->ulPmf = gStaPmf ? 1UL : 0UL;
        li->ulSeconds = gSta.persistent ? gSta.svcTicks * 32UL / 1000UL : 0UL;
        li->ulSsidLength = (gSta.ssidLen <= 32UL) ? gSta.ssidLen : 32UL;
        memcpy(li->ssid, gSta.ssid, li->ulSsidLength);
        memcpy(li->bssid, gSta.bssid, 6U);
    }
    li->ulRxBytes = gNdisRxBytes;
    li->ulTxBytes = gNdisTxBytes;
    li->ulRxFrames = gNdisRx;
    li->ulTxFrames = gNdisTx;
    li->ulOwnIp = gOwnIpValid ? gOwnIp : 0UL;
    li->ulHelperState = gHelperOn ? 1UL : 0UL;
    li->ulHelperWakes = gHelperWakes;
    li->ulHelperFrames = gSpeed.ulHelperFrames;
    li->ulEigenMode = EigenModeWord();         /* R0.9.12.0 */
    li->ulChainFrames = gChainFrames;
    li->ulPollHits = gPollHits;
    li->ulChainFallback = gChainFallback;
    li->ulChainHeldAtFlush = gChainHeldAtFlush;
    li->ulPollOff = gPollOff;
}

/* R0.9.11.0: indication helper - register/unregister the event semaphore and
 * KICK (task time): service the rings and indicate, like the interrupt path */
static void HelperOp(MT7922_HELPER_PACKET *hp)
{
    hp->ulRc = 0UL;
    if (hp->ulMagic != MT7922_HELPER_MAGIC) { hp->ulRc = 1UL; return; }
    if (hp->ulOp == MT7922_HELPER_OP_REGISTER) {
        /* R0.9.12.0: refused. G14 25.11.2026: the system halted ("interner
         * Verarbeitungsfehler") seconds after SFWLSTAT /SCHNELL started, in all
         * three modes. The helper posted its semaphore from interrupt/timer
         * context and the KICK indicated to TCP/IP at task time in a foreign
         * process - both are gone. A measured gain was never shown. */
        if (gHelperOn) { gHelperOn = 0UL; (void)Dev32Help_CloseEventSem(gHelperSem); }
        gHelperPosted = 0UL;
        hp->ulRc = 4UL;
    } else if (hp->ulOp == MT7922_HELPER_OP_UNREGISTER) {
        if (gHelperOn) { gHelperOn = 0UL; (void)Dev32Help_CloseEventSem(gHelperSem); }
        gHelperPosted = 0UL;
    } else if (hp->ulOp == MT7922_HELPER_OP_KICK) {
        gHelperPosted = 0UL;                 /* R0.9.12.0: no ring service / indication from here */
    } else if (hp->ulOp != MT7922_HELPER_OP_QUERY) {
        hp->ulRc = 1UL;
    }
    hp->ulState = gHelperOn ? 1UL : 0UL;
    hp->ulWakes = gHelperWakes;
    hp->ulFrames = gSpeed.ulHelperFrames;
    hp->ulPending = gSta.rxCount;
}

static void StrategyIoctl(REQPACKET *prp)
{
    if (prp->ioctl.bCategory == MTXW_IOCTL_CATEGORY) {
        XwlanIoctl(prp);
        return;
    }
    /* R0.9.11.0: small IOCTLs without the link lock (status window, helper) */
    if (prp->ioctl.bCategory == MT7922_IOCTL_CATEGORY &&
        prp->ioctl.bFunction == MT7922_IOCTL_FUNCTION_LINKINFO) {
        if (prp->ioctl.pvData == 0 || prp->ioctl.usDataLen != sizeof(MT7922_LINK_INFO))
            prp->usStatus |= RPERR | RPERR_BADCOMMAND;
        else LinkInfoFill((MT7922_LINK_INFO *)prp->ioctl.pvData);
        return;
    }
    if (prp->ioctl.bCategory == MT7922_IOCTL_CATEGORY &&
        prp->ioctl.bFunction == MT7922_IOCTL_FUNCTION_HELPER) {
        if (prp->ioctl.pvData == 0 || prp->ioctl.usDataLen != sizeof(MT7922_HELPER_PACKET))
            prp->usStatus |= RPERR | RPERR_BADCOMMAND;
        else HelperOp((MT7922_HELPER_PACKET *)prp->ioctl.pvData);
        return;
    }
    if (prp->ioctl.bCategory != MT7922_IOCTL_CATEGORY ||
        prp->ioctl.bFunction != MT7922_IOCTL_FUNCTION_PCI_DIAGNOSTIC) {
        prp->usStatus |= RPERR | RPERR_BADCOMMAND;
        return;
    }
    /* DRV32 strategy thunk performs the FAR16-to-flat conversion. */
    /* R0.9.4.0: IOCTLs and the link timer service never touch the rings
     * at the same time (the timer skips a tick while an IOCTL runs). */
    LinkLock();
    gLinkLockLong = 1;    /* R0.9.5.1: XWLAN requests do not wait behind these */
    if (prp->ioctl.usDataLen == sizeof(MT7922_PCI_DIAG_PACKET))
        prp->usStatus |= HandlePciIoctl(prp->ioctl.pvData);
    else if (prp->ioctl.usDataLen == sizeof(MT7922_FW_IOCTL_PACKET))
        prp->usStatus |= HandleFirmwareIoctl(prp->ioctl.pvData);
    else
        prp->usStatus |= RPERR | RPERR_BADCOMMAND;
    gLinkLockLong = 0;
    LinkUnlock();
}

static int IsDriverOption(const char *token, unsigned int tokenLength,
                          const char *option)
{
    unsigned int i;

    if (token == 0 || option == 0)
        return 0;
    for (i = 0; i < tokenLength && option[i] != 0; ++i) {
        char a;
        char b;
        a = token[i];
        b = option[i];
        if (a >= 'a' && a <= 'z') a = (char)(a - ('a' - 'A'));
        if (b >= 'a' && b <= 'z') b = (char)(b - ('a' - 'A'));
        if (a != b)
            return 0;
    }
    return (i == tokenLength && option[i] == 0);
}

static int HasDriverOption(const char *args, const char *option)
{
    const char *p, *token;
    unsigned int length;
    if (args == 0) return 0;
    p = args;
    while (*p != 0) {
        while (*p == ' ' || *p == '\t' || *p == ',') ++p;
        if (*p == 0) break;
        token = p;
        while (*p != 0 && *p != ' ' && *p != '\t' && *p != ',') ++p;
        length = (unsigned int)(p - token);
        if (IsDriverOption(token, length, option)) return 1;
    }
    return 0;
}

/* R0.9.12.0: /NDISEIGEN = A1 + A2, /NDISEIGEN:1 = A1 only (tokens match exactly,
 * so neither switches /NDIS on and /NDISEIGENX is no option) */
static ULONG EigenParse(const char *args)
{
    if (HasDriverOption(args, "/NDISEIGEN")) return 2UL;
    if (HasDriverOption(args, "/NDISEIGEN:1")) return 1UL;
    return 0UL;
}

/* R0.9.4.0: Hardware Manager identity follows the build. MajorVer/MinorVer
 * are bytes, so R<a>.<b>.<c>.<d> is shown as a.(b*10+c) (R0.9.4.0 -> 0.94);
 * the full revision and the compile date are in the description. The date
 * is the real build date (__DATE__ of this compilation). */
static char gRmDescript[72];
static void DriverIdentityInit(void)
{
    static const char months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    const char *r = MT7922_DRIVER_REVISION_TEXT;
    const char *d = __DATE__;            /* "Mmm dd yyyy" */
    ULONG v[4] = {0UL, 0UL, 0UL, 0UL}, k = 0UL, m, day, year, i, n;
    if (*r == 'R') ++r;                  /* 1.0: "1.0 Test 2" - number up to the first blank */
    for (; *r != 0 && k < 4UL; ++r) {
        if (*r >= '0' && *r <= '9') v[k] = v[k] * 10UL + (ULONG)(*r - '0');
        else if (*r == '.') ++k;
        else break;
    }
    for (m = 0UL; m < 12UL; ++m)
        if (d[0] == months[m * 3UL] && d[1] == months[m * 3UL + 1UL] &&
            d[2] == months[m * 3UL + 2UL]) break;
    day = (d[4] == ' ' ? 0UL : (ULONG)(d[4] - '0') * 10UL) + (ULONG)(d[5] - '0');
    year = (ULONG)(d[7] - '0') * 1000UL + (ULONG)(d[8] - '0') * 100UL +
           (ULONG)(d[9] - '0') * 10UL + (ULONG)(d[10] - '0');
    gDriverStruct.MajorVer = (UCHAR)v[0];
    gDriverStruct.MinorVer = (UCHAR)((v[1] * 10UL + v[2] > 99UL) ? 99UL : v[1] * 10UL + v[2]);   /* R0.9.10.0: stays 0.99 until 1.0 */
    gDriverStruct.Date.Year = (USHORT)year;
    gDriverStruct.Date.Month = (UCHAR)(m + 1UL);
    gDriverStruct.Date.Day = (UCHAR)day;
    /* "MediaTek MT7922 PCIe WLAN R0.9.4.0 Build 2026-11-17" */
    n = 0UL;
    for (r = "MediaTek MT7922 PCIe WLAN "; *r != 0; ++r) gRmDescript[n++] = *r;
    for (r = MT7922_DRIVER_REVISION_TEXT; *r != 0 && n < 40UL; ++r) gRmDescript[n++] = *r;
    for (r = " Build "; *r != 0; ++r) gRmDescript[n++] = *r;
    gRmDescript[n++] = (char)('0' + year / 1000UL);
    gRmDescript[n++] = (char)('0' + (year / 100UL) % 10UL);
    gRmDescript[n++] = (char)('0' + (year / 10UL) % 10UL);
    gRmDescript[n++] = (char)('0' + year % 10UL);
    gRmDescript[n++] = '-';
    gRmDescript[n++] = (char)('0' + (m + 1UL) / 10UL);
    gRmDescript[n++] = (char)('0' + (m + 1UL) % 10UL);
    gRmDescript[n++] = '-';
    gRmDescript[n++] = (char)('0' + day / 10UL);
    gRmDescript[n++] = (char)('0' + day % 10UL);
    gRmDescript[n] = 0;
    for (i = 0UL; i < 10UL; ++i) gBuildDateIso[i] = gRmDescript[n - 10UL + i];
    gBuildDateIso[10] = 0;
}

static int ParseVerboseOption(const char *args)
{
    const char *p;
    const char *token;
    unsigned int length;
    int verbose;

    verbose = 0;
    if (args == 0)
        return 0;

    /* INIT args contains the DEVICE= path followed by its command-line tokens.
     * Scan all complete tokens so paths and other options cannot trigger /V. */
    p = args;
    while (*p != 0) {
        while (*p == ' ' || *p == '\t' || *p == ',')
            ++p;
        if (*p == 0)
            break;
        token = p;
        while (*p != 0 && *p != ' ' && *p != '\t' && *p != ',')
            ++p;
        length = (unsigned int)(p - token);
        if (IsDriverOption(token, length, MT7922_VERBOSE_OPTION) ||
            IsDriverOption(token, length, "/VERBOSE")) {
            verbose = 1;
            gBootPauseSec = 0UL;
        } else if (length >= 4U && token[0] == '/' && (token[1] == 'V' || token[1] == 'v') &&
                   token[2] == ':') {
            unsigned int k;
            ULONG n = 0UL;
            for (k = 3U; k < length && token[k] >= '0' && token[k] <= '9'; ++k)
                n = n * 10UL + (ULONG)(token[k] - '0');
            if (k == length) {                        /* R0.9.8.0: /V:n */
                verbose = 1;
                gBootPauseSec = (n > 30UL) ? 30UL : n;
            }
        }
        else if (IsDriverOption(token, length, "/!V") ||
                 IsDriverOption(token, length, "/!VERBOSE"))
            verbose = 0;
    }
    return verbose;
}

static ULONG EnsurePersistentRmEntry(USHORT bdf, ULONG bar0Raw,
                                     ULONG bar0High, ULONG irq, ULONG pin,
                                     MT7922_PCI_DIAG_PACKET *p)
{
    ULONG bar0Base;
    ULONG status;
    int driverCreated;

    if (gRmPersistentCreated) {
        if (gRmPersistentBdf != bdf ||
            gRmPersistentBar0 != (bar0Raw & MT7922_BAR0_ADDRESS_MASK))
            return MT7922_IOCTL_STATUS_DEVICE_ACTIVE;
        if (p != 0) {
            p->ulRmCreateDriverRc = gRmPersistentCreateDriverRc;
            p->ulRmAddMemRc = gRmPersistentAddMemRc;
            p->ulRmAddIrqRc = gRmPersistentAddIrqRc;
            p->ulRmCreateAdapterRc = gRmPersistentCreateAdapterRc;
            p->ulResourceFlags |= gRmPersistentFlags;
            p->ulResourceResult = MT7922_RM_RESULT_OK;
        }
        return MT7922_IOCTL_STATUS_OK;
    }

    bar0Base = bar0Raw & MT7922_BAR0_ADDRESS_MASK;
    if ((bar0Raw & PCI_BASE_ADDRESS_SPACE) != PCI_BASE_ADDRESS_SPACE_MEMORY ||
        (bar0Raw & PCI_BASE_ADDRESS_MEM_TYPE_MASK) != PCI_BASE_ADDRESS_MEM_TYPE_64 ||
        bar0High != 0UL || bar0Base == 0UL ||
        (bar0Base & (MT7922_BAR0_MEASURED_SIZE - 1UL)) != 0UL ||
        bar0Base > 0xFFFFFFFFUL - MT7922_BAR0_MEASURED_SIZE)
        return MT7922_IOCTL_STATUS_BAD_BAR0;
    if (irq == 0UL || irq == 0xFFUL ||
        pin < RS_PCI_INT_A || pin > RS_PCI_INT_D)
        return MT7922_IOCTL_STATUS_BAD_IRQ_ROUTE;

    driverCreated = 0;
    gRmPersistentCreateDriverRc = 0xFFFFFFFFUL;
    gRmPersistentAddMemRc = 0xFFFFFFFFUL;
    gRmPersistentAddIrqRc = 0xFFFFFFFFUL;
    gRmPersistentCreateAdapterRc = 0xFFFFFFFFUL;
    gRmPersistentFlags = 0UL;
    gDriverStruct.DrvrName = "MT7922.SYS";
    DriverIdentityInit();
    gDriverStruct.DrvrDescript = gRmDescript;
    gDriverStruct.VendorName = "MediaTek / ASUS";

    gRmPersistentCreateDriverRc = (ULONG)Rm1CreateDriver(&gDriverStruct);
    if (gRmPersistentCreateDriverRc != 0UL) {
        status = MT7922_IOCTL_STATUS_RM_DRIVER_FAIL;
        goto fail;
    }
    driverCreated = 1;
    gRmPersistentFlags |= MT7922_RM_FLAG_DRIVER_CREATED;

    gRmPersistentAddMemRc = (ULONG)Rm1AddMem(bar0Base,
                                              MT7922_BAR0_MEASURED_SIZE);
    if (gRmPersistentAddMemRc != 0UL) {
        status = MT7922_IOCTL_STATUS_RM_MEM_FAIL;
        goto fail;
    }
    gRmPersistentFlags |= MT7922_RM_FLAG_MEM_CLAIMED;

    gRmPersistentAddIrqRc = (ULONG)Rm1AddIrq((USHORT)irq, (USHORT)pin,
                                              RS_IRQ_SHARED);
    if (gRmPersistentAddIrqRc != 0UL) {
        status = MT7922_IOCTL_STATUS_RM_IRQ_FAIL;
        goto fail;
    }
    gRmPersistentFlags |= MT7922_RM_FLAG_IRQ_CLAIMED;

    gAdjunct.Adapter_Number = 0;
    gAdapterStruct.AdaptDescriptName =
        "MediaTek MT7922 PCIe WLAN (14C3:0616, ASUS G14, 03:00.0)";
    gAdapterStruct.pAdjunctList = &gAdjunct;
    gRmPersistentCreateAdapterRc = (ULONG)Rm1CreateAdapter(&gAdapterStruct);
    if (gRmPersistentCreateAdapterRc != 0UL) {
        status = MT7922_IOCTL_STATUS_RM_ADAPTER_FAIL;
        goto fail;
    }
    gRmPersistentFlags |= MT7922_RM_FLAG_ADAPTER_CREATED;
    gRmPersistentCreated = 1;
    gRmPersistentBdf = bdf;
    gRmPersistentBar0 = bar0Base;
    gRmPersistentIrq = irq;
    gRmPersistentPin = pin;

    if (p != 0) {
        p->ulRmCreateDriverRc = gRmPersistentCreateDriverRc;
        p->ulRmAddMemRc = gRmPersistentAddMemRc;
        p->ulRmAddIrqRc = gRmPersistentAddIrqRc;
        p->ulRmCreateAdapterRc = gRmPersistentCreateAdapterRc;
        p->ulResourceFlags |= gRmPersistentFlags;
        p->ulResourceResult = MT7922_RM_RESULT_OK;
    }
    return MT7922_IOCTL_STATUS_OK;

fail:
    if (driverCreated)
        Rm1Destroy(1);
    if (p != 0) {
        p->ulRmCreateDriverRc = gRmPersistentCreateDriverRc;
        p->ulRmAddMemRc = gRmPersistentAddMemRc;
        p->ulRmAddIrqRc = gRmPersistentAddIrqRc;
        p->ulRmCreateAdapterRc = gRmPersistentCreateAdapterRc;
        p->ulResourceResult = MT7922_RM_RESULT_FAILED;
        p->ulResourceFlags |= MT7922_RM_FLAG_RM_DESTROYED;
    }
    return status;
}

static ULONG RegisterHardwareManagerEntry(void)
{
    USHORT bdf;
    ULONG vendorDevice;
    ULONG subsystem;
    ULONG bar0Raw;
    ULONG bar0High;
    ULONG irq;
    ULONG pin;

    /* PciReadConfig writes only the requested width. Initialize byte-sized
     * IRQ/pin destinations so upper ULONG bytes cannot contain stack noise. */
    vendorDevice = 0UL;
    subsystem = 0UL;
    bar0Raw = 0UL;
    bar0High = 0UL;
    irq = 0UL;
    pin = 0UL;

    if (gRmPersistentCreated)
        return MT7922_IOCTL_STATUS_OK;
    bdf = PciFindDevice((USHORT)MT7922_VENDOR_ID,
                        (USHORT)MT7922_DEVICE_ID, 0);
    if (bdf == 0xFFFFU)
        return MT7922_IOCTL_STATUS_NO_DEVICE;
    if (PciReadConfig(bdf, PCI_VENDOR_ID, 4, &vendorDevice) != 0 ||
        PciReadConfig(bdf, PCI_SUBSYSTEM_VENDOR_ID, 4, &subsystem) != 0 ||
        PciReadConfig(bdf, PCI_BASE_ADDRESS_0, 4, &bar0Raw) != 0 ||
        PciReadConfig(bdf, PCI_BASE_ADDRESS_1, 4, &bar0High) != 0 ||
        PciReadConfig(bdf, PCI_INTERRUPT_LINE, 1, &irq) != 0 ||
        PciReadConfig(bdf, PCI_INTERRUPT_PIN, 1, &pin) != 0)
        return MT7922_IOCTL_STATUS_PCI_READ_FAIL;
    if ((vendorDevice & 0xFFFFUL) != MT7922_VENDOR_ID ||
        ((vendorDevice >> 16) & 0xFFFFUL) != MT7922_DEVICE_ID ||
        (subsystem & 0xFFFFUL) != MT7922_SUBVENDOR_ID ||
        ((subsystem >> 16) & 0xFFFFUL) != MT7922_SUBDEVICE_ID)
        return MT7922_IOCTL_STATUS_ID_MISMATCH;
    return EnsurePersistentRmEntry(bdf, bar0Raw, bar0High, irq, pin, 0);
}

static void ReportVerboseHardware(void)
{
    USHORT bdf;
    ULONG vendorDevice;
    ULONG subsystem;
    ULONG revision;
    ULONG vendor;
    ULONG device;
    ULONG subVendor;
    ULONG subDevice;

    iprintf("\r\nMT7922 OS/2 WLAN Treiber\r\n");
    iprintf("  (c) Sigurd Fastenrath - 2026\r\n");
    iprintf("  Treiber: %s  Revision: %s  Datum: %s\r\n",
            MT7922_DRIVER_FILE_NAME, MT7922_DRIVER_REVISION_TEXT,
            MT7922_DRIVER_BUILD_DATE);
    iprintf("  Geraetename: %s\r\n", cDevName);

    bdf = PciFindDevice((USHORT)MT7922_VENDOR_ID,
                        (USHORT)MT7922_DEVICE_ID, 0);
    if (bdf == 0xFFFF) {
        iprintf("  Hardware: MediaTek MT7922 nicht gefunden (PCI-ID %04lx:%04lx).\r\n",
                (ULONG)MT7922_VENDOR_ID, (ULONG)MT7922_DEVICE_ID);
        return;
    }

    if (PciReadConfig(bdf, PCI_VENDOR_ID, 4, &vendorDevice) != 0) {
        iprintf("  Hardware: PCI-Geraet gefunden; Konfigurationsdaten nicht lesbar.\r\n");
        iprintf("  Erwartete Hardware-ID: %04lx:%04lx\r\n",
                (ULONG)MT7922_VENDOR_ID, (ULONG)MT7922_DEVICE_ID);
        return;
    }
    vendor = vendorDevice & 0xFFFFUL;
    device = (vendorDevice >> 16) & 0xFFFFUL;

    iprintf("  Hardware gefunden: MediaTek MT7922 Wi-Fi 6E (PCIe)\r\n");
    iprintf("  Hardware-ID: %04lx:%04lx\r\n", vendor, device);
    iprintf("  PCI-Adresse: %02lx:%02lx.%lx\r\n",
            (ULONG)((bdf >> 8) & 0xFF),
            (ULONG)((bdf >> 3) & 0x1F),
            (ULONG)(bdf & 0x07));

    if (PciReadConfig(bdf, PCI_SUBSYSTEM_VENDOR_ID, 4, &subsystem) == 0) {
        subVendor = subsystem & 0xFFFFUL;
        subDevice = (subsystem >> 16) & 0xFFFFUL;
        iprintf("  Subsystem-ID: %04lx:%04lx",
                subVendor, subDevice);
        if (subVendor == (ULONG)MT7922_SUBVENDOR_ID &&
            subDevice == (ULONG)MT7922_SUBDEVICE_ID)
            iprintf(" (ASUS ROG Zephyrus G14 GA403UI)");
        else
            iprintf(" (abweichendes Subsystem)");
        iprintf("\r\n");
    } else {
        iprintf("  Subsystem-ID: nicht lesbar\r\n");
    }

    if (PciReadConfig(bdf, PCI_REVISION_ID, 1, &revision) == 0)
        iprintf("  PCI-Revision: %02lx\r\n", revision & 0xFFUL);
    else
        iprintf("  PCI-Revision: nicht lesbar\r\n");
}

static void StrategyInit(REQPACKET *prp)
{
    const char *flatArgs;
    ULONG rmStatus;

    /* strategy.h defines init_in.szArgs as a FAR16 pointer. Convert it before
     * scanning the CONFIG.SYS argument string in the 32-bit driver context. */
    flatArgs = 0;
    if (prp->init_in.szArgs != FAR16NULL)
        flatArgs = (const char *)Far16ToFlat(prp->init_in.szArgs);
    gVerboseInit = ParseVerboseOption(flatArgs);
    gNdisEnabled = HasDriverOption(flatArgs, "/NDIS");
    /* R0.9.9.1: NDIS also without /NDIS when PROTOCOL.INI has a section with
     * DriverName = MT7922$ (NAPS writes the DEVICE= line without parameters).
     * /NONDIS switches the automatic mode off. */
    gNdisAuto = (!gNdisEnabled && !HasDriverOption(flatArgs, "/NONDIS")) ? 1 : 0;
    gXwlanEnabled = HasDriverOption(flatArgs, "/XWLAN");
    /* R0.9.12.0: own receive path. GDT selectors can only be allocated at INIT. */
    gEigenLevel = EigenParse(flatArgs);
    if (gEigenLevel >= 2UL)
        gEigenSelAlloc = (Dev32Help_AllocGDTSelector(gEigenSel, MT7922_EIGEN_SELS) == 0UL) ? 1UL : 0UL;
    mtxw_init(&gXw);
    /* R0.9.9.4: the device keeps its own name MT7922$ also with /XWLAN
       (R0.9.5.0-R0.9.9.3 renamed it to the GenMAC name WRND32$). */
    DriverIdentityInit();
    /* Initialize the staged network/control framework only. This does not
     * enable data DMA, IRQs, NDIS callbacks or WLAN association. */
    (void)mt7922_network_init(&gNetworkContext, gNetworkPacketSlots,
                              MT7922_NETWORK_STATIC_SLOTS, 0xFFFFFFFFUL);
    UtSetDriverName(cDevName);
    rmStatus = RegisterHardwareManagerEntry();
    if (gNdisAuto) {
        gNdisPhase = 1UL;
        gNdisInitRc = (ULONG)NdisInit(gNdisMsgFile);
        if (gNdisInitRc == 0UL && gNdisModName[0] != 0 && (gNdisCfgFlags & 0x10UL) == 0UL) {
            gNdisEnabled = 1;                     /* our section exists: same path as /NDIS */
            NdisSetupTables();
            gNdisPhase = 2UL;
            gNdisRegRc = (ULONG)NdisRegisterDriver();
            gNdisRegistered = (gNdisRegRc == 0UL);
        }
        gNdisPhase = 0UL;
        if (gNdisEnabled) NdisSnapshotCc();
        if (gVerboseInit || gNdisEnabled)
            iprintf("MT7922 %s: NDIS automatisch (ohne /NDIS): %s (NdisInit=%lu Register=%lu)\r\n",
                    MT7922_DRIVER_REVISION_TEXT,
                    gNdisRegistered ? "registriert" : (gNdisEnabled ? "NICHT registriert" : "kein PROTOCOL.INI-Abschnitt, NDIS aus"),
                    gNdisInitRc, gNdisRegRc);
    } else if (gNdisEnabled) {
        /* R0.9.4.0: DRV32 NDIS module. NdisInit reads our PROTOCOL.INI section
         * (DriverName = MT7922$) and calls NdisDriverProcessParms. A failure
         * leaves the driver usable for MT7922FWLOAD (no NDIS binding). */
        gNdisPhase = 1UL;
        gNdisInitRc = (ULONG)NdisInit(gNdisMsgFile);
        if (gNdisInitRc == 0UL) {
            NdisSetupTables();
            gNdisPhase = 2UL;
            gNdisRegRc = (ULONG)NdisRegisterDriver();
            gNdisRegistered = (gNdisRegRc == 0UL);
        }
        gNdisPhase = 0UL;
        NdisSnapshotCc();
        iprintf("MT7922 %s: NDIS %s (NdisInit=%lu NdisRegisterDriver=%lu)\r\n",
                MT7922_DRIVER_REVISION_TEXT,
                gNdisRegistered ? "registriert" : "NICHT registriert",
                gNdisInitRc, gNdisRegRc);
        iprintf("  PROTOCOL.INI: Abschnitt [%s] (%lu x gelesen, waehrend %s)%s, Modulname beim PROTMAN: \"%s\" ID %u, NETADDRESS %s \"%s\"\r\n",
                gNdisModName[0] ? gNdisModName : "-- nicht gefunden --", gNdisParmsCalls,
                ((gNdisCfgFlags >> 8) & 3UL) == 1UL ? "NdisInit" : (((gNdisCfgFlags >> 8) & 3UL) == 2UL ? "NdisRegisterDriver" : "-"),
                (gNdisCfgFlags & 0x10UL) ? " KEIN Abschnitt mit DriverName = MT7922$" : "",
                gNdisCcName, (unsigned)AdapterCC.CcModuleID,
                (gNdisCfgFlags & 2UL) ? "gesetzt" : ((gNdisCfgFlags & 4UL) ? "UNGUELTIG" : "fehlt"),
                gNdisRawAddr);
    }
    if (gEigenLevel != 0UL)
        iprintf("MT7922 %s: eigener NDIS-Empfangsweg Stufe %lu (%s)%s\r\n",
                MT7922_DRIVER_REVISION_TEXT, gEigenLevel,
                gEigenLevel >= 2UL ? "/NDISEIGEN: Abfrage + ReceiveChain" : "/NDISEIGEN:1: nur Abfrage",
                (gEigenLevel >= 2UL && !gEigenSelAlloc) ? " - GDT-Selektoren NICHT erhalten, ReceiveLookahead bleibt" : "");
    if (gVerboseInit) {
        ReportVerboseHardware();
        if (rmStatus == MT7922_IOCTL_STATUS_OK)
            iprintf("  Hardware Manager: persistenter Resource-Manager-Adaptereintrag registriert.\r\n");
        else if (rmStatus != MT7922_IOCTL_STATUS_NO_DEVICE)
            iprintf("  Hardware Manager: Registrierung nicht moeglich, Status=%lu.\r\n", rmStatus);
        /* Start the five-second hold only AFTER the complete banner and all
         * Hardware-Manager status text have been emitted. This keeps the
         * information readable on screen during the actual boot pause. */
        if (gBootPauseSec != 0UL) {                 /* R0.9.8.0: only with /V:n */
            iprintf("  Pause %lu s (/V:%lu) ...\r\n", gBootPauseSec, gBootPauseSec);
            (void)DmaWaitTimerTicksLimit(gBootPauseSec * 32UL,
                                         gBootPauseSec * MT7922_BOOT_SPIN_PER_SEC);
        }
    }
    prp->usStatus = RPDONE;
}

static void StrategyDeinstall(REQPACKET *prp)
{
    MT7922_PCI_DIAG_PACKET packet;
    ULONG status;

    memset(&packet, 0, sizeof(packet));
    status = DmaStopHardware(&packet);
    if (status != MT7922_IOCTL_STATUS_OK) {
        prp->usStatus = RPDONE | RPERR | RPERR_GENERAL;
        return; /* Fail closed: retain the RM claim while DMA cleanup failed. */
    }
    if (gRmPersistentCreated) {
        Rm1Destroy(1);
        gRmPersistentCreated = 0;
        gRmPersistentBdf = 0xFFFFU;
        gRmPersistentBar0 = 0UL;
        gRmPersistentIrq = 0UL;
        gRmPersistentPin = 0UL;
        gRmPersistentFlags = 0UL;
    }
    prp->usStatus = RPDONE;
}

void StrategyHandler(REQPACKET *prp)
{
    prp->usStatus = RPDONE;
    switch (prp->bCommand)
    {
        case STRATEGY_INIT:
            StrategyInit(prp);
            break;
        case STRATEGY_OPEN:
        case STRATEGY_CLOSE:
        case STRATEGY_INITCOMPLETE:
        case STRATEGY_SAVERESTORE:
            /* These lifecycle notifications must not release the persistent
             * Resource Manager inventory. Only STRATEGY_DEINSTALL does that. */
            prp->usStatus = RPDONE;
            break;
        case STRATEGY_DEINSTALL:
            StrategyDeinstall(prp);
            break;
        case STRATEGY_GENIOCTL:
            StrategyIoctl(prp);
            break;
        default:
            prp->usStatus = RPDONE | RPERR | RPERR_BADCOMMAND;
            break;
    }
}

#ifdef MT7922_HOST_TEST
/* R0.9.9.7: speed state for the host test */
void Mt7922HostTestSpeed(MT7922_SPEED_INFO *out) { DmaSpeedFill(); memcpy(out, &gSpeed, sizeof(gSpeed)); }
/* R0.9.12.0: /NDISEIGEN host hooks */
ULONG Mt7922HostTestEigenParse(const char *args) { return EigenParse(args); }
void Mt7922HostTestEigenSet(ULONG level)
{
    gEigenLevel = level;
    if (level >= 2UL && !gEigenSelAlloc)
        gEigenSelAlloc = (Dev32Help_AllocGDTSelector(gEigenSel, MT7922_EIGEN_SELS) == 0UL) ? 1UL : 0UL;
    if (gSta.persistent) EigenSelMap(); else gEigenSelReady = 0UL;
}
void Mt7922HostTestEigenDropSel(void) { gEigenSelAlloc = 0UL; gEigenSelReady = 0UL; }
void Mt7922HostTestEigenFlush(void)
{
    /* EigenFlush as in DmaLinkFlush; afterwards the host test returns the slots
     * itself (DmaLinkFlush re-initialises the whole pool instead). */
    ULONG i, tok[MT7922_LINK_POOL_SLOTS], n = 0UL;
    for (i = 0UL; i < MT7922_LINK_POOL_SLOTS; ++i)
        if (gChainState[i] == MT7922_CHAIN_IN_CALL || gChainState[i] == MT7922_CHAIN_HELD)
            tok[n++] = ((ULONG)gChainGen[i] << 16) | i;
    EigenFlush();
    for (i = 0UL; i < n; ++i) (void)mtpkt_rx_release(&gNetworkContext.packet_pool, tok[i]);
}
void Mt7922HostTestEigenInfoReset(void) { gEigenInfoMode = 0UL; }
ULONG Mt7922HostTestEigenInfoRaw(void) { return gEigenInfoRaw; }
void Mt7922HostTestLinkService(void) { if (LinkTryLock()) { DmaReoTimeout(); DmaBaService(); LinkUnlock(); } }
void Mt7922HostTestTicks(ULONG add) { gSta.svcTicks += add; }
/* 1.0 Test 3: receive stall watchdog - secs seconds with TX ACKs moving and
 * AP frames moving (apMoves) or frozen; returns events/rescued/dead/secs */
void Mt7922HostTestRxStall(ULONG secs, int apMoves, ULONG mode, ULONG out[4])
{
    int act = gSta.active, per = gSta.persistent;
    ULONG run = gDmaRuntime.running, asr = gDmaRuntime.firmware_asserted, md = gIrqMode, s2, t;
    gSta.active = 1; gSta.persistent = 1; gDmaRuntime.running = 1UL; gDmaRuntime.firmware_asserted = 0UL;
    gIrqMode = mode;
    for (s2 = 0UL; s2 < secs; ++s2) {
        ++gStaResult.ulTxAckOk;
        if (apMoves) ++gStaResult.ulApFrames;
        for (t = 0UL; t < 31UL; ++t) DmaRxStallCheck();
    }
    out[0] = gRxStallEvents; out[1] = gRxStallRescued; out[2] = gRxDead; out[3] = gRxStallSecs;
    gSta.active = act; gSta.persistent = per; gDmaRuntime.running = run; gDmaRuntime.firmware_asserted = asr;
    gIrqMode = md;
}
/* R0.9.9.8: occupy / give back packet slots (frames in flight in TCP/IP, a send) */
static ULONG gHostGrab[MT7922_LINK_POOL_SLOTS];
static ULONG gHostGrabCount;
ULONG Mt7922HostTestPoolGrab(ULONG n)
{
    UCHAR *b;
    while (n-- != 0UL && gHostGrabCount < MT7922_LINK_POOL_SLOTS &&
           mtpkt_acquire(&gNetworkContext.packet_pool, &gHostGrab[gHostGrabCount], &b) == 0)
        ++gHostGrabCount;
    return mtpkt_free_count(&gNetworkContext.packet_pool);
}
void Mt7922HostTestPoolRelease(void)
{
    while (gHostGrabCount != 0UL)
        (void)mtpkt_cancel(&gNetworkContext.packet_pool, gHostGrab[--gHostGrabCount]);
}
#endif
