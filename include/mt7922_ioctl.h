/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_IOCTL_H
#define MT7922_IOCTL_H

/* MT7922 IOCTL ABI: PCI diagnostics v19; firmware transport v13 includes 35 MAC-init result records. */
#ifdef __WATCOMC__
typedef unsigned long MT7922_U32;
#else
#include <stdint.h>
typedef uint32_t MT7922_U32;
#endif

typedef char MT7922_U32_must_be_32_bits[(sizeof(MT7922_U32) == 4) ? 1 : -1];

#define MT7922_IOCTL_CATEGORY                  0xA6u
#define MT7922_IOCTL_FUNCTION_PCI_DIAGNOSTIC   0x41u
/* R0.9.11.0: two small IOCTLs that never take the link lock (no effect on the data path) */
#define MT7922_IOCTL_FUNCTION_LINKINFO         0x43u  /* data = MT7922_LINK_INFO (out) - status window */
#define MT7922_IOCTL_FUNCTION_HELPER           0x44u  /* data = MT7922_HELPER_PACKET (in/out) - indication helper */
#define MT7922_IOCTL_MAGIC                     0x4D543232UL
#define MT7922_IOCTL_VERSION                   19UL
#define MT7922_IOCTL_COMMAND_READ_PCI_INFO     1UL
#define MT7922_IOCTL_COMMAND_PROBE_BAR0_SIZE   2UL
#define MT7922_IOCTL_COMMAND_TEST_RM_MAP       3UL
#define MT7922_IOCTL_COMMAND_TEST_MMIO_READ    4UL
#define MT7922_IOCTL_COMMAND_DMA_INITIALIZE    5UL
#define MT7922_IOCTL_COMMAND_DMA_STOP          6UL
#define MT7922_IOCTL_COMMAND_DMA_VERIFY        7UL

#define MT7922_IOCTL_STATUS_OK                 0UL
#define MT7922_IOCTL_STATUS_BAD_PACKET         1UL
#define MT7922_IOCTL_STATUS_BAD_COMMAND        2UL
#define MT7922_IOCTL_STATUS_NO_DEVICE          3UL
#define MT7922_IOCTL_STATUS_PCI_READ_FAIL      4UL
#define MT7922_IOCTL_STATUS_PCI_WRITE_FAIL     5UL
#define MT7922_IOCTL_STATUS_DEVICE_ACTIVE      6UL
#define MT7922_IOCTL_STATUS_NOT_64BIT_MEMORY   7UL
#define MT7922_IOCTL_STATUS_BAD_BAR_MASK       8UL
#define MT7922_IOCTL_STATUS_RESTORE_FAIL       9UL
#define MT7922_IOCTL_STATUS_ID_MISMATCH        10UL
#define MT7922_IOCTL_STATUS_BAD_HEADER_TYPE    11UL
#define MT7922_IOCTL_STATUS_BAD_IRQ_ROUTE      12UL
#define MT7922_IOCTL_STATUS_BAD_BAR0           13UL
#define MT7922_IOCTL_STATUS_RM_DRIVER_FAIL     14UL
#define MT7922_IOCTL_STATUS_RM_MEM_FAIL        15UL
#define MT7922_IOCTL_STATUS_RM_IRQ_FAIL        16UL
#define MT7922_IOCTL_STATUS_RM_ADAPTER_FAIL   17UL
#define MT7922_IOCTL_STATUS_MAP_FAIL           18UL
#define MT7922_IOCTL_STATUS_UNMAP_FAIL         19UL
#define MT7922_IOCTL_STATUS_NO_PM_CAP          20UL
#define MT7922_IOCTL_STATUS_PM_NOT_D0          21UL
#define MT7922_IOCTL_STATUS_BAD_MMIO_RANGE     22UL
#define MT7922_IOCTL_STATUS_COMMAND_ENABLE_FAIL 23UL
#define MT7922_IOCTL_STATUS_COMMAND_RESTORE_FAIL 24UL
#define MT7922_IOCTL_STATUS_MMIO_READ_FAIL     25UL
#define MT7922_IOCTL_STATUS_L1_REMAP_FAIL      26UL
#define MT7922_IOCTL_STATUS_L1_RESTORE_FAIL    27UL
#define MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL  28UL
#define MT7922_IOCTL_STATUS_DMA_CONFIRM_REQUIRED 29UL
#define MT7922_IOCTL_STATUS_DMA_ALLOC_FAIL     30UL
#define MT7922_IOCTL_STATUS_DMA_LAYOUT_FAIL    31UL
#define MT7922_IOCTL_STATUS_DMA_OWNERSHIP_FAIL 32UL
#define MT7922_IOCTL_STATUS_DMA_BUSY_TIMEOUT   33UL
#define MT7922_IOCTL_STATUS_DMA_PROGRAM_FAIL   34UL
#define MT7922_IOCTL_STATUS_DMA_START_FAIL     35UL
#define MT7922_IOCTL_STATUS_DMA_STOP_FAIL      36UL
#define MT7922_IOCTL_STATUS_WFSYS_RESET_FAIL   37UL
#define MT7922_IOCTL_STATUS_PCIE_PM_SET_FAIL   38UL
#define MT7922_IOCTL_STATUS_PCIE_PM_RESTORE_FAIL 39UL
#define MT7922_IOCTL_STATUS_DMA_ADDRESS_FAIL   40UL
#define MT7922_IOCTL_STATUS_DMA_IOMMU_UNSAFE   41UL
#define MT7922_IOCTL_STATUS_PCIE_LPCTL_OWNERSHIP_FAIL 42UL
#define MT7922_IOCTL_STATUS_ASIC_ID_READ_FAIL      43UL

#define MT7922_PCI_FLAG_BAR0_IO                0x00000001UL
#define MT7922_PCI_FLAG_BAR0_64BIT             0x00000002UL
#define MT7922_PCI_FLAG_BAR0_PREFETCH          0x00000004UL
#define MT7922_PCI_FLAG_MEMORY_ENABLED         0x00000008UL
#define MT7922_PCI_FLAG_IO_ENABLED             0x00000010UL
#define MT7922_PCI_FLAG_BUSMASTER_ENABLED      0x00000020UL

#define MT7922_PROBE_FLAG_BAR0_64BIT            0x00000001UL
#define MT7922_PROBE_FLAG_DECODE_WAS_OFF        0x00000002UL
#define MT7922_PROBE_FLAG_RESTORED_VERIFIED     0x00000004UL
#define MT7922_PROBE_FLAG_BASE_ALIGNED          0x00000008UL

#define MT7922_RM_FLAG_DRIVER_CREATED           0x00000001UL
#define MT7922_RM_FLAG_MEM_CLAIMED               0x00000002UL
#define MT7922_RM_FLAG_IRQ_CLAIMED               0x00000004UL
#define MT7922_RM_FLAG_ADAPTER_CREATED           0x00000008UL
#define MT7922_RM_FLAG_BAR0_MAPPED               0x00000010UL
#define MT7922_RM_FLAG_BAR0_UNMAPPED             0x00000020UL
#define MT7922_RM_FLAG_RM_DESTROYED              0x00000040UL

#define MT7922_RESTORE_NOT_ATTEMPTED             0UL
#define MT7922_RESTORE_VERIFIED                  1UL
#define MT7922_RESTORE_FAILED                    2UL

#define MT7922_COMMAND_RESTORE_NOT_ATTEMPTED     0UL
#define MT7922_COMMAND_RESTORE_VERIFIED          1UL
#define MT7922_COMMAND_RESTORE_FAILED            2UL

#define MT7922_MMIO_NOT_ATTEMPTED                0UL
#define MT7922_MMIO_READ_OK                      1UL
#define MT7922_MMIO_READ_FAILED                  2UL

#define MT7922_PCI_STAGE_NONE                    0UL
#define MT7922_PCI_STAGE_FIND_DEVICE             1UL
#define MT7922_PCI_STAGE_VENDOR_DEVICE           2UL
#define MT7922_PCI_STAGE_SUBSYSTEM               3UL
#define MT7922_PCI_STAGE_REVISION                4UL
#define MT7922_PCI_STAGE_COMMAND                 5UL
#define MT7922_PCI_STAGE_BAR0                    6UL
#define MT7922_PCI_STAGE_BAR0_HIGH               7UL
#define MT7922_PCI_STAGE_HEADER_TYPE             8UL
#define MT7922_PCI_STAGE_PROBE_WRITE_BAR0        9UL
#define MT7922_PCI_STAGE_PROBE_WRITE_BAR1        10UL
#define MT7922_PCI_STAGE_PROBE_READ_MASK0        11UL
#define MT7922_PCI_STAGE_PROBE_READ_MASK1        12UL
#define MT7922_PCI_STAGE_RESTORE_BAR1            13UL
#define MT7922_PCI_STAGE_RESTORE_BAR0            14UL
#define MT7922_PCI_STAGE_VERIFY_RESTORE          15UL
#define MT7922_PCI_STAGE_CALCULATE_SIZE          16UL
#define MT7922_PCI_STAGE_IRQ_LINE                17UL
#define MT7922_PCI_STAGE_IRQ_PIN                 18UL
#define MT7922_PCI_STAGE_RM_CREATE_DRIVER        19UL
#define MT7922_PCI_STAGE_RM_ADD_MEM              20UL
#define MT7922_PCI_STAGE_RM_ADD_IRQ              21UL
#define MT7922_PCI_STAGE_RM_CREATE_ADAPTER      22UL
#define MT7922_PCI_STAGE_MAP_BAR0                23UL
#define MT7922_PCI_STAGE_UNMAP_BAR0              24UL
#define MT7922_PCI_STAGE_RM_DESTROY              25UL
#define MT7922_PCI_STAGE_PM_CAPABILITY           26UL
#define MT7922_PCI_STAGE_PMCSR                   27UL
#define MT7922_PCI_STAGE_ENABLE_MEMORY           28UL
#define MT7922_PCI_STAGE_VERIFY_MEMORY           29UL
#define MT7922_PCI_STAGE_MMIO_READ               30UL
#define MT7922_PCI_STAGE_RESTORE_COMMAND         31UL
#define MT7922_PCI_STAGE_VERIFY_COMMAND          32UL
#define MT7922_PCI_STAGE_CAPABILITY_INVENTORY     33UL

/* DMA_INIT substage values >= 100 reuse the existing 32-bit stage field. */
#define MT7922_DMA_STAGE_WFDMA_RESET              100UL
#define MT7922_DMA_STAGE_DMASHDL_TX_DISABLE       101UL
#define MT7922_DMA_STAGE_DMASHDL_L1_REMAP         102UL /* historical name; now direct PCI fixed-map */
#define MT7922_DMA_STAGE_DMASHDL_DIRECT_BAR0      MT7922_DMA_STAGE_DMASHDL_L1_REMAP
#define MT7922_DMA_STAGE_DMASHDL_BYPASS_VERIFY    103UL
#define MT7922_DMA_STAGE_WFDMA_DISABLE            104UL
#define MT7922_DMA_STAGE_WFDMA_BUSY_WAIT          105UL
#define MT7922_DMA_STAGE_QUIESCENT_VERIFY         106UL
#define MT7922_DMA_STAGE_PREFETCH_PROGRAM         107UL
#define MT7922_DMA_STAGE_DTX_POINTER_RESET         108UL
#define MT7922_DMA_STAGE_RING_PROGRAM              109UL
#define MT7922_DMA_STAGE_RING_VERIFY_BASE          120UL /* + ring index */
#define MT7922_DMA_STAGE_GLO_CFG_FORMAT            130UL
#define MT7922_DMA_STAGE_BUS_MASTER_ENABLE          131UL
#define MT7922_DMA_STAGE_WFDMA_ENABLE               132UL
#define MT7922_DMA_STAGE_DUMMY_REINIT               133UL
#define MT7922_DMA_STAGE_PCIE_LPCTL_FW_OWN           155UL
#define MT7922_DMA_STAGE_PCIE_LPCTL_DRV_OWN          156UL
#define MT7922_DMA_STAGE_WFSYS_RESET                  157UL
#define MT7922_DMA_STAGE_ASIC_ID_READ                 158UL

#define MT7922_RM_RESULT_NOT_RUN                 0UL
#define MT7922_RM_RESULT_OK                      1UL
#define MT7922_RM_RESULT_FAILED                  2UL

#define MT7922_DMA_ADDR_CHECK_NOT_RUN            0UL
#define MT7922_DMA_ADDR_CHECK_CPU_PHYS_MATCH     1UL
#define MT7922_DMA_ADDR_CHECK_FAILED             2UL
#define MT7922_DMA_IOMMU_STATE_UNKNOWN           0UL
#define MT7922_DMA_IOMMU_STATE_DISABLED          1UL
#define MT7922_DMA_IOMMU_STATE_ACTIVE            2UL
#define MT7922_PCI_COMMAND_IO                    0x0001UL
#define MT7922_PCI_COMMAND_MEMORY                0x0002UL
#define MT7922_PCI_COMMAND_MASTER                0x0004UL
#define MT7922_DMA_STATE_STOPPED                 0UL
#define MT7922_DMA_STATE_RUNNING                 1UL
#define MT7922_DMA_STATE_RESOURCES_HELD          2UL
#define MT7922_DMA_RING_MASK_ALL                 0x0000003FUL


/* Firmware transport IOCTL shares the GENIOCTL function but uses a separate
 * packet ABI. It is only accepted while the six WFDMA rings are running. */
#define MT7922_FW_IOCTL_MAGIC                  0x4D544657UL /* MTFW */
#define MT7922_FW_IOCTL_VERSION                17UL
#define MT7922_FW_IOCTL_OP_SEND_MCU            1UL
#define MT7922_FW_IOCTL_OP_SEND_SCATTER        2UL
#define MT7922_FW_IOCTL_OP_WAIT_READY          3UL
#define MT7922_FW_IOCTL_OP_QUERY_READY         4UL
#define MT7922_FW_IOCTL_OP_MAC_INIT            5UL
#define MT7922_FW_IOCTL_OP_RX_PROBE            6UL
#define MT7922_FW_IOCTL_OP_RX_BEACON_SCAN      7UL
/* R0.8.9.14: collect every matching Beacon/Probe Response in one channel dwell. */
#define MT7922_FW_IOCTL_OP_RX_BEACON_SCAN_BATCH 8UL
/* Full driver-owned channel plan (operation 9). Payload wire format:
 * U32 BSS count, count * MT7922_RX_BEACON_INFO records, U32 first-raw length,
 * then the first raw RXD/802.11 frame when it fits the fixed payload area. */
#define MT7922_FW_IOCTL_OP_RX_DUAL_BAND_SCAN 9UL
#define MT7922_FW_IOCTL_MAX_PAYLOAD            4096UL
/* R0.9.1.2: q17 transport telemetry and optional idle ring-rebase policy.
 * Request: ulFwCommand = rebase threshold (0 = off, 16..250 = rebase q17 to
 * index 0 when idle and head >= threshold) or MT7922_Q17_POLICY_QUERY_ONLY.
 * Response payload: one MT7922_Q17_TELEMETRY record. */
#define MT7922_FW_IOCTL_OP_Q17_POLICY          10UL
#define MT7922_Q17_POLICY_QUERY_ONLY           0xFFFFFFFFUL
#define MT7922_Q17_REBASE_MIN_THRESHOLD        16UL
#define MT7922_Q17_REBASE_MAX_THRESHOLD        250UL
/* R0.9.1.2 operation 9 request flags, carried in ulFwCommand.
 * 0 = Linux CNM monitor path (MT7922 RAM firmware feature byte 0xC0 has
 * MT792x_FW_CAP_CNM): SET_CHAN_DOMAIN once, then per channel SNIFFER_ENABLE
 * re-assert + SNIFFER_CONFIG (mt7921_change_chanctx), no CHANNEL_SWITCH. */
#define MT7922_SCAN_FLAG_LEGACY_CHANNEL_SWITCH 0x00000001UL
#define MT7922_SCAN_FLAG_NO_SNIFFER_REASSERT   0x00000002UL
#define MT7922_SCAN_FLAG_5GHZ_FIRST            0x00000004UL
#define MT7922_SCAN_FLAG_NO_CHAN_DOMAIN        0x00000008UL
#define MT7922_SCAN_FLAG_ONE_CHANNEL           0x00000010UL  /* 1.0 Test 2: quick connect, channel in bits 8..15 */
#define MT7922_SCAN_FLAG_CHANNEL_SHIFT         8UL
#define MT7922_SCAN_FLAG_CHANNEL_MASK          0x0000FF00UL
#define MT7922_SCAN_FLAG_VALID_MASK            0x0000FF1FUL
/* Operation 9 payload tail after the first-raw block (R0.9.1.2):
 * U32 MT7922_SCAN_STATS_MAGIC, U32 version, MT7922_SCAN_SUMMARY,
 * U32 channel count, count * MT7922_SCAN_CHANNEL_STATS. */
#define MT7922_SCAN_STATS_MAGIC                0x54415453UL /* "STAT" */
#define MT7922_SCAN_STATS_VERSION              2UL
#define MT7922_SCAN_STATS_MAX_CHANNELS         40UL   /* R0.9.9.4: 37 channels used */
/* R0.9.1.3: unsolicited MCU event journal and firmware coredump capture.
 * Request ulFwCommand = MT7922_EVENT_CAPTURE_JOURNAL: payload =
 *   MT7922_EVENT_CAPTURE_HEADER + ulJournalCount * MT7922_EVENT_JOURNAL_ENTRY.
 * Otherwise ulFwCommand = byte offset into the coredump capture: payload =
 *   MT7922_EVENT_CAPTURE_HEADER + ulChunkBytes raw coredump bytes (RXD stripped). */
#define MT7922_FW_IOCTL_OP_EVENT_CAPTURE       11UL
#define MT7922_EVENT_CAPTURE_JOURNAL           0xFFFFFFFFUL
#define MT7922_EVENT_JOURNAL_ENTRIES           16UL
#define MT7922_COREDUMP_CAPTURE_BYTES          16384UL
#define MT7922_MCU_EVENT_COREDUMP              0xF0UL /* mt76 MCU_EVENT_COREDUMP */
/* R0.9.2.0: opt-in 802.11 management TX test (station path step 1).
 * Request payload: MT7922_TX_PROBE_REQUEST. Default (flags 0) follows Linux:
 * SNIFFER off, uni_add_dev (DEV_INFO + BSS_INFO basic, STA), ROC JOIN on
 * the target channel, n Probe Requests via TX ring 0 (TXD+TXP, ALTX0),
 * RX/TXS/TX-free capture, ROC abort, uni_add_dev(false). Flag INJECT keeps
 * the sniffer and only retunes it (comparison). Response payload:
 * MT7922_TX_PROBE_RESULT + records {U8 ring, U8 pkt_type, U16 length,
 * min(length, MT7922_TX_PROBE_RECORD_COPY) bytes padded to 4}. */
#define MT7922_FW_IOCTL_OP_TX_PROBE            12UL
#define MT7922_TX_PROBE_MAGIC                  0x52505854UL /* "TXPR" */
#define MT7922_TX_PROBE_VERSION                2UL
#define MT7922_TX_PROBE_FLAG_INJECT            0x00000001UL
/* R0.9.2.1: station mode additionally sends the Linux
 * mt76_connac_mcu_uni_add_bss() pair before ROC: BSS_INFO basic with the
 * target BSSID (conn_state = !enable = 0) and BSS_INFO RLM (channel). */
#define MT7922_TX_PROBE_FLAG_SET_BSSID         0x00000002UL
#define MT7922_TX_PROBE_FLAG_VALID_MASK        0x00000003UL
#define MT7922_TX_PROBE_MAX_FRAMES             8UL
#define MT7922_TX_PROBE_RECORD_COPY            192UL
#define MT7922_TX_PROBE_STAGE_SNIFFER_OFF      1UL
#define MT7922_TX_PROBE_STAGE_DEV_INFO         2UL
#define MT7922_TX_PROBE_STAGE_BSS_INFO         3UL
#define MT7922_TX_PROBE_STAGE_ROC              4UL
#define MT7922_TX_PROBE_STAGE_TX               5UL
#define MT7922_TX_PROBE_STAGE_RX_WAIT          6UL
#define MT7922_TX_PROBE_STAGE_CLEANUP          7UL
#define MT7922_TX_PROBE_STAGE_DONE             8UL
#define MT7922_TX_PROBE_STAGE_INJECT_RETUNE    9UL
#define MT7922_TX_PROBE_STAGE_PRECONDITION     10UL
#define MT7922_TX_PROBE_STAGE_BSS_BSSID        11UL
#define MT7922_TX_PROBE_OTHER_FRAME_RECORDS    12UL
#define MT7922_FW_IOCTL_STATUS_OK              0UL
#define MT7922_FW_IOCTL_STATUS_BAD_PACKET      1UL
#define MT7922_FW_IOCTL_STATUS_NOT_RUNNING     2UL
#define MT7922_FW_IOCTL_STATUS_BAD_COMMAND     3UL
#define MT7922_FW_IOCTL_STATUS_BAD_LENGTH      4UL
#define MT7922_FW_IOCTL_STATUS_TX_TIMEOUT      5UL
#define MT7922_FW_IOCTL_STATUS_RX_TIMEOUT      6UL
#define MT7922_FW_IOCTL_STATUS_BAD_RESPONSE    7UL
#define MT7922_FW_IOCTL_STATUS_BAD_RX_DESC     8UL
#define MT7922_FW_IOCTL_STATUS_READY_TIMEOUT   9UL
#define MT7922_FW_IOCTL_STATUS_INTERNAL        10UL
#define MT7922_FW_IOCTL_STATUS_OWNERSHIP_FAIL  11UL
#define MT7922_FW_IOCTL_STATUS_PCIE_PM_FAIL    12UL
#define MT7922_FW_IOCTL_STATUS_SWDEF_FAIL      13UL
#define MT7922_FW_IOCTL_STATUS_TIMER_FAILURE   14UL

/* R0.8.9.1: distinct RX-probe command stages and timeout provenance. */
#define MT7922_RX_PROBE_STAGE_NONE              0UL
#define MT7922_RX_PROBE_STAGE_OWNERSHIP         1UL
#define MT7922_RX_PROBE_STAGE_MAC_ENABLE        2UL
#define MT7922_RX_PROBE_STAGE_SET_RX_PATH       3UL
#define MT7922_RX_PROBE_STAGE_CHANNEL_SWITCH    4UL
#define MT7922_RX_PROBE_STAGE_RX_FILTER         5UL
#define MT7922_RX_PROBE_STAGE_SNIFFER_ENABLE    6UL
#define MT7922_RX_PROBE_STAGE_SNIFFER_CONFIG    7UL
#define MT7922_RX_PROBE_STAGE_DATA_POLL         8UL
#define MT7922_RX_PROBE_STAGE_COMPLETE          9UL
#define MT7922_RX_PROBE_STAGE_KEEP_FULL_POWER  10UL
#define MT7922_RX_PROBE_STAGE_CHAN_DOMAIN      11UL
#define MT7922_RX_PROBE_STAGE_FIRMWARE_ASSERT  12UL
#define MT7922_RX_PROBE_TIMEOUT_NONE            0UL
#define MT7922_RX_PROBE_TIMEOUT_TIMER_EXPIRED   1UL
#define MT7922_RX_PROBE_TIMEOUT_TIMER_ARM_FAILED 2UL
#define MT7922_RX_PROBE_TIMEOUT_SPIN_GUARD      3UL
#define MT7922_RX_PROBE_TIMEOUT_TIMER_RESET_FAIL 4UL
#define MT7922_RX_PROBE_TIMEOUT_MCU_RESPONSE    5UL
#define MT7922_SWDEF_STATUS_NOT_RUN             0UL
#define MT7922_SWDEF_STATUS_PASS                1UL
#define MT7922_SWDEF_STATUS_READBACK_MISMATCH  2UL
#define MT7922_SWDEF_STATUS_ACCESS_FAIL         3UL
#define MT7922_REGMAP_ACCESS_NONE                0UL
#define MT7922_REGMAP_ACCESS_DIRECT              1UL
#define MT7922_REGMAP_ACCESS_FIXED               2UL
#define MT7922_REGMAP_ACCESS_L1                  3UL

/* R0.8.3/R0.8.4 MAC-init diagnostics. The detailed last-access fields are
 * retained; R0.8.4 adds one result record for each of the 35 sequential tests. */
#define MT7922_MAC_DIAG_NONE                    0UL
#define MT7922_MAC_DIAG_READ_VALIDATE           1UL
#define MT7922_MAC_DIAG_READ_SELECTOR           2UL
#define MT7922_MAC_DIAG_READ_SELECTOR_VERIFY    3UL
#define MT7922_MAC_DIAG_READ_TARGET             4UL
#define MT7922_MAC_DIAG_READ_RESTORE            5UL
#define MT7922_MAC_DIAG_READ_RESTORE_VERIFY     6UL
#define MT7922_MAC_DIAG_READ_OK                 7UL
#define MT7922_MAC_DIAG_WRITE_VALIDATE          11UL
#define MT7922_MAC_DIAG_WRITE_SELECTOR          12UL
#define MT7922_MAC_DIAG_WRITE_SELECTOR_VERIFY   13UL
#define MT7922_MAC_DIAG_WRITE_TARGET            14UL
#define MT7922_MAC_DIAG_WRITE_FLUSH             15UL
#define MT7922_MAC_DIAG_WRITE_RESTORE           16UL
#define MT7922_MAC_DIAG_WRITE_RESTORE_VERIFY    17UL
#define MT7922_MAC_DIAG_WRITE_OK                18UL
#define MT7922_MAC_DIAG_UPDATE_VERIFY           21UL
#define MT7922_MAC_DIAG_UPDATE_OK               22UL
#define MT7922_MAC_DIAG_UPDATE_UNVERIFIED       23UL /* historical R0.8.6 */
#define MT7922_MAC_DIAG_UPDATE_WRITE_ISSUED      24UL
#define MT7922_MAC_DIAG_WTBL_WAIT_PRE           31UL
#define MT7922_MAC_DIAG_WTBL_READ               32UL
#define MT7922_MAC_DIAG_WTBL_WRITE              33UL
#define MT7922_MAC_DIAG_WTBL_WAIT_DONE          34UL
#define MT7922_MAC_DIAG_RTS_COMMAND             40UL
#define MT7922_MAC_INIT_TEST_COUNT              35UL
#define MT7922_MAC_INIT_TEST_NOT_RUN            0UL
#define MT7922_MAC_INIT_TEST_PASS               1UL
#define MT7922_MAC_INIT_TEST_FAIL               2UL
#define MT7922_MAC_INIT_TEST_WRITE_ONLY          3UL
#define MT7922_MAC_INIT_TEST_WRITE_ISSUED        MT7922_MAC_INIT_TEST_WRITE_ONLY
/* Numeric ABI compatibility with R0.8.6; status 3 is now named accurately. */
#define MT7922_MAC_INIT_TEST_UNVERIFIED          MT7922_MAC_INIT_TEST_WRITE_ISSUED

/* 568 dwords followed by a bounded payload. R0.8.4 appends 35 per-step
 * MAC-init result records so a single IOCTL can run the complete sequence. */
typedef struct _MT7922_FW_IOCTL_PACKET {
    MT7922_U32 ulMagic;
    MT7922_U32 ulVersion;
    MT7922_U32 ulOperation;
    MT7922_U32 ulStatus;
    MT7922_U32 ulFwCommand;
    MT7922_U32 ulPayloadLength;
    MT7922_U32 ulTimeoutMs;
    MT7922_U32 ulResult;
    MT7922_U32 ulResponseCode;
    MT7922_U32 ulSequence;
    MT7922_U32 ulQueue;
    MT7922_U32 ulTxCpuIndex;
    MT7922_U32 ulTxDmaIndexBefore;
    MT7922_U32 ulTxDmaIndexAfter;
    MT7922_U32 ulTxDescriptorControl;
    MT7922_U32 ulTxGlobalConfig;
    MT7922_U32 ulTxPrefetchControl;
    MT7922_U32 ulWfdmaReset;
    MT7922_U32 ulWfdmaGloCfgExt0;
    MT7922_U32 ulDmashdlSwControl;
    MT7922_U32 ulTxQueueHead;
    MT7922_U32 ulTxQueueTail;
    MT7922_U32 ulTxQueueQueued;
    MT7922_U32 ulTxRingRegisterBase;
    MT7922_U32 ulTxRingDescriptorBase;
    MT7922_U32 ulTxRingSize;
    MT7922_U32 ulTxDescriptorBusAddress;
    MT7922_U32 ulTxCpuIndexBefore;
    MT7922_U32 ulTxGlobalConfigBefore;
    MT7922_U32 ulTxDescriptorCpuLinear;
    MT7922_U32 ulTxBufferCpuLinear;
    MT7922_U32 ulTxBufferBusAddress;
    MT7922_U32 ulTxDescriptorWord0;
    MT7922_U32 ulTxDescriptorWord1;
    MT7922_U32 ulTxDescriptorWord2;
    MT7922_U32 ulTxDescriptorWord3;
    MT7922_U32 ulTxRingDescriptorBaseReadback;
    MT7922_U32 ulTxRingSizeReadback;
    MT7922_U32 ulTxDmaIndexAfterDoorbell;
    MT7922_U32 ulWfdmaBusyEnable;
    MT7922_U32 ulWfdmaHostIntStatus;
    MT7922_U32 ulWfdmaResetAfter;
    MT7922_U32 ulMcuCommandState;
    MT7922_U32 ulMcuInterruptEvent;
    MT7922_U32 ulTxPrefetchControlAfter;
    MT7922_U32 ulTxCpuIndexFinal;
    MT7922_U32 ulTxPciCommand;
    MT7922_U32 ulTxPciStatus;
    MT7922_U32 ulTxPciValidMask;
    MT7922_U32 ulTxBridgeBdf;
    MT7922_U32 ulTxBridgeCommandStatus;
    MT7922_U32 ulTxBridgeSecondaryStatus;
    MT7922_U32 ulTxBridgeBusNumbers;
    MT7922_U32 ulTxBridgeValidMask;
    MT7922_U32 ulTxWfdmaHifMisc;
    MT7922_U32 ulTxWfdmaGloCfgExt1;
    MT7922_U32 ulTxPrefetchGlobal;
    MT7922_U32 ulTxOwnershipLpcr;
    MT7922_U32 ulTxOwnershipMisc;
    MT7922_U32 ulTxFirmwareState;
    MT7922_U32 ulTxOwnershipValidMask;
    MT7922_U32 ulTxOwnershipRemapOriginal;
    MT7922_U32 ulTxOwnershipRemapSelected;
    MT7922_U32 ulTxOwnershipRemapRestoreStatus;
    /* R0.5.6: complete read-only q17 / WFDMA failure snapshot. */
    MT7922_U32 ulTxRingCpuIndexBefore;
    MT7922_U32 ulTxRingDmaIndexBefore;
    MT7922_U32 ulTxRingCpuIndexAfter;
    MT7922_U32 ulTxRingDmaIndexAfter;
    MT7922_U32 ulTxRingExtControlBefore;
    MT7922_U32 ulTxRingExtControlAfter;
    MT7922_U32 ulTxPrefetchCfg0;
    MT7922_U32 ulTxPrefetchCfg1;
    MT7922_U32 ulTxPrefetchCfg2;
    MT7922_U32 ulTxPrefetchCfg3;
    MT7922_U32 ulTxWfdmaIntRxPri;
    MT7922_U32 ulTxWfdmaIntTxPri;
    MT7922_U32 ulTxHostIntEnable;
    MT7922_U32 ulTxPauseRxqTh10;
    MT7922_U32 ulTxPauseRxqTh32;
    MT7922_U32 ulTxPauseRxqTh54;
    MT7922_U32 ulTxPauseRxqTh76;
    MT7922_U32 ulTxRxEventCpuIndex;
    MT7922_U32 ulTxRxEventDmaIndex;
    MT7922_U32 ulTxRxEventDescControl;
    MT7922_U32 ulTxRxEventDescBuffer;
    MT7922_U32 ulTxDescriptorDmaDone;
    MT7922_U32 ulTxDescriptorLength;
    MT7922_U32 ulTxPcieCapabilityOffset;
    MT7922_U32 ulTxPcieDeviceControl;
    MT7922_U32 ulTxPcieLinkControl;
    MT7922_U32 ulTxPcieLinkStatus;
    MT7922_U32 ulTxSnapshotValidMask;
    /* R0.5.6 extended forensic snapshot. All values below are read-only
     * observations; sample slots are taken at evenly spaced poll intervals. */
    MT7922_U32 ulTxPollIterations;
    MT7922_U32 ulTxDmaSampleCount;
    MT7922_U32 ulTxDmaIndexSamples[8];
    MT7922_U32 ulTxDescriptorControlSamples[8];
    MT7922_U32 ulTxPciCommandBefore;
    MT7922_U32 ulTxPciStatusBefore;
    MT7922_U32 ulTxBridgeBdfBefore;
    MT7922_U32 ulTxBridgeCommandStatusBefore;
    MT7922_U32 ulTxBridgeSecondaryStatusBefore;
    MT7922_U32 ulTxBridgeBusNumbersBefore;
    MT7922_U32 ulTxPciValidMaskBefore;
    MT7922_U32 ulTxBridgeValidMaskBefore;
    MT7922_U32 ulTxPcieDeviceControlBefore;
    MT7922_U32 ulTxPcieLinkControlBefore;
    MT7922_U32 ulTxPcieLinkStatusBefore;
    MT7922_U32 ulTxAllRingRegisters[24];
    MT7922_U32 ulTxAllRingValidMask;
    MT7922_U32 ulTxAllRingExtRegisters[14];
    MT7922_U32 ulTxAllRingExtValidMask;
    MT7922_U32 ulTxRxEventDescControlAll[8];
    MT7922_U32 ulTxRxEventDescBufferAll[8];
    MT7922_U32 ulTxFrameLength;
    /* R0.8.10: retain the complete 140-byte CHANNEL_SWITCH MCU frame. */
    MT7922_U32 ulTxFrameWords[35];
    MT7922_U32 ulTxPreviousChannelSwitchFrameLength;
    MT7922_U32 ulTxPreviousChannelSwitchChannel;
    MT7922_U32 ulTxPreviousChannelSwitchBand;
    MT7922_U32 ulTxPreviousChannelSwitchFrameWords[35];
    MT7922_U32 ulTxGracePollIterations;
    MT7922_U32 ulTxGraceStatus;
    MT7922_U32 ulTxPollSampleMask;
    /* R0.6.6: real-time MCU RX wait and stale-sequence diagnostics. */
    MT7922_U32 ulRxWaitTimeoutTicks;
    MT7922_U32 ulRxWaitPollCount;
    MT7922_U32 ulRxWaitDiscardedCount;
    MT7922_U32 ulRxWaitLastSequence;
    MT7922_U32 ulRxWaitLastEid;
    MT7922_U32 ulRxWaitLastExtEid;
    MT7922_U32 ulRxWaitLastLength;
    MT7922_U32 ulRxWaitLastDescIndex;
    MT7922_U32 ulRxWaitLastDescControl;
    MT7922_U32 ulRxWaitLastBufferBus;
    MT7922_U32 ulMacInitDiagStage;
    MT7922_U32 ulMacInitDiagCode;
    MT7922_U32 ulMacInitDiagAddress;
    MT7922_U32 ulMacInitSelectorBefore;
    MT7922_U32 ulMacInitSelectorAfterSelect;
    MT7922_U32 ulMacInitSelectorAfterRestore;
    MT7922_U32 ulMacInitValueBefore;
    MT7922_U32 ulMacInitValueAfter;
    MT7922_U32 ulMacInitExpected;
    MT7922_U32 ulMacInitMappedOffset;
    MT7922_U32 ulMacInitAccessType;
    MT7922_U32 ulSwdefPhysical;
    MT7922_U32 ulSwdefBarOffset;
    MT7922_U32 ulSwdefBefore;
    MT7922_U32 ulSwdefAfter;
    MT7922_U32 ulSwdefStatus;
    MT7922_U32 ulMacInitTestCount;
    MT7922_U32 ulMacInitFailedCount;
    MT7922_U32 ulMacInitFirstFailedTest;
    MT7922_U32 ulMacInitTestStatus[MT7922_MAC_INIT_TEST_COUNT];
    MT7922_U32 ulMacInitTestStage[MT7922_MAC_INIT_TEST_COUNT];
    MT7922_U32 ulMacInitTestCode[MT7922_MAC_INIT_TEST_COUNT];
    MT7922_U32 ulMacInitTestAddress[MT7922_MAC_INIT_TEST_COUNT];
    MT7922_U32 ulMacInitTestBefore[MT7922_MAC_INIT_TEST_COUNT];
    MT7922_U32 ulMacInitTestAfter[MT7922_MAC_INIT_TEST_COUNT];
    MT7922_U32 ulMacInitTestExpected[MT7922_MAC_INIT_TEST_COUNT];
    MT7922_U32 ulMacInitTestSelectorBefore[MT7922_MAC_INIT_TEST_COUNT];
    MT7922_U32 ulMacInitTestSelectorSelected[MT7922_MAC_INIT_TEST_COUNT];
    MT7922_U32 ulMacInitTestSelectorRestored[MT7922_MAC_INIT_TEST_COUNT];
    MT7922_U32 ulMacInitTestMappedOffset[MT7922_MAC_INIT_TEST_COUNT];
    MT7922_U32 ulMacInitTestAccessType[MT7922_MAC_INIT_TEST_COUNT];
    /* R0.8.9.1: separate MCU-command and RX_DATA0/q5 diagnostics. This keeps
     * the last q17/RX-event evidence intact when the data-ring poll begins. */
    MT7922_U32 ulRxProbeStage;
    MT7922_U32 ulRxProbeChannel;
    MT7922_U32 ulRxProbeLastCommand;
    MT7922_U32 ulRxProbeCommandResult;
    MT7922_U32 ulRxProbeCommandSequence;
    MT7922_U32 ulRxProbeCommandResponse;
    MT7922_U32 ulRxProbeCommandQueue;
    MT7922_U32 ulRxProbeMcuWaitTimeoutReason;
    MT7922_U32 ulRxProbeMcuWaitPolls;
    MT7922_U32 ulRxProbeTimeoutTicksRequested;
    MT7922_U32 ulRxProbeTimeoutReason;
    MT7922_U32 ulRxProbeDataPollIterations;
    MT7922_U32 ulRxProbeDataPollSamples;
    MT7922_U32 ulRxProbeRingDescBase;
    MT7922_U32 ulRxProbeRingSize;
    MT7922_U32 ulRxProbeCpuIndexBefore;
    MT7922_U32 ulRxProbeDmaIndexBefore;
    MT7922_U32 ulRxProbeCpuIndexAfter;
    MT7922_U32 ulRxProbeDmaIndexAfter;
    MT7922_U32 ulRxProbeLastDescIndex;
    MT7922_U32 ulRxProbeLastDescControl;
    MT7922_U32 ulRxProbeLastBufferBus;
    MT7922_U32 ulRxProbeDmaDoneCount;
    /* R0.8.9.9: bounded time-series observations. These are read-only
     * samples; no queue reset/reclaim is performed from a timeout snapshot. */
    MT7922_U32 ulTxTimelineHifMisc[8];
    MT7922_U32 ulTxTimelineGloCfg[8];
    MT7922_U32 ulTxTimelinePrefetch[8];
    MT7922_U32 ulTxTimelineMcuCmd[8];
    MT7922_U32 ulTxTimelineMcuIntEvent[8];
    MT7922_U32 ulTxTimelineCpuIndex[8];
    MT7922_U32 ulRxProbeTimelineDmaIndex[8];
    MT7922_U32 ulRxProbeTimelineCpuIndex[8];
    MT7922_U32 ulRxProbeTimelineHead[8];
    MT7922_U32 ulRxProbeTimelineTail[8];
    MT7922_U32 ulRxProbeTimelineDescControl[8];
    MT7922_U32 ulRxProbeTimelineGloCfg[8];
    MT7922_U32 ulRxProbeTimelineHifMisc[8];
    MT7922_U32 ulRxProbeTimelineElapsedTicks[8];
    MT7922_U32 ulRxProbeTimelineSampleCount;
    MT7922_U32 ulRxProbeRecycleCount;
    MT7922_U32 ulRxProbeRecycleFailCount;
    unsigned char payload[MT7922_FW_IOCTL_MAX_PAYLOAD];
} MT7922_FW_IOCTL_PACKET;

typedef char MT7922_FW_IOCTL_PACKET_must_be_7460_bytes[
    (sizeof(MT7922_FW_IOCTL_PACKET) == 7460) ? 1 : -1];

/* 202 32-bit words = 808 bytes. Keep identical in driver and utility. */
typedef struct _MT7922_PCI_DIAG_PACKET {
    MT7922_U32 ulMagic;
    MT7922_U32 ulVersion;
    MT7922_U32 ulCommand;
    MT7922_U32 ulStatus;
    MT7922_U32 ulStage;
    MT7922_U32 ulBdf;
    MT7922_U32 ulVendorDevice;
    MT7922_U32 ulSubsystem;
    MT7922_U32 ulRevision;
    MT7922_U32 ulPciCommand;
    MT7922_U32 ulBar0Raw;
    MT7922_U32 ulBar0High;
    MT7922_U32 ulBar0Flags;
    MT7922_U32 ulBar0MaskLow;
    MT7922_U32 ulBar0MaskHigh;
    MT7922_U32 ulBar0SizeLow;
    MT7922_U32 ulBar0SizeHigh;
    MT7922_U32 ulRestoreStatus;
    MT7922_U32 ulProbeFlags;
    MT7922_U32 ulInterruptLine;
    MT7922_U32 ulInterruptPin;
    MT7922_U32 ulResourceFlags;
    MT7922_U32 ulRmCreateDriverRc;
    MT7922_U32 ulRmAddMemRc;
    MT7922_U32 ulRmAddIrqRc;
    MT7922_U32 ulRmCreateAdapterRc;
    MT7922_U32 ulMapStatus;
    MT7922_U32 ulUnmapStatus;
    MT7922_U32 ulResourceResult;
    MT7922_U32 ulPmCapabilityOffset;
    MT7922_U32 ulPmcsr;
    MT7922_U32 ulPciCommandAfterEnable;
    MT7922_U32 ulPciCommandAfterRestore;
    MT7922_U32 ulPciCommandEnableRc;
    MT7922_U32 ulPciCommandRestoreRc;
    MT7922_U32 ulPciCommandRestoreStatus;
    MT7922_U32 ulMmioOffset;
    MT7922_U32 ulMmioValue;
    MT7922_U32 ulMmioReadStatus;
    MT7922_U32 ulMmioValue2;
    MT7922_U32 ulMmioValue3;
    MT7922_U32 ulMmioSamplesCompleted;
    MT7922_U32 ulMmioSamplesIdentical;
    MT7922_U32 ulMmioOffset2;
    MT7922_U32 ulMmioValue4;
    MT7922_U32 ulMmioValue5;
    MT7922_U32 ulMmioValue6;
    MT7922_U32 ulMmioSamples2Completed;
    MT7922_U32 ulMmioSamples2Identical;
    MT7922_U32 ulMmioReadStatus2;
    MT7922_U32 ulWfdma0RstValue;
    MT7922_U32 ulWfdma0BusyEnaValue;
    MT7922_U32 ulMcu2HostSwIntEnaValue;
    MT7922_U32 ulWfdma0IntRxPriValue;
    MT7922_U32 ulWfdma0IntTxPriValue;
    MT7922_U32 ulWfdmaExtHifMiscValue;
    MT7922_U32 ulSnapshotValidMask;
    MT7922_U32 ulMcuCmdOffset;
    MT7922_U32 ulMcuCmdValue1;
    MT7922_U32 ulMcuCmdValue2;
    MT7922_U32 ulMcuCmdValue3;
    MT7922_U32 ulMcuCmdSamplesCompleted;
    MT7922_U32 ulMcuCmdSamplesIdentical;
    MT7922_U32 ulMcuCmdReadStatus;
    MT7922_U32 ulMcuIntEventOffset;
    MT7922_U32 ulMcuIntEventValue1;
    MT7922_U32 ulMcuIntEventValue2;
    MT7922_U32 ulMcuIntEventValue3;
    MT7922_U32 ulMcuIntEventSamplesCompleted;
    MT7922_U32 ulMcuIntEventSamplesIdentical;
    MT7922_U32 ulMcuIntEventReadStatus;
    MT7922_U32 ulWfdma0WpdmaPauseRxqTh10;
    MT7922_U32 ulWfdma0WpdmaPauseRxqTh32;
    MT7922_U32 ulWfdma0WpdmaPauseRxqTh54;
    MT7922_U32 ulWfdma0WpdmaPauseRxqTh76;
    MT7922_U32 ulWfdma0GloCfgExt0;
    MT7922_U32 ulWfdma0GloCfgExt1;
    MT7922_U32 ulWfdma0PriDlyIntCfg0;
    MT7922_U32 ulWfdmaPrefetchCtrl;
    MT7922_U32 ulWfdmaPrefetchCfg0;
    MT7922_U32 ulWfdmaPrefetchCfg1;
    MT7922_U32 ulWfdmaPrefetchCfg2;
    MT7922_U32 ulWfdmaPrefetchCfg3;
    MT7922_U32 ulExtendedSnapshotValidMask;
    MT7922_U32 ulPciCapabilityCount;
    MT7922_U32 ulMsiCapabilityOffset;
    MT7922_U32 ulMsiControl;
    MT7922_U32 ulMsixCapabilityOffset;
    MT7922_U32 ulMsixControl;
    MT7922_U32 ulPcieCapabilityOffset;
    MT7922_U32 ulPcieLinkStatus;
    MT7922_U32 ulMsiMessageAddressLow;
    MT7922_U32 ulMsiMessageAddressHigh;
    MT7922_U32 ulMsiMessageData;
    MT7922_U32 ulMsiConfigValidMask;
    MT7922_U32 ulPcieLinkControl;
    MT7922_U32 ulPcieDeviceControl;
    MT7922_U32 ulWfdma0HostIntEnaValue;
    MT7922_U32 ulRingSnapshot[24];
    MT7922_U32 ulRingSnapshotValidMask;
    MT7922_U32 ulRingExtSnapshot[14];
    MT7922_U32 ulRingExtSnapshotValidMask;
    MT7922_U32 ulL1RemapOffset;
    MT7922_U32 ulL1RemapWindow;
    MT7922_U32 ulL1RemapOriginal;
    MT7922_U32 ulL1RemapProgrammed;
    MT7922_U32 ulL1RemapFlushReadback;
    MT7922_U32 ulL1RemapRestoreReadback;
    MT7922_U32 ulL1RemapStatus;
    MT7922_U32 ulL1RemapRestoreStatus;
    MT7922_U32 ulTopLpcrValue;
    MT7922_U32 ulTopMiscValue;
    MT7922_U32 ulOwnershipValidMask;
    MT7922_U32 ulHostFwOwn;
    MT7922_U32 ulHostDrvOwn;
    MT7922_U32 ulFirmwareState;
    MT7922_U32 ulDescAllocRc;
    MT7922_U32 ulDescFreeRc;
    MT7922_U32 ulDescPoolPhysical;
    MT7922_U32 ulDescPoolBytes;
    MT7922_U32 ulRxBufferAllocRc;
    MT7922_U32 ulRxBufferFreeRc;
    MT7922_U32 ulRxBufferPoolPhysical;
    MT7922_U32 ulRxBufferPoolBytes;
    MT7922_U32 ulDmaPlanValidMask;
    MT7922_U32 ulDmaPlanStatus;
    MT7922_U32 ulCandidateDescPhys[6];
    MT7922_U32 ulCandidateRxBufferPhys[3];
    /* Deprecated input field retained for ABI continuity; not trusted for DMA safety. */
    MT7922_U32 ulDmaConfirm;
    MT7922_U32 ulDmaState;
    MT7922_U32 ulDmaLastError;
    MT7922_U32 ulDmaRingMask;
    MT7922_U32 ulDmaGloCfg;
    MT7922_U32 ulDmaPciCommandAfter;
    /* CPU physical-address consistency diagnostics. */
    MT7922_U32 ulDmaAddressCheckStatus;
    MT7922_U32 ulDmaAddressCheckCount;
    MT7922_U32 ulDmaAddressCheckBadPool;
    MT7922_U32 ulDmaAddressCheckBadOffset;
    MT7922_U32 ulDmaAddressCheckExpected;
    MT7922_U32 ulDmaAddressCheckActual;
    MT7922_U32 ulDmaIommuState;
    MT7922_U32 ulTxBufferPoolPhysical;
    /* R0.2.8+: read-only AMD-Vi PCI/MMIO state sampled at runtime. */
    MT7922_U32 ulDmaIommuBdf;
    MT7922_U32 ulDmaIommuCapOffset;
    MT7922_U32 ulDmaIommuBase;
    MT7922_U32 ulDmaIommuControl;
    MT7922_U32 ulDmaIommuUnitCount;
    /* R0.5.4: separate Connac2 PCIe LPCTL handoff (fixed BAR0 map). */
    MT7922_U32 ulPcieLpctlOffset;
    MT7922_U32 ulPcieLpctlBefore;
    MT7922_U32 ulPcieLpctlAfterSetOwn;
    MT7922_U32 ulPcieLpctlAfterClrOwn;
    MT7922_U32 ulPcieLpctlAfter;
    MT7922_U32 ulPcieLpctlSetPollCount;
    MT7922_U32 ulPcieLpctlClrPollCount;
    MT7922_U32 ulPcieLpctlValidMask;
    /* R0.5.5: Linux mt7921 PCI-probe ASIC identity read through L1 remap. */
    MT7922_U32 ulHwChipId;
    MT7922_U32 ulHwRevision;
    MT7922_U32 ulHwBound;
    MT7922_U32 ulHwIdentityValidMask;
} MT7922_PCI_DIAG_PACKET;

typedef char MT7922_PACKET_must_be_808_bytes[(sizeof(MT7922_PCI_DIAG_PACKET) == 808) ? 1 : -1];


/* R0.9.1.2 scan statistics (all fields 32 bit; no packing assumptions). */
typedef struct _MT7922_SCAN_SUMMARY {
    MT7922_U32 ulFlags;
    MT7922_U32 ulChannelsPlanned;
    MT7922_U32 ulChannelsCompleted;
    MT7922_U32 ulFailedChannel;
    MT7922_U32 ulFailedResult;
    MT7922_U32 ulFailedStage;
    MT7922_U32 ulQ17Submitted;
    MT7922_U32 ulQ17Head;
    MT7922_U32 ulQ17RebaseCount;
    MT7922_U32 ulRxEventCpuIndex;
    MT7922_U32 ulRxEventDmaIndex;
    MT7922_U32 ulRxWaCpuIndex;
    MT7922_U32 ulRxWaDmaIndex;
    MT7922_U32 ulUnsolicitedRing3;
    MT7922_U32 ulUnsolicitedRing4;
    MT7922_U32 ulLastUnsolicitedEvent;
    MT7922_U32 ulFramesTotal;
    MT7922_U32 ulBeaconsTotal;
    MT7922_U32 ulBeaconsOffChannel;
    MT7922_U32 ulBssDropped;
} MT7922_SCAN_SUMMARY;

typedef struct _MT7922_SCAN_CHANNEL_STATS {
    MT7922_U32 ulChannel;
    MT7922_U32 ulResult;
    MT7922_U32 ulFrames;
    MT7922_U32 ulBeaconsOnChannel;
    MT7922_U32 ulBeaconsOffChannel;
    MT7922_U32 ulLastOffChannel;
    MT7922_U32 ulNewBss;
    MT7922_U32 ulQ17Submitted;
    MT7922_U32 ulUnsolicitedEvents;  /* R0.9.1.3, version 2 */
    MT7922_U32 ulCoredumpEvents;
    MT7922_U32 ulFirstUnsolicited;   /* ring<<16 | eid<<8 | seq, 0 = none */
    MT7922_U32 ulReserved;
} MT7922_SCAN_CHANNEL_STATS;

typedef struct _MT7922_EVENT_JOURNAL_ENTRY {
    MT7922_U32 ulRing;
    MT7922_U32 ulEid;
    MT7922_U32 ulSeq;
    MT7922_U32 ulLength;
    MT7922_U32 ulPktTypeId;
    MT7922_U32 ulQ17Submitted;
    MT7922_U32 ulChannel;
    MT7922_U32 ulOrdinal;
    MT7922_U32 ulRaw[16];            /* first 64 bytes incl. RXD */
} MT7922_EVENT_JOURNAL_ENTRY;

typedef struct _MT7922_EVENT_CAPTURE_HEADER {
    MT7922_U32 ulJournalCount;
    MT7922_U32 ulUnsolicitedTotal;
    MT7922_U32 ulCoredumpEvents;
    MT7922_U32 ulCoredumpBytes;      /* captured bytes (<= capture size) */
    MT7922_U32 ulCoredumpFirstQ17;
    MT7922_U32 ulCoredumpFirstChannel;
    MT7922_U32 ulFirmwareAsserted;
    MT7922_U32 ulOffset;
    MT7922_U32 ulChunkBytes;
    MT7922_U32 ulReserved[3];
} MT7922_EVENT_CAPTURE_HEADER;

typedef struct _MT7922_Q17_TELEMETRY {
    MT7922_U32 ulQ17Submitted;
    MT7922_U32 ulQ17Head;
    MT7922_U32 ulQ17Tail;
    MT7922_U32 ulQ17Queued;
    MT7922_U32 ulQ17HwCpuIndex;
    MT7922_U32 ulQ17HwDmaIndex;
    MT7922_U32 ulQ17RebaseThreshold;
    MT7922_U32 ulQ17RebaseCount;
    MT7922_U32 ulQ17LastRebaseResult;
    MT7922_U32 ulRxEventCpuIndex;
    MT7922_U32 ulRxEventDmaIndex;
    MT7922_U32 ulRxEventTail;
    MT7922_U32 ulRxWaCpuIndex;
    MT7922_U32 ulRxWaDmaIndex;
    MT7922_U32 ulRxWaTail;
    MT7922_U32 ulRxDataCpuIndex;
    MT7922_U32 ulRxDataDmaIndex;
    MT7922_U32 ulUnsolicitedRing3;
    MT7922_U32 ulUnsolicitedRing4;
    MT7922_U32 ulLastUnsolicitedEvent;
    MT7922_U32 ulMcuSequence;
    MT7922_U32 ulHifMisc;
    MT7922_U32 ulGloCfg;
    MT7922_U32 ulDrainedNow;
} MT7922_Q17_TELEMETRY;

/* R0.9.2.1 operation 13: WPA2 station connect session (opt-in). Sub
 * operations in ulFwCommand. The 4-way handshake crypto runs in
 * MT7922FWLOAD (ring 3); the driver does MCU, TX ring 0 and RX capture.
 * Response payload: MT7922_TX_PROBE_RESULT (RX/TX diagnostics) +
 * MT7922_STA_RESULT + (EAPOL_RX: the EAPOL frame | otherwise records). */
#define MT7922_FW_IOCTL_OP_STA                 13UL
#define MT7922_FW_IOCTL_OP_SCAN_ABORT          16UL  /* 1.0 Test 8: ends a running channel sweep after the current channel (ulResult 1 = a sweep was running); answered at once, no lock */
#define MT7922_FW_IOCTL_OP_WORK                 15UL  /* 1.2 GA: group key worker of MT7922FWLOAD, called about every 100 ms; ulResult 0 idle, 3 one EAPOL frame handled */
#define MT7922_STA_MAGIC                       0x51415453UL /* "STAQ" */
#define MT7922_STA_RESULT_MAGIC                0x52415453UL /* "STAR" */
#define MT7922_STA_OP_START                    1UL  /* auth + assoc */
#define MT7922_STA_OP_EAPOL_RX                 2UL
#define MT7922_STA_OP_EAPOL_TX                 3UL
#define MT7922_STA_OP_SET_KEY                  4UL
#define MT7922_STA_OP_HOLD                     5UL  /* stay on link, observe */
#define MT7922_STA_OP_STOP                     6UL  /* deauth + cleanup */
/* R0.9.3.0 encrypted data path (Ethernet II frames, NDIS preparation) */
#define MT7922_STA_OP_DATA_TX                  7UL  /* data[] = Ethernet frame */
#define MT7922_STA_OP_DATA_RX                  8UL  /* wait ulTimeoutMs, return one frame */
#define MT7922_STA_OP_ROC_RELEASE              9UL  /* Linux mgd_complete_tx: abort ROC, keep link */
#define MT7922_STA_OP_STATUS                   10UL /* counters only; ulFlags bit 0 = flush RX queue */
/* R0.9.4.0: keep the link after the caller exits; a driver timer service
 * (OS/2 tick, ~32 ms) drains the RX rings and TX-free events from then on. */
#define MT7922_STA_OP_LINK_KEEP                11UL
#define MT7922_STA_OP_LAST_JOIN                13UL  /* R0.9.5.3: result of the last START */
#define MT7922_STA_OP_REKEY_KEYS               12UL  /* R0.9.5.2: key[0..31] = KCK|KEK, data[0..7] = replay counter (ulDataLength 8) */
#define MT7922_STA_OP_TUNE                     14UL  /* R0.9.6.0: ulFlags = MT7922_STA_TUNE_* (held link) */
#define MT7922_STA_TUNE_AUTORATE               0x00000001UL  /* unicast data: firmware rate adaptation */
#define MT7922_STA_TUNE_RXFILTER               0x00000002UL  /* R0.9.6.1: drop frames TCP/IP cannot use */
#define MT7922_STA_TUNE_UCPRIO                 0x00000004UL  /* R0.9.6.1: last RX places for unicast */
#define MT7922_STA_TUNE_COHERENT               0x00000008UL  /* R0.9.9.7: x86 cache-coherent DMA (MFENCE, no WBINVD; PCIe No-Snoop off) */
#define MT7922_STA_TUNE_IRQLINUX               0x00000020UL  /* 1.2 Test 1: interrupt mask like Linux (adds RX_DONE_WM2 bit 22 and TX_DONE band 0 bit 4) */
#define MT7922_STA_TUNE_PINGSPIN               0x00000040UL  /* 1.2 Test 2: ICMP echo reply refused by TCP/IP in the interrupt: retry for up to 0.5 ms */
#define MT7922_STA_TUNE_PINGSPIN2              0x00000080UL  /* 1.2 Test 2: same, up to 2 ms (with PINGSPIN or alone) */
#define MT7922_STA_TUNE_FULLLOOK               0x00000010UL  /* R0.9.9.7: whole frame as NDIS lookahead (no TransferData needed) */
/* 0x00000020: R0.9.10.0 /NACHMELDEN, removed in R0.9.11.0 (no effect on the G14) */
#define MT7922_STA_OP_IRQ                      15UL  /* R0.9.7.0: ulFlags = MT7922_STA_IRQ_* */
#define MT7922_STA_IRQ_ON                      0x00000001UL  /* interrupts on (0 = off) */
#define MT7922_STA_IRQ_INTX                    0x00000002UL  /* legacy INTx instead of MSI */
#define MT7922_STA_IRQ_INVERT                  0x00000004UL  /* handler return convention swapped */
#define MT7922_STA_IRQ_NOWAKE                  0x00000008UL  /* 1.0 Test 3: no MCU_CMD / WAKE_RX_PCIE interrupt (/WAKERX:0) */
#define MT7922_STA_IRQ_NORXWD                  0x00000010UL  /* 1.0 Test 3: no receive stall watchdog (/RXWACHE:0) */
#define MT7922_STA_IRQ_NOL1                    0x00000020UL  /* 1.0 Test 3: PCIe ASPM L1 off (/L1:0, opt-in) */
#define MT7922_STA_OP_POWER                    16UL  /* R0.9.8.0: ulFlags = MT7922_STA_POWER_* (held link) */
#define MT7922_STA_POWER_AWAKE                 0x00000001UL  /* KeepFullPwr 1 + PS profile 0 (no power save) */
/* R0.9.9.3 WPA3-Personal (SAE) and PMF (802.11w). The SAE crypto runs in
 * MT7922FWLOAD; the driver sends and collects the Authentication frames. */
#define MT7922_STA_OP_AUTH                     17UL  /* data[] = Auth body (alg, seq, status, ...) or empty;
                                                        ulKeyIndex = AP seq to wait for (1 Commit, 2 Confirm, 0 none);
                                                        returns the AP frame body in the payload (ulEapolLength) */
#define MT7922_STA_OP_ASSOC                    18UL  /* after START with EXT_AUTH: association + STA_REC update */
#define MT7922_STA_AUTH_MAX                    320UL /* captured Auth frame (header + body) */
#define MT7922_STA_OP_SPEED                    19UL  /* R0.9.9.7: MT7922_SPEED_INFO behind the STA result */
#define MT7922_STA_FLAG_FLUSH_RX               0x00000001UL
/* R0.9.4.3 (STATUS only): ReceiveLookahead length order for the DRV32 NDIS module.
   R0.9.4.4: STANDARD = (BytesAvail, FrameSize), G14-proven (DHCP via TransferData);
   ALT = (FrameSize, BytesAvail) only for diagnosis. Not persistent. */
#define MT7922_STA_FLAG_NDIS_LK_STANDARD       0x00000002UL
#define MT7922_STA_FLAG_NDIS_LK_ALT            0x00000004UL
#define MT7922_STA_FLAG_NO_WAIT                0x00000008UL  /* R0.9.5.1: EAPOL_TX without the 200 ms TX-status wait */
#define MT7922_STA_FLAG_HT                     0x00000010UL  /* R0.9.9.2: START - 802.11n HT20 (assoc IE from FWLOAD, STA_REC_HT) */
#define MT7922_STA_FLAG_EXT_AUTH               0x00000020UL  /* R0.9.9.3: START stops after the ROC; Auth via OP_AUTH (SAE) */
#define MT7922_STA_FLAG_SAE_H2E                0x00000080UL  /* R0.9.9.4: OP_ASSOC - SAE used hash-to-element (status only) */
#define MT7922_STA_FLAG_PMF                    0x00000040UL  /* R0.9.9.3: START - protected management frames negotiated
                                                                (ulReserved[0] = AKM 2/6/8 for the status) */
/* R0.9.9.7 (START, opt-in): the driver builds HT/VHT/WMM elements itself and
 * takes width, streams and A-MPDU limits from the AP's Association Response. */
#define MT7922_STA_FLAG_VHT                    0x00000100UL  /* 802.11ac on 5 GHz (implies HT) */
#define MT7922_STA_FLAG_WMM                    0x00000200UL  /* QoS (WMM) - QoS Data frames; implied by HT/VHT */
#define MT7922_STA_FLAG_BA                     0x00000400UL  /* accept the AP's Block Ack (A-MPDU receive, reorder) */
#define MT7922_STA_FLAG_BATX                   0x00000800UL  /* own Block Ack session for TID 0 (A-MPDU send) */
#define MT7922_STA_FLAG_BW20                   0x00001000UL  /* stay at 20 MHz even if the AP uses 40/80 */
#define MT7922_STA_FLAG_OLDBSS                 0x00002000UL  /* R0.9.13.0: old BSS setup (no phymode, no QBSS, no EDCA) */
#define MT7922_STA_FLAG_HE                     0x00004000UL  /* R0.9.13.0: 802.11ax (HE) if the AP offers it */
#define MT7922_STA_LINK_DOWN                   0UL
#define MT7922_STA_LINK_ASSOCIATED             1UL
#define MT7922_STA_LINK_UP                     2UL  /* PTK + GTK installed: data path open */
#define MT7922_STA_KEY_PTK                     1UL
#define MT7922_STA_KEY_GTK                     2UL
#define MT7922_STA_KEY_IGTK                    4UL   /* R0.9.9.3: SET_KEY ulKeyPairwise 2: key[0..15] GTK, key[16..31] IGTK,
                                                        ulKeyIndex = GTK index | IGTK index << 8 */
#define MT7922_STA_STAGE_SNIFFER_OFF           1UL
#define MT7922_STA_STAGE_DEV_BSS               2UL
#define MT7922_STA_STAGE_STA_REC               3UL
#define MT7922_STA_STAGE_ROC                   4UL
#define MT7922_STA_STAGE_AUTH                  5UL
#define MT7922_STA_STAGE_ASSOC                 6UL
#define MT7922_STA_STAGE_ASSOC_UPDATE          7UL
#define MT7922_STA_STAGE_CONNECTED             8UL
#define MT7922_STA_STAGE_EAPOL                 9UL
#define MT7922_STA_STAGE_KEY                   10UL
#define MT7922_STA_STAGE_STOPPED               11UL
#define MT7922_STA_STAGE_EXT_AUTH              12UL  /* R0.9.9.3: ROC granted, waiting for SAE (OP_AUTH) */
#define MT7922_STA_DATA_MAX                    1600UL /* R0.9.3.0: Ethernet frames */
#define MT7922_STA_EAPOL_DATA_MAX              600UL

typedef struct _MT7922_STA_REQUEST {
    MT7922_U32 ulMagic;
    MT7922_U32 ulFlags;
    MT7922_U32 ulChannel;
    MT7922_U32 ulApWcid;        /* 1 */
    MT7922_U32 ulBssWcid;       /* 19 = Linux vif wcid */
    MT7922_U32 ulOmac;          /* 0 */
    MT7922_U32 ulTimeoutMs;     /* per wait (auth/assoc/EAPOL/hold) */
    MT7922_U32 ulRocMs;         /* ROC JOIN max interval */
    MT7922_U32 ulSsidLength;
    MT7922_U32 ulDataLength;    /* RSN IE (START) or EAPOL frame (EAPOL_TX) */
    MT7922_U32 ulKeyIndex;
    MT7922_U32 ulKeyLength;     /* 16 (CCMP) */
    MT7922_U32 ulKeyPairwise;   /* 1 = PTK (AP wcid), 0 = GTK (bss wcid) */
    MT7922_U32 ulRcpi;
    MT7922_U32 ulReserved[2];
    unsigned char ownMac[8];
    unsigned char bssid[8];
    unsigned char ssid[32];
    unsigned char data[MT7922_STA_DATA_MAX];
    unsigned char key[32];
} MT7922_STA_REQUEST;

typedef struct _MT7922_STA_RESULT {
    MT7922_U32 ulMagic;
    MT7922_U32 ulSubOp;
    MT7922_U32 ulStage;
    MT7922_U32 ulStageRc;
    MT7922_U32 ulSessionActive;
    MT7922_U32 ulRocGrant;
    MT7922_U32 ulAuthSeen;
    MT7922_U32 ulAuthStatus;
    MT7922_U32 ulAssocSeen;
    MT7922_U32 ulAssocStatus;
    MT7922_U32 ulAid;
    MT7922_U32 ulDeauthSeen;    /* 1 deauth, 2 disassoc */
    MT7922_U32 ulDeauthReason;
    MT7922_U32 ulTxFrames;
    MT7922_U32 ulTxAckOk;
    MT7922_U32 ulTxAckFail;
    MT7922_U32 ulTxs0Last;
    MT7922_U32 ulEapolQueued;
    MT7922_U32 ulEapolLength;   /* EAPOL_RX: bytes returned */
    MT7922_U32 ulApFrames;
    MT7922_U32 ulDataFrames;    /* non-EAPOL data from the AP */
    MT7922_U32 ulAuthTries;
    MT7922_U32 ulAssocTries;
    MT7922_U32 ulCleanupRc;
    MT7922_U32 ulTx0FreeSlots;
    /* R0.9.3.0 data path */
    MT7922_U32 ulLinkState;      /* MT7922_STA_LINK_* */
    MT7922_U32 ulKeysInstalled;  /* MT7922_STA_KEY_* bits */
    MT7922_U32 ulRocActive;
    MT7922_U32 ulDataTxFrames;   /* Ethernet frames accepted for TX */
    MT7922_U32 ulDataTxErrors;
    MT7922_U32 ulRxEthQueued;    /* data frames converted to Ethernet */
    MT7922_U32 ulRxEthDelivered;
    MT7922_U32 ulRxEthPending;
    MT7922_U32 ulRxDropFull;
    MT7922_U32 ulRxSecError;     /* FCS/ICV/MIC/cipher mismatch */
    MT7922_U32 ulRxUndecrypted;  /* Protected bit, SEC_MODE 0 */
    MT7922_U32 ulRxNotConverted; /* no SNAP, A-MSDU, ... */
    MT7922_U32 ulRxOwnEcho;
    MT7922_U32 ulRxDuplicates;
    MT7922_U32 ulRxGroupFrames;
    MT7922_U32 ulRxCcmpHdrSeen;
    MT7922_U32 ulRxNullFrames;
    MT7922_U32 ulRxLastRxd1;
    MT7922_U32 ulRxLastFlags;
    MT7922_U32 ulEthLength;      /* DATA_RX: bytes returned */
    MT7922_U32 ulRxProtectedOk;  /* decrypted by the MAC */
    /* R0.9.4.0 persistent link + background service */
    MT7922_U32 ulPersistent;
    MT7922_U32 ulServiceTicks;   /* timer callbacks that serviced the rings */
    MT7922_U32 ulServiceSkipped; /* callbacks skipped (IOCTL held the lock) */
    MT7922_U32 ulServiceErrors;
    MT7922_U32 ulChannel;
    unsigned char ownMac[8];
    unsigned char bssid[8];
    /* R0.9.4.0 NDIS frontend (DRV32 Dev32ndis, MT7922.SYS /NDIS) */
    MT7922_U32 ulNdisState;      /* bit0 /NDIS, bit1 registered, bit2 opened, bit3 NETADDRESS set */
    MT7922_U32 ulNdisInitRc;
    MT7922_U32 ulNdisRegisterRc;
    MT7922_U32 ulNdisRx;         /* ReceiveLookahead indications */
    MT7922_U32 ulNdisRxNotOn;    /* indications disabled by the protocol */
    MT7922_U32 ulNdisXfer;       /* TransferData calls */
    MT7922_U32 ulNdisTx;         /* TransmitChain frames sent */
    MT7922_U32 ulNdisTxDropped;  /* link down / bad descriptor */
    MT7922_U32 ulNdisTxBusy;     /* lock or TX slots busy */
    unsigned char ndisStation[8];
    /* R0.9.4.1: binding diagnostics */
    MT7922_U32 ulNdisParmsCalls; /* NdisDriverProcessParms calls (PROTOCOL.INI section found) */
    MT7922_U32 ulNdisOpenCalls;  /* NdisDriverOpen calls (protocol bound/opened) */
    MT7922_U32 ulNdisCfgFlags;   /* bit0 NETADDRESS keyword found, bit1 value parsed, bit2 value invalid */
    MT7922_U32 ulNdisModuleId;   /* CcModuleID assigned by the Protocol Manager */
    char ndisModName[16];        /* bracketed section name handed to ProcessParms */
    char ndisCcName[16];         /* module name registered in the Common Characteristics */
    /* R0.9.4.3: traffic classification and frame snapshots (NDIS path) */
    MT7922_U32 ulNdisRxArp, ulNdisRxIp4, ulNdisRxIp6, ulNdisRxOther;
    MT7922_U32 ulNdisRxDhcp;     /* UDP 67 -> 68 (DHCP server replies) */
    MT7922_U32 ulNdisRxBig;      /* frames longer than the 256-byte lookahead */
    MT7922_U32 ulNdisRxAccepted; /* ReceiveLookahead returned SUCCESS */
    MT7922_U32 ulNdisRxRejected; /* ReceiveLookahead returned another status */
    MT7922_U32 ulNdisRxLastRc;   /* last non-SUCCESS status */
    MT7922_U32 ulNdisTxArp, ulNdisTxIp4, ulNdisTxDhcp, ulNdisTxOther;
    MT7922_U32 ulNdisSnapFlags;  /* bit0 TX DHCP, bit1 RX DHCP, bit2 RX >256 */
    MT7922_U32 ulSnapTxLen, ulSnapRxLen, ulSnapBigLen;
    unsigned char snapTx[96];    /* first DHCP frame sent by TCP/IP (Ethernet form) */
    unsigned char snapRx[96];    /* first DHCP reply indicated */
    unsigned char snapBig[64];   /* first frame > 256 bytes indicated */
    MT7922_U32 ulNdisCompleteEarly; /* R0.9.4.4: IndicationComplete calls to re-enable indications */
    /* 1.2 GA: unused fields (formerly the XWLAN interface), kept so the layout stays 1316 bytes */
    MT7922_U32 ulSpare01;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare02;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare03, ulSpare04, ulSpare05, ulSpare06;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare07, ulSpare08, ulSpare09;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare10, ulSpare11;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare12, ulSpare13, ulSpare14;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare15;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare16;  /* unused since 1.2 GA */
    char spareSsid[32];  /* unused since 1.2 GA */
    MT7922_U32 spareTrace[16];  /* unused since 1.2 GA */
    MT7922_U32 ulSpare17, ulSpare18, ulSpare19, ulSpare20;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare21, ulSpare22, ulSpare23;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare24, ulSpare25;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare26;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare27;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare28;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare29;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare30;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare31;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare32;  /* unused since 1.2 GA */
    /* R0.9.5.2: receive ring problems, long-term operation, OID statistics */
    MT7922_U32 ulRxBadTotal, ulRxBadAddr, ulRxBadLength, ulRxBadIndex;
    MT7922_U32 ulRxBadFirst[4];          /* reason|tail<<8, ctrl, buffer, head */
    MT7922_U32 ulRekeyArmed;             /* driver answers group key messages (MT7922FWLOAD session) */
    MT7922_U32 ulRekeyEapolRx;           /* protected EAPOL frames after the handshake */
    MT7922_U32 ulRekeyOk, ulRekeyErrors, ulRekeyLastRc;
    MT7922_U32 ulLinkLost;               /* 1 = AP no longer answers (ACK failures in a row) */
    MT7922_U32 ulLinkLostEvents, ulTxFailRun;
    MT7922_U32 ulSpare33;  /* unused since 1.2 GA */
    MT7922_U32 ulSpareOid[22][3];  /* unused since 1.2 GA */
    MT7922_U32 ulRxFiltered;             /* R0.9.6.1: RXFILTER drops */
    MT7922_U32 ulRxDropGroupPrio;        /* group frames dropped to keep places for unicast */
    MT7922_U32 ulOwnIp;                  /* own IPv4 learned from TX (host order), 0 = unknown */
    MT7922_U32 ulNdisRxBytes;            /* bytes indicated to TCP/IP */
    MT7922_U32 ulNdisTxBytes;            /* bytes sent for TCP/IP */
    MT7922_U32 ulRxBackpressure;         /* R0.9.6.2: ring drains stopped because the FIFO was full */
    MT7922_U32 ulLinkRounds;             /* extra drain/indicate rounds within a tick */
    MT7922_U32 ulIrqInfo;                /* R0.9.7.0: irq | MSI<<8 | registered<<9 | active<<10 | mode<<12 */
    MT7922_U32 ulIrqCount;               /* handler calls */
    MT7922_U32 ulIrqOurs;                /* calls with our HOST_INT_STA bits */
    MT7922_U32 ulIrqForeign;             /* calls that were not ours (shared line or inactive) */
    MT7922_U32 ulIrqLastSta;             /* last HOST_INT_STA */
    MT7922_U32 ulIrqSetRc;               /* Dev32Help_SetIRQ result (0xFFFF = no IRQ line) */
    MT7922_U32 ulIrqRearm;               /* R0.9.8.0: interrupt re-arms by the timer watchdog */
    MT7922_U32 ulPowerInfo;              /* R0.9.8.0: bit0 awake requested, bit1 done, bits 16..31 last rc */
    MT7922_U32 ulTuneFlags;              /* R0.9.6.0: MT7922_STA_TUNE_* in effect */
    MT7922_U32 ulTxAutoRateFrames;       /* data frames sent with rate adaptation */
    MT7922_U32 ulNdisIndMaxTick;         /* most frames indicated in one timer tick */
    MT7922_U32 ulSpare34;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare35;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare36;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare37;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare38;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare39;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare40;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare41;  /* unused since 1.2 GA */
    MT7922_U32 ulSpare42;  /* unused since 1.2 GA */
    MT7922_U32 ulTimerArmFails;          /* R0.9.5.4: Dev32Help_TickCount refused (waits would not wait) */
    MT7922_U32 ulTimerArmFailsStart;     /* ... during the last START */
    MT7922_U32 ulTimerPersistent;        /* persistent timer registered: 1 link service */
} MT7922_STA_RESULT;

/* R0.9.9.7: speed state of the held link (STA_OP_SPEED) */
#define MT7922_SPEED_MAGIC                     0x37445053UL /* "SPD7" */
#define MT7922_SPEED_VERSION                   1UL
#define MT7922_SPEED_SESS_QOS                  0x00000001UL
#define MT7922_SPEED_SESS_HT                   0x00000002UL
#define MT7922_SPEED_SESS_VHT                  0x00000004UL
#define MT7922_SPEED_SESS_BA                   0x00000008UL
#define MT7922_SPEED_SESS_BATX                 0x00000010UL
#define MT7922_SPEED_SESS_IES                  0x00000020UL  /* HT/VHT/WMM elements built by the driver */
#define MT7922_SPEED_AP_WMM                    0x00000001UL
#define MT7922_SPEED_AP_HT                     0x00000002UL
#define MT7922_SPEED_AP_VHT                    0x00000004UL
#define MT7922_SPEED_AP_HTOP                   0x00000008UL
#define MT7922_SPEED_AP_VHTOP                  0x00000010UL
#define MT7922_SPEED_BSS_FIX                   0x00010000UL  /* R0.9.13.0: BSS_INFO with phymode + QBSS sent */
#define MT7922_SPEED_EDCA_SENT                 0x00020000UL  /* R0.9.13.0: SET_EDCA_PARMS accepted */
#define MT7922_SPEED_EDCA_FAIL                 0x00040000UL  /* R0.9.13.0: SET_EDCA_PARMS failed */
#define MT7922_SPEED_BSS_OLD                   0x00080000UL  /* R0.9.13.0: /ALTBSS - old BSS setup */
#define MT7922_SPEED_AP_HE                     0x00100000UL  /* R0.9.13.0: AP sent HE Capabilities */
#define MT7922_SPEED_AP_HEOP                   0x00200000UL  /* R0.9.13.0: AP sent HE Operation */
#define MT7922_SPEED_SESS_HE                   0x00400000UL  /* R0.9.13.0: HE requested (/HE) */
#define MT7922_SPEED_HE_NEG                    0x00800000UL  /* R0.9.13.0: HE negotiated (802.11ax link) */
#define MT7922_SPEED_HE_BSS                    0x01000000UL  /* R0.9.13.0: BSS_INFO HE_BASIC/BSS_COLOR sent */
/* R0.9.12.0: ulEigenMode */
#define MT7922_EIGEN_LEVEL_MASK                0x00000003UL /* 0 off, 1 /NDISEIGEN:1 (A1), 2 /NDISEIGEN (A1 + A2) */
#define MT7922_EIGEN_SEL_READY                 0x00000004UL /* GDT selectors map the packet pool */
#define MT7922_EIGEN_SEL_ALLOC                 0x00000008UL /* GDT selectors allocated at INIT */
#define MT7922_EIGEN_INFO_SHIFT                4            /* 2 bits: GetInfo 0 not yet, 1 ok, 2 ok inverted, 3 not usable */
#define MT7922_EIGEN_HELD_SHIFT                8            /* 8 bits: frames held by TCP/IP now */
#define MT7922_EIGEN_HELDMAX_SHIFT             16           /* 8 bits: most held at once */
#define MT7922_EIGEN_STALE_SHIFT               24           /* 8 bits: late or foreign ReceiveRelease */
typedef struct _MT7922_SPEED_INFO {
    MT7922_U32 ulMagic;
    MT7922_U32 ulVersion;
    MT7922_U32 ulSessFlags;      /* MT7922_SPEED_SESS_* in effect */
    MT7922_U32 ulApCaps;         /* MT7922_SPEED_AP_* seen in the Association Response */
    MT7922_U32 ulBandwidth;      /* 0 = 20, 1 = 40, 2 = 80 MHz */
    MT7922_U32 ulCenter;         /* center channel */
    MT7922_U32 ulApNss;          /* spatial streams of the AP */
    MT7922_U32 ulHtCap;          /* HT capability of the AP used for STA_REC */
    MT7922_U32 ulVhtCap;
    MT7922_U32 ulAmpdu;
    MT7922_U32 ulCoherent;       /* bit0 on, bit1 No-Snoop cleared, bit2 No-Snoop was enabled, bit3 no PCIe cap */
    MT7922_U32 ulPcieDevCtl;     /* PCIe device control before | after << 16 */
    MT7922_U32 ulSyncSkipped;    /* WBINVD calls saved */
    MT7922_U32 ulNdisXfer;       /* TransferData calls */
    MT7922_U32 ulFullLookFrames; /* frames indicated with the whole frame as lookahead */
    MT7922_U32 ulBaRxReq;        /* ADDBA Requests from the AP */
    MT7922_U32 ulBaRxAccepted;
    MT7922_U32 ulBaRxRefused;
    MT7922_U32 ulBaRxDelba;
    MT7922_U32 ulBaRxBar;        /* BlockAckReq frames */
    MT7922_U32 ulBaRxActiveMask; /* TIDs with a receive session */
    MT7922_U32 ulBaRxWin;        /* window of the last session */
    MT7922_U32 ulBaRxCmdRc;      /* STA_REC_BA submit result of the last session */
    MT7922_U32 ulBaRxRespRc;     /* ADDBA Response submit result */
    MT7922_U32 ulReoFrames;      /* frames through the reorder buffer */
    MT7922_U32 ulReoHeldMax;
    MT7922_U32 ulReoTimeout;     /* releases after the reorder timeout */
    MT7922_U32 ulReoStale;       /* old/duplicate frames dropped */
    MT7922_U32 ulReoNoSpace;     /* dropped: receive queue full */
    MT7922_U32 ulReoHeldNow;
    MT7922_U32 ulBaTxState;      /* 0 off, 1 request sent, 2 active, 3 refused, 4 no answer */
    MT7922_U32 ulBaTxReqSent;
    MT7922_U32 ulBaTxStatus;     /* status of the AP's ADDBA Response */
    MT7922_U32 ulBaTxWin;
    MT7922_U32 ulBaTxSsn;
    MT7922_U32 ulBaTxCmdRc;
    MT7922_U32 ulTxQos;          /* QoS Data frames sent */
    MT7922_U32 ulTxAgg;          /* ... allowed to aggregate */
    MT7922_U32 ulRxAmsdu;        /* A-MSDU frames (not supported, dropped) */
    MT7922_U32 ulActionFrames;   /* action frames from the AP */
    MT7922_U32 ulActionProtected;
    MT7922_U32 ulQ17NoWait;      /* MCU commands sent from the link service without waiting */
    MT7922_U32 ulRxPoolHold;     /* R0.9.9.8: ring drain held because the packet pool was low */
    MT7922_U32 ulRxDropPool;     /* R0.9.9.8: frames dropped, no free packet slot */
    MT7922_U32 ulRxDropFifo;     /* R0.9.9.8: frames dropped, receive FIFO full */
    MT7922_U32 ulRxPoolMinFree;  /* R0.9.9.8: fewest free slots seen at a receive */
    MT7922_U32 ulTxBusyLock;     /* R0.9.9.9: send refused, link lock held by the service */
    MT7922_U32 ulTxBusyRing;     /* R0.9.9.9: send refused, data TX ring full */
    MT7922_U32 ulTxBusyPool;     /* R0.9.9.9: send refused, no packet slot */
    MT7922_U32 ulHelperFrames;   /* R0.9.11.0: frames handed over by the indication helper (was ulNdisReInd) */
    MT7922_U32 ulRxLatCount;     /* R0.9.10.0: RX latency samples (frame queued -> indicated) */
    MT7922_U32 ulRxLatSum;       /* R0.9.10.0: sum in 0.1 ms */
    MT7922_U32 ulRxLatMax;       /* R0.9.10.0: maximum in 0.1 ms */
    MT7922_U32 ulTxLatCount;     /* R0.9.10.0: TX latency samples (submitted -> TX-free) */
    MT7922_U32 ulTxLatSum;       /* R0.9.10.0: sum in 0.1 ms */
    MT7922_U32 ulTxLatMax;       /* R0.9.10.0: maximum in 0.1 ms */
    MT7922_U32 ulTscPerTick;     /* R0.9.10.0: CPU clock cycles per timer tick (calibration, 0 = not yet) */
    MT7922_U32 ulTx0Slots;       /* R0.9.10.0: TX ring 0 slots (64) */
    /* R0.9.12.0: own NDIS receive path (/NDISEIGEN), was ulReserved[6] */
    MT7922_U32 ulEigenMode;      /* MT7922_EIGEN_* bits, held now/max, late releases */
    MT7922_U32 ulChainFrames;    /* frames given to TCP/IP by ReceiveChain */
    MT7922_U32 ulChainWait;      /* ... answered WAIT_FOR_RELEASE */
    MT7922_U32 ulChainReleased;  /* ReceiveRelease calls for held frames */
    MT7922_U32 ulPollHits;       /* frames delivered at once after a query found indications on */
    MT7922_U32 ulEigenMisc;      /* bits 0-15 queries that found them off, 16-31 fallbacks to ReceiveLookahead (saturating) */
    /* 1.0 Test 2: where frames reach TCP/IP, latency buckets, send rate */
    MT7922_U32 ulIndIrq;         /* frames indicated from the interrupt service */
    MT7922_U32 ulIndTick;        /* ... from the 32-ms timer */
    MT7922_U32 ulIndXmit;        /* ... right after a send of TCP/IP (waiting frames, indications on again) */
    MT7922_U32 ulRxRefusedIrq;   /* interrupt passes that found TCP/IP indications off */
    MT7922_U32 ulRxLatHist[4];   /* RX queue latency: < 1 ms, 1-10 ms, 10-40 ms, >= 40 ms */
    MT7922_U32 ulTxLatHist[4];   /* send -> TX-free: < 2 ms, 2-10 ms, 10-40 ms, >= 40 ms */
    MT7922_U32 ulTxsData;        /* last TXS word 0 of a data frame (HT/VHT/HE rate, bandwidth) */
    MT7922_U32 ulTxsDataCount;   /* data-frame TXS seen */
    /* 1.0 Test 3: Linux WAKE_RX_PCIE path, receive stall watchdog, link lock diagnosis */
    MT7922_U32 ulMcuCmdIrq;      /* interrupts with MT_INT_MCU_CMD set */
    MT7922_U32 ulWakeRx;         /* MT_MCU_CMD_WAKE_RX_PCIE seen in the interrupt */
    MT7922_U32 ulWakeRxTick;     /* ... found by the timer (edge lost) */
    MT7922_U32 ulMcuCmdErr;      /* MT_MCU_CMD with error bits 1-5 (STOP_DMA, RESET_DONE ...) */
    MT7922_U32 ulMcuCmdLast;     /* last non-zero MT_MCU_CMD value */
    MT7922_U32 ulRxStallEvents;  /* TX acknowledged but no frame from the AP for 3 s */
    MT7922_U32 ulRxStallRescued; /* ... receive came back after the rescue */
    MT7922_U32 ulRxDead;         /* 1 = still no receive 10 s after the rescue (reconnect needed) */
    MT7922_U32 ulRxStallSecs;    /* seconds without receive while TX is acknowledged (now) */
    MT7922_U32 ulLockSkipTimer;  /* timer ticks skipped, link lock held */
    MT7922_U32 ulLockSkipIrq;    /* interrupt services skipped, link lock held */
    MT7922_U32 ulLockStreakMax;  /* longest run of skipped timer ticks */
    MT7922_U32 ulLockStreakOwner;/* source line of the lock holder at that run */
    MT7922_U32 ulIrqFlags;       /* STA op 15 flags in use */
    MT7922_U32 ulPcieLnkCtl;     /* PCIe Link Control before | after << 16 (L1 switch), bit 31 of after = changed */
    MT7922_U32 ulRing5Cpu;       /* data RX ring CPU_IDX */
    MT7922_U32 ulRing5Dma;       /* data RX ring DMA_IDX */
    MT7922_U32 ulRing5Tail;      /* driver tail of the data RX ring */
    /* 1.0 Test 7: state of the DMA engine when a receive stall was detected, and the recoveries */
    MT7922_U32 ulStallIntSta;    /* HOST_INT_STA */
    MT7922_U32 ulStallIntEna;    /* HOST_INT_ENA */
    MT7922_U32 ulStallGlo;       /* WFDMA0 GLO_CFG */
    MT7922_U32 ulStallRing3;     /* RX event ring: CPU_IDX | DMA_IDX << 16 */
    MT7922_U32 ulStallRing4;     /* RX WA ring (TX-free events) */
    MT7922_U32 ulStallRing5;     /* RX data ring */
    MT7922_U32 ulStallLpctl;     /* CONN_ON_LPCTL (driver/firmware ownership) */
    MT7922_U32 ulRecover;        /* bits 0-7 RX DMA off/on done, 8-15 whole DMA reset done, 16-23 failed, 24-31 last stage */
    /* 1.0 Test 7: ICMP echo round trip seen by the driver (request sent -> reply received) */
    MT7922_U32 ulPingCount;      /* echo replies matched to their request */
    MT7922_U32 ulPingSum;        /* sum in 0.1 ms */
    MT7922_U32 ulPingMax;        /* maximum in 0.1 ms */
    MT7922_U32 ulPingOver;       /* replies that took 10 ms or more */
    /* 1.2 Test 1: the same round trip up to the moment the reply is in the driver's receive queue
     * (before NDIS): shows whether the time is spent below the driver or on the way to TCP/IP */
    MT7922_U32 ulPingRingCount;
    MT7922_U32 ulPingRingSum;    /* sum in 0.1 ms */
    MT7922_U32 ulPingRingMax;    /* maximum in 0.1 ms */
    MT7922_U32 ulPingRingOver;   /* 10 ms or more */
    /* 1.2 Test 2: retry of a refused ICMP echo reply inside the interrupt */
    MT7922_U32 ulPingSpinTry;    /* retries started */
    MT7922_U32 ulPingSpinOk;     /* TCP/IP switched on again within the limit: delivered at once */
    MT7922_U32 ulPingSpinFail;   /* limit reached, the frame waits for the 32-ms timer as before */
    MT7922_U32 ulPingSpinSum;    /* waiting time of the successful retries in 10 microseconds */
} MT7922_SPEED_INFO;
typedef char MT7922_SPEED_INFO_must_be_464_bytes[(sizeof(MT7922_SPEED_INFO) == 464) ? 1 : -1];   /* 1.2 Test 2: was 448 (1.2 Test 1), 432 before */

typedef char MT7922_STA_REQUEST_must_be_1744_bytes[(sizeof(MT7922_STA_REQUEST) == 1744) ? 1 : -1];
typedef char MT7922_STA_RESULT_must_be_1316_bytes[(sizeof(MT7922_STA_RESULT) == 1316) ? 1 : -1];

typedef struct _MT7922_TX_PROBE_REQUEST {
    MT7922_U32 ulMagic;
    MT7922_U32 ulFlags;
    MT7922_U32 ulChannel;
    MT7922_U32 ulCount;          /* 1..MT7922_TX_PROBE_MAX_FRAMES */
    MT7922_U32 ulIntervalMs;     /* RX wait after each frame, 100..2000 */
    MT7922_U32 ulWcid;           /* Linux mt792x vif wcid: WTBL_RESERVED - idx = 19 */
    MT7922_U32 ulOmac;           /* 0 */
    MT7922_U32 ulSsidLength;     /* 0..32 */
    unsigned char ownMac[8];
    unsigned char bssid[8];      /* ff:ff:.. = broadcast */
    unsigned char ssid[32];
} MT7922_TX_PROBE_REQUEST;

typedef struct _MT7922_TX_PROBE_RESULT {
    MT7922_U32 ulMagic;
    MT7922_U32 ulVersion;
    MT7922_U32 ulFlags;
    MT7922_U32 ulChannel;
    MT7922_U32 ulStage;          /* last stage reached */
    MT7922_U32 ulStageRc;        /* rc of that stage (0 = ok) */
    MT7922_U32 ulFramesSubmitted;
    MT7922_U32 ulTx0DmaIdx;
    MT7922_U32 ulTx0CpuIdx;
    MT7922_U32 ulTx0DoneCount;   /* frames whose descriptor DMA_IDX passed */
    MT7922_U32 ulRocGrantSeen;
    MT7922_U32 ulRocGrantStatus;
    MT7922_U32 ulRocGrantChannel;
    MT7922_U32 ulRocGrantWaitMs;
    MT7922_U32 ulTxsCount;
    MT7922_U32 ulTxFreeCount;
    MT7922_U32 ulTxsFirstWord;   /* TXS0 (G14: bit15 HOST, 18:16 ACK error) */
    MT7922_U32 ulTxFreeTokenMatches; /* info bits 30:16 = token (G14 R0.9.2.0) */
    MT7922_U32 ulProbeRespToUs;
    MT7922_U32 ulMgmtToUs;
    MT7922_U32 ulBeaconsFromTarget;
    MT7922_U32 ulRxNormalFrames;
    MT7922_U32 ulMcuEvents;
    MT7922_U32 ulAuxRing4;       /* non-event packets seen on ring 4 */
    MT7922_U32 ulCapturedRecords;
    MT7922_U32 ulCapturedBytes;
    MT7922_U32 ulDroppedRecords;
    MT7922_U32 ulFirmwareAsserted;
    MT7922_U32 ulTxWords[16];    /* TXWI (TXD + TXP) of the first frame */
    MT7922_U32 ulCleanupRc;
    /* R0.9.2.1 diagnostics */
    MT7922_U32 ulTxFreeLastInfo;     /* last non-pair TX-free info word */
    MT7922_U32 ulRxNormalRing4;      /* normal frames that arrived on ring 4 */
    MT7922_U32 ulOtherFramesRecorded;/* raw records of unclassified frames */
    MT7922_U32 ulOwnMacElsewhere;    /* own MAC found, but not at addr1 */
    MT7922_U32 ulOwnMacElsewhereOffset;
    MT7922_U32 ulBssidSent;          /* BSS_INFO basic(BSSID)+RLM accepted */
    /* R0.9.5.3 */
    MT7922_U32 ulRocAttempts;        /* ROC JOIN requests in this START (retry without grant) */
    MT7922_U32 ulAuthFramesOdd;      /* Auth frames from the AP that were not seq 2 / too short */
    MT7922_U32 ulApFramesToUs;       /* unicast frames from the AP to our MAC */
    MT7922_U32 ulApFramesGroup;      /* group-addressed frames from the AP */
    MT7922_U32 ulRxShortAux;         /* short ring-4 records (TX-free/TXS) bits 23:0, packet type of the first << 24 */
} MT7922_TX_PROBE_RESULT;

typedef char MT7922_TX_PROBE_REQUEST_must_be_80_bytes[(sizeof(MT7922_TX_PROBE_REQUEST) == 80) ? 1 : -1];
typedef char MT7922_TX_PROBE_RESULT_must_be_224_bytes[(sizeof(MT7922_TX_PROBE_RESULT) == 224) ? 1 : -1];
typedef char MT7922_SCAN_SUMMARY_must_be_80_bytes[(sizeof(MT7922_SCAN_SUMMARY) == 80) ? 1 : -1];
typedef char MT7922_SCAN_CHANNEL_STATS_must_be_48_bytes[(sizeof(MT7922_SCAN_CHANNEL_STATS) == 48) ? 1 : -1];
typedef char MT7922_EVENT_JOURNAL_ENTRY_must_be_96_bytes[(sizeof(MT7922_EVENT_JOURNAL_ENTRY) == 96) ? 1 : -1];
typedef char MT7922_EVENT_CAPTURE_HEADER_must_be_48_bytes[(sizeof(MT7922_EVENT_CAPTURE_HEADER) == 48) ? 1 : -1];
typedef char MT7922_Q17_TELEMETRY_must_be_96_bytes[(sizeof(MT7922_Q17_TELEMETRY) == 96) ? 1 : -1];

/* ---------------------------------------------------------------------------
 * R0.9.11.0: link snapshot for the status window (SFWISTAT.EXE). Read without
 * the link lock: the values are a snapshot, never a passphrase or key.
 * ------------------------------------------------------------------------- */
#define MT7922_LINK_INFO_MAGIC                 0x494B4E4CUL /* "LNKI" */
#define MT7922_LINK_INFO_VERSION               1UL
#define MT7922_LINK_STATE_NO_FIRMWARE          0UL  /* WFDMA not running (radio off) */
#define MT7922_LINK_STATE_RADIO_ON             1UL  /* firmware loaded, not connected */
#define MT7922_LINK_STATE_CONNECTING           2UL  /* session active, data path not held yet */
#define MT7922_LINK_STATE_CONNECTED            3UL  /* link held by the driver */
#define MT7922_LINK_STD_AG                     0UL
#define MT7922_LINK_STD_HT                     1UL
#define MT7922_LINK_STD_VHT                    2UL
#define MT7922_LINK_STD_HE                     3UL   /* R0.9.13.0: 802.11ax */
typedef struct _MT7922_LINK_INFO {
    MT7922_U32 ulMagic;
    MT7922_U32 ulVersion;
    MT7922_U32 ulState;          /* MT7922_LINK_STATE_* */
    MT7922_U32 ulChannel;
    MT7922_U32 ulBandwidth;      /* 0 = 20, 1 = 40, 2 = 80 MHz */
    MT7922_U32 ulStd;            /* MT7922_LINK_STD_* */
    MT7922_U32 ulNss;
    MT7922_U32 ulRcpi;           /* RCPI of the AP when the link was made (dBm = RCPI / 2 - 110), 0 = unknown */
    MT7922_U32 ulAkm;            /* 2 PSK, 6 PSK-SHA256, 8 SAE */
    MT7922_U32 ulPmf;
    MT7922_U32 ulSeconds;        /* connection time of the held link */
    MT7922_U32 ulRxBytes;        /* Ethernet bytes to TCP/IP */
    MT7922_U32 ulTxBytes;        /* Ethernet bytes from TCP/IP */
    MT7922_U32 ulRxFrames;
    MT7922_U32 ulTxFrames;
    MT7922_U32 ulOwnIp;          /* network byte order, 0 = none seen */
    MT7922_U32 ulHelperState;    /* bit 0 registered */
    MT7922_U32 ulHelperWakes;
    MT7922_U32 ulHelperFrames;
    MT7922_U32 ulSsidLength;
    unsigned char ssid[32];
    unsigned char bssid[8];
    /* R0.9.12.0: own NDIS receive path (/NDISEIGEN), was ulReserved[6] */
    MT7922_U32 ulEigenMode;      /* as MT7922_SPEED_INFO.ulEigenMode */
    MT7922_U32 ulChainFrames;
    MT7922_U32 ulPollHits;
    MT7922_U32 ulChainFallback;  /* frames that went the ReceiveLookahead way although /NDISEIGEN */
    MT7922_U32 ulChainHeldAtFlush; /* frames TCP/IP still held when the link went down */
    MT7922_U32 ulPollOff;        /* queries that found the indications still off */
} MT7922_LINK_INFO;
typedef char MT7922_LINK_INFO_must_be_144_bytes[(sizeof(MT7922_LINK_INFO) == 144) ? 1 : -1];

/* R0.9.11.0: indication helper. OS/2 TCP/IP turns NDIS indications off after a
 * frame and on again later in its own context; nothing tells the driver when.
 * A helper thread (SFWISTAT.EXE, "Schnellmeldung", opt-in) registers a shared
 * event semaphore. When frames are left waiting because indications were off,
 * the driver posts it; the thread then asks the driver at task time (KICK) to
 * service the rings and indicate again - instead of waiting up to 32 ms. */
#define MT7922_HELPER_MAGIC                    0x504C4548UL /* "HELP" */
#define MT7922_HELPER_OP_REGISTER              1UL  /* ulSem = shared event semaphore handle */
#define MT7922_HELPER_OP_UNREGISTER            2UL
#define MT7922_HELPER_OP_KICK                  3UL
#define MT7922_HELPER_OP_QUERY                 4UL
typedef struct _MT7922_HELPER_PACKET {
    MT7922_U32 ulMagic;
    MT7922_U32 ulOp;
    MT7922_U32 ulSem;
    MT7922_U32 ulRc;             /* out: 0 ok */
    MT7922_U32 ulState;          /* out: bit 0 registered */
    MT7922_U32 ulWakes;          /* out: semaphore posts */
    MT7922_U32 ulFrames;         /* out: frames indicated by KICKs */
    MT7922_U32 ulPending;        /* out: frames still waiting after this KICK */
} MT7922_HELPER_PACKET;
typedef char MT7922_HELPER_PACKET_must_be_32_bytes[(sizeof(MT7922_HELPER_PACKET) == 32) ? 1 : -1];

#endif /* MT7922_IOCTL_H */
