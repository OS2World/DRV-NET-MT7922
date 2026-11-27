/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
/* MT7922 R0.9.4.0: /LINKUP keeps the link in the driver (timer service), /LINKSTAT, /LINKDOWN.
 * MT7922 R0.9.3.0: /DHCP encrypted data path test (DHCP, ARP, ICMP, ROC release).
 * MT7922 R0.9.2.1: /TXBSSID, TXS/TX-free decode, raw RX diagnostics.
 * MT7922 R0.9.2.0: /TXPROBE station-path step 1 (operation 12, opt-in).
 * MT7922 R0.9.1.4: CHIP_CONFIG struct fix (firmware assert 0x4670).
 * MT7922 R0.9.1.3: Linux CNM monitor sweep, coredump capture, event journal.
 * MT7922 R0.9.1.1: host-orchestrated Linux monitor scan, q5/q17 forensics, per-descriptor TX-slot mapping and
 * host-orchestrated Linux monitor-mode passive 2.4/5-GHz multi-BSS scan for ArcaOS/Open Watcom.
 * R0.8.9.12 established the monitor-context lifecycle and per-descriptor TX pool;
 * uses MCU-WM TX q17, FW_SCATTER TX q16 and MCU-WA RX ring 4. Operation 8 batches
 * Beacon/Probe Response frames per dwell; operation 9 runs the complete channel plan.
 * The legacy RX_PROBE keeps raw one-frame capture. This is not an NDIS/GenMAC interface.
 */
#define INCL_NOPMAPI
#define INCL_DOSDEVIOCTL
#define INCL_DOSFILEMGR
#define INCL_BASE
#include <os2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>
#include "mt7922_ioctl.h"
#include "mt7922_regs_R005_reference.h"
#include "mt7922_fw.h"
#include "mt7922_connac.h"
#include "mt7922_regmap.h"
#include "mt7922_dma.h"
#include "mt7922_rx_parse.h"
#include "mt7922_wpa.h"
#include "mt7922_ip.h"
#include "mt7922_sae.h"

/* R0.9.2.0 station path step 1 (opt-in): /TXPROBE:ssid [/TXINJECT] [/TXCH:n] [/TXCOUNT:n] */
static char gOptTxSsid[33];
static MT7922_U32 gOptTxSsidLen = 0UL;
static int gOptTxInject = 0;
static MT7922_U32 gOptTxChannel = 0UL;
static MT7922_U32 gOptTxCount = 3UL;
static int gOptTxBssid = 0;
static int gOptConnect = 0;               /* R0.9.2.1 /CONNECT:SSID */
static MT7922_U32 gOptStaySeconds = 20UL;  /* R0.9.2.1 /STAY:s */               /* R0.9.2.1 /TXBSSID: Linux uni_add_bss before ROC */
static MT7922_U32 gOptTxBand = 0UL;        /* R0.9.2.1 /TXBAND:2 or /TXBAND:5 target band */
static int gOptDhcp = 0;                  /* R0.9.3.0 /DHCP: encrypted data path test */
static int gConnectRc = 0;                /* R0.9.3.0: /CONNECT result -> exit code 3 */
static int gOptLinkUp = 0;                /* R0.9.4.0 /LINKUP: keep link + DMA after exit */
static int gOptAuto = 0;                  /* R0.9.7.0 /CONNECT:* best known network from MT7922WPA.CFG */
static int gOptAutoRate = -1;             /* R0.9.6.0 /AUTORATE[:0|1]: -1 = leave unchanged */
static MT7922_U32 gTuneSet = 0UL;         /* R0.9.6.1: TUNE bits to change ... */
static MT7922_U32 gTuneVal = 0UL;         /* ... and their new values */
static MT7922_U32 gOptTempo = 0UL;        /* R0.9.6.1 /TEMPO:s throughput over s seconds */
static int gOptIrqExtra = 0;              /* 1.0 Test 3: MT7922_STA_IRQ_NOWAKE/NORXWD/NOL1 */
static int gOptIrq = -1;                  /* R0.9.7.0 /IRQ[:MSI|INTX|B|AUS]: STA op 15 flags, -1 = unchanged */
static int gOptPower = -1;                /* R0.9.8.0 /WACH[:0|1]: STA op 16, -1 = unchanged */
static int gOptFwOnly = 0;                /* R0.9.9.2 /FWONLY: firmware + MAC only, WFDMA stays active (boot) */
static int gOptHt = 0;                    /* R0.9.9.2 /HT: 802.11n (R0.9.9.7: with WMM, 40 MHz when the AP uses it) */
static int gOptVht = 0;                   /* R0.9.9.7 /VHT: 802.11ac on 5 GHz (implies /HT) */
static int gOptWmm = 0;                   /* R0.9.9.7 /WMM: QoS only */
static int gOptBa = 0;                    /* R0.9.9.7 /BA: accept the AP's Block Ack (A-MPDU receive) */
static int gOptBaTx = 0;                  /* R0.9.9.7 /BATX: own Block-Ack session (A-MPDU send) */
static int gOptBw20 = 0;                  /* R0.9.9.7 /BW20: stay at 20 MHz */
static int gOptAltBss = 0;                /* R0.9.13.0 /ALTBSS: old BSS setup (comparison) */
static int gOptBoot = 0;                  /* 1.0: /BOOT (CONFIG.SYS RUN=, STARTUP.CMD) */
static int gOptHe = 0;                    /* R0.9.13.0 /HE: 802.11ax (WLAN 6) if the router offers it */
static MT7922_U32 gOptKanal = 0UL;        /* 1.0 Test 2 /KANAL:n channel hint for quick connect */
static int gOptVollscan = 0;              /* 1.0 Test 2 /VOLLSCAN: no quick connect */
static int gQuickUsed = 0;                /* quick connect over one channel was tried */
static int gOptPhyGiven = 0;              /* R0.9.9.8: /HT /VHT /WMM /BA /BATX /TURBO given explicitly */
static int gOptStufe = 3;                 /* R0.9.9.8: tempo level 1 BASIS, 2 SCHNELL (HT+BA), 3 TURBO (default) */
static MT7922_SPEED_INFO gSpeedInfo;      /* R0.9.9.7: STA op SPEED */
static int gSpeedValid = 0;
static MT7922_LINK_INFO gLinkInfo;   /* R0.9.11.0 */
static int gLinkInfoValid = 0;
static int gOptH2e = 0;                   /* R0.9.9.4 /H2E: SAE hash-to-element right away */
static unsigned long gSaeLastStatus = 0UL; /* status of the AP's last SAE answer */
static int gOptWpa = 0;                   /* R0.9.9.3 /WPA2, /WPA3: 0 automatic, 2 or 3 forced/preferred */
static int gIrqQuick = 0;                 /* R0.9.9.0: automatic /IRQ at /LINKUP - short check only */
#define MT7922_CFG_SSIDS 16
static char gCfgSsid[MT7922_CFG_SSIDS][33];
static MT7922_U32 gCfgSsidLen[MT7922_CFG_SSIDS];
static int gCfgSsidCount = 0;
static int gAutoScore = -1000;
static int gOptLinkStat = 0;              /* R0.9.4.0 /LINKSTAT: status of a kept link */
static MT7922_U32 gOptNdisLk = 0UL;       /* R0.9.4.3 /NDISLK:TAUSCH|NORMAL (with /LINKSTAT) */
static int gOptLinkDown = 0;              /* R0.9.4.0 /LINKDOWN: tear a kept link down */
static MT7922_U32 gOptWaitSeconds = 0UL;  /* R0.9.4.0 /WAIT:s before /LINKSTAT */
static int gLinkKept = 0;
static int gOptXwlanInit = 0;             /* R0.9.5.2 /XWLANINIT: firmware + MAC + scan, stay ready for XWLAN */
static int gOptGmTest = 0;                /* R0.9.5.2 /GMTEST: GenMAC OIDs over category 0x99 (without XWLAN) */
static int gXwlanKept = 0;
static int gOptGmConnect = 0;             /* R0.9.5.2 /GMCONNECT:SSID: connect through the GenMAC interface */
static int gOptGmDisconnect = 0;          /* R0.9.5.2 /GMDISCONNECT */
static char gOptGmSsid[33];
static MT7922_U32 gOptGmSsidLen = 0UL;
static unsigned char gOwnMac[6];
static int gOwnMacValid = 0;
static MT7922_RX_BEACON_INFO gTxTarget;
static int gTxTargetFound = 0;

#define MT7922_FW_BAR0_DRIVER_MAP_SIZE 0x00100000UL

#define MT7922_LOG_FILE "MT7922FWLOAD.LOG"

static FILE *gLogFile = 0;
static int gOptDiag = 0;                  /* 1.0 Test 2 /DIAG: full transfer and register detail in the log */
static unsigned long gChunkBytes = 0UL;   /* 1.0 Test 2: summary instead of one line per chunk */
static MT7922_FW_U32 gFirmwareChunkNumber = 0UL;
/* Captured from DMA_INITIALIZE so q17 failures can be mapped back to the
 * per-descriptor TX payload slot without changing the firmware IOCTL ABI. */
static MT7922_FW_U32 gTxBufferPoolBase = 0UL;

/* Keep the diagnostic index-to-register mapping identical to the driver's
 * 24-word ring and 14-word extension snapshots. */
static const MT7922_U32 gTxRingDiagnosticOffsets[24] = {
    MT7922_TX_BAND0_RING_BASE, MT7922_TX_BAND0_RING_BASE + 4UL,
    MT7922_TX_BAND0_RING_BASE + 8UL, MT7922_TX_BAND0_RING_BASE + 12UL,
    MT7922_TX_FWDL_RING_BASE, MT7922_TX_FWDL_RING_BASE + 4UL,
    MT7922_TX_FWDL_RING_BASE + 8UL, MT7922_TX_FWDL_RING_BASE + 12UL,
    MT7922_TX_MCU_WM_RING_BASE, MT7922_TX_MCU_WM_RING_BASE + 4UL,
    MT7922_TX_MCU_WM_RING_BASE + 8UL, MT7922_TX_MCU_WM_RING_BASE + 12UL,
    MT7922_RX_EVENT0_RING_BASE, MT7922_RX_EVENT0_RING_BASE + 4UL,
    MT7922_RX_EVENT0_RING_BASE + 8UL, MT7922_RX_EVENT0_RING_BASE + 12UL,
    MT7922_RX_MCU_WA_RING_BASE, MT7922_RX_MCU_WA_RING_BASE + 4UL,
    MT7922_RX_MCU_WA_RING_BASE + 8UL, MT7922_RX_MCU_WA_RING_BASE + 12UL,
    MT7922_RX_DATA0_RING_BASE, MT7922_RX_DATA0_RING_BASE + 4UL,
    MT7922_RX_DATA0_RING_BASE + 8UL, MT7922_RX_DATA0_RING_BASE + 12UL
};
static const MT7922_U32 gTxRingExtDiagnosticOffsets[14] = {
    MT7922_TX_RING0_EXT_CTRL, MT7922_TX_RING1_EXT_CTRL,
    MT7922_TX_RING2_EXT_CTRL, MT7922_TX_RING3_EXT_CTRL,
    MT7922_TX_RING4_EXT_CTRL, MT7922_TX_RING5_EXT_CTRL,
    MT7922_TX_RING6_EXT_CTRL, MT7922_TX_RING16_EXT_CTRL,
    MT7922_TX_RING17_EXT_CTRL, MT7922_RX_RING0_EXT_CTRL,
    MT7922_RX_RING2_EXT_CTRL, MT7922_RX_RING3_EXT_CTRL,
    MT7922_RX_RING4_EXT_CTRL, MT7922_RX_RING5_EXT_CTRL
};

/* Duplicate the complete console output into a run-specific log file. */
static void LogPrintf(const char *format, ...)
{
    char buffer[1024];
    va_list args;

    va_start(args, format);
    vsprintf(buffer, format, args);
    va_end(args);

    fputs(buffer, stdout);
    fflush(stdout);
    if (gLogFile != 0) {
        fputs(buffer, gLogFile);
        fflush(gLogFile);
    }
}

static int gNoLog = 0;                    /* 1.0: /NOLOG (MT7922AUTO checks every 30 s) */
static void LogStart(void)
{
    time_t now;
    struct tm *local;

    if (gNoLog) return;
    gLogFile = fopen(MT7922_LOG_FILE, "w");
    if (gLogFile == 0) {
        fprintf(stderr, "WARN: %s konnte nicht angelegt werden.\n", MT7922_LOG_FILE);
        return;
    }

    fprintf(gLogFile, "============================================================\n");
    fprintf(gLogFile, "MT7922FWLOAD 1.0 Test 3 - WPA2/WPA3-Verbindung, Datenpfad, Verbindungsuebergabe (/LINKUP)\n");
    now = time(0);
    local = localtime(&now);
    if (local != 0) {
        fprintf(gLogFile, "Start: %04d-%02d-%02d %02d:%02d:%02d\n",
                local->tm_year + 1900, local->tm_mon + 1, local->tm_mday,
                local->tm_hour, local->tm_min, local->tm_sec);
    }
    fprintf(gLogFile, "Ausgabe wird parallel auf dem Bildschirm angezeigt.\n");
    fprintf(gLogFile, "============================================================\n\n");
    fflush(gLogFile);
}

static int FinishProgram(int result)
{
    if (result == 0 && gConnectRc != 0) {
        LogPrintf("\nVerbindungs-/Datentest nicht erfolgreich (rc %d) -> Exitcode 3.\n", gConnectRc);
        result = 3;
    }
    LogPrintf("\nErgebnis: %s (Exitcode %d)\n",
              result == 0 ? "ERFOLGREICH" : "FEHLER", result);
    if (gLogFile != 0) {
        LogPrintf("Protokolldatei: %s\n", MT7922_LOG_FILE);
        fclose(gLogFile);
        gLogFile = 0;
    } else {
        LogPrintf("WARNUNG: Es wurde keine Protokolldatei erstellt.\n");
    }
    return result;
}

#define printf LogPrintf

#define MT7922_DEVICE_NAME "MT7922$ "
#define MT7922_DEVICE_NAME_XWLAN "WRND32$ "   /* R0.9.5.2-R0.9.9.3: MT7922.SYS /XWLAN (old drivers) */
#define OPEN_MODE (OPEN_FLAGS_FAIL_ON_ERROR | OPEN_SHARE_DENYNONE | OPEN_ACCESS_READWRITE)

/* R0.9.9.4: the driver is MT7922$ again; WRND32$ only for older builds with /XWLAN. */
static APIRET OpenDriver(HFILE *phfile)
{
    ULONG action = 0;
    APIRET rc = DosOpen((PSZ)MT7922_DEVICE_NAME, phfile, &action, 0UL,
                        FILE_NORMAL, OPEN_ACTION_OPEN_IF_EXISTS, OPEN_MODE, 0);
    if (rc != 0) {
        rc = DosOpen((PSZ)MT7922_DEVICE_NAME_XWLAN, phfile, &action, 0UL,
                     FILE_NORMAL, OPEN_ACTION_OPEN_IF_EXISTS, OPEN_MODE, 0);
        if (rc == 0) printf("Treiber als WRND32$ geoeffnet (aeltere MT7922.SYS mit /XWLAN).\n");
    }
    return rc;
}

static MT7922_FW_U8 *ReadFile(const char *path, MT7922_FW_U32 *length)
{
    FILE *f;
    long size;
    MT7922_FW_U8 *data;
    size_t got;
    f = fopen(path, "rb");
    if (f == 0) return 0;
    if (fseek(f, 0L, SEEK_END) != 0) { fclose(f); return 0; }
    size = ftell(f);
    if (size <= 0 || fseek(f, 0L, SEEK_SET) != 0) { fclose(f); return 0; }
    data = (MT7922_FW_U8 *)malloc((size_t)size);
    if (data == 0) { fclose(f); return 0; }
    got = fread(data, 1, (size_t)size, f);
    if (got != (size_t)size || ferror(f)) {
        free(data); fclose(f); return 0;
    }
    fclose(f);
    *length = (MT7922_FW_U32)size;
    return data;
}

static APIRET SendPciIoctl(HFILE hfile, MT7922_PCI_DIAG_PACKET *p)
{
    ULONG dataLength;
    dataLength = sizeof(*p);
    return DosDevIOCtl(hfile, MT7922_IOCTL_CATEGORY,
                       MT7922_IOCTL_FUNCTION_PCI_DIAGNOSTIC,
                       0, 0, 0, p, sizeof(*p), &dataLength);
}

static const char *DmaStageName(ULONG stage)
{
    switch (stage) {
    case MT7922_DMA_STAGE_WFDMA_RESET: return "WFDMA_RESET";
    case MT7922_DMA_STAGE_DMASHDL_TX_DISABLE: return "DMASHDL_TX_DISABLE";
    case MT7922_DMA_STAGE_DMASHDL_DIRECT_BAR0: return "DMASHDL_DIRECT_BAR0";
    case MT7922_DMA_STAGE_DMASHDL_BYPASS_VERIFY: return "DMASHDL_BYPASS_VERIFY";
    case MT7922_DMA_STAGE_WFDMA_DISABLE: return "WFDMA_DISABLE";
    case MT7922_DMA_STAGE_WFDMA_BUSY_WAIT: return "WFDMA_BUSY_WAIT";
    case MT7922_DMA_STAGE_QUIESCENT_VERIFY: return "QUIESCENT_VERIFY";
    case MT7922_DMA_STAGE_PREFETCH_PROGRAM: return "PREFETCH_PROGRAM";
    case MT7922_DMA_STAGE_DTX_POINTER_RESET: return "DTX_POINTER_RESET";
    case MT7922_DMA_STAGE_RING_PROGRAM: return "RING_PROGRAM";
    case MT7922_DMA_STAGE_RING_VERIFY_BASE + 0UL: return "RING0_VERIFY";
    case MT7922_DMA_STAGE_RING_VERIFY_BASE + 1UL: return "RING1_VERIFY";
    case MT7922_DMA_STAGE_RING_VERIFY_BASE + 2UL: return "RING2_VERIFY";
    case MT7922_DMA_STAGE_RING_VERIFY_BASE + 3UL: return "RING3_VERIFY";
    case MT7922_DMA_STAGE_RING_VERIFY_BASE + 4UL: return "RING4_VERIFY";
    case MT7922_DMA_STAGE_RING_VERIFY_BASE + 5UL: return "RING5_VERIFY";
    case MT7922_DMA_STAGE_GLO_CFG_FORMAT: return "GLO_CFG_FORMAT";
    case MT7922_DMA_STAGE_BUS_MASTER_ENABLE: return "BUS_MASTER_ENABLE";
    case MT7922_DMA_STAGE_WFDMA_ENABLE: return "WFDMA_ENABLE";
    case MT7922_DMA_STAGE_DUMMY_REINIT: return "DUMMY_REINIT";
    case MT7922_DMA_STAGE_PCIE_LPCTL_FW_OWN: return "PCIE_LPCTL_FW_OWN";
    case MT7922_DMA_STAGE_PCIE_LPCTL_DRV_OWN: return "PCIE_LPCTL_DRV_OWN";
    case MT7922_DMA_STAGE_WFSYS_RESET: return "WFSYS_RESET";
    case MT7922_DMA_STAGE_ASIC_ID_READ: return "ASIC_ID_READ";
    default: return "UNKNOWN_OR_PCI_STAGE";
    }
}

static void PrintDmaInitFailure(const MT7922_PCI_DIAG_PACKET *p)
{
    /* R0.9.9.4: the INTx route matters for status 12 (BAD_IRQ_ROUTE) */
    printf("DMA-Init-IRQ-Route: Interrupt-Line=%lu Interrupt-Pin=%lu%s\n",
           (unsigned long)p->ulInterruptLine, (unsigned long)p->ulInterruptPin,
           p->ulStatus == MT7922_IOCTL_STATUS_BAD_IRQ_ROUTE ?
           " (Status 12: INTx-Route ungueltig und kein MSI aus einer frueheren Sitzung registriert)" : "");
    if (p->ulStage == MT7922_DMA_STAGE_DMASHDL_DIRECT_BAR0) {
        printf("DMA-Init-Detail: Stage=%lu (%s), BAR0-Offset=0x%08lX Readback=0x%08lX Before=0x%08lX RequiredMask=0x%08lX\n",
               (unsigned long)p->ulStage, DmaStageName(p->ulStage),
               (unsigned long)p->ulMmioOffset,
               (unsigned long)p->ulMmioValue,
               (unsigned long)p->ulMmioValue2,
               (unsigned long)p->ulMmioValue3);
    } else {
        printf("DMA-Init-Detail: Stage=%lu (%s), Register=0x%08lX Ist=0x%08lX Soll/Extra=0x%08lX\n",
               (unsigned long)p->ulStage, DmaStageName(p->ulStage),
               (unsigned long)p->ulMmioOffset,
               (unsigned long)p->ulMmioValue,
               (unsigned long)p->ulMmioValue2);
    }
    printf("DMA-Init-Register: WFDMA_RST=0x%08lX GLO_CFG_EXT0=0x%08lX GLO_CFG=0x%08lX PCI_COMMAND=0x%08lX\n",
           (unsigned long)p->ulWfdma0RstValue,
           (unsigned long)p->ulWfdma0GloCfgExt0,
           (unsigned long)p->ulDmaGloCfg,
           (unsigned long)p->ulDmaPciCommandAfter);
    printf("L1-Remap: Offset=0x%08lX Window=0x%08lX Original=0x%08lX Selected=0x%08lX Readback=0x%08lX Restore=0x%08lX Status=%lu RestoreStatus=%lu\n",
           (unsigned long)p->ulL1RemapOffset,
           (unsigned long)p->ulL1RemapWindow,
           (unsigned long)p->ulL1RemapOriginal,
           (unsigned long)p->ulL1RemapProgrammed,
           (unsigned long)p->ulL1RemapFlushReadback,
           (unsigned long)p->ulL1RemapRestoreReadback,
           (unsigned long)p->ulL1RemapStatus,
           (unsigned long)p->ulL1RemapRestoreStatus);
    printf("DMA-Init-State: LastError=%lu DMA-State=%lu RingMask=0x%08lX ResourceFlags=0x%08lX\n",
           (unsigned long)p->ulDmaLastError,
           (unsigned long)p->ulDmaState,
           (unsigned long)p->ulDmaRingMask,
           (unsigned long)p->ulResourceFlags);
    printf("PCIe-LPCTL: BAR0+0x%05lX Before=0x%08lX SET_OWN=0x%08lX CLR_OWN=0x%08lX After=0x%08lX polls=%lu/%lu valid=0x%02lX\n",
           (unsigned long)p->ulPcieLpctlOffset,
           (unsigned long)p->ulPcieLpctlBefore,
           (unsigned long)p->ulPcieLpctlAfterSetOwn,
           (unsigned long)p->ulPcieLpctlAfterClrOwn,
           (unsigned long)p->ulPcieLpctlAfter,
           (unsigned long)p->ulPcieLpctlSetPollCount,
           (unsigned long)p->ulPcieLpctlClrPollCount,
           (unsigned long)p->ulPcieLpctlValidMask);
    printf("ASIC identity (failure snapshot): CHIPID=0x%04lX HW_REV=0x%02lX HW_BOUND=0x%08lX valid=0x%02lX\n",
           (unsigned long)p->ulHwChipId,
           (unsigned long)p->ulHwRevision,
           (unsigned long)p->ulHwBound,
           (unsigned long)p->ulHwIdentityValidMask);
}

static void PrintExtendedTxDiagnostics(const MT7922_FW_IOCTL_PACKET *p)
{
    unsigned int i;

    printf("Q17-Index: CPU before/after=%lu/%lu DMA before/doorbell/final=%lu/%lu/%lu valid=0x%08lX\n",
           (unsigned long)p->ulTxRingCpuIndexBefore,
           (unsigned long)p->ulTxRingCpuIndexAfter,
           (unsigned long)p->ulTxRingDmaIndexBefore,
           (unsigned long)p->ulTxRingDmaIndexAfter,
           (unsigned long)p->ulTxDmaIndexAfter,
           (unsigned long)p->ulTxSnapshotValidMask);
    printf("Q17-Ring: base=0x%08lX size=%lu ext-before=0x%08lX ext-after=0x%08lX\n",
           (unsigned long)p->ulTxRingDescriptorBaseReadback,
           (unsigned long)p->ulTxRingSizeReadback,
           (unsigned long)p->ulTxRingExtControlBefore,
           (unsigned long)p->ulTxRingExtControlAfter);
    printf("Q17-Poll: iterations=%lu sample-count=%lu sample-mask=0x%02lX\n",
           (unsigned long)p->ulTxPollIterations,
           (unsigned long)p->ulTxDmaSampleCount,
           (unsigned long)p->ulTxPollSampleMask);
    for (i = 0; i < 8U; ++i) {
        if ((p->ulTxPollSampleMask & (1UL << i)) != 0UL)
            printf("Q17-SAMPLE[%u]: DMA_IDX=%lu DESC_CTRL=0x%08lX\n",
                   i, (unsigned long)p->ulTxDmaIndexSamples[i],
                   (unsigned long)p->ulTxDescriptorControlSamples[i]);
    }
    printf("Q17-EXT-POLICY: MT7921/MT7922 uses Linux mt792x_dma_prefetch() default profile; all 14 ring EXT controls are programmed after queue setup.\n");
    printf("Q17-EXT-CHECK: TX_RING17_EXT_CTRL expected=0x03800004 observed=0x%08lX profile-match=%s\n",
           (unsigned long)p->ulTxRingExtControlAfter,
           p->ulTxRingExtControlAfter == 0x03800004UL ? "yes" : "no");
    printf("Q17-Prefetch: global=0x%08lX cfg0=0x%08lX cfg1=0x%08lX cfg2=0x%08lX cfg3=0x%08lX\n",
           (unsigned long)p->ulTxPrefetchGlobal,
           (unsigned long)p->ulTxPrefetchCfg0, (unsigned long)p->ulTxPrefetchCfg1,
           (unsigned long)p->ulTxPrefetchCfg2, (unsigned long)p->ulTxPrefetchCfg3);
    printf("Q17-WFDMA: INT_RX_PRI=0x%08lX INT_TX_PRI=0x%08lX HOST_INT_ENA=0x%08lX HIF_MISC=0x%08lX GLO_CFG_EXT1=0x%08lX\n",
           (unsigned long)p->ulTxWfdmaIntRxPri, (unsigned long)p->ulTxWfdmaIntTxPri,
           (unsigned long)p->ulTxHostIntEnable, (unsigned long)p->ulTxWfdmaHifMisc,
           (unsigned long)p->ulTxWfdmaGloCfgExt1);
    printf("MCU-RX-WA ring=4 (post-firmware): CPU_IDX=%lu DMA_IDX=%lu DESC_CTRL=0x%08lX DESC_BUF=0x%08lX\n",
           (unsigned long)p->ulTxRxEventCpuIndex, (unsigned long)p->ulTxRxEventDmaIndex,
           (unsigned long)p->ulTxRxEventDescControl, (unsigned long)p->ulTxRxEventDescBuffer);
    printf("MCU-RX-WAIT: timeout_ticks=%lu polls=%lu discarded_seq=%lu last_seq=%lu EID=0x%02lX EXT_EID=0x%02lX len=%lu desc=%lu ctrl=0x%08lX buf=0x%08lX\n",
           (unsigned long)p->ulRxWaitTimeoutTicks,
           (unsigned long)p->ulRxWaitPollCount,
           (unsigned long)p->ulRxWaitDiscardedCount,
           (unsigned long)p->ulRxWaitLastSequence,
           (unsigned long)p->ulRxWaitLastEid,
           (unsigned long)p->ulRxWaitLastExtEid,
           (unsigned long)p->ulRxWaitLastLength,
           (unsigned long)p->ulRxWaitLastDescIndex,
           (unsigned long)p->ulRxWaitLastDescControl,
           (unsigned long)p->ulRxWaitLastBufferBus);
    for (i = 0; i < 8U; ++i)
        printf("RX-MCU-WA-DESC[%u]: CTRL=0x%08lX BUF=0x%08lX\n",
               i, (unsigned long)p->ulTxRxEventDescControlAll[i],
               (unsigned long)p->ulTxRxEventDescBufferAll[i]);
    printf("Q17-DMA: DONE=%lu DESC_LENGTH_BYTES=%lu PAUSE_TH10/32/54/76=%08lX/%08lX/%08lX/%08lX\n",
           (unsigned long)p->ulTxDescriptorDmaDone, (unsigned long)p->ulTxDescriptorLength,
           (unsigned long)p->ulTxPauseRxqTh10, (unsigned long)p->ulTxPauseRxqTh32,
           (unsigned long)p->ulTxPauseRxqTh54, (unsigned long)p->ulTxPauseRxqTh76);
    printf("PCI-TX-BEFORE: cmd=0x%04lX status=0x%04lX valid=0x%02lX bridge=%04lX bus=0x%08lX bridge-cmd/status=0x%08lX sec-status=0x%04lX bridge-valid=0x%02lX\n",
           (unsigned long)p->ulTxPciCommandBefore,
           (unsigned long)p->ulTxPciStatusBefore,
           (unsigned long)p->ulTxPciValidMaskBefore,
           (unsigned long)p->ulTxBridgeBdfBefore,
           (unsigned long)p->ulTxBridgeBusNumbersBefore,
           (unsigned long)p->ulTxBridgeCommandStatusBefore,
           (unsigned long)p->ulTxBridgeSecondaryStatusBefore,
           (unsigned long)p->ulTxBridgeValidMaskBefore);
    printf("PCIe-Link BEFORE: DEVCTL=0x%04lX LNKCTL=0x%04lX LNKSTA=0x%04lX; AFTER: CAP=0x%02lX DEVCTL=0x%04lX LNKCTL=0x%04lX LNKSTA=0x%04lX\n",
           (unsigned long)p->ulTxPcieDeviceControlBefore,
           (unsigned long)p->ulTxPcieLinkControlBefore,
           (unsigned long)p->ulTxPcieLinkStatusBefore,
           (unsigned long)p->ulTxPcieCapabilityOffset,
           (unsigned long)p->ulTxPcieDeviceControl,
           (unsigned long)p->ulTxPcieLinkControl,
           (unsigned long)p->ulTxPcieLinkStatus);
    printf("Q17-ALL-RING-REGISTERS valid=0x%08lX (index: TX0,TX16,TX17,RXEV,RXWA,RXDATA; base,size,cpu,dma)\n",
           (unsigned long)p->ulTxAllRingValidMask);
    for (i = 0; i < 24U; ++i)
        printf("RING-REG[%02u] BAR0+0x%05lX = 0x%08lX\n", i,
               (unsigned long)gTxRingDiagnosticOffsets[i],
               (unsigned long)p->ulTxAllRingRegisters[i]);
    printf("Q17-ALL-RING-EXT valid=0x%04lX (TX0..6,TX16,TX17,RX0,RX2..5)\n",
           (unsigned long)p->ulTxAllRingExtValidMask);
    for (i = 0; i < 14U; ++i)
        printf("RING-EXT[%02u] BAR0+0x%05lX = 0x%08lX\n", i,
               (unsigned long)gTxRingExtDiagnosticOffsets[i],
               (unsigned long)p->ulTxAllRingExtRegisters[i]);
    printf("Q17-FRAME: bytes=%lu (first %lu forensic bytes as little-endian DWords)\n",
           (unsigned long)p->ulTxFrameLength,
           (unsigned long)((p->ulTxFrameLength < 140UL) ?
                            p->ulTxFrameLength : 140UL));
    for (i = 0; i < 35U && i * 4U < p->ulTxFrameLength && i * 4U < 140UL; ++i)
        printf("FRAME-DW[%02u]=0x%08lX\n", i,
               (unsigned long)p->ulTxFrameWords[i]);
}

static APIRET SendFirmwareIoctl(HFILE hfile, MT7922_FW_IOCTL_PACKET *p)
{
    ULONG dataLength;
    dataLength = sizeof(*p);
    return DosDevIOCtl(hfile, MT7922_IOCTL_CATEGORY,
                       MT7922_IOCTL_FUNCTION_PCI_DIAGNOSTIC,
                       0, 0, 0, p, sizeof(*p), &dataLength);
}

static const char *RegAccessTypeName(MT7922_U32 accessType)
{
    switch (accessType) {
    case MT7922_REGMAP_ACCESS_DIRECT: return "DIRECT";
    case MT7922_REGMAP_ACCESS_FIXED: return "FIXED";
    case MT7922_REGMAP_ACCESS_L1: return "L1";
    default: return "NONE";
    }
}

static void PrintSwdefResult(const MT7922_FW_IOCTL_PACKET *packet)
{
    if (packet->ulSwdefStatus == MT7922_SWDEF_STATUS_NOT_RUN) return;
    printf("SWDEF_MODE: phys=0x%08lX BAR0+0x%05lX before=0x%08lX after=0x%08lX status=%s\n",
           (unsigned long)packet->ulSwdefPhysical,
           (unsigned long)packet->ulSwdefBarOffset,
           (unsigned long)packet->ulSwdefBefore,
           (unsigned long)packet->ulSwdefAfter,
           packet->ulSwdefStatus == MT7922_SWDEF_STATUS_PASS ? "PASS" :
           ((packet->ulSwdefStatus == MT7922_SWDEF_STATUS_READBACK_MISMATCH) ?
            "READBACK-MISMATCH" : "ACCESS-FAIL"));
}

static int FirmwareCommand(void *context, enum MT7922_FW_COMMAND command,
                           const MT7922_FW_U8 *payload, MT7922_FW_U32 length,
                           int waitResponse)
{
    HFILE hfile;
    MT7922_FW_IOCTL_PACKET packet;
    APIRET rc;
    hfile = *(HFILE *)context;
    if (!waitResponse || length > 12UL) return -1;
    memset(&packet, 0, sizeof(packet));
    packet.ulMagic = MT7922_FW_IOCTL_MAGIC;
    packet.ulVersion = MT7922_FW_IOCTL_VERSION;
    packet.ulOperation = MT7922_FW_IOCTL_OP_SEND_MCU;
    packet.ulFwCommand = (MT7922_U32)command;
    packet.ulPayloadLength = length;
    if (length != 0) memcpy(packet.payload, payload, length);
    rc = SendFirmwareIoctl(hfile, &packet);
    PrintSwdefResult(&packet);
    if (packet.ulStatus == MT7922_FW_IOCTL_STATUS_SWDEF_FAIL) {
        printf("SWDEF-MODE gate failed before TOP-OWN and before q17 submission; firmware download is stopped.\n");
        return -1;
    }
    if (rc != 0 || packet.ulStatus != MT7922_FW_IOCTL_STATUS_OK) {
        printf("MCU-WM command=%lu failed: IOCTL=%lu status=%lu result=%ld\n",
               (unsigned long)command, (unsigned long)rc,
               (unsigned long)packet.ulStatus, (long)packet.ulResult);
        if (packet.ulStatus == MT7922_FW_IOCTL_STATUS_OWNERSHIP_FAIL) {
            printf("TOP-OWN GATE FAILED: q17 was NOT submitted; LPCR=0x%08lX "
                   "TOP_MISC=0x%08lX FW_STATE=%lu valid=0x%02lX\n",
                   (unsigned long)packet.ulTxOwnershipLpcr,
                   (unsigned long)packet.ulTxOwnershipMisc,
                   (unsigned long)packet.ulTxFirmwareState,
                   (unsigned long)packet.ulTxOwnershipValidMask);
            printf("TOP-OWN remap: original=0x%08lX selected=0x%08lX restore=%lu\n",
                   (unsigned long)packet.ulTxOwnershipRemapOriginal,
                   (unsigned long)packet.ulTxOwnershipRemapSelected,
                   (unsigned long)packet.ulTxOwnershipRemapRestoreStatus);
        } else if (packet.ulStatus == MT7922_FW_IOCTL_STATUS_PCIE_PM_FAIL) {
            printf("PCIe-PM GATE FAILED after TOP driver-own; q17 was NOT submitted.\n");
        }
        printf("TX-Diagnose: CPU_IDX=%lu DMA_IDX=%lu->%lu DESC_CTRL=0x%08lX "
               "GLO_CFG=0x%08lX PREFETCH=0x%08lX\n",
               (unsigned long)packet.ulTxCpuIndex,
               (unsigned long)packet.ulTxDmaIndexBefore,
               (unsigned long)packet.ulTxDmaIndexAfter,
               (unsigned long)packet.ulTxDescriptorControl,
               (unsigned long)packet.ulTxGlobalConfig,
               (unsigned long)packet.ulTxPrefetchControl);
        printf("mt76-Queue: HEAD=%lu TAIL=%lu QUEUED=%lu\n",
               (unsigned long)packet.ulTxQueueHead,
               (unsigned long)packet.ulTxQueueTail,
               (unsigned long)packet.ulTxQueueQueued);
        printf("TX-Ring: REG=0x%08lX DESC_BASE=0x%08lX SIZE=%lu DESC=0x%08lX\n",
               (unsigned long)packet.ulTxRingRegisterBase,
               (unsigned long)packet.ulTxRingDescriptorBase,
               (unsigned long)packet.ulTxRingSize,
               (unsigned long)packet.ulTxDescriptorBusAddress);
        printf("TX-Doorbell: CPU_IDX_BEFORE=%lu CPU_IDX_AFTER=%lu\n",
               (unsigned long)packet.ulTxCpuIndexBefore,
               (unsigned long)packet.ulTxCpuIndex);
        printf("DMA-Init: WFDMA_RST=0x%08lX GLO_CFG_EXT0=0x%08lX DMASHDL_SW_CONTROL=0x%08lX\n",
               (unsigned long)packet.ulWfdmaReset,
               (unsigned long)packet.ulWfdmaGloCfgExt0,
               (unsigned long)packet.ulDmashdlSwControl);
        printf("TX-Descriptor CPU=0x%08lX BUF_CPU=0x%08lX BUF_BUS=0x%08lX "
               "DW0_BUF0=0x%08lX DW1_CTRL=0x%08lX DW2_BUF1=0x%08lX DW3_INFO=0x%08lX\n",
               (unsigned long)packet.ulTxDescriptorCpuLinear,
               (unsigned long)packet.ulTxBufferCpuLinear,
               (unsigned long)packet.ulTxBufferBusAddress,
               (unsigned long)packet.ulTxDescriptorWord0,
               (unsigned long)packet.ulTxDescriptorWord1,
               (unsigned long)packet.ulTxDescriptorWord2,
               (unsigned long)packet.ulTxDescriptorWord3);
        printf("TX-Readback BASE=0x%08lX SIZE=%lu DMA_IDX_AFTER_DOORBELL=%lu "
               "CPU_IDX_FINAL=%lu PREFETCH_AFTER=0x%08lX\n",
               (unsigned long)packet.ulTxRingDescriptorBaseReadback,
               (unsigned long)packet.ulTxRingSizeReadback,
               (unsigned long)packet.ulTxDmaIndexAfterDoorbell,
               (unsigned long)packet.ulTxCpuIndexFinal,
               (unsigned long)packet.ulTxPrefetchControlAfter);
        printf("HW-Status BUSY_ENA=0x%08lX HOST_INT_STA=0x%08lX "
               "WFDMA_RST=0x%08lX MCU_CMD=0x%08lX MCU_INT_EVENT=0x%08lX\n",
               (unsigned long)packet.ulWfdmaBusyEnable,
               (unsigned long)packet.ulWfdmaHostIntStatus,
               (unsigned long)packet.ulWfdmaResetAfter,
               (unsigned long)packet.ulMcuCommandState,
               (unsigned long)packet.ulMcuInterruptEvent);
        printf("PCI-TX cmd=0x%04lX status=0x%04lX valid=0x%02lX bridge=%04lX "
               "bus=0x%08lX cmd/status=0x%08lX sec-status=0x%04lX bridge-valid=0x%02lX\n",
               (unsigned long)packet.ulTxPciCommand,
               (unsigned long)packet.ulTxPciStatus,
               (unsigned long)packet.ulTxPciValidMask,
               (unsigned long)packet.ulTxBridgeBdf,
               (unsigned long)packet.ulTxBridgeBusNumbers,
               (unsigned long)packet.ulTxBridgeCommandStatus,
               (unsigned long)packet.ulTxBridgeSecondaryStatus,
               (unsigned long)packet.ulTxBridgeValidMask);
        printf("WFDMA-TX HIF_MISC=0x%08lX GLO_CFG_EXT1=0x%08lX PREFETCH_GLOBAL=0x%08lX CPU_IDX_FINAL=%lu\n",
               (unsigned long)packet.ulTxWfdmaHifMisc,
               (unsigned long)packet.ulTxWfdmaGloCfgExt1,
               (unsigned long)packet.ulTxPrefetchGlobal,
               (unsigned long)packet.ulTxCpuIndexFinal);
        printf("Ownership-TX LPCR=0x%08lX TOP_MISC=0x%08lX FW_STATE=%lu valid=0x%02lX "
               "remap=0x%08lX->0x%08lX restore=%lu\n",
               (unsigned long)packet.ulTxOwnershipLpcr,
               (unsigned long)packet.ulTxOwnershipMisc,
               (unsigned long)packet.ulTxFirmwareState,
               (unsigned long)packet.ulTxOwnershipValidMask,
               (unsigned long)packet.ulTxOwnershipRemapOriginal,
               (unsigned long)packet.ulTxOwnershipRemapSelected,
               (unsigned long)packet.ulTxOwnershipRemapRestoreStatus);
        PrintExtendedTxDiagnostics(&packet);
        return -100 - (int)packet.ulStatus;
    }
    if (gOptDiag) printf("MCU-WM q17 command=%lu sequence=%lu response=0x%02lX result=%lu\n",
           (unsigned long)command, (unsigned long)packet.ulSequence,
           (unsigned long)packet.ulResponseCode, (unsigned long)packet.ulResult);
    if (gOptDiag) printf("MCU-RX-WAIT: timeout_ticks=%lu polls=%lu discarded_seq=%lu last_seq=%lu EID=0x%02lX EXT_EID=0x%02lX len=%lu\n",
           (unsigned long)packet.ulRxWaitTimeoutTicks,
           (unsigned long)packet.ulRxWaitPollCount,
           (unsigned long)packet.ulRxWaitDiscardedCount,
           (unsigned long)packet.ulRxWaitLastSequence,
           (unsigned long)packet.ulRxWaitLastEid,
           (unsigned long)packet.ulRxWaitLastExtEid,
           (unsigned long)packet.ulRxWaitLastLength);
    if (packet.ulSequence == 1UL) {
        printf("TOP-OWN before first firmware command: LPCR=0x%08lX "
               "TOP_MISC=0x%08lX FW_STATE=%lu valid=0x%02lX "
               "remap=0x%08lX->0x%08lX restore=%lu\n",
               (unsigned long)packet.ulTxOwnershipLpcr,
               (unsigned long)packet.ulTxOwnershipMisc,
               (unsigned long)packet.ulTxFirmwareState,
               (unsigned long)packet.ulTxOwnershipValidMask,
               (unsigned long)packet.ulTxOwnershipRemapOriginal,
               (unsigned long)packet.ulTxOwnershipRemapSelected,
               (unsigned long)packet.ulTxOwnershipRemapRestoreStatus);
    }
    return (int)packet.ulResult;
}

static int FirmwareChunk(void *context, const MT7922_FW_U8 *data,
                         MT7922_FW_U32 length)
{
    HFILE hfile;
    MT7922_FW_IOCTL_PACKET packet;
    APIRET rc;
    hfile = *(HFILE *)context;
    if (data == 0 || length == 0 || length > MT7922_FW_CHUNK_SIZE)
        return -1;
    memset(&packet, 0, sizeof(packet));
    packet.ulMagic = MT7922_FW_IOCTL_MAGIC;
    packet.ulVersion = MT7922_FW_IOCTL_VERSION;
    packet.ulOperation = MT7922_FW_IOCTL_OP_SEND_SCATTER;
    packet.ulPayloadLength = length;
    memcpy(packet.payload, data, length);
    ++gFirmwareChunkNumber;
    rc = SendFirmwareIoctl(hfile, &packet);
    if (rc != 0 || packet.ulStatus != MT7922_FW_IOCTL_STATUS_OK) {
        printf("FW_SCATTER q16 chunk=%lu bytes=%lu FAILED: IOCTL=%lu status=%lu result=%ld\n",
               (unsigned long)gFirmwareChunkNumber, (unsigned long)length,
               (unsigned long)rc, (unsigned long)packet.ulStatus,
               (long)packet.ulResult);
        printf("TX-Diagnose: CPU_IDX=%lu DMA_IDX=%lu->%lu DESC_CTRL=0x%08lX "
               "GLO_CFG=0x%08lX PREFETCH=0x%08lX\n",
               (unsigned long)packet.ulTxCpuIndex,
               (unsigned long)packet.ulTxDmaIndexBefore,
               (unsigned long)packet.ulTxDmaIndexAfter,
               (unsigned long)packet.ulTxDescriptorControl,
               (unsigned long)packet.ulTxGlobalConfig,
               (unsigned long)packet.ulTxPrefetchControl);
        printf("mt76-Queue: HEAD=%lu TAIL=%lu QUEUED=%lu\n",
               (unsigned long)packet.ulTxQueueHead,
               (unsigned long)packet.ulTxQueueTail,
               (unsigned long)packet.ulTxQueueQueued);
        printf("TX-Ring: REG=0x%08lX DESC_BASE=0x%08lX SIZE=%lu DESC=0x%08lX\n",
               (unsigned long)packet.ulTxRingRegisterBase,
               (unsigned long)packet.ulTxRingDescriptorBase,
               (unsigned long)packet.ulTxRingSize,
               (unsigned long)packet.ulTxDescriptorBusAddress);
        printf("TX-Doorbell: CPU_IDX_BEFORE=%lu CPU_IDX_AFTER=%lu\n",
               (unsigned long)packet.ulTxCpuIndexBefore,
               (unsigned long)packet.ulTxCpuIndex);
        printf("DMA-Init: WFDMA_RST=0x%08lX GLO_CFG_EXT0=0x%08lX DMASHDL_SW_CONTROL=0x%08lX\n",
               (unsigned long)packet.ulWfdmaReset,
               (unsigned long)packet.ulWfdmaGloCfgExt0,
               (unsigned long)packet.ulDmashdlSwControl);
        printf("TX-Descriptor CPU=0x%08lX BUF_CPU=0x%08lX BUF_BUS=0x%08lX "
               "DW0_BUF0=0x%08lX DW1_CTRL=0x%08lX DW2_BUF1=0x%08lX DW3_INFO=0x%08lX\n",
               (unsigned long)packet.ulTxDescriptorCpuLinear,
               (unsigned long)packet.ulTxBufferCpuLinear,
               (unsigned long)packet.ulTxBufferBusAddress,
               (unsigned long)packet.ulTxDescriptorWord0,
               (unsigned long)packet.ulTxDescriptorWord1,
               (unsigned long)packet.ulTxDescriptorWord2,
               (unsigned long)packet.ulTxDescriptorWord3);
        printf("TX-Readback BASE=0x%08lX SIZE=%lu DMA_IDX_AFTER_DOORBELL=%lu "
               "CPU_IDX_FINAL=%lu PREFETCH_AFTER=0x%08lX\n",
               (unsigned long)packet.ulTxRingDescriptorBaseReadback,
               (unsigned long)packet.ulTxRingSizeReadback,
               (unsigned long)packet.ulTxDmaIndexAfterDoorbell,
               (unsigned long)packet.ulTxCpuIndexFinal,
               (unsigned long)packet.ulTxPrefetchControlAfter);
        printf("HW-Status BUSY_ENA=0x%08lX HOST_INT_STA=0x%08lX "
               "WFDMA_RST=0x%08lX MCU_CMD=0x%08lX MCU_INT_EVENT=0x%08lX\n",
               (unsigned long)packet.ulWfdmaBusyEnable,
               (unsigned long)packet.ulWfdmaHostIntStatus,
               (unsigned long)packet.ulWfdmaResetAfter,
               (unsigned long)packet.ulMcuCommandState,
               (unsigned long)packet.ulMcuInterruptEvent);
        printf("PCI-TX cmd=0x%04lX status=0x%04lX valid=0x%02lX bridge=%04lX "
               "bus=0x%08lX cmd/status=0x%08lX sec-status=0x%04lX bridge-valid=0x%02lX\n",
               (unsigned long)packet.ulTxPciCommand,
               (unsigned long)packet.ulTxPciStatus,
               (unsigned long)packet.ulTxPciValidMask,
               (unsigned long)packet.ulTxBridgeBdf,
               (unsigned long)packet.ulTxBridgeBusNumbers,
               (unsigned long)packet.ulTxBridgeCommandStatus,
               (unsigned long)packet.ulTxBridgeSecondaryStatus,
               (unsigned long)packet.ulTxBridgeValidMask);
        printf("WFDMA-TX HIF_MISC=0x%08lX GLO_CFG_EXT1=0x%08lX PREFETCH_GLOBAL=0x%08lX CPU_IDX_FINAL=%lu\n",
               (unsigned long)packet.ulTxWfdmaHifMisc,
               (unsigned long)packet.ulTxWfdmaGloCfgExt1,
               (unsigned long)packet.ulTxPrefetchGlobal,
               (unsigned long)packet.ulTxCpuIndexFinal);
        printf("Ownership-TX LPCR=0x%08lX TOP_MISC=0x%08lX FW_STATE=%lu valid=0x%02lX "
               "remap=0x%08lX->0x%08lX restore=%lu\n",
               (unsigned long)packet.ulTxOwnershipLpcr,
               (unsigned long)packet.ulTxOwnershipMisc,
               (unsigned long)packet.ulTxFirmwareState,
               (unsigned long)packet.ulTxOwnershipValidMask,
               (unsigned long)packet.ulTxOwnershipRemapOriginal,
               (unsigned long)packet.ulTxOwnershipRemapSelected,
               (unsigned long)packet.ulTxOwnershipRemapRestoreStatus);
        PrintExtendedTxDiagnostics(&packet);
        return -100 - (int)packet.ulStatus;
    }
    gChunkBytes += (unsigned long)length;
    if (gOptDiag) printf("FW_SCATTER q16 chunk=%lu bytes=%lu OK\n",
           (unsigned long)gFirmwareChunkNumber, (unsigned long)length);
    return 0;
}

static int FirmwareIsReady(HFILE hfile, int *ready, MT7922_U32 *rawValue)
{
    MT7922_FW_IOCTL_PACKET packet;
    APIRET rc;
    if (ready == 0 || rawValue == 0) return -1;
    memset(&packet, 0, sizeof(packet));
    packet.ulMagic = MT7922_FW_IOCTL_MAGIC;
    packet.ulVersion = MT7922_FW_IOCTL_VERSION;
    packet.ulOperation = MT7922_FW_IOCTL_OP_QUERY_READY;
    rc = SendFirmwareIoctl(hfile, &packet);
    if (rc != 0 || packet.ulStatus != MT7922_FW_IOCTL_STATUS_OK) {
        printf("N9_READY query failed: IOCTL=%lu status=%lu\n",
               (unsigned long)rc, (unsigned long)packet.ulStatus);
        return -100 - (int)packet.ulStatus;
    }
    *ready = (packet.ulResult != 0UL);
    *rawValue = packet.ulResponseCode;
    printf("N9_READY query: value=0x%08lX ready=%lu\n",
           (unsigned long)*rawValue, (unsigned long)*ready);
    return 0;
}

static int FirmwareReady(void *context, MT7922_FW_U32 timeoutMs)
{
    HFILE hfile;
    MT7922_FW_IOCTL_PACKET packet;
    APIRET rc;
    hfile = *(HFILE *)context;
    memset(&packet, 0, sizeof(packet));
    packet.ulMagic = MT7922_FW_IOCTL_MAGIC;
    packet.ulVersion = MT7922_FW_IOCTL_VERSION;
    packet.ulOperation = MT7922_FW_IOCTL_OP_WAIT_READY;
    packet.ulTimeoutMs = timeoutMs;
    rc = SendFirmwareIoctl(hfile, &packet);
    if (rc != 0 || packet.ulStatus != MT7922_FW_IOCTL_STATUS_OK) {
        printf("N9_READY wait failed: timeout=%lu IOCTL=%lu status=%lu\n",
               (unsigned long)timeoutMs, (unsigned long)rc,
               (unsigned long)packet.ulStatus);
        return -100 - (int)packet.ulStatus;
    }
    printf("N9_READY wait completed within %lu ms.\n", (unsigned long)timeoutMs);
    return 0;
}

static int QueryNicCapabilities(HFILE hfile)
{
    MT7922_FW_IOCTL_PACKET packet;
    MT7922_NIC_CAPABILITIES caps;
    APIRET rc;
    memset(&packet, 0, sizeof(packet));
    packet.ulMagic = MT7922_FW_IOCTL_MAGIC;
    packet.ulVersion = MT7922_FW_IOCTL_VERSION;
    packet.ulOperation = MT7922_FW_IOCTL_OP_SEND_MCU;
    packet.ulFwCommand = MT7922_FW_CMD_GET_NIC_CAPABILITY;
    packet.ulPayloadLength = 0UL;
    printf("GET_NIC_CAPABILITY: CE-CMD CID=0x%02X, Antwort ueber MCU-WA RX ring 4 ...\n",
           MT7922_CONNAC_CE_GET_NIC_CAPAB);
    rc = SendFirmwareIoctl(hfile, &packet);
    if (rc != 0 || packet.ulStatus != MT7922_FW_IOCTL_STATUS_OK) {
        printf("GET_NIC_CAPABILITY fehlgeschlagen: IOCTL=%lu status=%lu result=%ld\n",
               (unsigned long)rc, (unsigned long)packet.ulStatus,
               (long)packet.ulResult);
        printf("RX-WAIT-DIAG: timeout_ticks=%lu polls=%lu discarded=%lu\n",
               (unsigned long)packet.ulRxWaitTimeoutTicks,
               (unsigned long)packet.ulRxWaitPollCount,
               (unsigned long)packet.ulRxWaitDiscardedCount);
        printf("RX-LAST: desc=%lu ctrl=0x%08lX buffer_bus=0x%08lX seq=%lu EID=0x%02lX EXT_EID=0x%02lX len=%lu\n",
               (unsigned long)packet.ulRxWaitLastDescIndex,
               (unsigned long)packet.ulRxWaitLastDescControl,
               (unsigned long)packet.ulRxWaitLastBufferBus,
               (unsigned long)packet.ulRxWaitLastSequence,
               (unsigned long)packet.ulRxWaitLastEid,
               (unsigned long)packet.ulRxWaitLastExtEid,
               (unsigned long)packet.ulRxWaitLastLength);
        printf("RX-MCU-WA-RING: cpu_idx=%lu dma_idx=%lu current_ctrl=0x%08lX current_buffer=0x%08lX snapshot_valid=0x%08lX\n",
               (unsigned long)packet.ulTxRxEventCpuIndex,
               (unsigned long)packet.ulTxRxEventDmaIndex,
               (unsigned long)packet.ulTxRxEventDescControl,
               (unsigned long)packet.ulTxRxEventDescBuffer,
               (unsigned long)packet.ulTxSnapshotValidMask);
        printf("GET_NIC_CAPABILITY: vollstaendige TX-q17-/WFDMA-/PCIe-Diagnose folgt; TX-Fehler oder erfolgreicher DMA-Abschluss werden getrennt sichtbar.\n");
        PrintExtendedTxDiagnostics(&packet);
        {
            unsigned int slot;
            for (slot = 0; slot < 8; ++slot) {
                printf("RX-MCU-WA-DESC[%u]: ctrl=0x%08lX buffer=0x%08lX\n",
                       slot,
                       (unsigned long)packet.ulTxRxEventDescControlAll[slot],
                       (unsigned long)packet.ulTxRxEventDescBufferAll[slot]);
            }
        }
        return -1;
    }
    printf("GET_NIC_CAPABILITY RX: seq=%lu response_bytes=%lu EID=%lu EXT_EID=%lu wait_ticks=%lu polls=%lu discarded=%lu\n",
           (unsigned long)packet.ulSequence, (unsigned long)packet.ulPayloadLength,
           (unsigned long)packet.ulRxWaitLastEid,
           (unsigned long)packet.ulRxWaitLastExtEid,
           (unsigned long)packet.ulRxWaitTimeoutTicks,
           (unsigned long)packet.ulRxWaitPollCount,
           (unsigned long)packet.ulRxWaitDiscardedCount);
    if (mt7922_connac_parse_nic_capability(packet.payload,
            packet.ulPayloadLength, &caps) != 0) {
        printf("GET_NIC_CAPABILITY: ungueltiger oder abgeschnittener TLV-Block.\n");
        return -2;
    }
    printf("NIC-CAP: elements=%lu parsed=%lu valid=0x%08lX\n",
           (unsigned long)caps.element_count, (unsigned long)caps.parsed_count,
           (unsigned long)caps.valid_mask);
    if (caps.valid_mask & MT7922_NIC_CAP_VALID_MAC) {
        memcpy(gOwnMac, caps.mac, 6U);
        gOwnMacValid = 1;
        printf("MAC: %02X:%02X:%02X:%02X:%02X:%02X\n",
               caps.mac[0], caps.mac[1], caps.mac[2], caps.mac[3],
               caps.mac[4], caps.mac[5]);
    }
    if (caps.valid_mask & MT7922_NIC_CAP_VALID_PHY) {
        printf("PHY: HT=%u VHT=%u HE=%u 5G=%u NSS=%u maxBW=%u hw_path=0x%02X DBDC=%u\n",
               caps.phy_ht, caps.phy_vht, caps.phy_he, caps.phy_5g,
               caps.phy_nss, caps.phy_max_bw, caps.phy_hw_path, caps.phy_dbdc);
        printf("PHY-FLAGS: 2.4GHz=%s 5GHz=%s TX-LDPC=%u RX-LDPC=%u TX-STBC=%u RX-STBC=%u\n",
               (caps.phy_hw_path & 0x01U) ? "yes" : "no",
               (caps.phy_hw_path & 0x02U) ? "yes" : "no",
               caps.phy_tx_ldpc, caps.phy_rx_ldpc,
               caps.phy_tx_stbc, caps.phy_rx_stbc);
    }
    if (caps.valid_mask & MT7922_NIC_CAP_VALID_6G)
        printf("6GHz capability: %u\n", caps.has_6g);
    if (caps.valid_mask & MT7922_NIC_CAP_VALID_CHIP)
        printf("CHIP-CAP: 0x%08lX%08lX\n",
               (unsigned long)caps.chip_cap_high,
               (unsigned long)caps.chip_cap_low);
    if ((caps.valid_mask & (MT7922_NIC_CAP_VALID_MAC |
                            MT7922_NIC_CAP_VALID_PHY)) !=
                           (MT7922_NIC_CAP_VALID_MAC |
                            MT7922_NIC_CAP_VALID_PHY)) {
        printf("WARN: MAC- oder PHY-TLV fehlt; Antwort wird nicht als vollstaendig bewertet.\n");
        return -3;
    }
    return 0;
}


#define MT7922_EEPROM_SIZE 3584UL
#define MT7922_EEPROM_BLOCK_SIZE 16UL
#define MT7922_EEPROM_BLOCK_COUNT (MT7922_EEPROM_SIZE / MT7922_EEPROM_BLOCK_SIZE)
#define MT7922_EEPROM_OUTPUT "MT7922_EEPROM.BIN"

static void PutLe32(MT7922_FW_U8 *p, MT7922_FW_U32 v)
{
    p[0] = (MT7922_FW_U8)v;
    p[1] = (MT7922_FW_U8)(v >> 8);
    p[2] = (MT7922_FW_U8)(v >> 16);
    p[3] = (MT7922_FW_U8)(v >> 24);
}

static MT7922_FW_U32 GetLe32(const MT7922_FW_U8 *p)
{
    return (MT7922_FW_U32)p[0] | ((MT7922_FW_U32)p[1] << 8) |
           ((MT7922_FW_U32)p[2] << 16) | ((MT7922_FW_U32)p[3] << 24);
}

/* Linux mt7921_mcu_set_eeprom(): select physical EFUSE, whole-image format. */
static int InitializeEfuseBufferCommand(HFILE hfile, const char *reason)
{
    MT7922_FW_IOCTL_PACKET packet;
    APIRET rc;
    memset(&packet, 0, sizeof(packet));
    packet.ulMagic = MT7922_FW_IOCTL_MAGIC;
    packet.ulVersion = MT7922_FW_IOCTL_VERSION;
    packet.ulOperation = MT7922_FW_IOCTL_OP_SEND_MCU;
    packet.ulFwCommand = MT7922_FW_CMD_EFUSE_BUFFER_MODE;
    packet.ulPayloadLength = 4UL;
    packet.payload[0] = 0U; /* EE_MODE_EFUSE */
    packet.payload[1] = 1U; /* EE_FORMAT_WHOLE */
    packet.payload[2] = 0U; /* len = 0, little endian */
    packet.payload[3] = 0U;
    printf("EFUSE_BUFFER_MODE (%s): MCU_EXT_CMD ext_id=0x21 mode=EFUSE format=WHOLE ...\n",
           (reason != 0) ? reason : "unspecified");
    rc = SendFirmwareIoctl(hfile, &packet);
    if (rc != 0 || packet.ulStatus != MT7922_FW_IOCTL_STATUS_OK) {
        printf("EFUSE_BUFFER_MODE (%s) fehlgeschlagen: IOCTL=%lu status=%lu result=%ld seq=%lu\n",
               (reason != 0) ? reason : "unspecified",
               (unsigned long)rc, (unsigned long)packet.ulStatus,
               (long)packet.ulResult, (unsigned long)packet.ulSequence);
        return -1;
    }
    printf("EFUSE_BUFFER_MODE (%s) bestaetigt: seq=%lu RX-ring=%lu wait_ticks=%lu polls=%lu\n",
           (reason != 0) ? reason : "unspecified",
           (unsigned long)packet.ulSequence, (unsigned long)packet.ulQueue,
           (unsigned long)packet.ulRxWaitTimeoutTicks,
           (unsigned long)packet.ulRxWaitPollCount);
    return 0;
}

static int InitializeEfuseBuffer(HFILE hfile)
{
    return InitializeEfuseBufferCommand(hfile, "vor EFUSE-Blocklesen");
}

/* Linux __mt7921_init_hardware() repeats mt7921_mcu_set_eeprom() after the
 * software EEPROM/MAC override and immediately before mt7921_mac_init().
 * ArcaOS has no Device Tree MAC override; the hardware MAC was read from
 * GET_NIC_CAPABILITY. The MCU mode hand-over is nevertheless repeated here. */
static int InitializeEfuseBufferForMac(HFILE hfile)
{
    return InitializeEfuseBufferCommand(hfile,
        "Linux mt7921_mcu_set_eeprom nach EEPROM-Lesen");
}

/* Read the complete 3584-byte MT7921/MT7922 EEPROM image in Linux-compatible
 * 16-byte EFUSE_ACCESS blocks. Each response is bounds- and address-checked. */
static int ReadEfuseImage(HFILE hfile)
{
    MT7922_FW_IOCTL_PACKET packet;
    FILE *out;
    MT7922_FW_U32 address;
    MT7922_FW_U32 returnedAddress;
    MT7922_FW_U32 blocks;
    APIRET rc;
    out = fopen(MT7922_EEPROM_OUTPUT, "wb");
    if (out == 0) {
        printf("Kann %s nicht zum Schreiben oeffnen.\n", MT7922_EEPROM_OUTPUT);
        return -1;
    }
    blocks = 0UL;
    for (address = 0UL; address < MT7922_EEPROM_SIZE;
         address += MT7922_EEPROM_BLOCK_SIZE) {
        memset(&packet, 0, sizeof(packet));
        packet.ulMagic = MT7922_FW_IOCTL_MAGIC;
        packet.ulVersion = MT7922_FW_IOCTL_VERSION;
        packet.ulOperation = MT7922_FW_IOCTL_OP_SEND_MCU;
        packet.ulFwCommand = MT7922_FW_CMD_EFUSE_ACCESS;
        packet.ulPayloadLength = 4UL;
        PutLe32(packet.payload, address);
        rc = SendFirmwareIoctl(hfile, &packet);
        if (rc != 0 || packet.ulStatus != MT7922_FW_IOCTL_STATUS_OK ||
            packet.ulPayloadLength != 24UL) {
            printf("EFUSE_ACCESS Fehler bei 0x%04lX: IOCTL=%lu status=%lu result=%ld len=%lu seq=%lu\n",
                   (unsigned long)address, (unsigned long)rc,
                   (unsigned long)packet.ulStatus, (long)packet.ulResult,
                   (unsigned long)packet.ulPayloadLength,
                   (unsigned long)packet.ulSequence);
            fclose(out);
            remove(MT7922_EEPROM_OUTPUT);
            return -2;
        }
        returnedAddress = GetLe32(packet.payload);
        if (returnedAddress != address) {
            printf("EFUSE_ACCESS Adressfehler: angefordert=0x%04lX geliefert=0x%04lX\n",
                   (unsigned long)address, (unsigned long)returnedAddress);
            fclose(out);
            remove(MT7922_EEPROM_OUTPUT);
            return -3;
        }
        if (fwrite(packet.payload + 8, 1, MT7922_EEPROM_BLOCK_SIZE, out) !=
            MT7922_EEPROM_BLOCK_SIZE) {
            printf("Schreibfehler in %s bei 0x%04lX.\n",
                   MT7922_EEPROM_OUTPUT, (unsigned long)address);
            fclose(out);
            remove(MT7922_EEPROM_OUTPUT);
            return -4;
        }
        ++blocks;
        if ((blocks % 32UL) == 0UL || blocks == MT7922_EEPROM_BLOCK_COUNT)
            printf("EFUSE_READ: %lu/%lu Bloecke (%lu/%lu Bytes)\n",
                   (unsigned long)blocks, (unsigned long)MT7922_EEPROM_BLOCK_COUNT,
                   (unsigned long)(blocks * MT7922_EEPROM_BLOCK_SIZE),
                   (unsigned long)MT7922_EEPROM_SIZE);
    }
    if (fclose(out) != 0) {
        printf("Fehler beim Schliessen von %s.\n", MT7922_EEPROM_OUTPUT);
        return -5;
    }
    printf("EEPROM/EFUSE erfolgreich gelesen: %lu Bytes, %lu Bloecke -> %s\n",
           (unsigned long)MT7922_EEPROM_SIZE, (unsigned long)blocks,
           MT7922_EEPROM_OUTPUT);
    return 0;
}

static const char *MacInitDiagStageName(MT7922_U32 stage)
{
    switch (stage) {
    case MT7922_MAC_DIAG_READ_VALIDATE: return "READ_VALIDATE";
    case MT7922_MAC_DIAG_READ_SELECTOR: return "READ_SELECTOR";
    case MT7922_MAC_DIAG_READ_SELECTOR_VERIFY: return "READ_SELECTOR_VERIFY";
    case MT7922_MAC_DIAG_READ_TARGET: return "READ_TARGET";
    case MT7922_MAC_DIAG_READ_RESTORE: return "READ_RESTORE";
    case MT7922_MAC_DIAG_READ_RESTORE_VERIFY: return "READ_RESTORE_VERIFY";
    case MT7922_MAC_DIAG_READ_OK: return "READ_OK";
    case MT7922_MAC_DIAG_WRITE_VALIDATE: return "WRITE_VALIDATE";
    case MT7922_MAC_DIAG_WRITE_SELECTOR: return "WRITE_SELECTOR";
    case MT7922_MAC_DIAG_WRITE_SELECTOR_VERIFY: return "WRITE_SELECTOR_VERIFY";
    case MT7922_MAC_DIAG_WRITE_TARGET: return "WRITE_TARGET";
    case MT7922_MAC_DIAG_WRITE_FLUSH: return "WRITE_FLUSH";
    case MT7922_MAC_DIAG_WRITE_RESTORE: return "WRITE_RESTORE";
    case MT7922_MAC_DIAG_WRITE_RESTORE_VERIFY: return "WRITE_RESTORE_VERIFY";
    case MT7922_MAC_DIAG_WRITE_OK: return "WRITE_OK";
    case MT7922_MAC_DIAG_UPDATE_VERIFY: return "UPDATE_VERIFY";
    case MT7922_MAC_DIAG_UPDATE_OK: return "UPDATE_OK";
    case MT7922_MAC_DIAG_UPDATE_UNVERIFIED: return "UPDATE_UNVERIFIED_HISTORIC";
    case MT7922_MAC_DIAG_UPDATE_WRITE_ISSUED: return "WRITE_ONLY";
    case MT7922_MAC_DIAG_WTBL_WAIT_PRE: return "WTBL_WAIT_PRE";
    case MT7922_MAC_DIAG_WTBL_READ: return "WTBL_READ";
    case MT7922_MAC_DIAG_WTBL_WRITE: return "WTBL_WRITE";
    case MT7922_MAC_DIAG_WTBL_WAIT_DONE: return "WTBL_WAIT_DONE";
    case MT7922_MAC_DIAG_RTS_COMMAND: return "RTS_COMMAND";
    default: return "UNKNOWN";
    }
}

static const char *MacInitDiagCodeName(MT7922_U32 stage, MT7922_U32 code)
{
    if (stage == MT7922_MAC_DIAG_WTBL_WAIT_PRE ||
        stage == MT7922_MAC_DIAG_WTBL_WAIT_DONE) {
        if (code == 1UL) return "L1_READ";
        if (code == 2UL) return "BUSY_TIMEOUT";
    }
    if (stage == MT7922_MAC_DIAG_WTBL_READ ||
        stage == MT7922_MAC_DIAG_WTBL_WRITE) {
        if (code != 0UL) return "WTBL_ACCESS";
    }
    if (stage == MT7922_MAC_DIAG_RTS_COMMAND && code != 0UL)
        return "MCU_COMMAND";
    switch (code) {
    case 0UL: return "OK";
    case 1UL: return "RANGE";
    case 2UL: return "SELECTOR";
    case 3UL: return "RESTORE";
    case 4UL: return "READBACK";
    case 5UL: return "LINUX_VOID_WRITE_COMPLETED_READBACK_NOT_REQUIRED";
    case 6UL: return "LINUX_VOID_WRITE_COMPLETED_READBACK_UNAVAILABLE";
    default: return "UNKNOWN";
    }
}

static const char *MacInitTestName(ULONG testIndex)
{
    static const char *names[35] = {
        "MDP_DCR1_MAX_RX", "MDP_DCR0_FEATURES",
        "WTBL_ADM_CLEAR", "WTBL_ADM_CLEAR", "WTBL_ADM_CLEAR", "WTBL_ADM_CLEAR",
        "WTBL_ADM_CLEAR", "WTBL_ADM_CLEAR", "WTBL_ADM_CLEAR", "WTBL_ADM_CLEAR",
        "WTBL_ADM_CLEAR", "WTBL_ADM_CLEAR", "WTBL_ADM_CLEAR", "WTBL_ADM_CLEAR",
        "WTBL_ADM_CLEAR", "WTBL_ADM_CLEAR", "WTBL_ADM_CLEAR", "WTBL_ADM_CLEAR",
        "WTBL_ADM_CLEAR", "WTBL_ADM_CLEAR", "WTBL_ADM_CLEAR", "WTBL_ADM_CLEAR",
        "TMAC_DELIMITER_B0", "RMAC_MIB_TIME_B0", "RMAC_DURATION_B0",
        "MIB_DURATION_B0", "DMA_RX_POLICY_B0", "WTBL_TOP_RCPI_B0",
        "TMAC_DELIMITER_B1", "RMAC_MIB_TIME_B1", "RMAC_DURATION_B1",
        "MIB_DURATION_B1", "DMA_RX_POLICY_B1", "WTBL_TOP_RCPI_B1",
        "RTS_THRESHOLD_ACK"
    };
    return (testIndex < 35UL) ? names[testIndex] : "UNKNOWN";
}

static void PrintMacInitTestResults(const MT7922_FW_IOCTL_PACKET *packet)
{
    ULONG i, count, passCount, failedCount, writeOnlyCount;
    count = packet->ulMacInitTestCount;
    if (count > MT7922_MAC_INIT_TEST_COUNT) count = MT7922_MAC_INIT_TEST_COUNT;
    passCount = 0UL;
    failedCount = 0UL;
    writeOnlyCount = 0UL;
    for (i = 0UL; i < count; ++i) {
        if (packet->ulMacInitTestStatus[i] == MT7922_MAC_INIT_TEST_PASS)
            ++passCount;
        else if (packet->ulMacInitTestStatus[i] == MT7922_MAC_INIT_TEST_FAIL)
            ++failedCount;
        else if (packet->ulMacInitTestStatus[i] == MT7922_MAC_INIT_TEST_WRITE_ISSUED)
            ++writeOnlyCount;
    }
    if (packet->ulMacInitFirstFailedTest == 0xFFFFFFFFUL) {
        printf("MAC_INIT SEQUENZ: %lu/%lu ausgefuehrt, %lu PASS, %lu WRITE_ONLY, %lu FAIL; erster harter Fehler=keiner\n",
               (unsigned long)count, (unsigned long)MT7922_MAC_INIT_TEST_COUNT,
               (unsigned long)passCount, (unsigned long)writeOnlyCount,
               (unsigned long)failedCount);
    } else {
        printf("MAC_INIT SEQUENZ: %lu/%lu ausgefuehrt, %lu PASS, %lu WRITE_ONLY, %lu FAIL; erster harter Fehler=Test %lu\n",
               (unsigned long)count, (unsigned long)MT7922_MAC_INIT_TEST_COUNT,
               (unsigned long)passCount, (unsigned long)writeOnlyCount,
               (unsigned long)failedCount,
               (unsigned long)(packet->ulMacInitFirstFailedTest + 1UL));
    }
    for (i = 0UL; i < count; ++i) {
        const char *status;
        status = (packet->ulMacInitTestStatus[i] == MT7922_MAC_INIT_TEST_PASS) ?
                 "PASS" : ((packet->ulMacInitTestStatus[i] == MT7922_MAC_INIT_TEST_FAIL) ?
                 "FAIL" : ((packet->ulMacInitTestStatus[i] == MT7922_MAC_INIT_TEST_WRITE_ISSUED) ?
                 "WRITE_ONLY" : "SKIP"));
        if (!gOptDiag && packet->ulMacInitTestStatus[i] != MT7922_MAC_INIT_TEST_FAIL) continue;   /* 1.0 Test 2 */
        if (i >= 2UL && i <= 21UL) {
            printf("MAC_INIT TEST %02lu WTBL[%02lu] %s addr=0x%08lX before=0x%08lX after=0x%08lX expected=0x%08lX selector=0x%08lX>0x%08lX>0x%08lX map=%s BAR0+0x%05lX stage=%s code=%lu\n",
                   (unsigned long)(i + 1UL), (unsigned long)(i - 2UL), status,
                   (unsigned long)packet->ulMacInitTestAddress[i],
                   (unsigned long)packet->ulMacInitTestBefore[i],
                   (unsigned long)packet->ulMacInitTestAfter[i],
                   (unsigned long)packet->ulMacInitTestExpected[i],
                   (unsigned long)packet->ulMacInitTestSelectorBefore[i],
                   (unsigned long)packet->ulMacInitTestSelectorSelected[i],
                   (unsigned long)packet->ulMacInitTestSelectorRestored[i],
                   RegAccessTypeName(packet->ulMacInitTestAccessType[i]),
                   (unsigned long)packet->ulMacInitTestMappedOffset[i],
                   MacInitDiagStageName(packet->ulMacInitTestStage[i]),
                   (unsigned long)packet->ulMacInitTestCode[i]);
        } else {
            printf("MAC_INIT TEST %02lu %-22s %s addr=0x%08lX before=0x%08lX after=0x%08lX expected=0x%08lX selector=0x%08lX>0x%08lX>0x%08lX map=%s BAR0+0x%05lX stage=%s code=%lu\n",
                   (unsigned long)(i + 1UL), MacInitTestName(i), status,
                   (unsigned long)packet->ulMacInitTestAddress[i],
                   (unsigned long)packet->ulMacInitTestBefore[i],
                   (unsigned long)packet->ulMacInitTestAfter[i],
                   (unsigned long)packet->ulMacInitTestExpected[i],
                   (unsigned long)packet->ulMacInitTestSelectorBefore[i],
                   (unsigned long)packet->ulMacInitTestSelectorSelected[i],
                   (unsigned long)packet->ulMacInitTestSelectorRestored[i],
                   RegAccessTypeName(packet->ulMacInitTestAccessType[i]),
                   (unsigned long)packet->ulMacInitTestMappedOffset[i],
                   MacInitDiagStageName(packet->ulMacInitTestStage[i]),
                   (unsigned long)packet->ulMacInitTestCode[i]);
        }
    }
}

static int RunMacInitialization(HFILE hfile)
{
    MT7922_FW_IOCTL_PACKET packet;
    APIRET rc;
    memset(&packet, 0, sizeof(packet));
    packet.ulMagic = MT7922_FW_IOCTL_MAGIC;
    packet.ulVersion = MT7922_FW_IOCTL_VERSION;
    packet.ulOperation = MT7922_FW_IOCTL_OP_MAC_INIT;
    printf("MAC_INIT: sequenziell MDP DCR1/DCR0, WTBL[0..19], Band0, Band1, RTS=0x92B ...\n");
    rc = SendFirmwareIoctl(hfile, &packet);
    PrintMacInitTestResults(&packet);
    if (rc != 0 || packet.ulStatus != MT7922_FW_IOCTL_STATUS_OK) {
        printf("MAC_INIT GESAMTERGEBNIS: FEHLER IOCTL=%lu status=%lu result=%ld seq=%lu\n",
               (unsigned long)rc, (unsigned long)packet.ulStatus,
               (long)packet.ulResult, (unsigned long)packet.ulSequence);
        printf("MAC_INIT ERSTER FEHLER: test=%lu stage=%lu(%s) code=%lu(%s) addr=0x%08lX ",
               (unsigned long)((packet.ulMacInitFirstFailedTest == 0xFFFFFFFFUL) ?
                               0UL : packet.ulMacInitFirstFailedTest + 1UL),
               (unsigned long)packet.ulMacInitDiagStage,
               MacInitDiagStageName(packet.ulMacInitDiagStage),
               (unsigned long)packet.ulMacInitDiagCode,
               MacInitDiagCodeName(packet.ulMacInitDiagStage,
                                   packet.ulMacInitDiagCode),
               (unsigned long)packet.ulMacInitDiagAddress);
        printf("map=%s BAR0+0x%05lX selector_before=0x%08lX selected=0x%08lX restored=0x%08lX value_before=0x%08lX value_after=0x%08lX expected=0x%08lX\n",
               RegAccessTypeName(packet.ulMacInitAccessType),
               (unsigned long)packet.ulMacInitMappedOffset,
               (unsigned long)packet.ulMacInitSelectorBefore,
               (unsigned long)packet.ulMacInitSelectorAfterSelect,
               (unsigned long)packet.ulMacInitSelectorAfterRestore,
               (unsigned long)packet.ulMacInitValueBefore,
               (unsigned long)packet.ulMacInitValueAfter,
               (unsigned long)packet.ulMacInitExpected);
        return -1;
    }
    printf("MAC_INIT GESAMTERGEBNIS: alle 35 Schritte ausgefuehrt, keine harten Zugriffsfehler; siehe PASS/WRITE_ONLY-Aufteilung.\n");
    if (gOptDiag) printf("WRITE_ONLY bedeutet: Linux-Referenz verwendet hier einen void-MMIO-Schreibaufruf ohne Readback-Pflicht. Schreibzugriff wurde ausgefuehrt; dies ist weder ein Readback-PASS noch ein Hardwarefehler.\n");
    printf("RTS_THRESHOLD: MCU-ACK seq=%lu.\n",
           (unsigned long)packet.ulSequence);
    return 0;
}

/* R0.9.1.2 command-line options (default = Linux-conformant fast path). */
static int gOptReadEfuse = 0;          /* /EFUSE: 224 EFUSE_ACCESS reads */
static MT7922_U32 gOptScanFlags = 0UL; /* /CHSW /NOREASSERT /5GFIRST /NODOMAIN */
static MT7922_U32 gOptQ17TestCount = 0UL;   /* /Q17TEST[:n] */
static MT7922_U32 gOptQ17Rebase = 0UL;      /* /Q17REBASE[:threshold] */
static int gOptYes = 0;                     /* /YES: no interactive FWLOAD prompt */

/* Linux mt7921 does not read the EFUSE image block by block; it hands the
 * EEPROM mode to the firmware with one EFUSE_BUFFER_MODE command. The block
 * read costs 225 q17 commands, which on the G14 moved the reproducible q17
 * stall at the 260th command into the scan. It is therefore opt-in (/EFUSE). */
static int InitializeAndReadEfuse(HFILE hfile)
{
    if (gOptReadEfuse) {
        printf("EFUSE: /EFUSE gesetzt - vollstaendiges Blocklesen (225 zusaetzliche q17-Kommandos).\n");
        if (InitializeEfuseBuffer(hfile) != 0) return -1;
        if (ReadEfuseImage(hfile) != 0) return -2;
    } else {
        printf("EFUSE: Linux-Pfad mt7921_mcu_set_eeprom - ein EFUSE_BUFFER_MODE, kein Blocklesen (/EFUSE aktiviert es).\n");
    }
    if (InitializeEfuseBufferForMac(hfile) != 0) return -3;
    return RunMacInitialization(hfile);
}

static int IsValidRxProbeChannel(int channel)
{
    if (channel >= 1 && channel <= 13) return 1;
    switch (channel) {
    case 36: case 40: case 44: case 48:
    case 52: case 56: case 60: case 64:
    case 100: case 104: case 108: case 112: case 116: case 120:
    case 124: case 128: case 132: case 136: case 140:
    case 149: case 153: case 157: case 161: case 165:   /* R0.9.9.5: like the driver since R0.9.9.4 */
        return 1;
    default:
        return 0;
    }
}

static unsigned long RxProbeFrequencyMHz(int channel)
{
    return (channel >= 1 && channel <= 13) ?
           (2407UL + 5UL * (unsigned long)channel) :
           (5000UL + 5UL * (unsigned long)channel);
}

static const char *RxProbeStageName(unsigned long stage)
{
    switch (stage) {
    case MT7922_RX_PROBE_STAGE_OWNERSHIP: return "FIRMWARE_OWNERSHIP";
    case MT7922_RX_PROBE_STAGE_MAC_ENABLE: return "MAC_ENABLE";
    case MT7922_RX_PROBE_STAGE_SET_RX_PATH: return "SET_RX_PATH";
    case MT7922_RX_PROBE_STAGE_CHANNEL_SWITCH: return "CHANNEL_SWITCH";
    case MT7922_RX_PROBE_STAGE_RX_FILTER: return "RX_FILTER";
    case MT7922_RX_PROBE_STAGE_SNIFFER_ENABLE: return "SNIFFER_ENABLE";
    case MT7922_RX_PROBE_STAGE_SNIFFER_CONFIG: return "SNIFFER_CONFIG";
    case MT7922_RX_PROBE_STAGE_DATA_POLL: return "RX_DATA0_POLL";
    case MT7922_RX_PROBE_STAGE_COMPLETE: return "COMPLETE";
    case MT7922_RX_PROBE_STAGE_KEEP_FULL_POWER: return "KEEP_FULL_POWER";
    case MT7922_RX_PROBE_STAGE_CHAN_DOMAIN: return "SET_CHAN_DOMAIN";
    case MT7922_RX_PROBE_STAGE_FIRMWARE_ASSERT: return "FIRMWARE_ASSERT (Coredump)";
    default: return "NONE/UNKNOWN";
    }
}

static const char *RxProbeTimeoutName(unsigned long reason)
{
    switch (reason) {
    case MT7922_RX_PROBE_TIMEOUT_TIMER_EXPIRED: return "TIMER_EXPIRED";
    case MT7922_RX_PROBE_TIMEOUT_TIMER_ARM_FAILED: return "TIMER_ARM_FAILED";
    case MT7922_RX_PROBE_TIMEOUT_SPIN_GUARD: return "EMERGENCY_SPIN_GUARD";
    case MT7922_RX_PROBE_TIMEOUT_TIMER_RESET_FAIL: return "TIMER_RESET_FAILED";
    case MT7922_RX_PROBE_TIMEOUT_MCU_RESPONSE: return "MCU_RESPONSE_TIMEOUT";
    default: return "NONE";
    }
}

static const char *FirmwareCommandName(unsigned long command)
{
    switch (command) {
    case MT7922_FW_CMD_MAC_ENABLE: return "MAC_ENABLE";
    case MT7922_FW_CMD_SET_RX_PATH: return "SET_RX_PATH";
    case MT7922_FW_CMD_CHANNEL_SWITCH: return "CHANNEL_SWITCH";
    case MT7922_FW_CMD_RX_FILTER: return "RX_FILTER";
    case MT7922_FW_CMD_SNIFFER_ENABLE: return "SNIFFER_ENABLE";
    case MT7922_FW_CMD_SNIFFER_CONFIG: return "SNIFFER_CONFIG";
    case MT7922_FW_CMD_CHIP_CONFIG: return "CHIP_CONFIG";
    case MT7922_FW_CMD_START_HW_SCAN: return "START_HW_SCAN";
    case MT7922_FW_CMD_CANCEL_HW_SCAN: return "CANCEL_HW_SCAN";
    case MT7922_FW_CMD_SET_CHAN_DOMAIN: return "SET_CHAN_DOMAIN";
    case MT7922_FW_CMD_RTS_THRESHOLD: return "RTS_PROTECT_CTRL";
    default: return "UNKNOWN";
    }
}


static void PrintSsidSafe(const MT7922_RX_BEACON_INFO *info)
{
    unsigned int i;
    if (info->hidden_ssid != 0U) {
        printf("<hidden>");
        return;
    }
    if (info->ssid_length == 0U) {
        printf("<not-present>");
        return;
    }
    for (i = 0U; i < (unsigned int)info->ssid_length; ++i) {
        unsigned char c = info->ssid[i];
        printf("%c", (c >= 0x20U && c <= 0x7EU) ? (int)c : '.');
    }
}

static int SaveScanResultFile(const char *path,
                              const MT7922_FW_IOCTL_PACKET *packet)
{
    FILE *capture;
    ULONG written;
    capture = fopen(path, "wb");
    if (capture == 0) return -1;
    written = (ULONG)fwrite(packet->payload, 1U,
                            (size_t)packet->ulPayloadLength, capture);
    fclose(capture);
    return written == packet->ulPayloadLength ? 0 : -2;
}

static int SaveRawFrameFile(const char *path, const unsigned char *data, ULONG length)
{
    FILE *capture;
    ULONG written;
    if (data == 0 || length == 0UL) return -1;
    capture = fopen(path, "wb");
    if (capture == 0) return -1;
    written = (ULONG)fwrite(data, 1U, (size_t)length, capture);
    fclose(capture);
    return written == length ? 0 : -2;
}

static void PrintBeaconScanDiagnostics(const MT7922_FW_IOCTL_PACKET *packet,
                                       APIRET ioRc)
{
    if (packet == 0) return;
    printf("  DETAIL: IOCTL=%lu Status=%lu Result=%ld Stage=%s (%lu) Timeout=%s\n",
           (unsigned long)ioRc, (unsigned long)packet->ulStatus,
           (long)packet->ulResult,
           RxProbeStageName(packet->ulRxProbeStage),
           (unsigned long)packet->ulRxProbeStage,
           RxProbeTimeoutName(packet->ulRxProbeTimeoutReason));
    printf("  DETAIL: RX polls=%lu samples=%lu DMA_DONE=%lu ticks=%lu recycled=%lu recycle-errors=%lu\n",
           (unsigned long)packet->ulRxProbeDataPollIterations,
           (unsigned long)packet->ulRxProbeDataPollSamples,
           (unsigned long)packet->ulRxProbeDmaDoneCount,
           (unsigned long)packet->ulRxProbeTimeoutTicksRequested,
           (unsigned long)packet->ulRxProbeRecycleCount,
           (unsigned long)packet->ulRxProbeRecycleFailCount);
    printf("  DETAIL: q5 DESC_BASE=%08lX SIZE=%08lX CPU=%lu->%lu DMA=%lu->%lu\n",
           (unsigned long)packet->ulRxProbeRingDescBase,
           (unsigned long)packet->ulRxProbeRingSize,
           (unsigned long)packet->ulRxProbeCpuIndexBefore,
           (unsigned long)packet->ulRxProbeCpuIndexAfter,
           (unsigned long)packet->ulRxProbeDmaIndexBefore,
           (unsigned long)packet->ulRxProbeDmaIndexAfter);
    printf("  DETAIL: last descriptor index=%lu control=%08lX buffer=%08lX\n",
           (unsigned long)packet->ulRxProbeLastDescIndex,
           (unsigned long)packet->ulRxProbeLastDescControl,
           (unsigned long)packet->ulRxProbeLastBufferBus);
    if (packet->ulRxProbeDmaDoneCount == 0UL &&
        packet->ulRxProbeCpuIndexBefore == packet->ulRxProbeCpuIndexAfter &&
        packet->ulRxProbeDmaIndexBefore == packet->ulRxProbeDmaIndexAfter &&
        packet->ulRxProbeRecycleFailCount == 0UL)
        printf("  Q5-CLASS: keine RX-Completion im Zeitfenster; stabile Zeiger sind allein kein Nachweis fuer einen DMA-Defekt.\n");
    else if (packet->ulRxProbeDmaDoneCount == 0UL)
        printf("  Q5-CLASS: keine gueltige RX-Completion; Zeiger-/Recycle-Aktivitaet vorhanden, Zeitreihe pruefen.\n");
    else
        printf("  Q5-CLASS: RX-Frames wurden verarbeitet; DMA_DONE=%lu Recycles=%lu.\n",
               (unsigned long)packet->ulRxProbeDmaDoneCount,
               (unsigned long)packet->ulRxProbeRecycleCount);
    printf("  Q5-TIMELINE: samples=%lu (elapsed OS/2 ticks, DMA_IDX,CPU_IDX,SW_HEAD,SW_TAIL,DESC_CTRL,GLO_CFG,HIF_MISC)\n",
           (unsigned long)packet->ulRxProbeTimelineSampleCount);
    {
        ULONG sampleIndex;
        for (sampleIndex = 0UL; sampleIndex < packet->ulRxProbeTimelineSampleCount && sampleIndex < 8UL; ++sampleIndex)
            printf("    Q5[%lu]: TICK=%lu DMA=%lu CPU=%lu HEAD=%lu TAIL=%lu CTRL=%08lX GLO=%08lX HIF=%08lX\n",
                   (unsigned long)sampleIndex,
                   (unsigned long)packet->ulRxProbeTimelineElapsedTicks[sampleIndex],
                   (unsigned long)packet->ulRxProbeTimelineDmaIndex[sampleIndex],
                   (unsigned long)packet->ulRxProbeTimelineCpuIndex[sampleIndex],
                   (unsigned long)packet->ulRxProbeTimelineHead[sampleIndex],
                   (unsigned long)packet->ulRxProbeTimelineTail[sampleIndex],
                   (unsigned long)packet->ulRxProbeTimelineDescControl[sampleIndex],
                   (unsigned long)packet->ulRxProbeTimelineGloCfg[sampleIndex],
                   (unsigned long)packet->ulRxProbeTimelineHifMisc[sampleIndex]);
    }
    printf("  DETAIL: MCU command=%s (0x%02lX) rc=%ld seq=%lu response=0x%02lX wait=%s/%lu polls\n",
           FirmwareCommandName(packet->ulRxProbeLastCommand),
           (unsigned long)packet->ulRxProbeLastCommand,
           (long)packet->ulRxProbeCommandResult,
           (unsigned long)packet->ulRxProbeCommandSequence,
           (unsigned long)packet->ulRxProbeCommandResponse,
           RxProbeTimeoutName(packet->ulRxProbeMcuWaitTimeoutReason),
           (unsigned long)packet->ulRxProbeMcuWaitPolls);
    if (packet->ulTxFrameLength != 0UL) {
        printf("  DETAIL: q17 TX base=%08lX desc=%08lX size=%lu descBus=%08lX\n",
               (unsigned long)packet->ulTxRingRegisterBase,
               (unsigned long)packet->ulTxRingDescriptorBase,
               (unsigned long)packet->ulTxRingSize,
               (unsigned long)packet->ulTxDescriptorBusAddress);
        {
            MT7922_FW_U32 descriptorIndex, bufferSlot, expectedBufferBus;
            int descriptorIndexValid, bufferAddressMatches;
            descriptorIndex = 0xFFFFFFFFUL;
            bufferSlot = 0xFFFFFFFFUL;
            expectedBufferBus = 0UL;
            descriptorIndexValid = 0;
            bufferAddressMatches = 0;
            if (packet->ulTxRingDescriptorBase <= packet->ulTxDescriptorBusAddress &&
                ((packet->ulTxDescriptorBusAddress -
                  packet->ulTxRingDescriptorBase) % MT7922_DMA_DESC_BYTES) == 0UL) {
                descriptorIndex = (packet->ulTxDescriptorBusAddress -
                                   packet->ulTxRingDescriptorBase) /
                                  MT7922_DMA_DESC_BYTES;
                descriptorIndexValid = descriptorIndex < packet->ulTxRingSize;
            }
            if (descriptorIndexValid && packet->ulQueue == 17UL &&
                gTxBufferPoolBase != 0UL) {
                bufferSlot = MT7922_DMA_TX_Q16_DESC_COUNT + descriptorIndex;
                expectedBufferBus = gTxBufferPoolBase +
                    bufferSlot * MT7922_DMA_TX_BUFFER_BYTES;
                bufferAddressMatches =
                    expectedBufferBus == packet->ulTxBufferBusAddress &&
                    packet->ulTxDescriptorWord0 == packet->ulTxBufferBusAddress;
            }
            printf("  DETAIL: q17 payload queue=%lu descIndex=%lu slot=%lu pool=%08lX expectedBus=%08lX actualBus=%08lX cpu=%08lX desc.buf0=%08lX map=%s\n",
                   (unsigned long)packet->ulQueue,
                   (unsigned long)descriptorIndex,
                   (unsigned long)bufferSlot,
                   (unsigned long)gTxBufferPoolBase,
                   (unsigned long)expectedBufferBus,
                   (unsigned long)packet->ulTxBufferBusAddress,
                   (unsigned long)packet->ulTxBufferCpuLinear,
                   (unsigned long)packet->ulTxDescriptorWord0,
                   bufferAddressMatches ? "MATCH" : "CHECK");
        }
        printf("  DETAIL: q17 CPU=%lu->%lu DMA=%lu->%lu head=%lu tail=%lu queued=%lu\n",
               (unsigned long)packet->ulTxRingCpuIndexBefore,
               (unsigned long)packet->ulTxRingCpuIndexAfter,
               (unsigned long)packet->ulTxRingDmaIndexBefore,
               (unsigned long)packet->ulTxRingDmaIndexAfter,
               (unsigned long)packet->ulTxQueueHead,
               (unsigned long)packet->ulTxQueueTail,
               (unsigned long)packet->ulTxQueueQueued);
        printf("  DETAIL: q17 desc ctrl=%08lX DMA_DONE=%lu length=%lu txPolls=%lu samples=%lu frameBytes=%lu\n",
               (unsigned long)packet->ulTxDescriptorControl,
               (unsigned long)packet->ulTxDescriptorDmaDone,
               (unsigned long)packet->ulTxDescriptorLength,
               (unsigned long)packet->ulTxPollIterations,
               (unsigned long)packet->ulTxDmaSampleCount,
               (unsigned long)packet->ulTxFrameLength);
        printf("  Q17-GRACE: polls=%lu status=%lu (0=not-used,1=timer-arm-failed,2=DMA_IDX-advanced,3=timeout,4=timer-reset-failed; window=2 ticks)\n",
               (unsigned long)packet->ulTxGracePollIterations,
               (unsigned long)packet->ulTxGraceStatus);
        if (packet->ulTxRingDmaIndexAfter != packet->ulTxQueueHead) {
            printf("  Q17-CLASS: DMA_IDX hat Queue-Head nicht erreicht; Ownership bleibt beim Geraet, Descriptor NICHT freigegeben.\n");
            printf("  Q17-PAYLOAD: desc=%08lX buf0=%08lX bufBus=%08lX bufCpu=%08lX descCpu=%08lX\n",
                   (unsigned long)packet->ulTxDescriptorBusAddress,
                   (unsigned long)packet->ulTxDescriptorWord0,
                   (unsigned long)packet->ulTxBufferBusAddress,
                   (unsigned long)packet->ulTxBufferCpuLinear,
                   (unsigned long)packet->ulTxDescriptorCpuLinear);
            PrintExtendedTxDiagnostics(packet);
        }
        else if (packet->ulTxDescriptorDmaDone == 0UL)
            printf("  Q17-CLASS: DMA_IDX hat den Descriptor konsumiert; Reclaim nach Linux-mt76-Regel, DMA_DONE-Writeback fehlt nur als Zusatzdiagnose.\n");
        printf("  DETAIL: q17 GLO_CFG=%08lX PREFETCH=%08lX/%08lX CFG0=%08lX CFG1=%08lX CFG2=%08lX CFG3=%08lX\n",
               (unsigned long)packet->ulTxGlobalConfig,
               (unsigned long)packet->ulTxPrefetchControl,
               (unsigned long)packet->ulTxPrefetchControlAfter,
               (unsigned long)packet->ulTxPrefetchCfg0,
               (unsigned long)packet->ulTxPrefetchCfg1,
               (unsigned long)packet->ulTxPrefetchCfg2,
               (unsigned long)packet->ulTxPrefetchCfg3);
        printf("  DETAIL: q17 WFDMA_BUSY=%08lX HIF_MISC=%08lX INT_TX=%08lX HOST_INT_ENA=%08lX PCI_CMD=%08lX PCI_STATUS=%08lX\n",
               (unsigned long)packet->ulWfdmaBusyEnable,
               (unsigned long)packet->ulTxWfdmaHifMisc,
               (unsigned long)packet->ulTxWfdmaIntTxPri,
               (unsigned long)packet->ulTxHostIntEnable,
               (unsigned long)packet->ulTxPciCommand,
               (unsigned long)packet->ulTxPciStatus);
        printf("  DETAIL: q17 OWN LPCR=%08lX TOP_MISC=%08lX FW_STATE=%lu OWN_MASK=%08lX\n",
               (unsigned long)packet->ulTxOwnershipLpcr,
               (unsigned long)packet->ulTxOwnershipMisc,
               (unsigned long)packet->ulTxFirmwareState,
               (unsigned long)packet->ulTxOwnershipValidMask);
        printf("  DETAIL: q17 samples (DMA_IDX,DESC_CTRL,HIF_MISC,GLO_CFG,PREFETCH,MCU_CMD,MCU_INT,CPU_IDX):\n");
        {
            ULONG sampleIndex;
            for (sampleIndex = 0UL; sampleIndex < packet->ulTxDmaSampleCount &&
                 sampleIndex < 8UL; ++sampleIndex)
                printf("    Q17[%lu]: DMA=%08lX DESC=%08lX HIF=%08lX GLO=%08lX PREF=%08lX MCU=%08lX INT=%08lX CPU=%08lX\n",
                       (unsigned long)sampleIndex,
                       (unsigned long)packet->ulTxDmaIndexSamples[sampleIndex],
                       (unsigned long)packet->ulTxDescriptorControlSamples[sampleIndex],
                       (unsigned long)packet->ulTxTimelineHifMisc[sampleIndex],
                       (unsigned long)packet->ulTxTimelineGloCfg[sampleIndex],
                       (unsigned long)packet->ulTxTimelinePrefetch[sampleIndex],
                       (unsigned long)packet->ulTxTimelineMcuCmd[sampleIndex],
                       (unsigned long)packet->ulTxTimelineMcuIntEvent[sampleIndex],
                       (unsigned long)packet->ulTxTimelineCpuIndex[sampleIndex]);
        }
        printf("  DETAIL: q17 current frame (first %lu of %lu bytes, little-endian DWords):\n",
               (unsigned long)((packet->ulTxFrameLength < 140UL) ?
                                packet->ulTxFrameLength : 140UL),
               (unsigned long)packet->ulTxFrameLength);
        {
            ULONG wordIndex;
            ULONG wordCount;
            wordCount = (packet->ulTxFrameLength + 3UL) / 4UL;
            if (wordCount > 35UL) wordCount = 35UL;
            for (wordIndex = 0UL; wordIndex < wordCount; ++wordIndex)
                printf("    FRAME-DW[%02lu]=%08lX\n",
                       (unsigned long)wordIndex,
                       (unsigned long)packet->ulTxFrameWords[wordIndex]);
        }
        if (packet->ulTxPreviousChannelSwitchFrameLength != 0UL) {
            printf("  DETAIL: previous successful CHANNEL_SWITCH: channel=%lu band=%lu bytes=%lu (same 140-byte forensic prefix)\n",
                   (unsigned long)packet->ulTxPreviousChannelSwitchChannel,
                   (unsigned long)packet->ulTxPreviousChannelSwitchBand,
                   (unsigned long)packet->ulTxPreviousChannelSwitchFrameLength);
            {
                ULONG wordIndex;
                ULONG wordCount;
                wordCount = (packet->ulTxPreviousChannelSwitchFrameLength + 3UL) / 4UL;
                if (wordCount > 35UL) wordCount = 35UL;
                for (wordIndex = 0UL; wordIndex < wordCount; ++wordIndex)
                    printf("    PREV-CHANNEL-DW[%02lu]=%08lX\n",
                           (unsigned long)wordIndex,
                           (unsigned long)packet->ulTxPreviousChannelSwitchFrameWords[wordIndex]);
            }
        }
    }
}

#define MT7922_SCAN_MAX_BSS 128

typedef struct _MT7922_SCAN_BSS_ENTRY {
    MT7922_RX_BEACON_INFO info;
} MT7922_SCAN_BSS_ENTRY;

static int ScanBssAdd(MT7922_SCAN_BSS_ENTRY *table, int *count,
                      const MT7922_RX_BEACON_INFO *info)
{
    int i;
    if (table == 0 || count == 0 || info == 0) return -1;
    for (i = 0; i < *count; ++i) {
        if (memcmp(table[i].info.bssid, info->bssid, 6U) == 0 &&
            table[i].info.channel == info->channel) {
            if (info->signal_valid &&
                (!table[i].info.signal_valid || info->rssi_dbm > table[i].info.rssi_dbm))
                table[i].info = *info;
            return 0;
        }
    }
    if (*count >= MT7922_SCAN_MAX_BSS) return -2;
    table[*count].info = *info;
    ++*count;
    return 1;
}

static void PrintScanBssTable(const MT7922_SCAN_BSS_ENTRY *table, int count)
{
    int i;
    printf("\nGEFUNDENE WLAN-NETZE (gemeinsame 2,4-/5-GHz-Ergebnisliste):\n");
    printf("Nr  SSID                             BSSID              Band   Kanal  Signal  Sicherheit\n");
    for (i = 0; i < count; ++i) {
        const MT7922_RX_BEACON_INFO *b = &table[i].info;
        unsigned int j;
        printf("%2d  ", i + 1);
        if (b->ssid_length == 0U) printf("<hidden>                         ");
        else {
            for (j = 0; j < b->ssid_length && j < MT7922_RX_BEACON_SSID_MAX; ++j) {
                unsigned char c = b->ssid[j];
                printf("%c", (c >= 0x20U && c <= 0x7EU) ? (int)c : '.');
            }
            for (; j < 33U; ++j) printf(" ");
        }
        printf(" %02X:%02X:%02X:%02X:%02X:%02X  %s  %3u    ",
               b->bssid[0], b->bssid[1], b->bssid[2], b->bssid[3], b->bssid[4], b->bssid[5],
               b->channel <= 13U ? "2.4G" : "5G ", (unsigned int)b->channel);
        if (b->signal_valid) printf("%4d dBm", (int)b->rssi_dbm);
        else printf("   n/a ");
        printf("  %s / %s / %s\n", mt7922_rx_security_name(b),
               mt7922_rx_cipher_name(b), mt7922_rx_pmf_name(b));
    }
}

static int QueryQ17Telemetry(HFILE hfile, MT7922_U32 policy,
                             MT7922_Q17_TELEMETRY *out, const char *label)
{
    MT7922_FW_IOCTL_PACKET packet;
    MT7922_Q17_TELEMETRY t;
    APIRET rc;
    memset(&packet, 0, sizeof(packet));
    packet.ulMagic = MT7922_FW_IOCTL_MAGIC;
    packet.ulVersion = MT7922_FW_IOCTL_VERSION;
    packet.ulOperation = MT7922_FW_IOCTL_OP_Q17_POLICY;
    packet.ulFwCommand = policy;
    rc = SendFirmwareIoctl(hfile, &packet);
    if (rc != 0 || packet.ulStatus != MT7922_FW_IOCTL_STATUS_OK ||
        packet.ulPayloadLength != sizeof(t)) {
        printf("Q17-TELEMETRIE (%s): nicht verfuegbar IOCTL=%lu status=%lu len=%lu\n",
               label, (unsigned long)rc, (unsigned long)packet.ulStatus,
               (unsigned long)packet.ulPayloadLength);
        return -1;
    }
    memcpy(&t, packet.payload, sizeof(t));
    if (!gOptDiag) return 0;                       /* 1.0 Test 2 */
    printf("Q17-TELEMETRIE (%s): gesendet=%lu head=%lu tail=%lu queued=%lu HW-CPU=%lu HW-DMA=%lu "
           "rebase-schwelle=%lu rebases=%lu letzter=0x%08lX seq=%lu\n",
           label, (unsigned long)t.ulQ17Submitted, (unsigned long)t.ulQ17Head,
           (unsigned long)t.ulQ17Tail, (unsigned long)t.ulQ17Queued,
           (unsigned long)t.ulQ17HwCpuIndex, (unsigned long)t.ulQ17HwDmaIndex,
           (unsigned long)t.ulQ17RebaseThreshold, (unsigned long)t.ulQ17RebaseCount,
           (unsigned long)t.ulQ17LastRebaseResult, (unsigned long)t.ulMcuSequence);
    printf("  EVENT-RINGE: R3 CPU=%lu DMA=%lu tail=%lu | R4 CPU=%lu DMA=%lu tail=%lu | "
           "q5 CPU=%lu DMA=%lu | unsolicited R3=%lu R4=%lu letztes=0x%06lX jetzt-drainiert=%lu/%lu "
           "HIF_MISC=%08lX GLO=%08lX\n",
           (unsigned long)t.ulRxEventCpuIndex, (unsigned long)t.ulRxEventDmaIndex,
           (unsigned long)t.ulRxEventTail, (unsigned long)t.ulRxWaCpuIndex,
           (unsigned long)t.ulRxWaDmaIndex, (unsigned long)t.ulRxWaTail,
           (unsigned long)t.ulRxDataCpuIndex, (unsigned long)t.ulRxDataDmaIndex,
           (unsigned long)t.ulUnsolicitedRing3, (unsigned long)t.ulUnsolicitedRing4,
           (unsigned long)t.ulLastUnsolicitedEvent,
           (unsigned long)(t.ulDrainedNow & 0xFFFFUL),
           (unsigned long)(t.ulDrainedNow >> 16),
           (unsigned long)t.ulHifMisc, (unsigned long)t.ulGloCfg);
    if (out != 0) *out = t;
    return 0;
}

/* /Q17TEST: repeat the harmless, already validated RTS PROTECT_CTRL command
 * (MAC_INIT test 35, same 0x92B threshold, ACK required) to find where q17
 * stops. With /Q17REBASE the driver rebases ring 17 to index 0 while idle.
 * A stall leaves the device fail-closed: the scan result is printed first. */
static int RunQ17EnduranceTest(HFILE hfile, MT7922_U32 count)
{
    MT7922_FW_IOCTL_PACKET packet;
    MT7922_Q17_TELEMETRY before;
    MT7922_U32 i;
    APIRET rc;
    printf("\nQ17-DAUERTEST: %lu x RTS PROTECT_CTRL (0x92B, ACK) ueber q17; Rebase-Politik=%lu.\n",
           (unsigned long)count, (unsigned long)gOptQ17Rebase);
    if (QueryQ17Telemetry(hfile, MT7922_Q17_POLICY_QUERY_ONLY, &before, "vor Dauertest") != 0)
        return -1;
    for (i = 0UL; i < count; ++i) {
        memset(&packet, 0, sizeof(packet));
        packet.ulMagic = MT7922_FW_IOCTL_MAGIC;
        packet.ulVersion = MT7922_FW_IOCTL_VERSION;
        packet.ulOperation = MT7922_FW_IOCTL_OP_SEND_MCU;
        packet.ulFwCommand = MT7922_FW_CMD_RTS_THRESHOLD;
        packet.ulPayloadLength = 12UL;
        packet.payload[0] = 1U;
        packet.payload[4] = 0x2BU; packet.payload[5] = 0x09U;
        packet.payload[8] = 2U;
        rc = SendFirmwareIoctl(hfile, &packet);
        if (rc != 0 || packet.ulStatus != MT7922_FW_IOCTL_STATUS_OK) {
            printf("Q17-DAUERTEST: STOPP bei Kommando %lu/%lu (absolut q17=%lu): IOCTL=%lu status=%lu result=%ld seq=%lu\n",
                   (unsigned long)(i + 1UL), (unsigned long)count,
                   (unsigned long)(before.ulQ17Submitted + i + 1UL),
                   (unsigned long)rc, (unsigned long)packet.ulStatus,
                   (long)packet.ulResult, (unsigned long)packet.ulSequence);
            PrintBeaconScanDiagnostics(&packet, rc);
            (void)QueryQ17Telemetry(hfile, MT7922_Q17_POLICY_QUERY_ONLY, 0, "nach Stopp");
            return -2;
        }
        if (((i + 1UL) % 50UL) == 0UL)
            (void)QueryQ17Telemetry(hfile, MT7922_Q17_POLICY_QUERY_ONLY, 0, "Dauertest");
    }
    (void)QueryQ17Telemetry(hfile, MT7922_Q17_POLICY_QUERY_ONLY, 0, "Dauertest fertig");
    printf("Q17-DAUERTEST BESTANDEN: %lu Kommandos ohne q17-Stillstand.\n", (unsigned long)count);
    return 0;
}

static void PrintScanStatistics(const MT7922_FW_IOCTL_PACKET *packet, ULONG offset)
{
    MT7922_U32 magic, version, n, i;
    MT7922_SCAN_SUMMARY sum;
    MT7922_SCAN_CHANNEL_STATS st;
    if (offset + 12UL + sizeof(sum) > packet->ulPayloadLength) {
        printf("KANAL-STATISTIK: im Ergebnis nicht vorhanden.\n");
        return;
    }
    memcpy(&magic, packet->payload + offset, 4U);
    memcpy(&version, packet->payload + offset + 4UL, 4U);
    if (magic != MT7922_SCAN_STATS_MAGIC || version != MT7922_SCAN_STATS_VERSION) {
        printf("KANAL-STATISTIK: unbekanntes Format magic=%08lX version=%lu.\n",
               (unsigned long)magic, (unsigned long)version);
        return;
    }
    memcpy(&sum, packet->payload + offset + 8UL, sizeof(sum));
    memcpy(&n, packet->payload + offset + 8UL + sizeof(sum), 4U);
    if (n > MT7922_SCAN_STATS_MAX_CHANNELS ||
        offset + 12UL + sizeof(sum) + n * sizeof(st) > packet->ulPayloadLength) {
        printf("KANAL-STATISTIK: Laenge passt nicht (n=%lu).\n", (unsigned long)n);
        return;
    }
    if (gOptDiag) {
    printf("\nKANAL-STATISTIK (Frames = q5-DMA_DONE; Beacon-ON = eigener Kanal; Beacon-OFF = Nachbarkanal, Netz trotzdem gelistet):\n");
    printf("Kanal  MHz   Ergebnis  Frames  Beacon-ON  Beacon-OFF  letzter-OFF  neue-BSS  q17-gesamt  Events  Coredump  erstes-Event\n");
    }
    for (i = 0UL; gOptDiag && i < n; ++i) {
        memcpy(&st, packet->payload + offset + 12UL + sizeof(sum) + i * sizeof(st), sizeof(st));
        printf("%5lu  %4lu  %8ld  %6lu  %9lu  %10lu  %11lu  %8lu  %10lu  %6lu  %8lu  %06lX\n",
               (unsigned long)st.ulChannel,
               RxProbeFrequencyMHz((int)st.ulChannel),
               (long)st.ulResult, (unsigned long)st.ulFrames,
               (unsigned long)st.ulBeaconsOnChannel,
               (unsigned long)st.ulBeaconsOffChannel,
               (unsigned long)st.ulLastOffChannel,
               (unsigned long)st.ulNewBss,
               (unsigned long)st.ulQ17Submitted,
               (unsigned long)st.ulUnsolicitedEvents,
               (unsigned long)st.ulCoredumpEvents,
               (unsigned long)(st.ulFirstUnsolicited & 0x00FFFFFFUL));
    }
    printf("SCAN-SUMMARY: flags=0x%lX Kanaele %lu/%lu fehler-kanal=%lu result=%ld stage=%s; Frames=%lu Beacons=%lu (davon Nachbarkanal %lu) BSS-verworfen=%lu\n",
           (unsigned long)sum.ulFlags, (unsigned long)sum.ulChannelsCompleted,
           (unsigned long)sum.ulChannelsPlanned, (unsigned long)sum.ulFailedChannel,
           (long)sum.ulFailedResult, RxProbeStageName(sum.ulFailedStage),
           (unsigned long)sum.ulFramesTotal, (unsigned long)sum.ulBeaconsTotal,
           (unsigned long)sum.ulBeaconsOffChannel, (unsigned long)sum.ulBssDropped);
    if (gOptDiag) printf("SCAN-Q17: gesendet=%lu head=%lu rebases=%lu | R3 CPU=%lu DMA=%lu | R4 CPU=%lu DMA=%lu | unsolicited R3=%lu R4=%lu letztes=0x%06lX\n",
           (unsigned long)sum.ulQ17Submitted, (unsigned long)sum.ulQ17Head,
           (unsigned long)sum.ulQ17RebaseCount,
           (unsigned long)sum.ulRxEventCpuIndex, (unsigned long)sum.ulRxEventDmaIndex,
           (unsigned long)sum.ulRxWaCpuIndex, (unsigned long)sum.ulRxWaDmaIndex,
           (unsigned long)sum.ulUnsolicitedRing3, (unsigned long)sum.ulUnsolicitedRing4,
           (unsigned long)sum.ulLastUnsolicitedEvent);
    if (sum.ulFramesTotal == 0UL)
        printf("HINWEIS: Kein einziger q5-Frame im gesamten Scan - das ist ein RX-Pfad-Problem, kein leeres Funkumfeld.\n");
    else if (sum.ulBeaconsTotal != 0UL && sum.ulBeaconsOffChannel == sum.ulBeaconsTotal)
        printf("HINWEIS: Alle Beacons stammen von Nachbarkanaelen - pruefen, ob der Retune wirklich greift.\n");
}

static int RunHotspotBeaconScan(HFILE hfile, int *foundOut)
{
    MT7922_FW_IOCTL_PACKET packet;
    MT7922_RX_BEACON_INFO beacon;
    MT7922_SCAN_BSS_ENTRY bssTable[MT7922_SCAN_MAX_BSS];
    int bssCount;
    int i;
    int partialFailure;
    int found24;
    int found5;
    APIRET rc;
    ULONG recordCount;
    ULONG recordsBytes;
    ULONG rawLength;
    unsigned long frequencyMHz;

    memset(&packet, 0, sizeof(packet));
    memset(bssTable, 0, sizeof(bssTable));
    bssCount = 0;
    partialFailure = 0;
    found24 = 0;
    found5 = 0;
    if (foundOut != 0) *foundOut = 0;

    packet.ulMagic = MT7922_FW_IOCTL_MAGIC;
    packet.ulVersion = MT7922_FW_IOCTL_VERSION;
    packet.ulOperation = MT7922_FW_IOCTL_OP_RX_DUAL_BAND_SCAN;
    packet.ulTimeoutMs = 60000UL; /* accepted scan parameter; each channel uses a 1-s dwell */
    packet.ulFwCommand = gOptScanFlags;
    if (gOptScanFlags & MT7922_SCAN_FLAG_ONE_CHANNEL) {
        printf("\nSCHNELLVERBINDEN: nur Kanal %lu wird 1,5 s abgehoert (zuletzt genutzt).\n",
               (unsigned long)((gOptScanFlags & MT7922_SCAN_FLAG_CHANNEL_MASK) >> MT7922_SCAN_FLAG_CHANNEL_SHIFT));
    } else {
    printf("\nPASSIVER DUAL-BAND-SCAN: 2,4 GHz und 5 GHz (Flags=0x%lX).\n",
           (unsigned long)gOptScanFlags);
    printf("Kanalwechsel nach Linux-CNM-Pfad (Firmware-Feature 0xC0): SET_CHAN_DOMAIN einmal, dann je Kanal SNIFFER_ENABLE + SNIFFER_CONFIG (mt7921_change_chanctx).\n");
    printf("%s%s%s",
           (gOptScanFlags & MT7922_SCAN_FLAG_LEGACY_CHANNEL_SWITCH) ? "  /CHSW: zusaetzlich CHANNEL_SWITCH je Kanal (Altpfad, Vergleich).\n" : "",
           (gOptScanFlags & MT7922_SCAN_FLAG_NO_SNIFFER_REASSERT) ? "  /NOREASSERT: kein SNIFFER_ENABLE je Kanal.\n" : "",
           (gOptScanFlags & MT7922_SCAN_FLAG_NO_CHAN_DOMAIN) ? "  /NODOMAIN: kein SET_CHAN_DOMAIN.\n" : "");
    printf("Reihenfolge: %s; Kanal 124 nach 140. Beacons von Nachbarkanaelen werden mit ihrem eigenen Kanal gelistet.\n",
           (gOptScanFlags & MT7922_SCAN_FLAG_5GHZ_FIRST) ? "5 GHz 36-140 und 149-165, danach 2,4 GHz 1-13" :
                                                         "2,4 GHz 1-13, danach 5 GHz 36-140 und 149-165");
    printf("Es werden keine Probe-Requests und keine WLAN-Sendeframes erzeugt. Pro Kanal gilt ein passives 1-s-Dwell (Gesamtdauer ca. 40 s).\n");
    }

    rc = SendFirmwareIoctl(hfile, &packet);
    printf("CHANNEL-TRANSPORT: channel=%lu last-command=%s command-seq=%lu command-result=%ld q17=%lu; q5 polls=%lu DMA_DONE=%lu recycled=%lu\n",
           (unsigned long)packet.ulRxProbeChannel,
           FirmwareCommandName(packet.ulRxProbeLastCommand),
           (unsigned long)packet.ulRxProbeCommandSequence,
           (long)packet.ulRxProbeCommandResult,
           (unsigned long)packet.ulRxProbeCommandQueue,
           (unsigned long)packet.ulRxProbeDataPollIterations,
           (unsigned long)packet.ulRxProbeDmaDoneCount,
           (unsigned long)packet.ulRxProbeRecycleCount);
    printf("Q5-DIAG: DESC_BASE=%08lX SIZE=%08lX CPU_IDX=%lu DMA_IDX=%lu tail=%lu desc=%08lX buffer=%08lX polls=%lu samples=%lu recycle-fail=%lu\n",
           (unsigned long)packet.ulRxProbeRingDescBase,
           (unsigned long)packet.ulRxProbeRingSize,
           (unsigned long)packet.ulRxProbeCpuIndexAfter,
           (unsigned long)packet.ulRxProbeDmaIndexAfter,
           (unsigned long)packet.ulRxProbeLastDescIndex,
           (unsigned long)packet.ulRxProbeLastDescControl,
           (unsigned long)packet.ulRxProbeLastBufferBus,
           (unsigned long)packet.ulRxProbeDataPollIterations,
           (unsigned long)packet.ulRxProbeDataPollSamples,
           (unsigned long)packet.ulRxProbeRecycleFailCount);
    if (packet.ulPayloadLength < 8UL || packet.ulPayloadLength > sizeof(packet.payload)) {
        printf("FEHLER: Treiber lieferte eine ungueltige Scan-Ergebnislaenge (%lu).\n",
               (unsigned long)packet.ulPayloadLength);
        PrintBeaconScanDiagnostics(&packet, rc);
        return -2;
    }
    memcpy(&recordCount, packet.payload, 4UL);
    recordsBytes = recordCount * (ULONG)sizeof(MT7922_RX_BEACON_INFO);
    if (recordsBytes > packet.ulPayloadLength - 8UL) {
        printf("FEHLER: BSS-Datensatzanzahl passt nicht zur Ergebnislaenge.\n");
        PrintBeaconScanDiagnostics(&packet, rc);
        return -2;
    }
    memcpy(&rawLength, packet.payload + 4UL + recordsBytes, 4UL);
    if (rawLength > packet.ulPayloadLength - 8UL - recordsBytes) {
        printf("FEHLER: Raw-Beacon-Laenge passt nicht zur Ergebnislaenge.\n");
        return -2;
    }
    for (i = 0; i < (int)recordCount; ++i) {
        int addRc;
        memcpy(&beacon, packet.payload + 4UL + (ULONG)i * sizeof(beacon), sizeof(beacon));
        if (!IsValidRxProbeChannel((int)beacon.channel) ||
            beacon.ssid_length > MT7922_RX_BEACON_SSID_MAX) {
            printf("FEHLER: Treiber lieferte einen ungueltigen BSS-Datensatz.\n");
            return -2;
        }
        /* R0.9.2.0: remember the /TXPROBE target (2.4 GHz preferred,
         * then the strongest signal). */
        if (!gOptAuto && gOptTxSsidLen != 0UL && beacon.ssid_length == gOptTxSsidLen &&
            memcmp(beacon.ssid, gOptTxSsid, gOptTxSsidLen) == 0 &&
            (gOptTxChannel == 0UL || beacon.channel == gOptTxChannel) &&
            (gOptTxBand == 0UL || (gOptTxBand == 5UL) == (beacon.channel > 14U))) {
            if (!gTxTargetFound ||
                (gOptTxBand != 5UL && beacon.channel <= 13U && gTxTarget.channel > 13U) ||
                ((beacon.channel <= 13U) == (gTxTarget.channel <= 13U) &&
                 beacon.signal_valid && beacon.rssi_dbm > gTxTarget.rssi_dbm)) {
                gTxTarget = beacon;
                gTxTargetFound = 1;
            }
        }
        /* R0.9.7.0 /CONNECT:*: strongest network listed in MT7922WPA.CFG that offers
           WPA2-PSK/CCMP without mandatory PMF; 5 GHz gets 10 dB bonus while above -75 dBm */
        if (gOptAuto && beacon.ssid_length != 0U && beacon.rsn_present && beacon.ccmp_pairwise &&
            (gOptWpa == 3 ? beacon.akm_sae :
             gOptWpa == 2 ? (beacon.akm_psk || beacon.akm_psk_sha256) :
             (beacon.akm_psk || beacon.akm_psk_sha256 || beacon.akm_sae)) &&   /* R0.9.9.3 */
            (gOptTxBand == 0UL || (gOptTxBand == 5UL) == (beacon.channel > 14U))) {
            int k, score = beacon.signal_valid ? (int)beacon.rssi_dbm : -100;
            if (beacon.channel > 14U && score > -75) score += 10;
            for (k = 0; k < gCfgSsidCount; ++k)
                if (gCfgSsidLen[k] == beacon.ssid_length &&
                    memcmp(gCfgSsid[k], beacon.ssid, beacon.ssid_length) == 0) break;
            if (k < gCfgSsidCount && (!gTxTargetFound || score > gAutoScore)) {
                gTxTarget = beacon;
                gTxTargetFound = 1;
                gAutoScore = score;
                memcpy(gOptTxSsid, beacon.ssid, beacon.ssid_length);
                gOptTxSsid[beacon.ssid_length] = 0;
                gOptTxSsidLen = beacon.ssid_length;
            }
        }
        addRc = ScanBssAdd(bssTable, &bssCount, &beacon);
        if (addRc > 0) {
            if (beacon.channel <= 13U) ++found24;
            else ++found5;
        }
        if (addRc < 0) {
            printf("WARNUNG: Ergebnisliste voll; weitere BSS werden nicht dargestellt.\n");
            break;
        }
        frequencyMHz = RxProbeFrequencyMHz((int)beacon.channel);
        if (!gOptDiag) continue;                   /* 1.0 Test 2: the table below lists every network */
        printf("BSS: SSID=");
        PrintSsidSafe(&beacon);
        printf(" BSSID=%02X:%02X:%02X:%02X:%02X:%02X Band=%s Kanal=%u (%lu MHz) ",
               beacon.bssid[0], beacon.bssid[1], beacon.bssid[2],
               beacon.bssid[3], beacon.bssid[4], beacon.bssid[5],
               beacon.channel <= 13U ? "2,4 GHz" : "5 GHz",
               (unsigned int)beacon.channel, frequencyMHz);
        printf("Sicherheit=%s Cipher=%s PMF=%s",
               mt7922_rx_security_name(&beacon),
               mt7922_rx_cipher_name(&beacon), mt7922_rx_pmf_name(&beacon));
        if (beacon.signal_valid) printf(" RSSI=%d dBm\n", (int)beacon.rssi_dbm);
        else printf(" RSSI=n/a\n");
    }

    if (packet.ulPayloadLength != 0UL) {
        if (SaveScanResultFile("MT7922_BSS_LIST.BIN", &packet) != 0)
            printf("WARNUNG: MT7922_BSS_LIST.BIN konnte nicht gespeichert werden.\n");
    }
    if (rawLength != 0UL &&
        SaveRawFrameFile("MT7922_RX_FIRST_RAW.BIN",
                         packet.payload + 8UL + recordsBytes, rawLength) != 0)
        printf("WARNUNG: MT7922_RX_FIRST_RAW.BIN konnte nicht gespeichert werden.\n");
    PrintScanBssTable(bssTable, bssCount);
    PrintScanStatistics(&packet, 8UL + recordsBytes + rawLength);
    if (foundOut != 0) *foundOut = bssCount;
    printf("\nWLAN-SCAN-ZUSAMMENFASSUNG: eindeutige BSS=%d (2,4 GHz=%d; 5 GHz=%d).\n",
           bssCount, found24, found5);

    if (rc != 0 || packet.ulStatus != MT7922_FW_IOCTL_STATUS_OK) {
        partialFailure = 1;
        printf("SCAN MIT TEILERGEBNIS ABGEBROCHEN: Status=%lu Result=%ld Stage=%s (%lu). Bereits gefundene Netze bleiben erhalten.\n",
               (unsigned long)packet.ulStatus, (long)packet.ulResult,
               RxProbeStageName(packet.ulRxProbeStage),
               (unsigned long)packet.ulRxProbeStage);
        PrintBeaconScanDiagnostics(&packet, rc);
    }
    if (bssCount == 0) {
        printf("KEIN WLAN-NETZ ERKANNT. Ein leerer Scan ist kein Beweis, dass keine Netze vorhanden sind; RX-/Firmware-Status pruefen.\n");
        return partialFailure ? -1 : -3;
    }
    if (partialFailure) return -1;
    printf("WLAN-BEACON-ERKENNUNG ERFOLGREICH. WPA2/WPA3-Angaben stammen aus den RSN-Informationselementen.\n");
    return 0;
}

static void PrintPrintableStrings(const unsigned char *data, unsigned long length)
{
    unsigned long i, start, shown;
    shown = 0UL;
    start = 0UL;
    for (i = 0UL; i <= length && shown < 60UL; ++i) {
        int printable;
        printable = (i < length && data[i] >= 0x20U && data[i] <= 0x7EU);
        if (!printable) {
            if (i - start >= 5UL) {
                unsigned long k;
                printf("  COREDUMP-TEXT @%05lu: ", start);
                for (k = start; k < i && k < start + 160UL; ++k)
                    printf("%c", (int)data[k]);
                printf("\n");
                ++shown;
            }
            start = i + 1UL;
        }
    }
    if (shown == 0UL)
        printf("  COREDUMP-TEXT: kein lesbarer Text in den ersten %lu Bytes.\n", length);
}

/* R0.9.1.3: journal of unsolicited MCU events and firmware coredump capture. */
static void PrintEventCapture(HFILE hfile)
{
    static MT7922_FW_IOCTL_PACKET packet;
    static unsigned char dump[MT7922_COREDUMP_CAPTURE_BYTES];
    MT7922_EVENT_CAPTURE_HEADER hdr;
    MT7922_EVENT_JOURNAL_ENTRY je;
    unsigned long i, offset;
    APIRET rc;
    FILE *f;

    memset(&packet, 0, sizeof(packet));
    packet.ulMagic = MT7922_FW_IOCTL_MAGIC;
    packet.ulVersion = MT7922_FW_IOCTL_VERSION;
    packet.ulOperation = MT7922_FW_IOCTL_OP_EVENT_CAPTURE;
    packet.ulFwCommand = MT7922_EVENT_CAPTURE_JOURNAL;
    rc = SendFirmwareIoctl(hfile, &packet);
    if (rc != 0 || packet.ulStatus != MT7922_FW_IOCTL_STATUS_OK ||
        packet.ulPayloadLength < sizeof(hdr)) {
        printf("EVENT-JOURNAL: nicht verfuegbar IOCTL=%lu status=%lu\n",
               (unsigned long)rc, (unsigned long)packet.ulStatus);
        return;
    }
    memcpy(&hdr, packet.payload, sizeof(hdr));
    printf("\nEVENT-JOURNAL: unaufgeforderte Events=%lu, protokolliert=%lu, Coredump-Events=%lu, "
           "Coredump-Bytes=%lu, Firmware-Assert=%s\n",
           (unsigned long)hdr.ulUnsolicitedTotal, (unsigned long)hdr.ulJournalCount,
           (unsigned long)hdr.ulCoredumpEvents, (unsigned long)hdr.ulCoredumpBytes,
           hdr.ulFirmwareAsserted ? "JA" : "nein");
    for (i = 0UL; gOptDiag && i < hdr.ulJournalCount && i < MT7922_EVENT_JOURNAL_ENTRIES &&
         sizeof(hdr) + (i + 1UL) * sizeof(je) <= packet.ulPayloadLength; ++i) {
        unsigned long w;
        memcpy(&je, packet.payload + sizeof(hdr) + i * sizeof(je), sizeof(je));
        printf("  EVT[%02lu] #%lu ring=%lu EID=0x%02lX seq=%lu len=%lu pkt=0x%04lX kanal=%lu q17=%lu RAW:",
               i, (unsigned long)je.ulOrdinal, (unsigned long)je.ulRing,
               (unsigned long)je.ulEid, (unsigned long)je.ulSeq,
               (unsigned long)je.ulLength, (unsigned long)je.ulPktTypeId,
               (unsigned long)je.ulChannel, (unsigned long)je.ulQ17Submitted);
        for (w = 0UL; w < 16UL; ++w) printf(" %08lX", (unsigned long)je.ulRaw[w]);
        printf("\n");
    }
    if (hdr.ulCoredumpEvents == 0UL) return;
    printf("FIRMWARE-ASSERT: MCU_EVENT_COREDUMP (0xF0) erstmals bei Kanal %lu nach %lu q17-Kommandos. "
           "Die Firmware ist abgestuerzt; folgende MCU-Kommandos werden nicht mehr gesendet.\n",
           (unsigned long)hdr.ulCoredumpFirstChannel, (unsigned long)hdr.ulCoredumpFirstQ17);
    offset = 0UL;
    while (offset < hdr.ulCoredumpBytes && offset < sizeof(dump)) {
        MT7922_EVENT_CAPTURE_HEADER chunkHdr;
        memset(&packet, 0, sizeof(packet));
        packet.ulMagic = MT7922_FW_IOCTL_MAGIC;
        packet.ulVersion = MT7922_FW_IOCTL_VERSION;
        packet.ulOperation = MT7922_FW_IOCTL_OP_EVENT_CAPTURE;
        packet.ulFwCommand = offset;
        rc = SendFirmwareIoctl(hfile, &packet);
        if (rc != 0 || packet.ulStatus != MT7922_FW_IOCTL_STATUS_OK) break;
        memcpy(&chunkHdr, packet.payload, sizeof(chunkHdr));
        if (chunkHdr.ulChunkBytes == 0UL ||
            offset + chunkHdr.ulChunkBytes > sizeof(dump)) break;
        memcpy(dump + offset, packet.payload + sizeof(chunkHdr), chunkHdr.ulChunkBytes);
        offset += chunkHdr.ulChunkBytes;
    }
    f = fopen("MT7922_COREDUMP.BIN", "wb");
    if (f != 0) {
        fwrite(dump, 1, (size_t)offset, f);
        fclose(f);
        printf("COREDUMP: %lu Bytes in MT7922_COREDUMP.BIN gespeichert (Anfang des Firmware-Coredumps, RXD entfernt).\n", offset);
    } else {
        printf("COREDUMP: MT7922_COREDUMP.BIN konnte nicht geschrieben werden.\n");
    }
    PrintPrintableStrings(dump, offset);
}

static void ApplyQ17Policy(HFILE hfile)
{
    if (gOptQ17Rebase != 0UL)
        (void)QueryQ17Telemetry(hfile, gOptQ17Rebase, 0, "Q17REBASE-Politik gesetzt");
    else
        (void)QueryQ17Telemetry(hfile, MT7922_Q17_POLICY_QUERY_ONLY, 0, "nach NIC-Capability");
}

/* Scan first (the result must survive a later q17 stall), then the optional
 * q17 endurance test. Returns the scan result unless the endurance test
 * fails, which is reported as -10. */
/* ======================================================================
 * R0.9.2.0 /TXPROBE: station-path step 1 (operation 12), opt-in only.
 * ====================================================================== */
static const char *TxProbeStageName(MT7922_U32 stage)
{
    switch (stage) {
    case MT7922_TX_PROBE_STAGE_SNIFFER_OFF: return "SNIFFER_OFF";
    case MT7922_TX_PROBE_STAGE_DEV_INFO: return "DEV_INFO";
    case MT7922_TX_PROBE_STAGE_BSS_INFO: return "BSS_INFO";
    case MT7922_TX_PROBE_STAGE_ROC: return "ROC";
    case MT7922_TX_PROBE_STAGE_TX: return "TX";
    case MT7922_TX_PROBE_STAGE_RX_WAIT: return "RX_WAIT";
    case MT7922_TX_PROBE_STAGE_CLEANUP: return "CLEANUP";
    case MT7922_TX_PROBE_STAGE_DONE: return "DONE";
    case MT7922_TX_PROBE_STAGE_INJECT_RETUNE: return "INJECT_RETUNE";
    case MT7922_TX_PROBE_STAGE_PRECONDITION: return "PRECONDITION";
    default: return "NONE";
    }
}

static const char *TxProbeTypeName(unsigned int type)
{
    switch (type) {
    case MT7922_CONNAC_PKT_TYPE_TXS: return "TXS";
    case MT7922_CONNAC_PKT_TYPE_NORMAL: return "FRAME";
    case MT7922_CONNAC_PKT_TYPE_TXRX_NOTIFY: return "TX-FREE";
    case MT7922_CONNAC_PKT_TYPE_RX_EVENT: return "MCU-EVENT";
    default: return "ANDERER";
    }
}

static MT7922_U32 TxLe32(const unsigned char *p)
{
    return (MT7922_U32)p[0] | ((MT7922_U32)p[1] << 8) |
           ((MT7922_U32)p[2] << 16) | ((MT7922_U32)p[3] << 24);
}

static void PrintTxProbeRecordsAt(const MT7922_FW_IOCTL_PACKET *packet,
                                  const MT7922_TX_PROBE_RESULT *res, ULONG start)
{
    ULONG off, rec, len, copy, i, fo;
    const unsigned char *d;
    if (!gOptDiag) return;                         /* 1.0 Test 2 */
    off = start;
    for (rec = 0UL; rec < res->ulCapturedRecords && off + 4UL <= packet->ulPayloadLength; ++rec) {
        len = (ULONG)packet->payload[off + 2] | ((ULONG)packet->payload[off + 3] << 8);
        copy = len < MT7922_TX_PROBE_RECORD_COPY ? len : MT7922_TX_PROBE_RECORD_COPY;
        d = packet->payload + off + 4UL;
        if (off + 4UL + copy > packet->ulPayloadLength) break;
        printf("  REC[%02lu] ring=%u typ=%s len=%lu:", rec, (unsigned int)packet->payload[off],
               TxProbeTypeName(packet->payload[off + 1]), len);
        if (packet->payload[off + 1] == MT7922_CONNAC_PKT_TYPE_RX_EVENT && copy >= 36UL) {
            printf(" EID=0x%02X seq=%u ext=0x%02X opt=0x%02X body:", d[28], d[29] & 0x0FU, d[32], d[30]);
            for (i = 36UL; i < copy && i < 56UL; ++i) printf(" %02X", d[i]);
            printf("\n");
        } else if (packet->payload[off + 1] == MT7922_CONNAC_PKT_TYPE_NORMAL &&
                   mt7922_rx_frame_offset(d, copy, &fo) == 0) {
            MT7922_RX_BEACON_INFO info;
            printf(" FC=0x%02X%02X A1=%02X:%02X:%02X:%02X:%02X:%02X A2=%02X:%02X:%02X:%02X:%02X:%02X",
                   d[fo + 1], d[fo], d[fo + 4], d[fo + 5], d[fo + 6], d[fo + 7], d[fo + 8], d[fo + 9],
                   d[fo + 10], d[fo + 11], d[fo + 12], d[fo + 13], d[fo + 14], d[fo + 15]);
            if (mt7922_rx_parse_beacon(d, copy, &info) == 1) {
                printf(" SSID=");
                PrintSsidSafe(&info);
                printf(" Kanal=%u", (unsigned int)info.channel);
                if (info.signal_valid) printf(" RSSI=%d", (int)info.rssi_dbm);
            }
            printf("\n");
        } else if (packet->payload[off + 1] == MT7922_CONNAC_PKT_TYPE_TXS && copy >= 24UL) {
            MT7922_U32 t0 = TxLe32(d + 8), t2 = TxLe32(d + 16), t3 = TxLe32(d + 20);
            printf(" ACK=%s PID=%lu WCID=%lu TXS0=%08lX\n",
                   ((t0 >> 16) & 7UL) ? "FEHLER" : "ok", (unsigned long)(t3 >> 24),
                   (unsigned long)((t2 >> 16) & 0x3FFUL), (unsigned long)t0);
        } else if (packet->payload[off + 1] == MT7922_CONNAC_PKT_TYPE_TXRX_NOTIFY) {
            for (i = 8UL; i + 4UL <= copy; i += 4UL) {
                MT7922_U32 w = TxLe32(d + i);
                if (w & 0x80000000UL) printf(" [wcid %lu]", (unsigned long)((w >> 14) & 0x3FFUL));
                else printf(" [Token %lu Status %lu Versuche %lu]", (unsigned long)((w >> 16) & 0x7FFFUL),
                            (unsigned long)((w >> 13) & 3UL), (unsigned long)(w & 0x1FFFUL));
            }
            printf("\n");
        } else {
            for (i = 0UL; i + 4UL <= copy && i < 64UL; i += 4UL)
                printf(" %08lX", (unsigned long)TxLe32(d + i));
            printf("\n");
        }
        off += 4UL + ((copy + 3UL) & ~3UL);
    }
}

static int RunTxProbeOnce(HFILE hfile, MT7922_U32 channel, const unsigned char bssid[6],
                          int attempt)
{
    static MT7922_FW_IOCTL_PACKET packet;
    MT7922_TX_PROBE_REQUEST req;
    MT7922_TX_PROBE_RESULT res;
    APIRET rc;
    char path[40];
    int i;

    /* Re-establish the monitor context on the target channel (operation 7);
     * operation 12 requires it and leaves it in station mode. */
    memset(&packet, 0, sizeof(packet));
    packet.ulMagic = MT7922_FW_IOCTL_MAGIC;
    packet.ulVersion = MT7922_FW_IOCTL_VERSION;
    packet.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
    packet.ulFwCommand = channel;
    packet.ulTimeoutMs = 1000UL;
    rc = SendFirmwareIoctl(hfile, &packet);
    printf("TX-PROBE Vorbereitung: Monitor-Kontext Kanal %lu, Status=%lu Result=%ld (Timeout ohne Beacon ist hier unkritisch).\n",
           (unsigned long)channel, (unsigned long)packet.ulStatus, (long)packet.ulResult);
    (void)rc;

    memset(&req, 0, sizeof(req));
    req.ulMagic = MT7922_TX_PROBE_MAGIC;
    req.ulFlags = gOptTxInject ? MT7922_TX_PROBE_FLAG_INJECT : 0UL;
    if (gOptTxBssid && !gOptTxInject && (bssid[0] & 0x01U) == 0U)
        req.ulFlags |= MT7922_TX_PROBE_FLAG_SET_BSSID;
    req.ulChannel = channel;
    req.ulCount = gOptTxCount;
    req.ulIntervalMs = 300UL;
    req.ulWcid = 19UL;     /* Linux mt792x: MT792x_WTBL_RESERVED - vif idx 0 */
    req.ulOmac = 0UL;
    req.ulSsidLength = gOptTxSsidLen;
    memcpy(req.ownMac, gOwnMac, 6U);
    memcpy(req.bssid, bssid, 6U);
    memcpy(req.ssid, gOptTxSsid, gOptTxSsidLen);

    memset(&packet, 0, sizeof(packet));
    packet.ulMagic = MT7922_FW_IOCTL_MAGIC;
    packet.ulVersion = MT7922_FW_IOCTL_VERSION;
    packet.ulOperation = MT7922_FW_IOCTL_OP_TX_PROBE;
    packet.ulPayloadLength = sizeof(req);
    memcpy(packet.payload, &req, sizeof(req));
    printf("TX-PROBE %d: Modus=%s Kanal=%lu Ziel=%02X:%02X:%02X:%02X:%02X:%02X SSID=%s Frames=%lu eigene MAC=%02X:%02X:%02X:%02X:%02X:%02X\n",
           attempt, gOptTxInject ? "INJECT (Sniffer)" :
           ((req.ulFlags & MT7922_TX_PROBE_FLAG_SET_BSSID) ? "STATION + BSSID/RLM (Linux uni_add_dev + uni_add_bss + ROC)" :
                                                              "STATION (Linux uni_add_dev + ROC)"),
           (unsigned long)channel, bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5],
           gOptTxSsid, (unsigned long)gOptTxCount,
           gOwnMac[0], gOwnMac[1], gOwnMac[2], gOwnMac[3], gOwnMac[4], gOwnMac[5]);
    rc = SendFirmwareIoctl(hfile, &packet);
    memset(&res, 0, sizeof(res));
    if (packet.ulPayloadLength >= sizeof(res))
        memcpy(&res, packet.payload, sizeof(res));
    printf("TX-PROBE %d: IOCTL=%lu Status=%lu Result=%ld Stufe=%s rc=%ld Cleanup-rc=%ld Firmware-Assert=%s\n",
           attempt, (unsigned long)rc, (unsigned long)packet.ulStatus, (long)packet.ulResult,
           TxProbeStageName(res.ulStage), (long)res.ulStageRc, (long)res.ulCleanupRc,
           res.ulFirmwareAsserted ? "JA" : "nein");
    if (res.ulMagic != MT7922_TX_PROBE_MAGIC) {
        printf("TX-PROBE %d: keine gueltige Ergebnisstruktur (Treiber zu alt oder Parameterfehler).\n", attempt);
        return -1;
    }
    printf("  TX0: eingereicht=%lu DMA-fertig=%lu DMA_IDX=%lu CPU_IDX=%lu\n",
           (unsigned long)res.ulFramesSubmitted, (unsigned long)res.ulTx0DoneCount,
           (unsigned long)res.ulTx0DmaIdx, (unsigned long)res.ulTx0CpuIdx);
    printf("  ROC: Grant=%s Status=%lu Kanal=%lu Wartezeit=%lu ms\n",
           res.ulRocGrantSeen ? "ja" : "nein", (unsigned long)res.ulRocGrantStatus,
           (unsigned long)res.ulRocGrantChannel, (unsigned long)res.ulRocGrantWaitMs);
    printf("  TXS=%lu (erstes Wort %08lX) TX-FREE=%lu (Token-Treffer %lu) Ring4-Nichtevents=%lu MCU-Events=%lu\n",
           (unsigned long)res.ulTxsCount, (unsigned long)res.ulTxsFirstWord,
           (unsigned long)res.ulTxFreeCount, (unsigned long)res.ulTxFreeTokenMatches,
           (unsigned long)res.ulAuxRing4, (unsigned long)res.ulMcuEvents);
    printf("  RX: Frames=%lu Mgmt-an-uns=%lu Probe-Response-an-uns=%lu Beacons-vom-Ziel=%lu Records=%lu verworfen=%lu\n",
           (unsigned long)res.ulRxNormalFrames, (unsigned long)res.ulMgmtToUs,
           (unsigned long)res.ulProbeRespToUs, (unsigned long)res.ulBeaconsFromTarget,
           (unsigned long)res.ulCapturedRecords, (unsigned long)res.ulDroppedRecords);
    printf("  BSSID/RLM gesendet=%s TX-FREE letztes Info=%08lX (Token=%lu Status=%lu Versuche=%lu) Ring4-Frames=%lu Rohframes=%lu eigene-MAC-anderswo=%lu (Offset %lu)\n",
           res.ulBssidSent ? "ja" : "nein", (unsigned long)res.ulTxFreeLastInfo,
           (unsigned long)((res.ulTxFreeLastInfo >> 16) & 0x7FFFUL),
           (unsigned long)((res.ulTxFreeLastInfo >> 13) & 3UL),
           (unsigned long)(res.ulTxFreeLastInfo & 0x1FFFUL),
           (unsigned long)res.ulRxNormalRing4, (unsigned long)res.ulOtherFramesRecorded,
           (unsigned long)res.ulOwnMacElsewhere, (unsigned long)res.ulOwnMacElsewhereOffset);
    if (res.ulTxsCount != 0UL)
        printf("  TXS-Auswertung (Linux connac2 TXS0): ACK-Fehler=0x%lX (%s) Host-Status=%lu Rate=0x%03lX\n",
               (unsigned long)((res.ulTxsFirstWord >> 16) & 7UL),
               ((res.ulTxsFirstWord >> 16) & 7UL) ? "Fehler/Timeout" : "ACK erhalten",
               (unsigned long)((res.ulTxsFirstWord >> 15) & 1UL),
               (unsigned long)(res.ulTxsFirstWord & 0x3FFFUL));
    printf("  TXWI:");
    for (i = 0; i < 16; ++i) printf(" %08lX", (unsigned long)res.ulTxWords[i]);
    printf("\n");
    PrintTxProbeRecordsAt(&packet, &res, (ULONG)sizeof(res));
    sprintf(path, "MT7922_TXPROBE_%d.BIN", attempt);
    if (packet.ulPayloadLength != 0UL &&
        SaveRawFrameFile(path, packet.payload, packet.ulPayloadLength) != 0)
        printf("WARNUNG: %s konnte nicht gespeichert werden.\n", path);
    if (res.ulProbeRespToUs != 0UL)
        printf("TX-PROBE %d ERGEBNIS: %lu Probe Response(s) an die eigene MAC empfangen - das Senden ueber TX-Ring 0 ist auf dem G14 BESTAETIGT.\n",
               attempt, (unsigned long)res.ulProbeRespToUs);
    else if (res.ulTxsCount != 0UL || res.ulTxFreeTokenMatches != 0UL)
        printf("TX-PROBE %d ERGEBNIS: Firmware meldet TX-Status/TX-Free, aber keine Antwort des Ziels (Status siehe Rohdaten).\n", attempt);
    else
        printf("TX-PROBE %d ERGEBNIS: kein Hinweis auf gesendete Frames (siehe Stufe und Rohdaten).\n", attempt);
    return (res.ulProbeRespToUs != 0UL) ? 1 : 0;
}

static int RunTxProbe(HFILE hfile)
{
    static const unsigned char broadcast[6] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
    static const MT7922_U32 fallback[3] = {1UL, 6UL, 11UL};
    int k, rc;
    printf("\nSTATION-PFAD SCHRITT 1 (opt-in): Probe Request ueber TX-Ring 0 an \"%s\".\n", gOptTxSsid);
    if (!gOwnMacValid) {
        printf("TX-PROBE uebersprungen: eigene MAC-Adresse aus GET_NIC_CAPABILITY fehlt.\n");
        return -1;
    }
    if (gTxTargetFound) {
        printf("Ziel aus dem Scan: BSSID=%02X:%02X:%02X:%02X:%02X:%02X Kanal=%lu RSSI=%d dBm\n",
               gTxTarget.bssid[0], gTxTarget.bssid[1], gTxTarget.bssid[2],
               gTxTarget.bssid[3], gTxTarget.bssid[4], gTxTarget.bssid[5],
               (unsigned long)gTxTarget.channel, (int)gTxTarget.rssi_dbm);
        return RunTxProbeOnce(hfile, (MT7922_U32)gTxTarget.channel, gTxTarget.bssid, 1);
    }
    if (gOptTxChannel != 0UL) {
        printf("Ziel nicht im Scan; gerichtete SSID per Broadcast auf /TXCH:%lu.\n", (unsigned long)gOptTxChannel);
        return RunTxProbeOnce(hfile, gOptTxChannel, broadcast, 1);
    }
    if (gOptTxBand == 5UL) {
        /* No broadcast on DFS channels without a heard beacon: only ch 36. */
        printf("Ziel nicht im 5-GHz-Scan; gerichtete SSID per Broadcast nur auf Kanal 36 (kein DFS-Kanal).\n");
        return RunTxProbeOnce(hfile, 36UL, broadcast, 1);
    }
    printf("Ziel nicht im Scan; gerichtete SSID per Broadcast auf den Kanaelen 1, 6 und 11.\n");
    rc = 0;
    for (k = 0; k < 3; ++k) {
        int r = RunTxProbeOnce(hfile, fallback[k], broadcast, k + 1);
        if (r > 0) { rc = 1; break; }
        if (r < 0) rc = r;
    }
    return rc;
}

/* ======================================================================
 * R0.9.2.1 /CONNECT:SSID - WPA2-Personal connection (operation 13).
 * Open System auth + association in the driver, 4-way handshake here
 * (mt7922_wpa.c), CCMP keys into the firmware, hold, deauth. The
 * passphrase is read from MT7922WPA.CFG ("SSID=passphrase") or typed in;
 * it is never written to the screen log.
 * ====================================================================== */
static const char *StaStageName(MT7922_U32 s)
{
    switch (s) {
    case MT7922_STA_STAGE_SNIFFER_OFF: return "SNIFFER_OFF";
    case MT7922_STA_STAGE_DEV_BSS: return "DEV_INFO/BSS_INFO";
    case MT7922_STA_STAGE_STA_REC: return "STA_REC";
    case MT7922_STA_STAGE_ROC: return "ROC";
    case MT7922_STA_STAGE_AUTH: return "AUTH";
    case MT7922_STA_STAGE_ASSOC: return "ASSOC";
    case MT7922_STA_STAGE_ASSOC_UPDATE: return "ASSOC_UPDATE";
    case MT7922_STA_STAGE_CONNECTED: return "VERBUNDEN";
    case MT7922_STA_STAGE_EAPOL: return "EAPOL";
    case MT7922_STA_STAGE_KEY: return "KEY";
    case MT7922_STA_STAGE_STOPPED: return "GESTOPPT";
    case MT7922_STA_STAGE_EXT_AUTH: return "SAE";
    default: return "NONE";
    }
}

static MT7922_STA_REQUEST gStaReq;
static MT7922_FW_IOCTL_PACKET gStaPacket;
static MT7922_STA_RESULT gStaRes;
static MT7922_TX_PROBE_RESULT gStaDiag;

static int StaCallEx(HFILE hfile, MT7922_U32 subOp, const char *what, int quiet)
{
    APIRET rc;
    int ok;
    memset(&gStaPacket, 0, sizeof(gStaPacket));
    gStaPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
    gStaPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
    gStaPacket.ulOperation = MT7922_FW_IOCTL_OP_STA;
    gStaPacket.ulFwCommand = subOp;
    gStaPacket.ulPayloadLength = sizeof(gStaReq);
    memcpy(gStaPacket.payload, &gStaReq, sizeof(gStaReq));
    rc = SendFirmwareIoctl(hfile, &gStaPacket);
    memset(&gStaRes, 0, sizeof(gStaRes));
    memset(&gStaDiag, 0, sizeof(gStaDiag));
    if (gStaPacket.ulPayloadLength >= sizeof(gStaDiag) + sizeof(gStaRes)) {
        memcpy(&gStaDiag, gStaPacket.payload, sizeof(gStaDiag));
        memcpy(&gStaRes, gStaPacket.payload + sizeof(gStaDiag), sizeof(gStaRes));
    }
    ok = (rc == 0 && gStaPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK);
    if (quiet && ok && !gStaRes.ulDeauthSeen && !gStaDiag.ulFirmwareAsserted) return 0;
    printf("  %-10s IOCTL=%lu Status=%lu rc=%ld Stufe=%s/%ld Sitzung=%s TX=%lu ACK ok/fehl=%lu/%lu AP-Frames=%lu Deauth=%s",
           what, (unsigned long)rc, (unsigned long)gStaPacket.ulStatus, (long)gStaPacket.ulResult,
           StaStageName(gStaRes.ulStage), (long)gStaRes.ulStageRc,
           gStaRes.ulSessionActive ? "aktiv" : "aus", (unsigned long)gStaRes.ulTxFrames,
           (unsigned long)gStaRes.ulTxAckOk, (unsigned long)gStaRes.ulTxAckFail,
           (unsigned long)gStaRes.ulApFrames,
           gStaRes.ulDeauthSeen ? (gStaRes.ulDeauthSeen == 1UL ? "DEAUTH" : "DISASSOC") : "nein");
    if (gStaRes.ulDeauthSeen) printf(" (Grund %lu)", (unsigned long)gStaRes.ulDeauthReason);
    if (gStaDiag.ulFirmwareAsserted) printf(" FIRMWARE-ASSERT");
    printf("\n");
    return ok ? 0 : -1;
}

static int StaCall(HFILE hfile, MT7922_U32 subOp, const char *what)
{
    return StaCallEx(hfile, subOp, what, 0);
}

/* R0.9.5.3: details of the driver's last START (also XWLAN / GenMAC joins). */
static void PrintLastJoin(HFILE hfile)
{
    static MT7922_STA_RESULT saveRes;
    static MT7922_TX_PROBE_RESULT saveDiag;
    static MT7922_STA_REQUEST saveReq;
    int ok;
    saveRes = gStaRes; saveDiag = gStaDiag; saveReq = gStaReq;
    memset(&gStaReq, 0, sizeof(gStaReq));
    gStaReq.ulMagic = MT7922_STA_MAGIC;
    ok = (StaCallEx(hfile, MT7922_STA_OP_LAST_JOIN, "LETZTER", 1) == 0 &&
          gStaRes.ulMagic == MT7922_STA_RESULT_MAGIC);
    if (!ok) {
        printf("  Letzter Verbindungsversuch: keiner seit dem Firmwarestart.\n");
    } else {
        unsigned long shortRec = (unsigned long)(gStaDiag.ulRxShortAux & 0x00FFFFFFUL);
        printf("  LETZTER VERBINDUNGSVERSUCH: Stufe=%s/%ld Kanal=%lu BSSID=%02X:%02X:%02X:%02X:%02X:%02X Aufraeumen rc=%ld\n",
               StaStageName(gStaRes.ulStage), (long)gStaRes.ulStageRc, (unsigned long)gStaRes.ulChannel,
               gStaRes.bssid[0], gStaRes.bssid[1], gStaRes.bssid[2], gStaRes.bssid[3], gStaRes.bssid[4],
               gStaRes.bssid[5], (long)gStaRes.ulCleanupRc);
        printf("    Zeitgeber beim START abgelehnt=%lu%s\n", (unsigned long)gStaRes.ulTimerArmFailsStart,
               gStaRes.ulTimerArmFailsStart ? " (Wartezeiten wurden NICHT eingehalten)" : " (Wartezeiten eingehalten)");
        printf("    ROC-Grant=%s (Anforderungen %lu) | Auth: gesehen=%lu Status=%lu Versuche=%lu unpassend=%lu | Assoc: gesehen=%lu Status=%lu Versuche=%lu AID=%lu\n",
               gStaRes.ulRocGrant ? "ja" : "NEIN", (unsigned long)gStaDiag.ulRocAttempts,
               (unsigned long)gStaRes.ulAuthSeen, (unsigned long)gStaRes.ulAuthStatus,
               (unsigned long)gStaRes.ulAuthTries, (unsigned long)gStaDiag.ulAuthFramesOdd,
               (unsigned long)gStaRes.ulAssocSeen, (unsigned long)gStaRes.ulAssocStatus,
               (unsigned long)gStaRes.ulAssocTries, (unsigned long)gStaRes.ulAid);
        printf("    TX: Frames=%lu ACK ok/fehl=%lu/%lu TXS=%lu TX-frei=%lu | RX: Frames=%lu Ring4=%lu Mgmt-an-uns=%lu vom AP an uns=%lu vom AP an alle=%lu eigene-MAC-verschoben=%lu Records=%lu | kurze Ring-4-Records=%lu (Typ %lu)\n",
               (unsigned long)gStaRes.ulTxFrames, (unsigned long)gStaRes.ulTxAckOk,
               (unsigned long)gStaRes.ulTxAckFail, (unsigned long)gStaDiag.ulTxsCount,
               (unsigned long)gStaDiag.ulTxFreeCount, (unsigned long)gStaDiag.ulRxNormalFrames,
               (unsigned long)gStaDiag.ulRxNormalRing4, (unsigned long)gStaDiag.ulMgmtToUs,
               (unsigned long)gStaDiag.ulApFramesToUs, (unsigned long)gStaDiag.ulApFramesGroup,
               (unsigned long)gStaDiag.ulOwnMacElsewhere, (unsigned long)gStaDiag.ulCapturedRecords,
               shortRec, (unsigned long)(gStaDiag.ulRxShortAux >> 24));
        PrintTxProbeRecordsAt(&gStaPacket, &gStaDiag, sizeof(gStaDiag) + sizeof(gStaRes));
    }
    gStaRes = saveRes; gStaDiag = saveDiag; gStaReq = saveReq;
}

/* R0.9.7.0: names (only) of the networks in MT7922WPA.CFG for /CONNECT:* */
static void LoadCfgSsids(void)
{
    FILE *f;
    char line[160];
    size_t l;
    char *eq;
    gCfgSsidCount = 0;
    f = fopen("MT7922WPA.CFG", "r");
    if (f == NULL) return;
    while (gCfgSsidCount < MT7922_CFG_SSIDS && fgets(line, sizeof(line), f) != NULL) {
        l = strlen(line);
        while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
        if (line[0] == ';' || line[0] == '#') continue;
        eq = strchr(line, '=');
        if (eq == NULL || eq == line || (size_t)(eq - line) > 32U || eq[1] == 0) continue;
        memcpy(gCfgSsid[gCfgSsidCount], line, (size_t)(eq - line));
        gCfgSsid[gCfgSsidCount][eq - line] = 0;
        gCfgSsidLen[gCfgSsidCount] = (MT7922_U32)(eq - line);
        ++gCfgSsidCount;
    }
    memset(line, 0, sizeof(line));      /* the passphrase does not stay on the stack */
    fclose(f);
}

static int ReadPassphrase(const char *ssid, char *out, size_t cap)
{
    FILE *f;
    char line[160];
    size_t n = strlen(ssid), l;
    out[0] = 0;
    f = fopen("MT7922WPA.CFG", "r");
    if (f != NULL) {
        while (fgets(line, sizeof(line), f) != NULL) {
            l = strlen(line);
            while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
            if (l > n && strncmp(line, ssid, n) == 0 && line[n] == '=') {
                strncpy(out, line + n + 1, cap - 1);
                out[cap - 1] = 0;
                break;
            }
        }
        fclose(f);
    }
    if (out[0] != 0) {
        printf("Passphrase fuer \"%s\" aus MT7922WPA.CFG gelesen (wird nicht protokolliert).\n", ssid);
        return 0;
    }
    /* Prompt on the console only (stdout of printf goes to the log, the
     * typed text does not). */
    fputs("WLAN-Kennwort eingeben (Eingabe ist sichtbar, wird nicht protokolliert): ", stderr);
    if (fgets(line, sizeof(line), stdin) == NULL) return -1;
    l = strlen(line);
    while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
    strncpy(out, line, cap - 1);
    out[cap - 1] = 0;
    memset(line, 0, sizeof(line));
    return out[0] ? 0 : -1;
}

/* 1.0 Test 2: the password file may hold the derived key instead of the
 * passphrase: "SSID=*" followed by 64 hex digits (the WPA2 PMK). Whoever reads
 * the file learns no WLAN password. WPA3 (SAE) needs the passphrase itself, so a
 * network that offers WPA3 keeps it. */
static int PmkFromText(const char *t, MT7922_FW_U8 pmk[32])
{
    int i, h, l;
    if (t[0] != '*' || strlen(t) != 65U) return -1;
    for (i = 0; i < 32; ++i) {
        char a = t[1 + 2 * i], b = t[2 + 2 * i];
        h = (a >= '0' && a <= '9') ? a - '0' : (a >= 'a' && a <= 'f') ? a - 'a' + 10 : (a >= 'A' && a <= 'F') ? a - 'A' + 10 : -1;
        l = (b >= '0' && b <= '9') ? b - '0' : (b >= 'a' && b <= 'f') ? b - 'a' + 10 : (b >= 'A' && b <= 'F') ? b - 'A' + 10 : -1;
        if (h < 0 || l < 0) return -1;
        pmk[i] = (MT7922_FW_U8)(h * 16 + l);
    }
    return 0;
}

static int StoredIsPmk(const char *ssid)
{
    static char line[200];
    FILE *f = fopen("MT7922WPA.CFG", "r");
    size_t n = strlen(ssid), l;
    int pmk = 0;
    if (f == NULL) return 0;
    while (fgets(line, sizeof(line), f) != NULL) {
        l = strlen(line);
        if (l > n + 1 && strncmp(line, ssid, n) == 0 && line[n] == '=') { pmk = (line[n + 1] == '*'); break; }
    }
    memset(line, 0, sizeof(line));
    fclose(f);
    return pmk;
}

/* Replace the passphrase of ssid by "*<PMK>" (rewrites MT7922WPA.CFG via a
 * temporary file; other lines stay unchanged; nothing is printed). */
static int StorePmk(const char *ssid, const MT7922_FW_U8 pmk[32])
{
    static char line[200];
    FILE *in, *out;
    size_t n = strlen(ssid), l;
    int done = 0, i;
    in = fopen("MT7922WPA.CFG", "r");
    if (in == NULL) return -1;
    out = fopen("MT7922WPA.NEU", "w");
    if (out == NULL) { fclose(in); return -1; }
    while (fgets(line, sizeof(line), in) != NULL) {
        l = strlen(line);
        while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
        if (!done && l > n && strncmp(line, ssid, n) == 0 && line[n] == '=') {
            fprintf(out, "%s=*", ssid);
            for (i = 0; i < 32; ++i) fprintf(out, "%02x", (unsigned)pmk[i]);
            fprintf(out, "\n");
            done = 1;
        } else {
            fprintf(out, "%s\n", line);
        }
    }
    memset(line, 0, sizeof(line));
    fclose(in);
    if (fclose(out) != 0 || !done) { remove("MT7922WPA.NEU"); return -1; }
    if (remove("MT7922WPA.CFG") != 0) { remove("MT7922WPA.NEU"); return -1; }
    return rename("MT7922WPA.NEU", "MT7922WPA.CFG") == 0 ? 0 : -1;
}

/* R0.9.9.3: random numbers for SAE (rand/mask) and nonces. SHA-256 pool fed
 * with CPU time stamp counter jitter (2048 samples around variable work),
 * time, clock, addresses, the own MAC, the target BSS and a seed file that
 * is renewed after every use (MT7922RNG.DAT, contains no password). */
static unsigned long MsNow(void);
#ifdef __WATCOMC__
unsigned long RngTsc(void);
#pragma aux RngTsc = 0x0F 0x31 value [eax] modify [edx];
#else
static unsigned long RngTsc(void) { return (unsigned long)clock() ^ (unsigned long)time(NULL); }
#endif
static unsigned char gRngPool[32];
static int gRngReady = 0;
static unsigned long gRngCounter = 0UL;

static void RngMix(const unsigned char *data, unsigned long length)
{
    const MT7922_FW_U8 *a[2];
    MT7922_FW_U32 l[2];
    a[0] = gRngPool; l[0] = 32UL;
    a[1] = data; l[1] = length;
    mt7922_sha256_vec(2UL, a, l, gRngPool);
}

static void RngInit(void)
{
    static unsigned char sample[256];
    unsigned long t0, t1, k, i, j, acc = 0UL;
    FILE *f;
    if (gRngReady) return;
    t0 = (unsigned long)time(NULL); t1 = (unsigned long)clock();
    memcpy(sample, &t0, sizeof(t0)); memcpy(sample + 8, &t1, sizeof(t1));
    k = (unsigned long)&sample; memcpy(sample + 16, &k, sizeof(k));
    k = (unsigned long)&t0; memcpy(sample + 24, &k, sizeof(k));
    memcpy(sample + 32, gOwnMac, 6);
    memcpy(sample + 40, &gTxTarget, sizeof(gTxTarget) < 200 ? sizeof(gTxTarget) : 200);
    RngMix(sample, sizeof(sample));
    f = fopen("MT7922RNG.DAT", "rb");
    if (f != NULL) {
        if (fread(sample, 1, 32, f) == 32) RngMix(sample, 32UL);
        fclose(f);
    }
    for (k = 0UL; k < 8UL; ++k) {
        for (i = 0UL; i < 256UL; ++i) {
            t0 = RngTsc();
            for (j = 0UL; j < 16UL + (t0 & 31UL); ++j) acc = acc * 33UL + j + t0;
            t1 = RngTsc();
            sample[i] = (unsigned char)((t1 - t0) ^ ((t1 - t0) >> 8) ^ acc);
        }
        RngMix(sample, sizeof(sample));
    }
    memset(sample, 0, sizeof(sample));
    gRngReady = 1;
}

static void RngBytes(unsigned char *out, unsigned long n)
{
    unsigned char block[32], ctr[8];
    unsigned long i, t;
    const MT7922_FW_U8 *a[3];
    MT7922_FW_U32 l[3];
    FILE *f;
    RngInit();
    while (n > 0UL) {
        ++gRngCounter;
        t = RngTsc();
        for (i = 0; i < 4UL; ++i) { ctr[i] = (unsigned char)(gRngCounter >> (8 * i)); ctr[4 + i] = (unsigned char)(t >> (8 * i)); }
        a[0] = gRngPool; l[0] = 32UL;
        a[1] = ctr; l[1] = 8UL;
        a[2] = (const MT7922_FW_U8 *)"out"; l[2] = 3UL;
        mt7922_sha256_vec(3UL, a, l, block);
        for (i = 0; i < 32UL && n > 0UL; ++i, --n) *out++ = block[i];
        RngMix((const unsigned char *)"next", 4UL);
    }
    RngMix((const unsigned char *)"seed", 4UL);    /* new seed for the next start */
    a[0] = gRngPool; l[0] = 32UL;
    mt7922_sha256_vec(1UL, a, l, block);
    f = fopen("MT7922RNG.DAT", "wb");
    if (f != NULL) { fwrite(block, 1, 32, f); fclose(f); }
    RngMix((const unsigned char *)"after", 5UL);
    memset(block, 0, sizeof(block));
}

static void MakeSnonce(unsigned char snonce[32])
{
    RngBytes(snonce, 32UL);
}

/* R0.9.9.3: security choice for the target BSS. Without /WPA2 or /WPA3 the
 * proven WPA2-PSK stays first; PSK-SHA256 and WPA3-SAE are used when the
 * network offers nothing else (e.g. WPA3-only). */
static const char *AkmName(MT7922_U32 akm)
{
    return akm == 8UL ? "WPA3-Personal (SAE)" : akm == 6UL ? "WPA2-Personal (PSK-SHA256)" : "WPA2-Personal (PSK)";
}

static int ChooseSecurity(MT7922_U32 *akm, int *pmf)
{
    const MT7922_RX_BEACON_INFO *b = &gTxTarget;
    *akm = 0UL; *pmf = 0;
    if (!b->rsn_present || !b->ccmp_pairwise) return -1;
    if (gOptWpa == 3) {
        if (!b->akm_sae) return -3;
        *akm = 8UL;
    } else if (b->akm_psk && (!b->rsn_mfpr || gOptWpa == 2 || !b->akm_sae)) {
        *akm = 2UL;
    } else if (b->akm_psk_sha256) {
        *akm = 6UL;
    } else if (b->akm_sae && gOptWpa != 2) {
        *akm = 8UL;
    } else if (b->wpa2_psk && !b->akm_psk && !b->akm_psk_sha256 && !b->akm_sae) {
        return -4;                                   /* only FT-PSK */
    } else {
        return gOptWpa == 2 ? -2 : -1;
    }
    /* PMF: required by the AP, or always with SAE / PSK-SHA256 when the AP can */
    if (b->rsn_mfpr || (b->rsn_mfpc && *akm != 2UL)) *pmf = 1;
    if (*akm == 8UL && !b->rsn_mfpc) *pmf = 0;      /* non-conforming AP: try without */
    return 0;
}

/* R0.9.9.3: SAE Commit/Confirm through STA op 17. Returns 0 with the PMK in
 * pmk, < 0 on errors (printed). */
static int RunSae(HFILE hfile, const char *pass, MT7922_FW_U8 pmk[32], int h2e)
{
    static MT7922_SAE sae;
    static MT7922_FW_U8 body[MT7922_STA_AUTH_MAX], token[128];
    unsigned char rnd[32], msk[32];
    MT7922_U32 blen, tokenLen = 0UL, try_, status, rlen;
    const MT7922_FW_U8 *rx;
    int r, ok = 0;
    unsigned long t0;
    r = mt7922_sae_selftest();
    printf("  SAE-Selbsttest (IEEE 802.11-2020 Anhang J.10, H2E): %s\n", r == 0 ? "bestanden" : "FEHLGESCHLAGEN");
    if (r != 0) return -1;
    t0 = MsNow();
    gSaeLastStatus = 0UL;
    mt7922_sae_clear(&sae);
    if (h2e) {                                       /* R0.9.9.4 */
        if (mt7922_sae_derive_pwe_h2e(&sae, gOwnMac, gTxTarget.bssid, (const MT7922_FW_U8 *)gOptTxSsid,
                                      (MT7922_FW_U32)gOptTxSsidLen, (const MT7922_FW_U8 *)pass,
                                      (MT7922_FW_U32)strlen(pass), 0, 0UL) != 0) {
            printf("  SAE-H2E: Passwort-Element konnte nicht berechnet werden.\n");
            return -2;
        }
    } else if (mt7922_sae_derive_pwe(&sae, gOwnMac, gTxTarget.bssid, (const MT7922_FW_U8 *)pass,
                                     (MT7922_FW_U32)strlen(pass)) != 0) {
        printf("  SAE: Passwort-Element nicht gefunden.\n");
        return -2;
    }
    do {
        RngBytes(rnd, 32UL);
        RngBytes(msk, 32UL);
        r = mt7922_sae_make_commit(&sae, rnd, msk);
    } while (r == -2);
    memset(rnd, 0, sizeof(rnd)); memset(msk, 0, sizeof(msk));
    if (h2e)
        printf("  SAE: Passwort-Element per Hash-to-Element (H2E), Commit berechnet (%lu ms).\n", MsNow() - t0);
    else
        printf("  SAE: Passwort-Element in Runde %lu (Hunting-and-Pecking), Commit berechnet (%lu ms).\n",
               (unsigned long)sae.pwe_rounds, MsNow() - t0);
    rx = gStaPacket.payload + sizeof(gStaDiag) + sizeof(gStaRes);
    for (try_ = 0UL; try_ < 4UL && !ok; ++try_) {
        if (mt7922_sae_build_commit(&sae, tokenLen ? token : 0, tokenLen, body, sizeof(body), &blen) != 0) break;
        gStaReq.ulDataLength = blen;
        memcpy(gStaReq.data, body, blen);
        gStaReq.ulKeyIndex = 1UL;                    /* wait for the AP's Commit */
        gStaReq.ulTimeoutMs = 1000UL;
        if (StaCall(hfile, MT7922_STA_OP_AUTH, "SAE-COMMIT") != 0) break;
        rlen = gStaRes.ulEapolLength;
        if (rlen < 6UL) { printf("  SAE: keine Antwort auf Commit (Versuch %lu).\n", (unsigned long)try_ + 1UL); continue; }
        status = (MT7922_U32)rx[4] | ((MT7922_U32)rx[5] << 8);
        gSaeLastStatus = (unsigned long)status;
        if (h2e && status == MT7922_SAE_STATUS_H2E) status = 0UL;      /* R0.9.9.4: H2E answer */
        if (status == MT7922_SAE_STATUS_ANTI_CLOGGING && rlen > 8UL && rlen - 8UL <= sizeof(token)) {
            tokenLen = rlen - 8UL;
            memcpy(token, rx + 8, tokenLen);
            printf("  SAE: AP verlangt Anti-Clogging-Token (%lu Bytes), Commit wird wiederholt.\n", (unsigned long)tokenLen);
            continue;
        }
        if (status != 0UL) {
            printf("  SAE: AP lehnt Commit ab, Status %lu%s.\n", (unsigned long)status,
                   status == MT7922_SAE_STATUS_BAD_GROUP ? " (Gruppe 19 nicht unterstuetzt)" :
                   status == MT7922_SAE_STATUS_H2E ? " (AP antwortet mit Hash-to-Element)" : "");
            break;
        }
        r = mt7922_sae_process_commit(&sae, rx + 6, rlen - 6UL);
        if (r != 0) { printf("  SAE: Commit des AP ungueltig (%d).\n", r); break; }
        ok = 1;
    }
    if (!ok) { mt7922_sae_clear(&sae); return -3; }
    ok = 0;
    for (try_ = 0UL; try_ < 3UL && !ok; ++try_) {
        if (mt7922_sae_build_confirm(&sae, body, sizeof(body), &blen) != 0) break;
        gStaReq.ulDataLength = blen;
        memcpy(gStaReq.data, body, blen);
        gStaReq.ulKeyIndex = 2UL;
        gStaReq.ulTimeoutMs = 1000UL;
        if (StaCall(hfile, MT7922_STA_OP_AUTH, "SAE-CONFIRM") != 0) break;
        rlen = gStaRes.ulEapolLength;
        if (rlen < 6UL) { printf("  SAE: keine Antwort auf Confirm (Versuch %lu).\n", (unsigned long)try_ + 1UL); continue; }
        status = (MT7922_U32)rx[4] | ((MT7922_U32)rx[5] << 8);
        if (status == MT7922_SAE_STATUS_H2E && h2e) status = 0UL;
        if (status != 0UL) { printf("  SAE: AP lehnt Confirm ab, Status %lu (Kennwort pruefen).\n", (unsigned long)status); break; }
        if (mt7922_sae_verify_confirm(&sae, rx + 6, rlen - 6UL) != 0) {
            printf("  SAE: Confirm des AP falsch - Kennwort pruefen.\n");
            break;
        }
        ok = 1;
    }
    gStaReq.ulDataLength = 0UL;
    gStaReq.ulKeyIndex = 0UL;
    if (ok) {
        memcpy(pmk, sae.pmk, 32);
        printf("  SAE erfolgreich (%s): Commit und Confirm beidseitig geprueft, PMK abgeleitet (%lu ms).\n",
               h2e ? "H2E" : "Hunting-and-Pecking", MsNow() - t0);
    }
    mt7922_sae_clear(&sae);
    memset(body, 0, sizeof(body));
    return ok ? 0 : -4;
}

/* ======================================================================
 * R0.9.3.0 /DHCP - encrypted data path over the WPA2 link (operation 13
 * DATA_TX/DATA_RX). Ethernet II frames go through the driver's NDIS model;
 * the MAC encrypts/decrypts with the installed PTK/GTK. DHCP, ARP and ICMP
 * echo prove the path; ARP requests for our address and pings to us are
 * answered automatically while the test runs. Then the ROC is released
 * (Linux mgd_complete_tx) and the gateway is pinged again: the link must
 * stay up without ROC for the NDIS driver (R0.9.4.0).
 * ====================================================================== */
static unsigned char gEthTx[MT7922_STA_DATA_MAX];
static unsigned char gEthRx[MT7922_STA_DATA_MAX];
static MT7922_FW_U8 gMyIp[4];
static int gHaveIp = 0;
static MT7922_U32 gEthRxCount = 0UL, gEthTxCount = 0UL, gArpAnswered = 0UL, gPingAnswered = 0UL;

static unsigned long MsNow(void)
{
    return (unsigned long)((double)clock() * 1000.0 / (double)CLOCKS_PER_SEC);
}

static void PrintIp(const char *label, const MT7922_FW_U8 ip[4])
{
    printf("%s%u.%u.%u.%u", label, ip[0], ip[1], ip[2], ip[3]);
}

/* R0.9.4.3: hex dump of a frame snapshot (Ethernet form, no secrets: headers of DHCP/IP frames) */
static void DumpSnap(const char *label, const char *what, const unsigned char *d, unsigned long cap, unsigned long len)
{
    unsigned long i, n = (len < cap) ? len : cap;
    printf("  %s: %s, %lu Byte:", label, what, len);
    for (i = 0UL; i < n; ++i) {
        if ((i % 32UL) == 0UL) printf("\n    %04lX:", i);
        printf(" %02X", (unsigned)d[i]);
    }
    printf("\n");
}

/* R0.9.5.2: XWLAN / GenMAC state from STATUS */
/* R0.9.9.7: speed state of the held link (STA op SPEED); gStaRes is kept. */
static void FetchSpeed(HFILE hfile)
{
    static MT7922_STA_RESULT saveRes;
    static MT7922_TX_PROBE_RESULT saveDiag;
    MT7922_U32 saveFlags = gStaReq.ulFlags;
    saveRes = gStaRes; saveDiag = gStaDiag;
    gSpeedValid = 0;
    gStaReq.ulFlags = 0UL;
    if (StaCallEx(hfile, MT7922_STA_OP_SPEED, "SPEED", 1) == 0 &&
        gStaPacket.ulPayloadLength >= sizeof(gStaDiag) + sizeof(gStaRes) + sizeof(gSpeedInfo)) {
        memcpy(&gSpeedInfo, gStaPacket.payload + sizeof(gStaDiag) + sizeof(gStaRes), sizeof(gSpeedInfo));
        gSpeedValid = (gSpeedInfo.ulMagic == MT7922_SPEED_MAGIC);
    }
    gStaRes = saveRes; gStaDiag = saveDiag; gStaReq.ulFlags = saveFlags;
    {   /* R0.9.11.0: link snapshot (helper state) - small IOCTL without the link lock */
        ULONG len = sizeof(gLinkInfo);
        memset(&gLinkInfo, 0, sizeof(gLinkInfo));
        gLinkInfoValid = (DosDevIOCtl(hfile, MT7922_IOCTL_CATEGORY, MT7922_IOCTL_FUNCTION_LINKINFO,
                                      0, 0, 0, &gLinkInfo, sizeof(gLinkInfo), &len) == 0 &&
                          gLinkInfo.ulMagic == MT7922_LINK_INFO_MAGIC);
    }
}

static const char *RadioName(void)
{
    static char text[96];
    static const char *bw[3] = { "20", "40", "80" };
    if (!gStaRes.ulSessionActive && !gStaRes.ulPersistent)   /* R0.9.9.8: nothing stale after STOP */
        return "keiner (nicht verbunden)";
    if (gSpeedValid && (gSpeedInfo.ulApCaps & MT7922_SPEED_HE_NEG))   /* R0.9.13.0 */
        sprintf(text, "802.11ax HE %s MHz (%lu Stream%s)", bw[gSpeedInfo.ulBandwidth % 3UL],
                (unsigned long)gSpeedInfo.ulApNss, gSpeedInfo.ulApNss == 1UL ? "" : "s");
    else if (gSpeedValid && (gSpeedInfo.ulSessFlags & MT7922_SPEED_SESS_VHT))
        sprintf(text, "802.11ac VHT %s MHz (%lu Stream%s)", bw[gSpeedInfo.ulBandwidth % 3UL],
                (unsigned long)gSpeedInfo.ulApNss, gSpeedInfo.ulApNss == 1UL ? "" : "s");
    else if (gSpeedValid && (gSpeedInfo.ulSessFlags & MT7922_SPEED_SESS_HT))
        sprintf(text, "802.11n HT%s (%lu Stream%s)", bw[gSpeedInfo.ulBandwidth % 3UL],
                (unsigned long)gSpeedInfo.ulApNss, gSpeedInfo.ulApNss == 1UL ? "" : "s");
    else if (gStaRes.ulPowerInfo & 4UL)
        sprintf(text, "802.11n HT20 (MCS 0-15, /HT)");
    else
        sprintf(text, "802.11a/g (bis 54 Mbit/s)");
    return text;
}

static unsigned long TxsRate(MT7922_U32 w, unsigned *modeOut, unsigned *mcsOut, unsigned *nssOut, unsigned *bwOut);   /* 1.0 Test 2 */
static void PrintSpeed(const char *label)
{
    static const char *txs[5] = { "aus", "angefragt", "AKTIV", "abgelehnt", "keine Antwort" };
    if (!gSpeedValid) return;
    printf("  %s: Tempo-Stufe: QoS=%s AP: WMM=%s HT=%s VHT=%s | Kanalbreite %s MHz Mitte %lu\n",
           label, (gSpeedInfo.ulSessFlags & MT7922_SPEED_SESS_QOS) ? "ja" : "nein",
           (gSpeedInfo.ulApCaps & MT7922_SPEED_AP_WMM) ? "ja" : "nein",
           (gSpeedInfo.ulApCaps & MT7922_SPEED_AP_HT) ? "ja" : "nein",
           (gSpeedInfo.ulApCaps & MT7922_SPEED_AP_VHT) ? "ja" : "nein",
           gSpeedInfo.ulBandwidth == 2UL ? "80" : (gSpeedInfo.ulBandwidth == 1UL ? "40" : "20"),
           (unsigned long)gSpeedInfo.ulCenter);
    printf("  %s: Funkeinrichtung wie Linux: %s | BSS-Phymode+QoS=%s | WMM-Sendeparameter (EDCA)=%s\n",
           label, (gSpeedInfo.ulApCaps & MT7922_SPEED_BSS_OLD) ? "AUS (/ALTBSS)" : "ein",
           (gSpeedInfo.ulApCaps & MT7922_SPEED_BSS_FIX) ? "gesendet" : "nein",
           (gSpeedInfo.ulApCaps & MT7922_SPEED_EDCA_SENT) ? "gesendet" :
           ((gSpeedInfo.ulApCaps & MT7922_SPEED_EDCA_FAIL) ? "FEHLER" : "nein"));
    printf("  %s: WLAN 6: angefordert=%s | Router: HE=%s HE-Betrieb=%s | ausgehandelt=%s | HE-BSS an Firmware=%s\n",
           label, (gSpeedInfo.ulApCaps & MT7922_SPEED_SESS_HE) ? "ja" : "nein",
           (gSpeedInfo.ulApCaps & MT7922_SPEED_AP_HE) ? "ja" : "nein",
           (gSpeedInfo.ulApCaps & MT7922_SPEED_AP_HEOP) ? "ja" : "nein",
           (gSpeedInfo.ulApCaps & MT7922_SPEED_HE_NEG) ? "JA (802.11ax)" : "nein",
           (gSpeedInfo.ulApCaps & MT7922_SPEED_HE_BSS) ? "gesendet" : "nein");
    printf("  %s: Block-Ack Empfang: Anfragen=%lu angenommen=%lu abgelehnt=%lu DELBA=%lu BAR=%lu aktiv=0x%02lX Fenster=%lu | Reorder: Frames=%lu gehalten max=%lu jetzt=%lu Zeitablauf=%lu alt/doppelt=%lu voll=%lu | A-MSDU verworfen=%lu\n",
           label, (unsigned long)gSpeedInfo.ulBaRxReq, (unsigned long)gSpeedInfo.ulBaRxAccepted,
           (unsigned long)gSpeedInfo.ulBaRxRefused, (unsigned long)gSpeedInfo.ulBaRxDelba,
           (unsigned long)gSpeedInfo.ulBaRxBar, (unsigned long)gSpeedInfo.ulBaRxActiveMask,
           (unsigned long)gSpeedInfo.ulBaRxWin, (unsigned long)gSpeedInfo.ulReoFrames,
           (unsigned long)gSpeedInfo.ulReoHeldMax, (unsigned long)gSpeedInfo.ulReoHeldNow,
           (unsigned long)gSpeedInfo.ulReoTimeout, (unsigned long)gSpeedInfo.ulReoStale,
           (unsigned long)gSpeedInfo.ulReoNoSpace, (unsigned long)gSpeedInfo.ulRxAmsdu);
    printf("  %s: Block-Ack Senden: %s (Status %lu) Fenster=%lu | QoS-Frames=%lu davon buendelbar=%lu | kohaerent=%s No-Snoop=%s WBINVD gespart=%lu | Ganzrahmen=%lu TransferData=%lu\n",
           label, txs[gSpeedInfo.ulBaTxState % 5UL], (unsigned long)gSpeedInfo.ulBaTxStatus,
           (unsigned long)gSpeedInfo.ulBaTxWin, (unsigned long)gSpeedInfo.ulTxQos, (unsigned long)gSpeedInfo.ulTxAgg,
           (gSpeedInfo.ulCoherent & 1UL) ? "ja" : "nein",
           (gSpeedInfo.ulCoherent & 8UL) ? "keine PCIe-Capability" :
               ((gSpeedInfo.ulCoherent & 2UL) ? "aus" : ((gSpeedInfo.ulCoherent & 1UL) ? "UNVERAENDERT" : "-")),
           (unsigned long)gSpeedInfo.ulSyncSkipped, (unsigned long)gSpeedInfo.ulFullLookFrames,
           (unsigned long)gSpeedInfo.ulNdisXfer);
    printf("  %s: Paketpuffer: %lu Plaetze, wenigste frei=%lu | Rueckstau wegen Puffer=%lu | verworfen: kein Platz=%lu Warteschlange voll=%lu\n",
           label, 96UL, (unsigned long)gSpeedInfo.ulRxPoolMinFree, (unsigned long)gSpeedInfo.ulRxPoolHold,
           (unsigned long)gSpeedInfo.ulRxDropPool, (unsigned long)gSpeedInfo.ulRxDropFifo);
    printf("  %s: Senden abgewiesen: Sperre belegt=%lu TX-Ring voll=%lu kein Pufferplatz=%lu | TX-Plaetze=%lu\n",
           label, (unsigned long)gSpeedInfo.ulTxBusyLock, (unsigned long)gSpeedInfo.ulTxBusyRing,
           (unsigned long)gSpeedInfo.ulTxBusyPool, (unsigned long)gSpeedInfo.ulTx0Slots);
    /* R0.9.10.0: time a frame waits in the driver, in ms with one decimal */
    {
        unsigned long ra = gSpeedInfo.ulRxLatCount ? gSpeedInfo.ulRxLatSum / gSpeedInfo.ulRxLatCount : 0UL;
        unsigned long ta = gSpeedInfo.ulTxLatCount ? gSpeedInfo.ulTxLatSum / gSpeedInfo.ulTxLatCount : 0UL;
        printf("  %s: Wartezeit: Empfang bis TCP/IP Mittel %lu,%lu ms Hoechstwert %lu,%lu ms (%lu Frames) | Senden bis TX-frei Mittel %lu,%lu ms Hoechstwert %lu,%lu ms (%lu Frames) | Schnellmeldung: Helfer=%s geweckt=%lu nachgeliefert=%lu | Takt-Eichung %s\n",
               label, ra / 10UL, ra % 10UL, (unsigned long)gSpeedInfo.ulRxLatMax / 10UL, (unsigned long)gSpeedInfo.ulRxLatMax % 10UL,
               (unsigned long)gSpeedInfo.ulRxLatCount, ta / 10UL, ta % 10UL,
               (unsigned long)gSpeedInfo.ulTxLatMax / 10UL, (unsigned long)gSpeedInfo.ulTxLatMax % 10UL,
               (unsigned long)gSpeedInfo.ulTxLatCount,
               (gLinkInfoValid && (gLinkInfo.ulHelperState & 1UL)) ? "aktiv" : "aus",
               gLinkInfoValid ? (unsigned long)gLinkInfo.ulHelperWakes : 0UL,
               (unsigned long)gSpeedInfo.ulHelperFrames,
               gSpeedInfo.ulTscPerTick ? "ok" : "noch nicht (erst nach 2 s Verbindung)");
    }
    /* 1.0 Test 2: where frames reach TCP/IP, latency buckets, send rate */
    {
        unsigned mode = 0U, mcs = 0U, nss = 0U, bw = 0U;
        unsigned long rate = TxsRate(gSpeedInfo.ulTxsData, &mode, &mcs, &nss, &bw);
        printf("  %s: Zustellung an TCP/IP: aus dem Interrupt=%lu im Takt=%lu nach dem Senden=%lu | Interrupt-Durchlaeufe mit Meldungen aus=%lu\n",
               label, (unsigned long)gSpeedInfo.ulIndIrq, (unsigned long)gSpeedInfo.ulIndTick,
               (unsigned long)gSpeedInfo.ulIndXmit, (unsigned long)gSpeedInfo.ulRxRefusedIrq);
        printf("  %s: Laufzeiten: Empfang <1 ms=%lu 1-10 ms=%lu 10-40 ms=%lu >40 ms=%lu | Senden bis TX-frei <2 ms=%lu 2-10 ms=%lu 10-40 ms=%lu >40 ms=%lu\n",
               label, (unsigned long)gSpeedInfo.ulRxLatHist[0], (unsigned long)gSpeedInfo.ulRxLatHist[1],
               (unsigned long)gSpeedInfo.ulRxLatHist[2], (unsigned long)gSpeedInfo.ulRxLatHist[3],
               (unsigned long)gSpeedInfo.ulTxLatHist[0], (unsigned long)gSpeedInfo.ulTxLatHist[1],
               (unsigned long)gSpeedInfo.ulTxLatHist[2], (unsigned long)gSpeedInfo.ulTxLatHist[3]);
        if (rate != 0UL)
            printf("  %s: Senderate: %lu,%lu Mbit/s (%s-MCS %u, %u Stream%s, %u MHz; zuletzt gesendeter Datenframe, %lu Meldungen)\n",
                   label, rate / 10UL, rate % 10UL,
                   mode >= 8U ? "HE" : mode == 4U ? "VHT" : "HT", mcs, nss, nss == 1U ? "" : "s", bw,
                   (unsigned long)gSpeedInfo.ulTxsDataCount);
        else
            printf("  %s: Senderate: noch keine Meldung der Firmware\n", label);
        {   /* 1.0 Test 3 */
            unsigned long f = (unsigned long)gSpeedInfo.ulIrqFlags, l1 = (unsigned long)gSpeedInfo.ulPcieLnkCtl;
            printf("  %s: Empfangswaechter: %s | Stillstaende=%lu behoben=%lu tot=%s ohne Empfang jetzt=%lu s | Wake-RX (wie Linux): %s Meldungen=%lu im Takt gefunden=%lu MCU-Interrupts=%lu MCU-Fehlerbits=%lu letzter MCU_CMD=%08lX\n",
                   label, (f & MT7922_STA_IRQ_NORXWD) ? "aus (/RXWACHE:0)" : "ein",
                   (unsigned long)gSpeedInfo.ulRxStallEvents, (unsigned long)gSpeedInfo.ulRxStallRescued,
                   gSpeedInfo.ulRxDead ? "JA" : "nein", (unsigned long)gSpeedInfo.ulRxStallSecs,
                   (f & MT7922_STA_IRQ_NOWAKE) ? "aus (/WAKERX:0)" : "ein",
                   (unsigned long)gSpeedInfo.ulWakeRx, (unsigned long)gSpeedInfo.ulWakeRxTick,
                   (unsigned long)gSpeedInfo.ulMcuCmdIrq, (unsigned long)gSpeedInfo.ulMcuCmdErr,
                   (unsigned long)gSpeedInfo.ulMcuCmdLast);
            printf("  %s: Sperre: Takt uebersprungen=%lu Interrupt uebersprungen=%lu laengste Folge=%lu Takte (%lu ms, Inhaber Zeile %lu) | Datenring CPU=%lu DMA=%lu Treiber=%lu | PCIe-L1: %s",
                   label, (unsigned long)gSpeedInfo.ulLockSkipTimer, (unsigned long)gSpeedInfo.ulLockSkipIrq,
                   (unsigned long)gSpeedInfo.ulLockStreakMax, (unsigned long)gSpeedInfo.ulLockStreakMax * 32UL,
                   (unsigned long)gSpeedInfo.ulLockStreakOwner,
                   (unsigned long)gSpeedInfo.ulRing5Cpu, (unsigned long)gSpeedInfo.ulRing5Dma,
                   (unsigned long)gSpeedInfo.ulRing5Tail,
                   (l1 & 0x80000000UL) ? "abgeschaltet (/L1:0)" : "unveraendert");
            if (l1 & 0x80000000UL)
                printf(" Link Control vorher=%04lX nachher=%04lX", l1 & 0xFFFFUL, (l1 >> 16) & 0x7FFFUL);
            printf("\n");
        }
    }
    /* R0.9.12.0: own NDIS receive path (/NDISEIGEN) */
    {
        static const char *info[4] = { "noch nicht geeicht", "ok", "ok (umgekehrt)", "unbrauchbar - TestAndOff entscheidet" };
        unsigned long m = (unsigned long)gSpeedInfo.ulEigenMode, lv = m & MT7922_EIGEN_LEVEL_MASK;
        printf("  %s: Eigener Empfangsweg: Stufe %lu (%s) | Selektoren %s | Abfrage GetInfo %s | ReceiveChain=%lu davon gehalten=%lu Freigaben=%lu gehalten jetzt/max=%lu/%lu | sofort nach Abfrage=%lu noch aus=%lu | Rueckfall Lookahead=%lu | spaete Freigaben=%lu beim Abbau gehalten=%lu\n",
               label, lv, lv == 2UL ? "/NDISEIGEN" : (lv == 1UL ? "/NDISEIGEN:1" : "aus"),
               (m & MT7922_EIGEN_SEL_READY) ? "bereit" : ((m & MT7922_EIGEN_SEL_ALLOC) ? "erhalten, nicht abgebildet" : "keine"),
               info[(m >> MT7922_EIGEN_INFO_SHIFT) & 3UL],
               (unsigned long)gSpeedInfo.ulChainFrames, (unsigned long)gSpeedInfo.ulChainWait,
               (unsigned long)gSpeedInfo.ulChainReleased,
               (m >> MT7922_EIGEN_HELD_SHIFT) & 0xFFUL, (m >> MT7922_EIGEN_HELDMAX_SHIFT) & 0xFFUL,
               (unsigned long)gSpeedInfo.ulPollHits,
               gLinkInfoValid ? (unsigned long)gLinkInfo.ulPollOff : (unsigned long)(gSpeedInfo.ulEigenMisc & 0xFFFFUL),
               gLinkInfoValid ? (unsigned long)gLinkInfo.ulChainFallback : (unsigned long)(gSpeedInfo.ulEigenMisc >> 16),
               (m >> MT7922_EIGEN_STALE_SHIFT) & 0xFFUL,
               gLinkInfoValid ? (unsigned long)gLinkInfo.ulChainHeldAtFlush : 0UL);
    }
}

static void PrintXwlanCounters(const char *label)
{
    MT7922_U32 i;
    char ss[33];
    printf("  %s: XWLAN: /XWLAN=%s bereit=%s assoziiert=%s Link=%s Scan=%s lan%ld | GET=%lu SET=%lu nicht unterstuetzt=%lu (letzte OID 0x%08lX) | Scans=%lu Fehler=%lu (rc %ld) | IOCTL ok=%lu fehlerhaft=%lu\n",
           label, (gStaRes.ulXwState & 1UL) ? "ja" : "nein", (gStaRes.ulXwState & 2UL) ? "ja" : "nein",
           (gStaRes.ulXwState & 8UL) ? "ja" : "nein", (gStaRes.ulXwState & 4UL) ? "oben" : "unten",
           (gStaRes.ulXwState & 16UL) ? "laeuft" : "-",
           (gStaRes.ulXwLanNumber == 0xFFFFFFFFUL) ? -1L : (long)gStaRes.ulXwLanNumber,
           (unsigned long)gStaRes.ulXwGets, (unsigned long)gStaRes.ulXwSets,
           (unsigned long)gStaRes.ulXwUnsupported, (unsigned long)gStaRes.ulXwLastUnsupported,
           (unsigned long)gStaRes.ulXwScans, (unsigned long)gStaRes.ulXwScanErrors,
           (long)gStaRes.ulXwLastScanRc,
           (unsigned long)gStaRes.ulXwIoctlOk, (unsigned long)gStaRes.ulXwIoctlBad);
    printf("  %s: XWLAN-Verbindung: Netze=%lu Verbinden=%lu Fehler=%lu (rc %ld) Wiederholungen=%lu Trennen=%lu | EAPOL an Supplicant=%lu vom Supplicant=%lu Fehler=%lu | Schluessel=%lu Fehler=%lu | Scan uebersprungen=%lu ohne Sperre beantwortet=%lu Uhr=%lus\n",
           label, (unsigned long)gStaRes.ulXwBssCount, (unsigned long)gStaRes.ulXwJoins,
           (unsigned long)gStaRes.ulXwJoinErrors, (long)gStaRes.ulXwLastJoinRc,
           (unsigned long)gStaRes.ulXwJoinRetries, (unsigned long)gStaRes.ulXwLeaves,
           (unsigned long)gStaRes.ulXwEapolRx, (unsigned long)gStaRes.ulXwEapolTx, (unsigned long)gStaRes.ulXwEapolErrors,
           (unsigned long)gStaRes.ulXwKeysSet, (unsigned long)gStaRes.ulXwKeyErrors,
           (unsigned long)gStaRes.ulXwScanSkipped, (unsigned long)gStaRes.ulXwLight, (unsigned long)gStaRes.ulXwClock);
    printf("  %s: Langzeit: Verbindung %lus | AP verloren=%s (Ereignisse %lu, unbeantwortete TX in Folge %lu) | Gruppenschluessel: im Treiber=%s erneuert=%lu Fehler=%lu (rc %ld), EAPOL nach Handshake=%lu\n",
           label, (gStaRes.ulSessionActive || gStaRes.ulPersistent) ?          /* R0.9.9.9: 0 after STOP */
               (unsigned long)(gStaRes.ulServiceTicks * 32UL / 1000UL) : 0UL,
           gStaRes.ulLinkLost ? "JA" : "nein", (unsigned long)gStaRes.ulLinkLostEvents,
           (unsigned long)gStaRes.ulTxFailRun, gStaRes.ulRekeyArmed ? "ja" : "nein",
           (unsigned long)gStaRes.ulRekeyOk, (unsigned long)gStaRes.ulRekeyErrors,
           (long)gStaRes.ulRekeyLastRc, (unsigned long)gStaRes.ulRekeyEapolRx);
    printf("  %s: Tempo: Datenrate %s, Frames mit Ratenanpassung=%lu | hoechstens %lu Frames je Takt an TCP/IP | Empfangspuffer voll=%lu\n",
           label, (gStaRes.ulTuneFlags & MT7922_STA_TUNE_AUTORATE) ? "AUTOMATISCH (Firmware)" : "fest (6 Mbit/s bei 5 GHz, 1 Mbit/s bei 2,4 GHz)",
           (unsigned long)gStaRes.ulTxAutoRateFrames, (unsigned long)gStaRes.ulNdisIndMaxTick,
           (unsigned long)gStaRes.ulRxDropFull);
    printf("  %s: Empfangsfilter: Vorfilter=%s (verworfen %lu) Unicast-Vorrang=%s (Gruppe verworfen %lu) | eigene IP %lu.%lu.%lu.%lu | Bytes an TCP/IP=%lu von TCP/IP=%lu\n",
           label, (gStaRes.ulTuneFlags & MT7922_STA_TUNE_RXFILTER) ? "ein" : "aus", (unsigned long)gStaRes.ulRxFiltered,
           (gStaRes.ulTuneFlags & MT7922_STA_TUNE_UCPRIO) ? "ein" : "aus", (unsigned long)gStaRes.ulRxDropGroupPrio,
           (unsigned long)(gStaRes.ulOwnIp >> 24), (unsigned long)((gStaRes.ulOwnIp >> 16) & 0xFFUL),
           (unsigned long)((gStaRes.ulOwnIp >> 8) & 0xFFUL), (unsigned long)(gStaRes.ulOwnIp & 0xFFUL),
           (unsigned long)gStaRes.ulNdisRxBytes, (unsigned long)gStaRes.ulNdisTxBytes);
    printf("  %s: Interrupts: %s IRQ=%lu %s Rueckgabe=%s | Aufrufe=%lu eigene=%lu fremde=%lu letzter Status=%08lX SetIRQ-rc=%lu\n",
           label, (gStaRes.ulIrqInfo & 0x400UL) ? "AKTIV" : "aus", (unsigned long)(gStaRes.ulIrqInfo & 0xFFUL),
           (gStaRes.ulIrqInfo & 0x100UL) ? "MSI" : "INTx", (gStaRes.ulIrqInfo & 0x4000UL) ? "B" : "A",
           (unsigned long)gStaRes.ulIrqCount, (unsigned long)gStaRes.ulIrqOurs, (unsigned long)gStaRes.ulIrqForeign,
           (unsigned long)gStaRes.ulIrqLastSta, (unsigned long)gStaRes.ulIrqSetRc);
    printf("  %s: Interrupt-Waechter: neu scharf geschaltet=%lu | Energiesparen: %s%s rc=%d\n",
           label, (unsigned long)gStaRes.ulIrqRearm,
           (gStaRes.ulPowerInfo & 1UL) ? "AUS (Chip bleibt wach)" : "Firmware-Standard",
           (gStaRes.ulPowerInfo & 2UL) ? "" : ((gStaRes.ulPowerInfo & 1UL) ? " [Befehl fehlgeschlagen]" : ""),
           (int)(short)(gStaRes.ulPowerInfo >> 16));
    printf("  %s: Funkstandard: %s\n", label, RadioName());
    printf("  %s: Sicherheit: %s%s, PMF %s%s\n", label,
           AkmName((gStaRes.ulPowerInfo >> 4) & 0xFUL),
           (gStaRes.ulPowerInfo & 0x100UL) ? " mit H2E" : "",
           (gStaRes.ulPowerInfo & 8UL) ? "ein" : "aus",
           (gStaRes.ulKeysInstalled & MT7922_STA_KEY_IGTK) ? ", IGTK installiert" : "");
    printf("  %s: Rueckstau: Ring-Leerungen angehalten=%lu (Frames bleiben im Hardware-Ring statt verworfen) | Zusatzrunden je Takt=%lu | TX-Plaetze frei=%lu\n",
           label, (unsigned long)gStaRes.ulRxBackpressure, (unsigned long)gStaRes.ulLinkRounds,
           (unsigned long)gStaRes.ulTx0FreeSlots);
    printf("  %s: Zeitgeber: abgelehnt=%lu, davon beim letzten START %lu | Dauer-Zeitgeber=%s\n",
           label, (unsigned long)gStaRes.ulTimerArmFails, (unsigned long)gStaRes.ulTimerArmFailsStart,
           gStaRes.ulTimerPersistent ? "Verbindungsdienst" : "keiner");
    printf("  %s: Empfangsring: Probleme=%lu (Adresse %lu, Laenge uebersprungen %lu, Index %lu)",
           label, (unsigned long)gStaRes.ulRxBadTotal, (unsigned long)gStaRes.ulRxBadAddr,
           (unsigned long)gStaRes.ulRxBadLength, (unsigned long)gStaRes.ulRxBadIndex);
    if (gStaRes.ulRxBadTotal != 0UL)
        printf(" erstes: Grund %lu Index %lu ctrl 0x%08lX Puffer 0x%08lX head %lu",
               (unsigned long)(gStaRes.ulRxBadFirst[0] & 0xFFUL), (unsigned long)(gStaRes.ulRxBadFirst[0] >> 8),
               (unsigned long)gStaRes.ulRxBadFirst[1], (unsigned long)gStaRes.ulRxBadFirst[2],
               (unsigned long)gStaRes.ulRxBadFirst[3]);
    printf("\n");
    if (gStaRes.ulXwOidCount != 0UL) {
        printf("  %s: XWLAN-Anfragen (OID GET/SET letzter Status):", label);
        for (i = 0UL; i < gStaRes.ulXwOidCount && i < 22UL; ++i)
            printf("%s %08lX %lu/%lu %08lX", (i % 4UL) == 0UL ? "\n   " : ";",
                   (unsigned long)gStaRes.ulXwOid[i][0], (unsigned long)(gStaRes.ulXwOid[i][1] >> 16),
                   (unsigned long)(gStaRes.ulXwOid[i][1] & 0xFFFFUL), (unsigned long)gStaRes.ulXwOid[i][2]);
        printf("\n");
    }
    if (gStaRes.ulXwWantSsidRequests != 0UL) {
        for (i = 0UL; i < 32UL; ++i) ss[i] = (gStaRes.xwWantSsid[i] >= 0x20 && gStaRes.xwWantSsid[i] < 0x7F) ? gStaRes.xwWantSsid[i] : 0;
        ss[32] = 0;
        printf("  %s: XWLAN-Verbindungswunsch: SSID \"%s\" (%lu Anfragen), Auth %lu, Verschluesselung %lu\n",
               label, ss, (unsigned long)gStaRes.ulXwWantSsidRequests,
               (unsigned long)gStaRes.ulXwAuthMode, (unsigned long)gStaRes.ulXwEncryption);
        printf("  %s: letzte SET SSID: SsidLength=%lu Anfragelaenge=%lu%s%s\n", label,
               (unsigned long)(gStaRes.ulXwSsidRaw & 0xFFFFUL), (unsigned long)(gStaRes.ulXwSsidRaw >> 16),
               (gStaRes.ulXwSsidFlags & 1UL) ? " | Fuell-Nullbytes entfernt" : "",
               (gStaRes.ulXwSsidFlags & 2UL) ? " | als TRENNEN behandelt" : " | als VERBINDEN behandelt");
    }
    printf("  %s: abgelehnte XWLAN-Anfragen: %lu", label, (unsigned long)gStaRes.ulXwFailCount);
    if (gStaRes.ulXwFailCount != 0UL)
        printf(", zuletzt OID %08lX %s Status-Byte %02lX Laenge %lu", (unsigned long)gStaRes.ulXwFailOid,
               (gStaRes.ulXwFailInfo & 0x80000000UL) ? "SET" : "GET",
               (unsigned long)((gStaRes.ulXwFailInfo >> 16) & 0xFFUL), (unsigned long)(gStaRes.ulXwFailInfo & 0xFFFFUL));
    if (gStaRes.ulXwFailCount != 0UL)
        printf(" (Parameterwort1=%lu Datenpuffer=%lu Parameterlaenge=%lu)", (unsigned long)(gStaRes.ulXwFailIo & 0xFFFFUL),
               (unsigned long)(gStaRes.ulXwFailIo >> 16), (unsigned long)gStaRes.ulXwFailParmLen);
    printf(" | GET mit groesserem Datenpuffer: %lu", (unsigned long)gStaRes.ulXwGetFullBuffer);
    printf(" | GenMAC-Version mit 2 Byte beantwortet: %lu\n", (unsigned long)gStaRes.ulXwVersionShort);
    if (gStaRes.ulXwTraceNext != 0UL) {
        printf("  %s: XWLAN letzte Anfragen (OID Art Status Laenge):", label);
        for (i = 0UL; i < 8UL; ++i) {
            MT7922_U32 oid = gStaRes.xwTrace[i * 2UL], info = gStaRes.xwTrace[i * 2UL + 1UL];
            if (oid == 0UL && info == 0UL) continue;
            printf(" %08lX %s %02lX %lu;", (unsigned long)oid, (info & 0x80000000UL) ? "SET" : "GET",
                   (unsigned long)((info >> 16) & 0xFFUL), (unsigned long)(info & 0xFFFFUL));
        }
        printf("\n");
    }
}

/* R0.9.9.8: one machine-readable line for the SF WLAN Manager (graphical pages).
 * Key=value pairs, separated by blanks; never contains a passphrase or key. */
/* 1.0 Test 2: send rate of the last data frame from its TXS word 0
 * (mt76 connac2: rate 15:0 = idx 5:0, mode 9:6, nss-1 12:10; bandwidth 30:29).
 * Returns Mbit/s * 10 (long guard interval 0.8 us), 0 if not decodable. */
static unsigned long TxsRate(MT7922_U32 w, unsigned *modeOut, unsigned *mcsOut, unsigned *nssOut, unsigned *bwOut)
{
    static const unsigned short he[12] = { 86, 172, 258, 344, 516, 688, 774, 860, 1032, 1147, 1290, 1434 };
    static const unsigned short vht[10] = { 65, 130, 195, 260, 390, 520, 585, 650, 780, 867 };
    static const unsigned short vht40[10] = { 135, 270, 405, 540, 810, 1080, 1215, 1350, 1620, 1800 };
    static const unsigned short vht80[10] = { 293, 585, 878, 1170, 1755, 2340, 2633, 2925, 3510, 3900 };
    static const unsigned short he40[12] = { 172, 344, 516, 688, 1032, 1376, 1549, 1721, 2065, 2294, 2581, 2868 };
    static const unsigned short he80[12] = { 360, 721, 1081, 1441, 2162, 2882, 3243, 3603, 4324, 4804, 5404, 6005 };
    unsigned mode = (unsigned)((w >> 6) & 0xFUL), idx = (unsigned)(w & 0x3FUL);
    unsigned nss = (unsigned)((w >> 10) & 7UL) + 1U, bw = (unsigned)((w >> 29) & 3UL);
    unsigned long r = 0UL;
    if (mode == 2U || mode == 3U) {                  /* HT: MCS 0-31 carries the streams */
        nss = idx / 8U + 1U; idx %= 8U;
        if (nss > 2U || bw > 1U) return 0UL;
        r = (unsigned long)(bw ? vht40[idx] : vht[idx]);
    } else if (mode == 4U) {                         /* VHT */
        if (idx > 9U || nss > 2U || bw > 2U) return 0UL;
        r = (unsigned long)(bw == 2U ? vht80[idx] : bw == 1U ? vht40[idx] : vht[idx]);
    } else if (mode == 8U || mode == 9U) {           /* HE SU / HE extended range SU */
        if (idx > 11U || nss > 2U || bw > 2U) return 0UL;
        r = (unsigned long)(bw == 2U ? he80[idx] : bw == 1U ? he40[idx] : he[idx]);
    } else return 0UL;
    if (modeOut) *modeOut = mode;
    if (mcsOut) *mcsOut = idx;
    if (nssOut) *nssOut = nss;
    if (bwOut) *bwOut = bw == 2U ? 80U : bw == 1U ? 40U : 20U;
    return r * nss;
}

static void PrintGuiLine(const char *label)
{
    int sp = gSpeedValid;
    printf("  %s: GUI: up=%d persist=%lu secs=%lu ch=%lu bw=%s center=%lu std=%s nss=%lu"
           " barx=%d batx=%lu bawin=%lu reomax=%lu reoto=%lu autorate=%d coh=%d full=%d"
           " txf=%lu rxf=%lu ackok=%lu ackfail=%lu drop=%lu hold=%lu poolmin=%lu"
           " irqon=%d irq=%lu msi=%d irqn=%lu ndis=%lu akm=%lu pmf=%d h2e=%d rxb=%lu txb=%lu lost=%lu"
           " rxlat=%lu txlat=%lu helper=%d hframes=%lu rate=%lu mcs=%lu wake=%lu stall=%lu rxdead=%lu\n",
           label, gStaRes.ulLinkState == MT7922_STA_LINK_UP ? 1 : 0, (unsigned long)gStaRes.ulPersistent,
           (gStaRes.ulSessionActive || gStaRes.ulPersistent) ? (unsigned long)(gStaRes.ulServiceTicks * 32UL / 1000UL) : 0UL,
           (unsigned long)gStaRes.ulChannel,
           !sp ? "-" : (gSpeedInfo.ulBandwidth == 2UL ? "80" : (gSpeedInfo.ulBandwidth == 1UL ? "40" : "20")),
           sp ? (unsigned long)gSpeedInfo.ulCenter : 0UL,
           (!gStaRes.ulSessionActive && !gStaRes.ulPersistent) ? "-" :
               ((sp && (gSpeedInfo.ulApCaps & MT7922_SPEED_HE_NEG)) ? "HE" :
               (sp && (gSpeedInfo.ulSessFlags & MT7922_SPEED_SESS_VHT)) ? "VHT" :
               ((sp && (gSpeedInfo.ulSessFlags & MT7922_SPEED_SESS_HT)) || (gStaRes.ulPowerInfo & 4UL) ? "HT" : "AG")),
           sp ? (unsigned long)gSpeedInfo.ulApNss : 0UL,
           (sp && gSpeedInfo.ulBaRxActiveMask != 0UL) ? 1 : 0, sp ? (unsigned long)gSpeedInfo.ulBaTxState : 0UL,
           sp ? (unsigned long)gSpeedInfo.ulBaRxWin : 0UL, sp ? (unsigned long)gSpeedInfo.ulReoHeldMax : 0UL,
           sp ? (unsigned long)gSpeedInfo.ulReoTimeout : 0UL,
           (gStaRes.ulTuneFlags & MT7922_STA_TUNE_AUTORATE) ? 1 : 0,
           (gStaRes.ulTuneFlags & MT7922_STA_TUNE_COHERENT) ? 1 : 0,
           (gStaRes.ulTuneFlags & MT7922_STA_TUNE_FULLLOOK) ? 1 : 0,
           (unsigned long)gStaRes.ulDataTxFrames, (unsigned long)gStaRes.ulRxEthQueued,
           (unsigned long)gStaRes.ulTxAckOk, (unsigned long)gStaRes.ulTxAckFail,
           (unsigned long)gStaRes.ulRxDropFull, sp ? (unsigned long)gSpeedInfo.ulRxPoolHold : 0UL,
           sp ? (unsigned long)gSpeedInfo.ulRxPoolMinFree : 0UL,
           (gStaRes.ulIrqInfo & 0x400UL) ? 1 : 0, (unsigned long)(gStaRes.ulIrqInfo & 0xFFUL),
           (gStaRes.ulIrqInfo & 0x100UL) ? 1 : 0, (unsigned long)gStaRes.ulIrqCount,
           (unsigned long)(gStaRes.ulNdisState & 7UL), (unsigned long)((gStaRes.ulPowerInfo >> 4) & 0xFUL),
           (gStaRes.ulPowerInfo & 8UL) ? 1 : 0, (gStaRes.ulPowerInfo & 0x100UL) ? 1 : 0,
           (unsigned long)gStaRes.ulNdisRxBytes, (unsigned long)gStaRes.ulNdisTxBytes,
           (unsigned long)gStaRes.ulLinkLost,
           (sp && gSpeedInfo.ulRxLatCount) ? (unsigned long)(gSpeedInfo.ulRxLatSum / gSpeedInfo.ulRxLatCount) : 0UL,   /* R0.9.10.0: 0.1 ms */
           (sp && gSpeedInfo.ulTxLatCount) ? (unsigned long)(gSpeedInfo.ulTxLatSum / gSpeedInfo.ulTxLatCount) : 0UL,
           (gLinkInfoValid && (gLinkInfo.ulHelperState & 1UL)) ? 1 : 0,   /* R0.9.11.0 */
           sp ? (unsigned long)gSpeedInfo.ulHelperFrames : 0UL,
           sp ? TxsRate(gSpeedInfo.ulTxsData, 0, 0, 0, 0) / 10UL : 0UL,       /* 1.0 Test 2: Mbit/s */
           (unsigned long)(sp ? (gSpeedInfo.ulTxsData & 0x3FUL) : 0UL),
           sp ? (unsigned long)(gSpeedInfo.ulWakeRx + gSpeedInfo.ulWakeRxTick) : 0UL,   /* 1.0 Test 3 */
           sp ? (unsigned long)gSpeedInfo.ulRxStallEvents : 0UL,
           sp ? (unsigned long)gSpeedInfo.ulRxDead : 0UL);
}

static void PrintLinkCounters(const char *label)
{
    printf("  %s: Link=%s Schluessel=%s%s ROC=%s | TX Ethernet=%lu Fehler=%lu ACK ok/fehl=%lu/%lu | RX Ethernet=%lu geliefert=%lu wartend=%lu Gruppe=%lu entschluesselt=%lu\n",
           label,
           gStaRes.ulLinkState == MT7922_STA_LINK_UP ? "UP" :
           gStaRes.ulLinkState == MT7922_STA_LINK_ASSOCIATED ? "ASSOC" : "DOWN",
           (gStaRes.ulKeysInstalled & MT7922_STA_KEY_PTK) ? "PTK" : "-",
           (gStaRes.ulKeysInstalled & MT7922_STA_KEY_GTK) ? "+GTK" : "",
           gStaRes.ulRocActive ? "aktiv" : "frei",
           (unsigned long)gStaRes.ulDataTxFrames, (unsigned long)gStaRes.ulDataTxErrors,
           (unsigned long)gStaRes.ulTxAckOk, (unsigned long)gStaRes.ulTxAckFail,
           (unsigned long)gStaRes.ulRxEthQueued, (unsigned long)gStaRes.ulRxEthDelivered,
           (unsigned long)gStaRes.ulRxEthPending, (unsigned long)gStaRes.ulRxGroupFrames,
           (unsigned long)gStaRes.ulRxProtectedOk);
    printf("  %s: verworfen: Sicherheit=%lu nicht-entschluesselt=%lu nicht-SNAP=%lu Echo=%lu Duplikat=%lu Null=%lu voll=%lu CCMP-Kopf=%lu letztes RXD1=%08lX Flags=%02lX\n",
           label, (unsigned long)gStaRes.ulRxSecError, (unsigned long)gStaRes.ulRxUndecrypted,
           (unsigned long)gStaRes.ulRxNotConverted, (unsigned long)gStaRes.ulRxOwnEcho,
           (unsigned long)gStaRes.ulRxDuplicates, (unsigned long)gStaRes.ulRxNullFrames,
           (unsigned long)gStaRes.ulRxDropFull, (unsigned long)gStaRes.ulRxCcmpHdrSeen,
           (unsigned long)gStaRes.ulRxLastRxd1, (unsigned long)gStaRes.ulRxLastFlags);
    printf("  %s: Hintergrunddienst=%s Takte=%lu uebersprungen=%lu Fehler=%lu | Kanal %lu BSSID %02X:%02X:%02X:%02X:%02X:%02X Deauth=%s\n",
           label, gStaRes.ulPersistent ? "aktiv" : "aus", (unsigned long)gStaRes.ulServiceTicks,
           (unsigned long)gStaRes.ulServiceSkipped, (unsigned long)gStaRes.ulServiceErrors,
           (unsigned long)gStaRes.ulChannel, gStaRes.bssid[0], gStaRes.bssid[1], gStaRes.bssid[2],
           gStaRes.bssid[3], gStaRes.bssid[4], gStaRes.bssid[5],
           gStaRes.ulDeauthSeen ? "ja" : "nein");
    printf("  %s: NDIS=%s%s%s Station=%02X:%02X:%02X:%02X:%02X:%02X (NETADDRESS %s) NdisInit=%lu Register=%lu | RX ind.=%lu gesperrt=%lu TransferData=%lu | TX=%lu verworfen=%lu belegt=%lu\n",
           label,
           (gStaRes.ulNdisState & 1UL) ? "ein" : "aus",
           (gStaRes.ulNdisState & 2UL) ? " registriert" : "",
           (gStaRes.ulNdisState & 4UL) ? " gebunden" : "",
           gStaRes.ndisStation[0], gStaRes.ndisStation[1], gStaRes.ndisStation[2],
           gStaRes.ndisStation[3], gStaRes.ndisStation[4], gStaRes.ndisStation[5],
           (gStaRes.ulNdisState & 8UL) ? "aus PROTOCOL.INI" : "aus dem Link",
           (unsigned long)gStaRes.ulNdisInitRc, (unsigned long)gStaRes.ulNdisRegisterRc,
           (unsigned long)gStaRes.ulNdisRx, (unsigned long)gStaRes.ulNdisRxNotOn,
           (unsigned long)gStaRes.ulNdisXfer, (unsigned long)gStaRes.ulNdisTx,
           (unsigned long)gStaRes.ulNdisTxDropped, (unsigned long)gStaRes.ulNdisTxBusy);
    {
        char mn[17], cn[17];
        memcpy(mn, gStaRes.ndisModName, 16); mn[16] = 0;
        memcpy(cn, gStaRes.ndisCcName, 16); cn[16] = 0;
        printf("  %s: NDIS-Bindung: PROTOCOL.INI-Abschnitt [%s] gelesen=%lu (%s)%s | Modulname beim PROTMAN \"%s\" ID=%lu | NETADDRESS %s | Open-Aufrufe=%lu%s\n",
               label, mn[0] ? mn : "-- nicht gefunden --", (unsigned long)gStaRes.ulNdisParmsCalls,
               ((gStaRes.ulNdisCfgFlags >> 8) & 3UL) == 1UL ? "in NdisInit" : (((gStaRes.ulNdisCfgFlags >> 8) & 3UL) == 2UL ? "in NdisRegisterDriver" : "-"),
               (gStaRes.ulNdisCfgFlags & 0x10UL) ? " KEIN Abschnitt mit DriverName = MT7922$" : "",
               cn, (unsigned long)gStaRes.ulNdisModuleId,
               (gStaRes.ulNdisCfgFlags & 2UL) ? "gesetzt" : ((gStaRes.ulNdisCfgFlags & 4UL) ? "UNGUELTIG" : "fehlt"),
               (unsigned long)gStaRes.ulNdisOpenCalls,
               ((gStaRes.ulNdisState & 1UL) && gStaRes.ulNdisOpenCalls == 0UL) ? " -> TCP/IP ist NICHT gebunden" : "");
    }
    printf("  %s: NDIS-Verkehr RX: ARP=%lu IPv4=%lu IPv6=%lu andere=%lu DHCP-Antworten=%lu >256Byte=%lu | angenommen=%lu abgelehnt=%lu (letzter Status 0x%04lX)\n",
           label, (unsigned long)gStaRes.ulNdisRxArp, (unsigned long)gStaRes.ulNdisRxIp4,
           (unsigned long)gStaRes.ulNdisRxIp6, (unsigned long)gStaRes.ulNdisRxOther,
           (unsigned long)gStaRes.ulNdisRxDhcp, (unsigned long)gStaRes.ulNdisRxBig,
           (unsigned long)gStaRes.ulNdisRxAccepted, (unsigned long)gStaRes.ulNdisRxRejected,
           (unsigned long)gStaRes.ulNdisRxLastRc);
    printf("  %s: NDIS-Meldungen: Reihenfolge %s, zusaetzliche IndicationComplete=%lu (abgelehnt 0x0003 = Frame nicht erkannt, z. B. IPv6)\n",
           label, (gStaRes.ulNdisCfgFlags & 0x1000UL) ? "STANDARD" : "ALT",
           (unsigned long)gStaRes.ulNdisCompleteEarly);
    printf("  %s: NDIS-Verkehr TX: ARP=%lu IPv4=%lu DHCP-Anfragen=%lu andere=%lu\n",
           label, (unsigned long)gStaRes.ulNdisTxArp, (unsigned long)gStaRes.ulNdisTxIp4,
           (unsigned long)gStaRes.ulNdisTxDhcp, (unsigned long)gStaRes.ulNdisTxOther);
    if (gStaRes.ulNdisSnapFlags & 1UL) DumpSnap(label, "erste DHCP-Anfrage (TX)", gStaRes.snapTx, 96UL, gStaRes.ulSnapTxLen);
    if (gStaRes.ulNdisSnapFlags & 2UL) DumpSnap(label, "erste DHCP-Antwort (RX)", gStaRes.snapRx, 96UL, gStaRes.ulSnapRxLen);
    if (gStaRes.ulNdisSnapFlags & 4UL) DumpSnap(label, "erster Frame >256 Byte (RX)", gStaRes.snapBig, 64UL, gStaRes.ulSnapBigLen);
    PrintXwlanCounters(label);
    PrintGuiLine(label);                           /* R0.9.9.8 */
}

static int EthSend(HFILE hfile, const unsigned char *f, MT7922_U32 len)
{
    if (len > MT7922_STA_DATA_MAX) return -1;
    memcpy(gStaReq.data, f, len);
    gStaReq.ulDataLength = len;
    gStaReq.ulTimeoutMs = 64UL;
    ++gEthTxCount;
    return StaCallEx(hfile, MT7922_STA_OP_DATA_TX, "DATA-TX", 1);
}

static void EthAutoRespond(HFILE hfile, const unsigned char *f, MT7922_U32 n)
{
    MT7922_FW_U8 op, smac[6], sip[4], tip[4], type;
    MT7922_FW_U16 ident, seq;
    const MT7922_FW_U8 *data;
    MT7922_U32 dlen, flen;
    if (!gHaveIp) return;
    if (mt7922_arp_parse(f, n, &op, smac, sip, tip) == 0) {
        if (op == MT7922_ARP_REQUEST && memcmp(tip, gMyIp, 4) == 0 &&
            mt7922_arp_build(gEthTx, sizeof(gEthTx), MT7922_ARP_REPLY, gOwnMac, gMyIp,
                             smac, sip, &flen) == 0) {
            ++gArpAnswered;
            (void)EthSend(hfile, gEthTx, flen);
        }
        return;
    }
    if (mt7922_icmp_echo_parse(f, n, gMyIp, &type, sip, &ident, &seq, &data, &dlen) == 0 &&
        type == MT7922_ICMP_ECHO_REQUEST && dlen <= 1400UL) {
        static unsigned char copy[1400];
        memcpy(copy, data, dlen);
        if (mt7922_icmp_echo_build(gEthTx, sizeof(gEthTx), MT7922_ICMP_ECHO_REPLY, gOwnMac,
                                   f + 6, gMyIp, sip, ident, seq, copy, dlen,
                                   (MT7922_FW_U16)(0x2000U + seq), &flen) == 0) {
            ++gPingAnswered;
            printf("  Ping-Anfrage von ");
            PrintIp("", sip);
            printf(" beantwortet (Seq %u).\n", (unsigned)seq);
            (void)EthSend(hfile, gEthTx, flen);
        }
    }
}

/* One received Ethernet frame (length) or 0 after timeoutMs. */
static MT7922_U32 EthRecv(HFILE hfile, MT7922_U32 timeoutMs)
{
    MT7922_U32 n;
    char d[80];
    gStaReq.ulDataLength = 0UL;
    gStaReq.ulTimeoutMs = timeoutMs;
    if (StaCallEx(hfile, MT7922_STA_OP_DATA_RX, "DATA-RX", 1) != 0) return 0UL;
    n = gStaRes.ulEthLength;
    if (n == 0UL || n > sizeof(gEthRx)) return 0UL;
    memcpy(gEthRx, gStaPacket.payload + sizeof(gStaDiag) + sizeof(gStaRes), n);
    ++gEthRxCount;
    if (gEthRxCount <= 40UL) {
        mt7922_ip_describe(gEthRx, n, d, sizeof(d));
        printf("  RX[%02lu] %-34s %4lu Bytes von %02X:%02X:%02X:%02X:%02X:%02X an %02X:%02X:%02X:%02X:%02X:%02X\n",
               (unsigned long)gEthRxCount, d, (unsigned long)n,
               gEthRx[6], gEthRx[7], gEthRx[8], gEthRx[9], gEthRx[10], gEthRx[11],
               gEthRx[0], gEthRx[1], gEthRx[2], gEthRx[3], gEthRx[4], gEthRx[5]);
    }
    EthAutoRespond(hfile, gEthRx, n);
    return n;
}

static int WaitDhcp(HFILE hfile, MT7922_U32 xid, MT7922_FW_U8 want, MT7922_DHCP_INFO *info,
                    MT7922_U32 ms)
{
    unsigned long start = MsNow(), el;
    MT7922_U32 n;
    for (;;) {
        el = MsNow() - start;
        if (el >= ms) return 0;
        n = EthRecv(hfile, ms - el > 1000UL ? 1000UL : ms - el);
        if (gStaRes.ulDeauthSeen || !gStaRes.ulSessionActive) return -7;
        if (n != 0UL && mt7922_dhcp_parse(gEthRx, n, xid, gOwnMac, info) == 0) {
            if (info->msg_type == want || info->msg_type == MT7922_DHCP_NAK) return 1;
        }
    }
}

static int ArpResolve(HFILE hfile, const MT7922_FW_U8 ip[4], MT7922_FW_U8 mac[6])
{
    MT7922_U32 k, n, flen;
    MT7922_FW_U8 op, smac[6], sip[4], tip[4];
    unsigned long start;
    for (k = 0UL; k < 3UL; ++k) {
        if (mt7922_arp_build(gEthTx, sizeof(gEthTx), MT7922_ARP_REQUEST, gOwnMac, gMyIp,
                             0, ip, &flen) != 0) return -1;
        (void)EthSend(hfile, gEthTx, flen);
        start = MsNow();
        while (MsNow() - start < 1000UL) {
            n = EthRecv(hfile, 250UL);
            if (gStaRes.ulDeauthSeen) return -7;
            if (n != 0UL && mt7922_arp_parse(gEthRx, n, &op, smac, sip, tip) == 0 &&
                op == MT7922_ARP_REPLY && memcmp(sip, ip, 4) == 0) {
                memcpy(mac, smac, 6);
                return 0;
            }
        }
    }
    return -5;
}

static MT7922_U32 PingSeries(HFILE hfile, const MT7922_FW_U8 ip[4], const MT7922_FW_U8 mac[6],
                             MT7922_U32 count, MT7922_U32 seqBase, const char *label)
{
    static const char text[] = "ArcaOS MT7922 Ping-Test";
    MT7922_U32 k, n, flen, okCount = 0UL, dlen;
    MT7922_FW_U8 type, sip[4];
    MT7922_FW_U16 ident, seq;
    const MT7922_FW_U8 *data;
    unsigned long start, rtt;
    int got;
    for (k = 0UL; k < count; ++k) {
        if (mt7922_icmp_echo_build(gEthTx, sizeof(gEthTx), MT7922_ICMP_ECHO_REQUEST, gOwnMac,
                mac, gMyIp, ip, 0x4F32U, (MT7922_FW_U16)(seqBase + k),
                (const MT7922_FW_U8 *)text, (MT7922_U32)(sizeof(text) - 1U),
                (MT7922_FW_U16)(0x1000U + seqBase + k), &flen) != 0) return okCount;
        start = MsNow();
        (void)EthSend(hfile, gEthTx, flen);
        got = 0;
        while (!got && MsNow() - start < 1500UL) {
            n = EthRecv(hfile, 250UL);
            if (gStaRes.ulDeauthSeen) return okCount;
            if (n != 0UL && mt7922_icmp_echo_parse(gEthRx, n, gMyIp, &type, sip, &ident, &seq,
                                                   &data, &dlen) == 0 &&
                type == MT7922_ICMP_ECHO_REPLY && ident == 0x4F32U &&
                seq == (MT7922_FW_U16)(seqBase + k) && memcmp(sip, ip, 4) == 0) {
                got = 1;
            }
        }
        rtt = MsNow() - start;
        printf("  %s Ping %lu an ", label, (unsigned long)(k + 1UL));
        PrintIp("", ip);
        if (got) {
            ++okCount;
            printf(": Antwort, %lu Bytes, Zeit ca. %lu ms\n", (unsigned long)dlen, rtt);
        } else {
            printf(": keine Antwort\n");
        }
    }
    return okCount;
}

static int RunIpTest(HFILE hfile, MT7922_U32 *pingOk, MT7922_U32 *pingNoRoc)
{
    MT7922_DHCP_INFO offer, ack;
    MT7922_FW_U8 gw[4], gwMac[6], snon[32];
    MT7922_U32 xid, attempt, flen;
    unsigned long start;
    int r, bound = 0;

    *pingOk = *pingNoRoc = 0UL;
    gHaveIp = 0;
    gEthRxCount = gEthTxCount = gArpAnswered = gPingAnswered = 0UL;
    MakeSnonce(snon);
    xid = ((MT7922_U32)snon[0] << 24) | ((MT7922_U32)snon[1] << 16) |
          ((MT7922_U32)snon[2] << 8) | snon[3];
    printf("\nSchritt 3: verschluesselter Datenpfad - DHCP, ARP, Ping.\n");
    (void)StaCall(hfile, MT7922_STA_OP_STATUS, "STATUS");
    FetchSpeed(hfile); PrintLinkCounters("Link"); PrintSpeed("Link");
    if (gStaRes.ulLinkState != MT7922_STA_LINK_UP) {
        printf("Abbruch: der Datenpfad ist im Treiber nicht offen.\n");
        return -1;
    }
    for (attempt = 0UL; attempt < 4UL && !bound; ++attempt) {
        int bflag = (attempt >= 2UL);
        ++xid;
        if (mt7922_dhcp_build(gEthTx, sizeof(gEthTx), gOwnMac, xid, MT7922_DHCP_DISCOVER,
                              0, 0, 0, 0, bflag, &flen) != 0) return -1;
        printf("DHCPDISCOVER (Versuch %lu, xid %08lX, Antwort %s) ...\n", (unsigned long)(attempt + 1UL),
               (unsigned long)xid, bflag ? "als Broadcast" : "als Unicast");
        if (EthSend(hfile, gEthTx, flen) != 0) { printf("  DATA-TX fehlgeschlagen.\n"); continue; }
        r = WaitDhcp(hfile, xid, MT7922_DHCP_OFFER, &offer, 3000UL);
        if (r < 0) return r;
        if (r == 0 || offer.msg_type != MT7922_DHCP_OFFER) { printf("  kein DHCPOFFER.\n"); continue; }
        PrintIp("  DHCPOFFER: ", offer.yiaddr); PrintIp(" von Server ", offer.server_id); printf("\n");
        if (mt7922_dhcp_build(gEthTx, sizeof(gEthTx), gOwnMac, xid, MT7922_DHCP_REQUEST,
                              offer.yiaddr, offer.server_id, 0, 0, bflag, &flen) != 0) return -1;
        printf("DHCPREQUEST ...\n");
        (void)EthSend(hfile, gEthTx, flen);
        r = WaitDhcp(hfile, xid, MT7922_DHCP_ACK, &ack, 3000UL);
        if (r < 0) return r;
        if (r == 1 && ack.msg_type == MT7922_DHCP_ACK) bound = 1;
        else printf("  %s.\n", r == 1 ? "DHCPNAK" : "kein DHCPACK");
    }
    PrintLinkCounters("nach DHCP");
    if (!bound) {
        printf("ERGEBNIS DHCP: keine Adresse erhalten (RX-Ethernet=%lu).\n", (unsigned long)gEthRxCount);
        return -2;
    }
    memcpy(gMyIp, ack.yiaddr, 4);
    gHaveIp = 1;
    if (!ack.server_id[0] && !ack.server_id[1] && !ack.server_id[2] && !ack.server_id[3])
        memcpy(ack.server_id, offer.server_id, 4);
    if (ack.has_router) memcpy(gw, ack.router, 4); else memcpy(gw, ack.server_id, 4);
    printf("IP-ADRESSE ERHALTEN: "); PrintIp("", gMyIp);
    if (ack.has_mask) PrintIp(" Maske ", ack.mask);
    PrintIp(" Gateway ", gw);
    if (ack.has_dns1) PrintIp(" DNS ", ack.dns1);
    if (ack.has_dns2) PrintIp(" / ", ack.dns2);
    printf(" Lease %lu s Server ", (unsigned long)ack.lease_seconds);
    PrintIp("", ack.server_id);
    printf("\n");

    /* ARP announcement (gratuitous request), then the gateway */
    if (mt7922_arp_build(gEthTx, sizeof(gEthTx), MT7922_ARP_REQUEST, gOwnMac, gMyIp, 0, gMyIp,
                         &flen) == 0) (void)EthSend(hfile, gEthTx, flen);
    r = ArpResolve(hfile, gw, gwMac);
    if (r != 0) {
        if (memcmp(gw, ack.server_id, 4) == 0) {
            memcpy(gwMac, ack.server_mac, 6);
            printf("ARP fuer das Gateway ohne Antwort; verwende die MAC des DHCP-Servers.\n");
        } else {
            printf("ARP fuer das Gateway ohne Antwort.\n");
            return -3;
        }
    } else {
        PrintIp("ARP: ", gw);
        printf(" ist %02X:%02X:%02X:%02X:%02X:%02X\n", gwMac[0], gwMac[1], gwMac[2], gwMac[3], gwMac[4], gwMac[5]);
    }
    *pingOk = PingSeries(hfile, gw, gwMac, 4UL, 1UL, "mit ROC");
    (void)StaCall(hfile, MT7922_STA_OP_STATUS, "STATUS");
    PrintLinkCounters("nach Ping");

    printf("ROC freigeben (Linux mgd_complete_tx): die Verbindung muss danach ohne ROC bestehen bleiben.\n");
    (void)StaCall(hfile, MT7922_STA_OP_ROC_RELEASE, "ROC-FREI");
    start = MsNow();
    while (MsNow() - start < 1000UL) (void)EthRecv(hfile, 250UL);
    *pingNoRoc = PingSeries(hfile, gw, gwMac, 4UL, 11UL, "ohne ROC");
    (void)StaCall(hfile, MT7922_STA_OP_STATUS, "STATUS");
    PrintLinkCounters("ohne ROC");

    printf("Verbindung wird %lu s gehalten; ARP-Anfragen und Pings an ", (unsigned long)gOptStaySeconds);
    PrintIp("", gMyIp);
    printf(" werden beantwortet.\n");
    start = MsNow();
    while (MsNow() - start < gOptStaySeconds * 1000UL) {
        (void)EthRecv(hfile, 1000UL);
        if (gStaRes.ulDeauthSeen || !gStaRes.ulSessionActive) break;
    }
    (void)StaCall(hfile, MT7922_STA_OP_STATUS, "STATUS");
    PrintLinkCounters("Ende");
    printf("Datenverkehr: Ethernet gesendet=%lu empfangen=%lu, ARP beantwortet=%lu, Pings beantwortet=%lu\n",
           (unsigned long)gEthTxCount, (unsigned long)gEthRxCount,
           (unsigned long)gArpAnswered, (unsigned long)gPingAnswered);
    if (gOptLinkUp || gOptLinkStat) {
        printf("DHCP-Lease bleibt bestehen (Verbindung wird gehalten).\n");
    } else if (mt7922_dhcp_build(gEthTx, sizeof(gEthTx), gOwnMac, xid + 1UL, MT7922_DHCP_RELEASE,
                          0, ack.server_id, gMyIp, ack.server_mac, 0, &flen) == 0) {
        (void)EthSend(hfile, gEthTx, flen);
        printf("DHCPRELEASE gesendet.\n");
    }
    gHaveIp = 0;
    return 0;
}

/* R0.9.7.0: change only the TUNE bits given on the command line */
static void ApplyIrq(HFILE hfile)
{
    MT7922_U32 before;
    if (gOptIrq < 0) return;
    gStaReq.ulFlags = 0UL;
    (void)StaCall(hfile, MT7922_STA_OP_STATUS, "STATUS");
    before = gStaRes.ulIrqOurs;
    gStaReq.ulFlags = (MT7922_U32)(gOptIrq ? (gOptIrq | gOptIrqExtra) : 0);
    (void)StaCall(hfile, MT7922_STA_OP_IRQ, "IRQ");
    gStaReq.ulFlags = 0UL;
    if (gOptIrq == 0) { printf("Interrupts: AUS (nur 32-ms-Zeitgeber)\n"); return; }
    printf("Interrupts: IRQ=%lu %s SetIRQ-rc=%lu Rueckgabe=%s - warte 2 s ...\n",
           (unsigned long)(gStaRes.ulIrqInfo & 0xFFUL),
           (gStaRes.ulIrqInfo & 0x100UL) ? "MSI" : "INTx", (unsigned long)gStaRes.ulIrqSetRc,
           (gOptIrq & (int)MT7922_STA_IRQ_INVERT) ? "B" : "A");
    DosSleep(2000UL);
    (void)StaCall(hfile, MT7922_STA_OP_STATUS, "STATUS");
    printf("ERGEBNIS IRQ: %s - Aufrufe=%lu eigene=%lu (+%lu in 2 s) fremde=%lu letzter Status=%08lX\n",
           ((gStaRes.ulIrqInfo & 0x400UL) && gStaRes.ulIrqOurs > before) ? "INTERRUPTS KOMMEN AN" :
           ((gStaRes.ulIrqInfo & 0x400UL) ? "AKTIV, ABER KEINE INTERRUPTS (Zeitgeber arbeitet weiter)" : "NICHT AKTIV"),
           (unsigned long)gStaRes.ulIrqCount, (unsigned long)gStaRes.ulIrqOurs,
           (unsigned long)(gStaRes.ulIrqOurs - before), (unsigned long)gStaRes.ulIrqForeign,
           (unsigned long)gStaRes.ulIrqLastSta);
    if ((gStaRes.ulIrqInfo & 0x400UL) && !gIrqQuick) {   /* R0.9.8.0: do they keep coming? */
        MT7922_U32 last = gStaRes.ulIrqOurs, grow = 0UL, n;
        for (n = 0UL; n < 3UL; ++n) {
            DosSleep(3000UL);
            (void)StaCall(hfile, MT7922_STA_OP_STATUS, "STATUS");
            if (gStaRes.ulIrqOurs > last) ++grow;
            printf("  nach %lu s: eigene=%lu (+%lu) neu scharf=%lu\n", (unsigned long)(2UL + 3UL * (n + 1UL)),
                   (unsigned long)gStaRes.ulIrqOurs, (unsigned long)(gStaRes.ulIrqOurs - last),
                   (unsigned long)gStaRes.ulIrqRearm);
            last = gStaRes.ulIrqOurs;
        }
        printf("ERGEBNIS IRQ-DAUER: %s\n",
               (grow == 3UL) ? "INTERRUPTS KOMMEN DAUERHAFT AN" :
               (grow > 0UL) ? "INTERRUPTS KOMMEN MIT LUECKEN (Waechter schaltet neu scharf)" :
               "INTERRUPTS BLEIBEN STEHEN (Zeitgeber arbeitet weiter)");
    }
}

/* R0.9.8.0: power save on the held link (STA op 16) */
static void ApplyPower(HFILE hfile)
{
    if (gOptPower < 0) return;
    gStaReq.ulFlags = gOptPower ? MT7922_STA_POWER_AWAKE : 0UL;
    (void)StaCall(hfile, MT7922_STA_OP_POWER, "WACH");
    gStaReq.ulFlags = 0UL;
    printf("Energiesparen: %s, Befehl %s (rc=%d)\n",
           gOptPower ? "AUS - Chip bleibt wach (KeepFullPwr 1, PS-Profil 0)" : "Firmware-Standard (KeepFullPwr 0, PS-Profil 2)",
           (gStaRes.ulPowerInfo & 2UL) ? "angenommen" : "FEHLGESCHLAGEN",
           (int)(short)(gStaRes.ulPowerInfo >> 16));
}

static void ApplyTune(HFILE hfile)
{
    MT7922_U32 cur;
    ApplyPower(hfile);                                   /* R0.9.8.0 */
    ApplyIrq(hfile);                                     /* R0.9.7.0 */
    if (gTuneSet == 0UL) return;
    gStaReq.ulFlags = 0UL;
    (void)StaCall(hfile, MT7922_STA_OP_STATUS, "STATUS");
    cur = gStaRes.ulTuneFlags;
    gStaReq.ulFlags = (cur & ~gTuneSet) | (gTuneVal & gTuneSet);
    (void)StaCall(hfile, MT7922_STA_OP_TUNE, "TUNE");
    gStaReq.ulFlags = 0UL;
    printf("Feineinstellung: Ratenanpassung=%s Vorfilter=%s Unicast-Vorrang=%s Kohaerent=%s Ganzrahmen=%s\n",
           (gStaRes.ulTuneFlags & MT7922_STA_TUNE_AUTORATE) ? "ein" : "aus",
           (gStaRes.ulTuneFlags & MT7922_STA_TUNE_RXFILTER) ? "ein" : "aus",
           (gStaRes.ulTuneFlags & MT7922_STA_TUNE_UCPRIO) ? "ein" : "aus",
           (gStaRes.ulTuneFlags & MT7922_STA_TUNE_COHERENT) ? "ein" : "aus",
           (gStaRes.ulTuneFlags & MT7922_STA_TUNE_FULLLOOK) ? "ein" : "aus");
}

static int RunConnect(HFILE hfile)
{
    static MT7922_WPA_SUPPLICANT sup;
    static unsigned char reply[600];
    static MT7922_FW_IOCTL_PACKET packet;
    char pass[80];
    MT7922_U32 rlen, step, eapolLen, held, pingOk = 0UL, pingNoRoc = 0UL, akm = 2UL, k;
    unsigned char assocIe[64];
    MT7922_U32 assocLen;
    int r, ok = 0, keysOk = 0, ipOk = 0, pmf = 0, igtkOk = 0, saeH2e = 0;
    static MT7922_FW_U8 pmkStore[32];             /* 1.0 Test 2 */
    int pmkPending = 0;

    if (gOptAuto)
        printf("\nAUTOMATISCHE NETZWAHL: %d Netze in MT7922WPA.CFG, gewaehlt: \"%s\"%s\n",
               gCfgSsidCount, gTxTargetFound ? gOptTxSsid : "-",
               gTxTargetFound ? "" : " (keines davon im Scan gefunden)");
    printf("\nVERBINDUNGSAUFBAU: \"%s\" (WPA2 und WPA3).\n", gOptTxSsid);
    if (!gOwnMacValid) { printf("Abbruch: eigene MAC-Adresse fehlt.\n"); return -1; }
    if (!gTxTargetFound) {
        printf("Abbruch: \"%s\" wurde im Scan nicht gefunden (Band-Filter /TXBAND beachten).\n", gOptTxSsid);
        return -1;
    }
    printf("Ziel: BSSID=%02X:%02X:%02X:%02X:%02X:%02X Kanal=%u RSSI=%d dBm WPA2-PSK=%u CCMP=%u SAE=%u PMF-pflicht=%u\n",
           gTxTarget.bssid[0], gTxTarget.bssid[1], gTxTarget.bssid[2], gTxTarget.bssid[3],
           gTxTarget.bssid[4], gTxTarget.bssid[5], (unsigned)gTxTarget.channel,
           (int)gTxTarget.rssi_dbm, gTxTarget.wpa2_psk, gTxTarget.ccmp_pairwise,
           gTxTarget.wpa3_sae, gTxTarget.rsn_mfpr);
    printf("AKM: PSK=%u PSK-SHA256=%u SAE=%u SAE-H2E=%u PMF=%s\n",
           gTxTarget.akm_psk, gTxTarget.akm_psk_sha256, gTxTarget.akm_sae, gTxTarget.sae_h2e,
           gTxTarget.rsn_mfpr ? "Pflicht" : gTxTarget.rsn_mfpc ? "moeglich" : "nein");
    r = ChooseSecurity(&akm, &pmf);
    if (r == 0 && akm == 8UL && StoredIsPmk(gOptTxSsid) &&
        (gTxTarget.akm_psk || gTxTarget.akm_psk_sha256)) {
        int keep = gOptWpa;                       /* 1.0 Test 2: only the key is stored - WPA2 instead */
        printf("Hinweis: fuer \"%s\" ist nur der WPA2-Schluessel gespeichert; WPA3 braucht das Kennwort. Es wird WPA2 genutzt.\n", gOptTxSsid);
        gOptWpa = 2;
        r = ChooseSecurity(&akm, &pmf);
        gOptWpa = keep;
    }
    if (r != 0) {
        printf("Abbruch: %s\n",
               r == -3 ? "/WPA3 verlangt, aber das Netz bietet kein WPA3-SAE an." :
               r == -2 ? "/WPA2 verlangt, aber das Netz bietet kein WPA2-PSK an (WPA3-only: ohne /WPA2 verbinden)." :
               r == -4 ? "das Netz bietet nur FT-PSK (802.11r) an; das folgt spaeter." :
               "das Netz bietet weder WPA2-PSK noch WPA3-SAE mit CCMP an (Enterprise/OWE folgen spaeter).");
        return -1;
    }
    printf("Sicherheit: %s, PMF (802.11w) %s%s\n", AkmName(akm), pmf ? "ein" : "aus",
           (akm == 2UL && gTxTarget.akm_sae) ? " - das Netz kann auch WPA3 (mit /WPA3 nutzen)" : "");
    if (ReadPassphrase(gOptTxSsid, pass, sizeof(pass)) != 0) {
        printf("Abbruch: keine Passphrase.\n");
        return -1;
    }
    memset(&sup, 0, sizeof(sup));
    if (akm == 8UL && pass[0] == '*') {
        memset(pass, 0, sizeof(pass));
        printf("Abbruch: das Netz verlangt WPA3, gespeichert ist nur der WPA2-Schluessel - bitte das Kennwort im Manager neu eingeben.\n");
        return -1;
    }
    if (akm != 8UL) {
        if (PmkFromText(pass, sup.pmk) == 0) {   /* 1.0 Test 2: stored key, no PBKDF2 */
            printf("Gespeicherter Schluessel wird genutzt (kein Kennwort in MT7922WPA.CFG).\n");
            r = 0;
        } else {
            printf("PMK wird berechnet (PBKDF2-HMAC-SHA1, 4096 Runden) ...\n");
            r = mt7922_wpa_psk(pass, (const MT7922_FW_U8 *)gOptTxSsid, gOptTxSsidLen, sup.pmk);
            if (r == 0 && !gTxTarget.akm_sae) {   /* stored after a successful handshake */
                memcpy(pmkStore, sup.pmk, 32);
                pmkPending = 1;
            }
        }
        memset(pass, 0, sizeof(pass));
        if (r != 0) { printf("Abbruch: Passphrase muss 8..63 Zeichen lang sein.\n"); return -1; }
    }
    memcpy(sup.aa, gTxTarget.bssid, 6);
    memcpy(sup.spa, gOwnMac, 6);
    MakeSnonce(sup.snonce);
    sup.akm = (MT7922_FW_U8)akm;
    mt7922_wpa_rsn_ie(sup.rsn_ie, (MT7922_FW_U8)akm,
                      (MT7922_FW_U16)(pmf ? (0x0080U | ((akm == 8UL || gTxTarget.rsn_mfpr) ? 0x0040U : 0U)) : 0U));
    sup.rsn_ie_length = MT7922_WPA_RSN_IE_BYTES;

    /* Monitor context on the target channel (operation 7). */
    memset(&packet, 0, sizeof(packet));
    packet.ulMagic = MT7922_FW_IOCTL_MAGIC;
    packet.ulVersion = MT7922_FW_IOCTL_VERSION;
    packet.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
    packet.ulFwCommand = gTxTarget.channel;
    packet.ulTimeoutMs = 1000UL;
    (void)SendFirmwareIoctl(hfile, &packet);

    memset(&gStaReq, 0, sizeof(gStaReq));
    gStaReq.ulMagic = MT7922_STA_MAGIC;
    gStaReq.ulChannel = gTxTarget.channel;
    gStaReq.ulApWcid = 1UL;
    gStaReq.ulBssWcid = 19UL;
    gStaReq.ulOmac = 0UL;
    gStaReq.ulTimeoutMs = 500UL;
    gStaReq.ulRocMs = (gOptStaySeconds + 20UL) * 1000UL;
    if (gOptDhcp) gStaReq.ulRocMs = 120000UL;     /* released after the first pings */
    if (gStaReq.ulRocMs > 120000UL) gStaReq.ulRocMs = 120000UL;
    gStaReq.ulSsidLength = gOptTxSsidLen;
    gStaReq.ulDataLength = sup.rsn_ie_length;
    gStaReq.ulRcpi = gTxTarget.signal_valid ? gTxTarget.rcpi : 0UL;
    memcpy(gStaReq.ownMac, gOwnMac, 6);
    memcpy(gStaReq.bssid, gTxTarget.bssid, 6);
    memcpy(gStaReq.ssid, gOptTxSsid, gOptTxSsidLen);
    memcpy(gStaReq.data, sup.rsn_ie, sup.rsn_ie_length);
    gStaReq.ulFlags = (pmf ? MT7922_STA_FLAG_PMF : 0UL) |              /* R0.9.9.3 */
                      (akm == 8UL ? MT7922_STA_FLAG_EXT_AUTH : 0UL);
    gStaReq.ulReserved[0] = akm;
    /* R0.9.9.7: the driver builds the HT/VHT/WMM elements itself and takes
       width, streams and A-MPDU limits from the AP's Association Response */
    if (gOptHe < 0) gOptHe = 0;                        /* R0.9.13.1: /HE:0 */
    if (gOptHe && !gOptHt) gOptHt = 1;                 /* R0.9.13.0: HE needs HT */
    if (gOptHt || gOptVht || gOptWmm || gOptBa || gOptBaTx) {
        gStaReq.ulFlags |= (gOptHe ? MT7922_STA_FLAG_HE : 0UL) |
                           (gOptHt ? MT7922_STA_FLAG_HT : 0UL) |
                           (gOptVht ? MT7922_STA_FLAG_VHT : 0UL) |
                           (gOptWmm ? MT7922_STA_FLAG_WMM : 0UL) |
                           (gOptBa ? MT7922_STA_FLAG_BA : 0UL) |
                           (gOptBaTx ? MT7922_STA_FLAG_BATX : 0UL) |
                           (gOptBw20 ? MT7922_STA_FLAG_BW20 : 0UL) |
                           (gOptAltBss ? MT7922_STA_FLAG_OLDBSS : 0UL);
        printf("Tempo-Stufe: %s%s%s%s%s angefordert.\n",
               gOptVht ? "802.11ac (VHT, auf 5 GHz)" : (gOptHt ? "802.11n (HT)" : "QoS (WMM)"),
               gOptBw20 ? ", nur 20 MHz" : ", Kanalbreite wie der Router",
               gOptBa ? ", Block-Ack Empfang" : "", gOptBaTx ? ", Block-Ack Senden" : "",
               (gOptHt || gOptVht) ? ", mit WMM" : "");
        if (gOptHe) printf("WLAN 6: 802.11ax (HE, MCS 0-11, 2 Streams) angefordert - ohne HE beim Router bleibt es bei 802.11ac/n.\n");
    }

    assocLen = gStaReq.ulDataLength;                 /* RSN (+ HT) IE for OP_ASSOC after SAE */
    memcpy(assocIe, gStaReq.data, assocLen);
    printf(akm == 8UL ? "Schritt 1: Anmeldung per SAE (WPA3) und Association ...\n"
                      : "Schritt 1: Anmeldung (Open System) und Association ...\n");
    r = StaCall(hfile, MT7922_STA_OP_START, "START");
    gStaReq.ulFlags = 0UL;
    if (akm == 8UL) {                                /* R0.9.9.3: WPA3-Personal */
        if (r == 0 && gStaRes.ulStage == MT7922_STA_STAGE_EXT_AUTH) {
            saeH2e = gOptH2e;
            r = RunSae(hfile, pass, sup.pmk, saeH2e);
            if (r == -3 && !saeH2e && gTxTarget.sae_h2e && gSaeLastStatus != 0UL &&
                gSaeLastStatus != MT7922_SAE_STATUS_ANTI_CLOGGING) {
                /* R0.9.9.4: the AP refused hunting-and-pecking but offers H2E */
                printf("  SAE: neuer Versuch mit Hash-to-Element (H2E), weil der AP Status %lu meldete.\n",
                       gSaeLastStatus);
                saeH2e = 1;
                r = RunSae(hfile, pass, sup.pmk, 1);
            }
            memset(pass, 0, sizeof(pass));
            if (r == 0 && saeH2e && assocLen + 3UL <= 64UL &&
                sup.rsn_ie_length + 3UL <= sizeof(sup.rsn_ie)) {
                /* RSNXE with "SAE hash-to-element" in the Association Request and in
                   message 2/4 (the AP compares both, downgrade protection) */
                static const unsigned char rsnxe[3] = { 0xF4, 0x01, 0x20 };
                memcpy(assocIe + assocLen, rsnxe, 3U); assocLen += 3UL;
                memcpy(sup.rsn_ie + sup.rsn_ie_length, rsnxe, 3U); sup.rsn_ie_length += 3UL;
            }
            for (k = 0UL; r == 0 && k < 4UL; ++k) {
                gStaReq.ulDataLength = assocLen;
                memcpy(gStaReq.data, assocIe, assocLen);
                gStaReq.ulTimeoutMs = 500UL;
                gStaReq.ulFlags = saeH2e ? MT7922_STA_FLAG_SAE_H2E : 0UL;
                r = StaCall(hfile, MT7922_STA_OP_ASSOC, "ASSOC");
                gStaReq.ulFlags = 0UL;
                if (!(gStaRes.ulAssocSeen && gStaRes.ulAssocStatus == 30UL)) break;
                printf("  AP: Association voruebergehend abgelehnt (Status 30, alte PMF-Sitzung), neuer Versuch in 1,5 s.\n");
                DosSleep(1500UL);
                r = 0;
            }
            if (r != 0 && gStaRes.ulStage != MT7922_STA_STAGE_ASSOC) r = -1;
        } else if (r == 0) {
            r = -1;
        }
        memset(pass, 0, sizeof(pass));
    }
    printf("  ROC-Grant=%s Auth: gesehen=%lu Status=%lu Versuche=%lu | Assoc: gesehen=%lu Status=%lu Versuche=%lu AID=%lu\n",
           gStaRes.ulRocGrant ? "ja" : "nein", (unsigned long)gStaRes.ulAuthSeen,
           (unsigned long)gStaRes.ulAuthStatus, (unsigned long)gStaRes.ulAuthTries,
           (unsigned long)gStaRes.ulAssocSeen, (unsigned long)gStaRes.ulAssocStatus,
           (unsigned long)gStaRes.ulAssocTries, (unsigned long)gStaRes.ulAid);
    printf("  RX: Frames=%lu Ring4=%lu eigene-MAC-verschoben=%lu (Offset %lu) Records=%lu\n",
           (unsigned long)gStaDiag.ulRxNormalFrames, (unsigned long)gStaDiag.ulRxNormalRing4,
           (unsigned long)gStaDiag.ulOwnMacElsewhere, (unsigned long)gStaDiag.ulOwnMacElsewhereOffset,
           (unsigned long)gStaDiag.ulCapturedRecords);
    PrintTxProbeRecordsAt(&gStaPacket, &gStaDiag, sizeof(gStaDiag) + sizeof(gStaRes));
    if (r != 0 || gStaRes.ulStage != MT7922_STA_STAGE_CONNECTED) {
        printf("VERBINDUNG FEHLGESCHLAGEN in Stufe %s.\n", StaStageName(gStaRes.ulStage));
        if (gStaRes.ulSessionActive) (void)StaCall(hfile, MT7922_STA_OP_STOP, "STOP");
        return -2;
    }
    printf("Association erfolgreich (AID %lu). Schritt 2: 4-Way-Handshake (%s) ...\n",
           (unsigned long)gStaRes.ulAid, AkmName(akm));

    for (step = 0UL; step < 6UL && !keysOk; ++step) {
        gStaReq.ulTimeoutMs = 3000UL;
        if (StaCall(hfile, MT7922_STA_OP_EAPOL_RX, "EAPOL-RX") != 0 || gStaRes.ulEapolLength == 0UL) {
            printf("  keine EAPOL-Nachricht vom AP.\n");
            if (gStaRes.ulDeauthSeen || !gStaRes.ulSessionActive) break;
            continue;
        }
        eapolLen = gStaRes.ulEapolLength;
        r = mt7922_wpa_supplicant_rx(&sup,
                gStaPacket.payload + sizeof(gStaDiag) + sizeof(gStaRes), eapolLen,
                reply, sizeof(reply), &rlen);
        if (r == MT7922_WPA_RX_MSG2_READY) {
            printf("  Nachricht 1/4 empfangen (%lu Bytes), PTK abgeleitet, sende 2/4.\n", (unsigned long)eapolLen);
        } else if (r == MT7922_WPA_RX_MSG4_READY) {
            printf("  Nachricht 3/4 empfangen, MIC korrekt, GTK (Index %lu) entschluesselt, sende 4/4.\n",
                   (unsigned long)sup.gtk_index);
        } else if (r == 0) {
            printf("  EAPOL-Frame ignoriert (kein passender Schluesselrahmen).\n");
            continue;
        } else {
            printf("  HANDSHAKE-FEHLER %d (-6 = MIC falsch: Passphrase pruefen).\n", r);
            break;
        }
        gStaReq.ulDataLength = rlen;
        memcpy(gStaReq.data, reply, rlen);
        if (StaCall(hfile, MT7922_STA_OP_EAPOL_TX, "EAPOL-TX") != 0) break;
        if (r == MT7922_WPA_RX_MSG4_READY) {
            gStaReq.ulKeyPairwise = 1UL; gStaReq.ulKeyIndex = 0UL; gStaReq.ulKeyLength = 16UL;
            memcpy(gStaReq.key, sup.ptk + 32, 16);
            if (StaCall(hfile, MT7922_STA_OP_SET_KEY, "PTK") == 0) {
                gStaReq.ulKeyPairwise = 0UL; gStaReq.ulKeyIndex = sup.gtk_index;
                gStaReq.ulKeyLength = sup.gtk_length;
                memcpy(gStaReq.key, sup.gtk, sup.gtk_length);
                if (StaCall(hfile, MT7922_STA_OP_SET_KEY, "GTK") == 0) keysOk = 1;
            }
            if (keysOk && pmf && sup.have_igtk && sup.gtk_length == 16UL) {
                /* R0.9.9.3 PMF: IGTK with the group key (BIP-CMAC-128) */
                gStaReq.ulKeyPairwise = 2UL;
                gStaReq.ulKeyIndex = sup.gtk_index | (sup.igtk_index << 8);
                gStaReq.ulKeyLength = 32UL;
                memcpy(gStaReq.key, sup.gtk, 16);
                memcpy(gStaReq.key + 16, sup.igtk, 16);
                igtkOk = (StaCall(hfile, MT7922_STA_OP_SET_KEY, "IGTK") == 0);
                printf("  PMF: IGTK (Schluessel %lu) %s.\n", (unsigned long)sup.igtk_index,
                       igtkOk ? "in der Firmware installiert" : "nicht angenommen - Verbindung laeuft ohne Pruefung geschuetzter Broadcast-Verwaltungsframes weiter");
            } else if (keysOk && pmf) {
                printf("  PMF: der AP hat kein IGTK geliefert.\n");
            }
            if (keysOk) {
                /* R0.9.5.2: KCK|KEK for group key renewals in the driver */
                memcpy(gStaReq.key, sup.ptk, 32);
                memcpy(gStaReq.data, sup.replay, 8);
                gStaReq.ulDataLength = 8UL;
                gStaReq.ulKeyIndex = (akm == 2UL) ? 0UL : (0x100UL | mt7922_wpa_key_version((MT7922_FW_U8)akm));
                (void)StaCall(hfile, MT7922_STA_OP_REKEY_KEYS, "REKEY");
                gStaReq.ulKeyIndex = 0UL;
            }
            memset(gStaReq.key, 0, sizeof(gStaReq.key));
        }
    }
    memset(&sup, 0, sizeof(sup));
    if (pmkPending) {                             /* 1.0 Test 2: the password worked - keep only the key */
        if (keysOk && StorePmk(gOptTxSsid, pmkStore) == 0)
            printf("MT7922WPA.CFG: Kennwort durch den daraus berechneten Schluessel ersetzt (kein Klartext mehr).\n");
        memset(pmkStore, 0, sizeof(pmkStore));
    }
    if (keysOk && gOptDhcp) {
        printf("VERBINDUNG HERGESTELLT: %s, Handshake abgeschlossen, PTK und GTK%s in der Firmware installiert.\n",
               AkmName(akm), igtkOk ? " und IGTK" : "");
        r = RunIpTest(hfile, &pingOk, &pingNoRoc);
        ipOk = (r == 0);
        ok = (gStaRes.ulDeauthSeen == 0UL);
    } else if (keysOk && gOptLinkUp) {
        printf("VERBINDUNG HERGESTELLT: %s, Handshake abgeschlossen, PTK und GTK%s in der Firmware installiert.\n",
               AkmName(akm), igtkOk ? " und IGTK" : "");
        ok = 1;
    } else if (keysOk) {
        printf("VERBINDUNG HERGESTELLT: %s, Handshake abgeschlossen, PTK und GTK%s in der Firmware installiert.\n",
               AkmName(akm), igtkOk ? " und IGTK" : "");
        printf("Verbindung wird %lu s gehalten (das Handy/der Router sollte das Geraet jetzt als verbunden anzeigen).\n",
               (unsigned long)gOptStaySeconds);
        for (held = 0UL; held < gOptStaySeconds; held += 5UL) {
            gStaReq.ulTimeoutMs = 5000UL;
            if (StaCall(hfile, MT7922_STA_OP_HOLD, "HALTEN") != 0 || gStaRes.ulDeauthSeen) break;
        }
        ok = (gStaRes.ulDeauthSeen == 0UL);
        printf("Verbindung %s.\n", ok ? "stabil gehalten" : "vom AP beendet");
    } else {
        printf("VERBINDUNG FEHLGESCHLAGEN im 4-Way-Handshake.\n");
    }
    gStaReq.ulDataLength = 0UL;
    if (ok && keysOk && gOptLinkUp && !gStaRes.ulDeauthSeen) {
        gStaReq.ulTimeoutMs = 0UL;
        if (StaCall(hfile, MT7922_STA_OP_LINK_KEEP, "LINK-KEEP") == 0 && gStaRes.ulPersistent) {
            gLinkKept = 1;
            if ((gTuneSet & MT7922_STA_TUNE_AUTORATE) == 0UL) {   /* R0.9.9.1: rate adaptation by default */
                gTuneSet |= MT7922_STA_TUNE_AUTORATE;          /* G14 hotspot: 711 -> 950 KB/s */
                gTuneVal |= MT7922_STA_TUNE_AUTORATE;
            }
            if (gOptIrq < 0) {                          /* R0.9.9.0: interrupts on by default */
                gOptIrq = (int)(MT7922_STA_IRQ_ON | MT7922_STA_IRQ_INVERT);
                gIrqQuick = 1;
            }
            ApplyTune(hfile);                           /* R0.9.6.0/R0.9.6.1 */
            FetchSpeed(hfile); PrintLinkCounters("uebergeben"); PrintSpeed("uebergeben");
            printf("VERBINDUNG AN DEN TREIBER UEBERGEBEN: Sie bleibt nach Programmende bestehen.\n");
            printf("Zustand: MT7922FWLOAD /LINKSTAT   Abbau: MT7922FWLOAD /LINKDOWN\n");
            printf("PROTOCOL.INI fuer NDIS: NETADDRESS = \"%02X%02X%02X%02X%02X%02X\" (muss die Chip-MAC sein)\n",
                   gStaRes.ownMac[0], gStaRes.ownMac[1], gStaRes.ownMac[2],
                   gStaRes.ownMac[3], gStaRes.ownMac[4], gStaRes.ownMac[5]);
            if ((gStaRes.ulNdisState & 2UL) != 0UL)
                printf("NDIS ist registriert: jetzt z. B. DHCPSTRT -i lan0 bzw. IFCONFIG/PING ueber OS/2 TCP/IP.\n");
        } else {
            printf("Uebergabe an den Treiber fehlgeschlagen; Verbindung wird abgebaut.\n");
        }
    }
    if (!gLinkKept) (void)StaCall(hfile, MT7922_STA_OP_STOP, "STOP");
    printf("ERGEBNIS VERBINDUNGSTEST \"%s\": %s\n", gOptTxSsid,
           ok ? (akm == 8UL ? "ERFOLGREICH (SAE, Association, WPA3, Schluessel)" :
                 "ERFOLGREICH (Anmeldung, Association, WPA2, Schluessel)") : "NICHT ERFOLGREICH");
    if (gOptDhcp && keysOk) {
        printf("ERGEBNIS DATENPFAD \"%s\": %s - DHCP=%s Ping mit ROC %lu/4, ohne ROC %lu/4%s\n",
               gOptTxSsid,
               (ipOk && pingOk > 0UL) ? "ERFOLGREICH" : "NICHT ERFOLGREICH",
               ipOk ? "ok" : "fehlgeschlagen", (unsigned long)pingOk, (unsigned long)pingNoRoc,
               (ipOk && pingNoRoc == 0UL && pingOk > 0UL) ? " (Link ohne ROC fehlt: NDIS braucht Kanalhaltung)" :
               (pingNoRoc > 0UL) ? " (bereit fuer NDIS)" : "");
        if (!(ipOk && pingOk > 0UL)) return -4;
    }
    if (gOptLinkUp)
        printf("ERGEBNIS VERBINDUNGSUEBERGABE \"%s\": %s\n", gOptTxSsid,
               gLinkKept ? "ERFOLGREICH (Hintergrunddienst aktiv)" : "NICHT ERFOLGREICH");
    if (gOptLinkUp && !gLinkKept) return -5;
    return ok ? 0 : -3;
}

/* 1.0 Test 2: quick connect. MT7922NET.CFG keeps network name and channel of the
 * last successful connection (no password). A connection to a known network first
 * listens on that channel only (1.5 s instead of about 40 s); if the network is not
 * heard there, the full scan follows. */
#define MT7922_NET_FILE "MT7922NET.CFG"
static MT7922_U32 LoadLastChannel(const char *ssid)
{
    FILE *f = fopen(MT7922_NET_FILE, "r");
    char line[96], name[40];
    MT7922_U32 ch = 0UL, found = 0UL;
    name[0] = 0;
    if (!f) return 0UL;
    while (fgets(line, sizeof(line), f)) {
        size_t n = strlen(line);
        while (n && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0;
        if (!strncmp(line, "NETZ=", 5)) { strncpy(name, line + 5, 33); name[33] = 0; }
        else if (!strncmp(line, "KANAL=", 6)) ch = (MT7922_U32)strtoul(line + 6, 0, 10);
    }
    fclose(f);
    if (ch == 0UL || ch > 196UL || name[0] == 0) return 0UL;
    if (ssid != 0 && ssid[0] != 0) return strcmp(ssid, name) == 0 ? ch : 0UL;
    /* /CONNECT:* - only if that network is in MT7922WPA.CFG */
    {
        int k;
        for (k = 0; k < gCfgSsidCount; ++k)
            if (gCfgSsidLen[k] == strlen(name) && memcmp(gCfgSsid[k], name, gCfgSsidLen[k]) == 0) found = 1UL;
    }
    return found ? ch : 0UL;
}

static void SaveLastChannel(void)
{
    FILE *f;
    if (!gTxTargetFound || gOptTxSsidLen == 0UL) return;
    f = fopen(MT7922_NET_FILE, "w");
    if (!f) return;
    fprintf(f, "NETZ=%s\nKANAL=%u\n", gOptTxSsid, (unsigned)gTxTarget.channel);
    fclose(f);
}

static int RunScanAndOptionalQ17Test(HFILE hfile, int *foundOut)
{
    int scanRc;
    int testRc;
    (void)QueryQ17Telemetry(hfile, MT7922_Q17_POLICY_QUERY_ONLY, 0, "vor Scan");
    if (gOptConnect && !gOptVollscan && gOptQ17TestCount == 0UL) {
        MT7922_U32 ch = gOptKanal;
        if (ch == 0UL) {
            if (gOptAuto) LoadCfgSsids();
            ch = LoadLastChannel(gOptAuto ? 0 : gOptTxSsid);
        }
        if (ch != 0UL && (gOptTxBand == 0UL || (gOptTxBand == 5UL) == (ch > 14UL))) {
            MT7922_U32 saved = gOptScanFlags;
            int quickFound = 0;
            gQuickUsed = 1;
            gOptScanFlags = (saved & ~MT7922_SCAN_FLAG_5GHZ_FIRST) | MT7922_SCAN_FLAG_ONE_CHANNEL |
                            ((ch << MT7922_SCAN_FLAG_CHANNEL_SHIFT) & MT7922_SCAN_FLAG_CHANNEL_MASK);
            scanRc = RunHotspotBeaconScan(hfile, &quickFound);
            gOptScanFlags = saved;
            if (scanRc != -1 && scanRc != -2 && gTxTargetFound) {
                printf("SCHNELLVERBINDEN: \"%s\" auf Kanal %lu gehoert - kein Vollscan noetig.\n",
                       gOptTxSsid, (unsigned long)ch);
                if (foundOut != 0) *foundOut = quickFound;
                PrintEventCapture(hfile);
                gConnectRc = RunConnect(hfile);
                if (gConnectRc == 0) SaveLastChannel();
                PrintEventCapture(hfile);
                return scanRc;
            }
            printf("SCHNELLVERBINDEN: Netz auf Kanal %lu nicht gehoert - Vollscan folgt.\n", (unsigned long)ch);
            gTxTargetFound = 0;
            gAutoScore = -1000;
            if (gOptAuto) { gOptTxSsid[0] = 0; gOptTxSsidLen = 0UL; }
        }
    }
    scanRc = RunHotspotBeaconScan(hfile, foundOut);
    (void)QueryQ17Telemetry(hfile, MT7922_Q17_POLICY_QUERY_ONLY, 0, "nach Scan");
    PrintEventCapture(hfile);
    if (gOptQ17TestCount == 0UL) {
        if ((gOptTxSsidLen != 0UL || gOptAuto) && scanRc != -1 && scanRc != -2) {
            if (gOptConnect) {
                gConnectRc = RunConnect(hfile);
                if (gConnectRc == 0) SaveLastChannel();   /* 1.0 Test 2 */
            } else (void)RunTxProbe(hfile);
            PrintEventCapture(hfile);
        }
        return scanRc;
    }
    if (scanRc == -1 || scanRc == -2) {
        printf("Q17-DAUERTEST uebersprungen: der Scan endete mit einem Transport-/Setupfehler.\n");
        return scanRc;
    }
    testRc = RunQ17EnduranceTest(hfile, gOptQ17TestCount);
    if (testRc != 0) return -10;
    if (gOptTxSsidLen != 0UL) {
        if (gOptConnect) gConnectRc = RunConnect(hfile); else (void)RunTxProbe(hfile);
        PrintEventCapture(hfile);
    }
    return scanRc;
}

static int StopDma(HFILE hfile)
{
    MT7922_PCI_DIAG_PACKET packet;
    APIRET rc;
    memset(&packet, 0, sizeof(packet));
    packet.ulMagic = MT7922_IOCTL_MAGIC;
    packet.ulVersion = MT7922_IOCTL_VERSION;
    packet.ulCommand = MT7922_IOCTL_COMMAND_DMA_STOP;
    rc = SendPciIoctl(hfile, &packet);
    if (rc != 0 || packet.ulStatus != MT7922_IOCTL_STATUS_OK) {
        printf("DMA STOP fehlgeschlagen: DosDevIOCtl=%lu Status=%lu\n",
               (unsigned long)rc, (unsigned long)packet.ulStatus);
        return -1;
    }
    printf("WFDMA STOP erfolgreich; Ressourcen wurden freigegeben.\n");
    return 0;
}

static int UpperChar(int c)
{
    return (c >= 'a' && c <= 'z') ? (c - 'a' + 'A') : c;
}

static int OptionIs(const char *text, const char *name)
{
    while (*name != 0) {
        if (UpperChar((unsigned char)*text) != *name) return 0;
        ++text; ++name;
    }
    return *text == 0;
}

static int OptionPrefix(const char *text, const char *name)
{
    while (*name != 0) {
        if (UpperChar((unsigned char)*text) != *name) return 0;
        ++text; ++name;
    }
    return *text == 0 || *text == ':' || *text == '=';
}

static MT7922_U32 OptionValue(const char *rest, MT7922_U32 fallback)
{
    MT7922_U32 v;
    if (rest == 0 || (*rest != ':' && *rest != '=')) return fallback;
    ++rest;
    if (*rest < '0' || *rest > '9') return fallback;
    v = 0UL;
    while (*rest >= '0' && *rest <= '9') {
        v = v * 10UL + (MT7922_U32)(*rest - '0');
        if (v > 100000UL) return fallback;
        ++rest;
    }
    return (*rest == 0) ? v : fallback;
}

static void PrintUsage(void)
{
    printf("Aufruf: MT7922FWLOAD [Patchdatei [RAM-Datei]] [/YES] [/EFUSE] [/CHSW] [/NOREASSERT] [/5GFIRST] [/NODOMAIN] [/Q17TEST[:n]] [/Q17REBASE[:schwelle]]\n");
    printf("  Standard: Linux-CNM-Kanalwechsel, kein EFUSE-Blocklesen, 32-Kanal-Scan.\n");
    printf("  /Q17TEST:n   nach dem Scan n RTS-Kommandos (Dauertest der q17-Wand, Standard 400).\n");
    printf("  /Q17REBASE:s q17 im Leerlauf ab Index s auf 0 zuruecksetzen (16..250, Standard 192).\n");
    printf("  /TXPROBE:SSID nach dem Scan Probe Requests an SSID senden (Station-Pfad Schritt 1).\n");
    printf("  /TXINJECT    Vergleich: im Sniffer-Modus senden statt uni_add_dev + ROC.\n");
    printf("  /CONNECT:SSID nach dem Scan mit WPA2-PSK verbinden (Passphrase aus MT7922WPA.CFG: SSID=Passphrase).\n");
    printf("  /CONNECT:*    staerkstes Netz aus MT7922WPA.CFG waehlen (5 GHz bevorzugt).\n");
    printf("  /AUTORATE[:0|1] Datenrate von der Firmware anpassen lassen statt fest 6/1 Mbit/s (opt-in);\n");
    printf("                mit /LINKUP beim Verbinden, mit /LINKSTAT auf der gehaltenen Verbindung.\n");
    printf("  /RXFILTER[:0|1] Frames verwerfen, die TCP/IP nicht braucht (IPv6, Multicast, fremde ARP).\n");
    printf("  /UCPRIO[:0|1]  letzte Empfangsplaetze fuer Unicast freihalten.\n");
    printf("  /SCHNELL      /AUTORATE + /RXFILTER + /UCPRIO + /WACH.\n");
    printf("  /WACH[:0|1]   Energiesparen des Chips aus/ein (opt-in).\n");
    printf("  /HT           mit /CONNECT: 802.11n mit WMM anmelden; 40 MHz auf 5 GHz, wenn der Router es nutzt.\n");
    printf("  /VHT          mit /CONNECT: 802.11ac (5 GHz, bis 80 MHz, MCS 0-9, 2 Streams); schliesst /HT ein.\n");
    printf("  /WMM          mit /CONNECT: nur QoS (WMM) ohne HT.\n");
    printf("  /BA           Block-Ack des Routers annehmen (A-MPDU-Empfang, Sortierpuffer).\n");
    printf("  /BATX         eigene Block-Ack-Sitzung fuer TID 0 (A-MPDU-Senden).\n");
    printf("  /BW20         auch bei 40/80-MHz-Routern bei 20 MHz bleiben (Diagnose).\n");
    printf("  /HE           WLAN 6 (802.11ax) anfordern, wenn der Router es anbietet (in TURBO; /HE:0 schaltet ab).\n");
    printf("  /KANAL:n      Kanal fuer das Schnellverbinden vorgeben (sonst der zuletzt genutzte aus MT7922NET.CFG).\n");
    printf("  /DIAG         ausfuehrliches Protokoll (jeder Firmwareblock, Register, Kanalstatistik).\n");
    printf("  /VOLLSCAN     immer alle Kanaele absuchen (kein Schnellverbinden).\n");
    printf("  /WAKERX:0     Wake-RX-Meldung der Firmware nicht bearbeiten (Linux-Weg aus).\n");
    printf("  /RXWACHE:0    Empfangswaechter aus (keine Wiederbelebung bei Stillstand).\n");
    printf("  /L1:0         PCIe-Energiesparen L1 abschalten (Versuch, wie MediaTek empfiehlt).\n");
    printf("  /ALTBSS       alte Funkeinrichtung ohne Phymode/QoS-BSS und WMM-Sendeparameter (Vergleich).\n");
    printf("  /KOHAERENT[:0|1] DMA ohne WBINVD (x86 ist cache-kohaerent), PCIe No-Snoop aus.\n");
    printf("  /GANZRAHMEN[:0|1] ganzer Frame als NDIS-Lookahead (ohne TransferData).\n");
    printf("  /TURBO        /VHT /BA /BATX /KOHAERENT /GANZRAHMEN /AUTORATE zusammen; seit Standard bei /CONNECT.\n");
    printf("  /STUFE:BASIS|SCHNELL|TURBO  Tempo-Stufe fuer /CONNECT: BASIS = 802.11a/g wie bis,\n");
    printf("                SCHNELL = 802.11n mit WMM und Block-Ack-Empfang, TURBO = alles (Standard). /BASIS = /STUFE:BASIS.\n");
    printf("  /WPA3         mit /CONNECT: WPA3-Personal (SAE) nutzen, wenn das Netz es anbietet.\n");
    printf("  /WPA2         mit /CONNECT: nur WPA2-Personal (PSK) nutzen. Ohne beides: WPA2, bei WPA3-only-Netzen WPA3.\n");
    printf("  /SAETEST      nur die WPA3-Kryptografie pruefen (IEEE-Testvektoren), ohne Hardware.\n");
    printf("  /H2E          mit /CONNECT: WPA3 sofort mit Hash-to-Element (sonst nur, wenn der AP H&P ablehnt).\n");
    printf("  /NOLOG        kein MT7922FWLOAD.LOG schreiben (fuer MT7922AUTO, 1.0).\n");
    printf("  /BOOT         beim Systemstart: nur Firmware laden, ohne Rueckfrage (RUN= in CONFIG.SYS, 1.0).\n");
    printf("  /BOOT:*       beim Systemstart verbinden (staerkstes bekanntes Netz) und Verbindung halten (1.0).\n");
    printf("  /BOOT:SSID    beim Systemstart mit diesem Netz verbinden und Verbindung halten (1.0).\n");
    printf("  /FWONLY       nur Firmware laden und MAC initialisieren, nicht verbinden (Boot).\n");
    printf("  /IRQ[:MSI|INTX|AUS] Interrupts; seit bei /LINKUP automatisch an (MSI, Konvention B).\n");
    printf("  /IRQ:A, /IRQ:INTXA  alte Rueckgabe-Konvention A (nur Diagnose; OS/2 sperrt nach 10 Interrupts).\n");
    printf("  /TEMPO:s      mit /LINKSTAT: Durchsatz ueber s Sekunden messen (waehrend eines Downloads).\n");
    printf("  /STAY:s      Verbindung s Sekunden halten (Standard 20, max. 100).\n");
    printf("  /DHCP        mit /CONNECT: verschluesselter Datenpfad, DHCP, ARP, Ping zum Gateway, ROC-Freigabe.\n");
    printf("  /LINKUP      mit /CONNECT: Verbindung nach Programmende im Treiber halten (Hintergrunddienst).\n");
    printf("  /LINKSTAT    Zustand einer gehaltenen Verbindung anzeigen (mit /DHCP: DHCP und Ping darueber).\n");
    printf("  /NDISLK:STANDARD|ALT  mit /LINKSTAT: Laengen-Reihenfolge fuer ReceiveLookahead (ALT nur zur Diagnose).\n");
    printf("  /WAIT:s      mit /LINKSTAT: s Sekunden vorher warten.\n");
    printf("  /LINKDOWN    gehaltene Verbindung abmelden und WFDMA stoppen.\n");
    printf("  /XWLANINIT   Firmware, MAC und Scan; Treiber bleibt fuer XWLAN bereit (MT7922.SYS /NDIS /XWLAN).\n");
    printf("  /GMTEST      GenMAC-Schnittstelle pruefen (OIDs, Scan, Netzliste) ohne XWLAN.\n");
    printf("  /GMCONNECT:SSID  ueber die GenMAC-Schnittstelle verbinden (wie XWLAN/wpa_supplicant).\n");
    printf("  /GMDISCONNECT    ueber die GenMAC-Schnittstelle trennen.\n");
    printf("  /XWLAND      XWLAN-Hintergrunddienst (DETACH MT7922FWLOAD /XWLAND nach /XWLANINIT).\n");
    printf("  /TXBSSID     zusaetzlich BSS_INFO mit BSSID + RLM vor dem ROC (Linux uni_add_bss).\n");
    printf("  /TXBAND:2|5  Ziel nur im 2,4- bzw. 5-GHz-Band suchen.\n");
    printf("  /TXCH:n      Kanal, falls die SSID im Scan fehlt (sonst 1, 6, 11).  /TXCOUNT:n 1..5 Frames (Standard 3).\n");
}

/* R0.9.5.2: tell the driver that firmware and MAC are ready for XWLAN. */
static void XwlanReady(HFILE hfile)
{
    static MT7922_FW_IOCTL_PACKET pk;
    APIRET rc;
    if (!gOwnMacValid) {
        printf("XWLANINIT: keine MAC aus GET_NIC_CAPABILITY - XWLAN-Bereitschaft NICHT gemeldet.\n");
        return;
    }
    memset(&pk, 0, sizeof(pk));
    pk.ulMagic = MT7922_FW_IOCTL_MAGIC;
    pk.ulVersion = MT7922_FW_IOCTL_VERSION;
    pk.ulOperation = MT7922_FW_IOCTL_OP_XWLAN_READY;
    pk.ulTimeoutMs = (MT7922_U32)time(NULL);       /* R0.9.5.4: XWLAN clock (seconds) */
    pk.ulPayloadLength = 6UL;
    memcpy(pk.payload, gOwnMac, 6U);
    rc = SendFirmwareIoctl(hfile, &pk);
    if (rc != 0 || pk.ulStatus != MT7922_FW_IOCTL_STATUS_OK) {
        printf("XWLANINIT: Bereitmeldung abgelehnt: DosDevIOCtl=%lu Status=%lu\n",
               (unsigned long)rc, (unsigned long)pk.ulStatus);
        return;
    }
    gXwlanKept = 1;
    printf("XWLANINIT: Treiber bereit fuer XWLAN (MAC %02X:%02X:%02X:%02X:%02X:%02X, Netzliste aus diesem Scan).\n",
           gOwnMac[0], gOwnMac[1], gOwnMac[2], gOwnMac[3], gOwnMac[4], gOwnMac[5]);
    printf("ERGEBNIS XWLANINIT: ERFOLGREICH - jetzt XWLAN (Wireless LAN Monitor) starten.\n");
}

/* R0.9.5.2: one GenMAC request (category 0x99, function 0x40 GET / 0x41 SET). */
static MT7922_U32 GmCall(HFILE hfile, int set, MT7922_U32 oid, void *data, MT7922_U32 len, MT7922_U32 *bytes)
{
    MT7922_U32 par[4];
    ULONG parLen = sizeof(par), dataLen = len;
    APIRET rc;
    par[0] = oid; par[1] = len; par[2] = 0UL; par[3] = 0xFFFFFFFFUL;
    rc = DosDevIOCtl(hfile, 0x99UL, set ? 0x41UL : 0x40UL, par, sizeof(par), &parLen,
                     data, len, &dataLen);
    if (bytes) *bytes = par[2];
    if (rc != 0) return 0xE0000000UL | (MT7922_U32)rc;
    return par[3];
}

static MT7922_U32 Rd32(const unsigned char *p)
{
    return (MT7922_U32)p[0] | ((MT7922_U32)p[1] << 8) | ((MT7922_U32)p[2] << 16) | ((MT7922_U32)p[3] << 24);
}

/* R0.9.5.2: run queued XWLAN jobs (scan/join) in this thread, operation 15.
 * Returns the last job's driver rc; *jobs = number of jobs run. */
static int XwDriveWork(HFILE hfile, MT7922_U32 *jobs)
{
    static MT7922_FW_IOCTL_PACKET wp;
    int last = 0;
    MT7922_U32 n = 0UL;
    APIRET rc;
    for (;;) {
        memset(&wp, 0, sizeof(wp));
        wp.ulMagic = MT7922_FW_IOCTL_MAGIC;
        wp.ulVersion = MT7922_FW_IOCTL_VERSION;
        wp.ulOperation = MT7922_FW_IOCTL_OP_XWLAN_WORK;
        wp.ulTimeoutMs = (MT7922_U32)time(NULL);   /* R0.9.5.4: XWLAN clock (seconds) */
        rc = SendFirmwareIoctl(hfile, &wp);
        if (rc != 0 || wp.ulStatus != MT7922_FW_IOCTL_STATUS_OK || wp.ulResult == 0UL) break;
        last = (int)wp.ulRxProbeStage;
        ++n;
        if (n > 4UL) break;
    }
    if (jobs) *jobs = n;
    return last;
}

/* R0.9.5.2 /XWLAND: background worker for XWLAN (start with DETACH after
 * /XWLANINIT). No log file; ends when the driver is no longer ready
 * (/LINKDOWN). Long jobs run here, never in the Workplace Shell. */
static int RunXwlanDaemon(void)
{
    static MT7922_FW_IOCTL_PACKET wp;
    HFILE hfile = 0;
    APIRET rc;
    MT7922_U32 jobs = 0UL;
    rc = OpenDriver(&hfile);
    if (rc != 0) { printf("XWLAND: Treiber nicht erreichbar (DosOpen=%lu)\n", (unsigned long)rc); return 8; }
    printf("XWLAND: XWLAN-Hintergrunddienst laeuft (Ende mit MT7922FWLOAD /LINKDOWN).\n");
    for (;;) {
        memset(&wp, 0, sizeof(wp));
        wp.ulMagic = MT7922_FW_IOCTL_MAGIC;
        wp.ulVersion = MT7922_FW_IOCTL_VERSION;
        wp.ulOperation = MT7922_FW_IOCTL_OP_XWLAN_WORK;
        wp.ulTimeoutMs = (MT7922_U32)time(NULL);   /* R0.9.5.4: XWLAN clock (seconds) */
        rc = SendFirmwareIoctl(hfile, &wp);
        if (rc != 0 || wp.ulStatus != MT7922_FW_IOCTL_STATUS_OK) break;
        if (wp.ulResult != 0UL) { ++jobs; DosSleep(20UL); }
        else DosSleep(200UL);
    }
    DosClose(hfile);
    printf("XWLAND: beendet nach %lu Auftraegen.\n", (unsigned long)jobs);
    return 0;
}

/* R0.9.5.2: wait until no XWLAN job is queued or running (the /XWLAND
 * worker may have taken it); at most about maxMs. */
static void XwWaitIdle(HFILE hfile, MT7922_U32 maxMs)
{
    MT7922_U32 t;
    for (t = 0UL; t < maxMs; t += 200UL) {
        memset(&gStaReq, 0, sizeof(gStaReq));
        gStaReq.ulMagic = MT7922_STA_MAGIC;
        (void)StaCallEx(hfile, MT7922_STA_OP_STATUS, "STATUS", 1);
        if (gStaRes.ulMagic != MT7922_STA_RESULT_MAGIC) return;
        if (gStaRes.ulXwJobPending == 0UL && (gStaRes.ulXwState & 16UL) == 0UL) return;
        DosSleep(200UL);
    }
}

static int RunGenMacTest(HFILE hfile)
{
    static unsigned char buf[8192];
    MT7922_U32 st, n, v, items, i, off;
    int bad = 0;
    printf("\nGENMAC-SCHNITTSTELLE (Kategorie 0x99):\n");
    st = GmCall(hfile, 0, 0xFFFFFF01UL, buf, 4UL, &n);
    v = Rd32(buf);
    printf("  ISWIRELESS: Status 0x%08lX Wert %lu\n", (unsigned long)st, (unsigned long)v);
    if (st != 0UL || v != 1UL) bad = 1;
    st = GmCall(hfile, 0, 0xFFFFFF09UL, buf, 4UL, &n);
    printf("  GenMAC-Version: Status 0x%08lX Wert 0x%08lX\n", (unsigned long)st, (unsigned long)Rd32(buf));
    if (st != 0UL) bad = 1;
    memset(buf, 0, 64);
    st = GmCall(hfile, 0, 0xFFFFFF08UL, buf, 32UL, &n);
    buf[31] = 0;
    printf("  NIF: Status 0x%08lX \"%s\"\n", (unsigned long)st, (char *)buf);
    st = GmCall(hfile, 0, 0xFFFFFF00UL, buf, 4UL, &n);
    printf("  LANNUMBER: Status 0x%08lX lan%lu\n", (unsigned long)st, (unsigned long)Rd32(buf));
    st = GmCall(hfile, 0, 0xFFFFFF02UL, buf, 4UL, &n);
    printf("  LINKSTATUS: Status 0x%08lX Wert %lu (2 = verbunden)\n", (unsigned long)st, (unsigned long)Rd32(buf));
    st = GmCall(hfile, 0, 0x01010101UL, buf, 6UL, &n);
    if (st == 0UL)
        printf("  MAC: %02X:%02X:%02X:%02X:%02X:%02X\n", buf[0], buf[1], buf[2], buf[3], buf[4], buf[5]);
    else {
        printf("  MAC: Status 0x%08lX (0xC0010011 = vorher MT7922FWLOAD /XWLANINIT ausfuehren)\n", (unsigned long)st);
        bad = 1;
    }
    st = GmCall(hfile, 1, 0x0D01011AUL, 0, 0UL, &n);
    if (st == 0UL) {
        MT7922_U32 jobs = 0UL;
        int wrc = XwDriveWork(hfile, &jobs);
        if (!jobs) XwWaitIdle(hfile, 30000UL);
        printf("  Scan-Auftrag: %s (rc %d)\n", jobs ? "ausgefuehrt" : "nicht noetig (Liste juenger als 30 s) oder vom Hintergrunddienst erledigt", wrc);
        if (jobs && wrc != 0) st = 0xC0000001UL;
    }
    printf("  BSSID_LIST_SCAN: Status 0x%08lX%s\n", (unsigned long)st,
           (st == 0UL) ? " (Scan gestartet oder Liste aktuell; hoechstens ein Scan je 30 s)" :
                         " (Fehler, Rueckgabewert in /LINKSTAT)");
    st = GmCall(hfile, 0, 0x0D010217UL, buf, sizeof(buf), &n);
    items = (st == 0UL) ? Rd32(buf) : 0UL;
    printf("  BSSID_LIST: Status 0x%08lX, %lu Netze, %lu Bytes\n", (unsigned long)st, (unsigned long)items, (unsigned long)n);
    off = 4UL;
    for (i = 0UL; i < items && off + 116UL <= n && off + 116UL <= sizeof(buf); ++i) {
        const unsigned char *it = buf + off;
        MT7922_U32 len = Rd32(it), sl = Rd32(it + 12), khz = Rd32(it + 72), k;
        char ss[33];
        if (sl > 32UL) sl = 32UL;
        for (k = 0UL; k < sl; ++k) ss[k] = (it[16 + k] >= 0x20 && it[16 + k] < 0x7F) ? (char)it[16 + k] : '.';
        ss[sl] = 0;
        printf("    %-32s %02X:%02X:%02X:%02X:%02X:%02X %4lu MHz %4ld dBm %s\n",
               sl ? ss : "(versteckt)", it[4], it[5], it[6], it[7], it[8], it[9],
               (unsigned long)(khz / 1000UL), (long)(int)Rd32(it + 52), Rd32(it + 48) ? "verschluesselt" : "offen");
        if (len < 116UL) break;
        off += len;
    }
    if (items == 0UL) bad = 1;
    printf("ERGEBNIS GMTEST: %s\n", bad ? "NICHT ERFOLGREICH" : "ERFOLGREICH - GenMAC-Schnittstelle antwortet, Netzliste vorhanden");
    return bad ? 3 : 0;
}

/* R0.9.5.2: the XWLAN connection path without XWLAN. MT7922FWLOAD plays
 * wpa_supplicant: SET SSID, EAPOL over the private OIDs 0C/0D/0E, keys with
 * OID_802_11_ADD_KEY. The passphrase comes from MT7922WPA.CFG (never logged). */
static int RunGenMacConnect(HFILE hfile)
{
    static MT7922_WPA_SUPPLICANT sup;
    static unsigned char buf[1700], reply[600], eth[700];
    char pass[80];
    MT7922_U32 st, n, v, rlen, tries, sent = 0UL, got = 0UL;
    unsigned char own[6], ap[6];
    int r, keysOk = 0;
    printf("\nVERBINDEN UEBER DIE GENMAC-SCHNITTSTELLE (wie XWLAN/wpa_supplicant): \"%s\"\n", gOptGmSsid);
    st = GmCall(hfile, 0, 0x01010101UL, own, 6UL, &n);
    if (st != 0UL) { printf("  MAC: Status 0x%08lX - vorher MT7922FWLOAD /XWLANINIT\n", (unsigned long)st); return 3; }
    if (ReadPassphrase(gOptGmSsid, pass, sizeof(pass)) != 0) return 3;
    memset(&sup, 0, sizeof(sup));
    r = mt7922_wpa_psk(pass, (const MT7922_FW_U8 *)gOptGmSsid, gOptGmSsidLen, sup.pmk);
    memset(pass, 0, sizeof(pass));
    if (r != 0) { printf("  Passphrase muss 8..63 Zeichen lang sein.\n"); return 3; }
    v = 7UL; (void)GmCall(hfile, 1, 0x0D010118UL, &v, 4UL, &n);       /* WPA2-PSK */
    v = 6UL; (void)GmCall(hfile, 1, 0x0D01011BUL, &v, 4UL, &n);       /* AES */
    v = 1UL; (void)GmCall(hfile, 1, 0xFFFFFF0BUL, &v, 4UL, &n);       /* EAPOL to us */
    memset(buf, 0, 36);
    buf[0] = (unsigned char)gOptGmSsidLen;
    memcpy(buf + 4, gOptGmSsid, gOptGmSsidLen);
    st = GmCall(hfile, 1, 0x0D010102UL, buf, 36UL, &n);
    if (st == 0UL) {
        MT7922_U32 jobs = 0UL;
        int wrc = XwDriveWork(hfile, &jobs);       /* if /XWLAND runs, it may have done it already */
        if (jobs && wrc != 0) st = 0xC0000001UL;
        if (jobs) printf("  Verbinden im Treiber: rc %d\n", wrc);
        else XwWaitIdle(hfile, 10000UL);
    }
    printf("  SET SSID: Status 0x%08lX\n", (unsigned long)st);
    PrintLastJoin(hfile);                          /* R0.9.5.3 */
    if (st != 0UL) {
        printf("  (0xC0000001: Netz nicht in der Liste, kein WPA2-PSK/CCMP oder Anmeldung fehlgeschlagen; Rueckgabewert in /LINKSTAT)\n");
        memset(&sup, 0, sizeof(sup));
        return 3;
    }
    st = GmCall(hfile, 0, 0x0D010101UL, ap, 6UL, &n);
    printf("  BSSID: Status 0x%08lX %02X:%02X:%02X:%02X:%02X:%02X\n", (unsigned long)st,
           ap[0], ap[1], ap[2], ap[3], ap[4], ap[5]);
    if (st != 0UL) { memset(&sup, 0, sizeof(sup)); return 3; }
    memcpy(sup.aa, ap, 6);
    memcpy(sup.spa, own, 6);
    MakeSnonce(sup.snonce);
    mt7922_wpa_default_rsn_ie(sup.rsn_ie);
    sup.rsn_ie_length = MT7922_WPA_RSN_IE_BYTES;
    for (tries = 0UL; tries < 150UL && !keysOk; ++tries) {
        st = GmCall(hfile, 0, 0xFFFFFF0CUL, &v, 4UL, &n);
        if (st != 0UL || v == 0UL) { DosSleep(100UL); continue; }
        st = GmCall(hfile, 0, 0xFFFFFF0DUL, buf, sizeof(buf), &n);
        if (st != 0UL || n < 18UL) { DosSleep(50UL); continue; }
        ++got;
        r = mt7922_wpa_supplicant_rx(&sup, buf + 14, n - 14UL, reply, sizeof(reply), &rlen);
        if (r == MT7922_WPA_RX_MSG2_READY || r == MT7922_WPA_RX_MSG4_READY) {
            memcpy(eth, ap, 6); memcpy(eth + 6, own, 6); eth[12] = 0x88; eth[13] = 0x8E;
            memcpy(eth + 14, reply, rlen);
            st = GmCall(hfile, 1, 0xFFFFFF0EUL, eth, 14UL + rlen, &n);
            ++sent;
            printf("  EAPOL %s gesendet: Status 0x%08lX\n", (r == MT7922_WPA_RX_MSG2_READY) ? "2/4" : "4/4",
                   (unsigned long)st);
            if (r == MT7922_WPA_RX_MSG4_READY && st == 0UL) {
                memset(buf, 0, 64);
                buf[0] = 48; buf[7] = 0xC0; buf[8] = 16; memcpy(buf + 12, ap, 6);   /* pairwise + transmit */
                memcpy(buf + 32, sup.ptk + 32, 16);
                st = GmCall(hfile, 1, 0x0D01011DUL, buf, 48UL, &n);
                printf("  ADD_KEY paarweise: Status 0x%08lX\n", (unsigned long)st);
                if (st == 0UL) {
                    memset(buf, 0, 64);
                    buf[0] = (unsigned char)(32UL + sup.gtk_length);
                    buf[4] = (unsigned char)sup.gtk_index;
                    buf[8] = (unsigned char)sup.gtk_length;
                    memset(buf + 12, 0xFF, 6);
                    memcpy(buf + 32, sup.gtk, sup.gtk_length);
                    st = GmCall(hfile, 1, 0x0D01011DUL, buf, 32UL + sup.gtk_length, &n);
                    printf("  ADD_KEY Gruppe (Index %lu): Status 0x%08lX\n", (unsigned long)sup.gtk_index, (unsigned long)st);
                    if (st == 0UL) {
                        keysOk = 1;
                        /* R0.9.5.2: the driver renews the group key itself */
                        memset(&gStaReq, 0, sizeof(gStaReq));
                        gStaReq.ulMagic = MT7922_STA_MAGIC;
                        memcpy(gStaReq.key, sup.ptk, 32);
                        memcpy(gStaReq.data, sup.replay, 8);
                        gStaReq.ulDataLength = 8UL;
                        (void)StaCall(hfile, MT7922_STA_OP_REKEY_KEYS, "REKEY");
                        memset(gStaReq.key, 0, sizeof(gStaReq.key));
                    }
                }
                memset(buf, 0, 64);
            }
        } else if (r < 0) {
            printf("  EAPOL-Nachricht abgelehnt (rc %d)\n", r);
        }
    }
    memset(&sup, 0, sizeof(sup));
    st = GmCall(hfile, 0, 0xFFFFFF02UL, &v, 4UL, &n);
    printf("  EAPOL empfangen=%lu gesendet=%lu, LINKSTATUS=%lu\n", (unsigned long)got, (unsigned long)sent, (unsigned long)v);
    gStaReq.ulMagic = MT7922_STA_MAGIC;
    (void)StaCall(hfile, MT7922_STA_OP_STATUS, "STATUS");
    PrintLinkCounters("GenMAC");
    printf("ERGEBNIS GMCONNECT \"%s\": %s\n", gOptGmSsid,
           (keysOk && gStaRes.ulLinkState == MT7922_STA_LINK_UP) ?
           "ERFOLGREICH (WPA2 ueber die GenMAC-Schnittstelle, Verbindung im Treiber)" : "NICHT ERFOLGREICH");
    return (keysOk && gStaRes.ulLinkState == MT7922_STA_LINK_UP) ? 0 : 3;
}

static int RunGenMacDisconnect(HFILE hfile)
{
    MT7922_U32 st, n, v = 0UL;
    printf("\nTRENNEN UEBER DIE GENMAC-SCHNITTSTELLE: OID_802_11_DISASSOCIATE\n");
    st = GmCall(hfile, 1, 0x0D010115UL, &v, 4UL, &n);
    (void)GmCall(hfile, 0, 0xFFFFFF02UL, &v, 4UL, &n);
    printf("ERGEBNIS GMDISCONNECT: Status 0x%08lX, LINKSTATUS=%lu (%s)\n", (unsigned long)st, (unsigned long)v,
           v == 0UL ? "getrennt; Treiber bleibt fuer XWLAN bereit" : "noch verbunden");
    return (st == 0UL && v == 0UL) ? 0 : 3;
}

/* R0.9.4.0: /LINKSTAT and /LINKDOWN talk to a link kept by an earlier
 * /CONNECT /LINKUP run; no PCI probe, no DMA init, no firmware upload. */
static int RunLinkOnly(void)
{
    HFILE hfile = 0;
    ULONG action = 0;
    APIRET rc;
    MT7922_U32 pingOk = 0UL, pingNoRoc = 0UL;
    int result = 0;
    (void)action;
    rc = OpenDriver(&hfile);
    if (rc != 0) {
        printf("MT7922$/WRND32$ kann nicht geoeffnet werden: DosOpen=%lu\n", (unsigned long)rc);
        return 8;
    }
    if (gOptGmTest) { result = RunGenMacTest(hfile); DosClose(hfile); return result; }
    if (gOptGmConnect) { result = RunGenMacConnect(hfile); DosClose(hfile); return result; }
    if (gOptGmDisconnect) { result = RunGenMacDisconnect(hfile); DosClose(hfile); return result; }
    memset(&gStaReq, 0, sizeof(gStaReq));
    gStaReq.ulMagic = MT7922_STA_MAGIC;
    if (gOptLinkStat) {
        if (gOptWaitSeconds != 0UL) {
            printf("Warte %lu s (der Treiber bedient die Verbindung allein) ...\n",
                   (unsigned long)gOptWaitSeconds);
            DosSleep(gOptWaitSeconds * 1000UL);
        }
        printf("\nGEHALTENE VERBINDUNG / NDIS-ZUSTAND:\n");
        ApplyTune(hfile);                                /* R0.9.6.0/R0.9.6.1: on a held link */
        if (gOptTempo != 0UL) {                          /* R0.9.7.0: throughput over gOptTempo s */
            MT7922_U32 rx0, tx0, rf0, tf0, full0, filt0, prio0, t0, t1, ms, bp0, lr0;
            gStaReq.ulFlags = 0UL;
            (void)StaCall(hfile, MT7922_STA_OP_STATUS, "STATUS");
            rx0 = gStaRes.ulNdisRxBytes; tx0 = gStaRes.ulNdisTxBytes;
            rf0 = gStaRes.ulRxEthDelivered; tf0 = gStaRes.ulDataTxFrames;
            full0 = gStaRes.ulRxDropFull; filt0 = gStaRes.ulRxFiltered; prio0 = gStaRes.ulRxDropGroupPrio;
            bp0 = gStaRes.ulRxBackpressure; lr0 = gStaRes.ulLinkRounds;
            t0 = MsNow();
            printf("TEMPOMESSUNG: %lu s - jetzt laufenden Download nicht unterbrechen ...\n",
                   (unsigned long)gOptTempo);
            DosSleep(gOptTempo * 1000UL);
            (void)StaCall(hfile, MT7922_STA_OP_STATUS, "STATUS");
            t1 = MsNow();
            ms = (t1 > t0) ? (t1 - t0) : 1UL;
            printf("  Empfang: %lu KB in %lu ms = %lu KB/s (%lu kbit/s), %lu Frames an TCP/IP\n",
                   (unsigned long)((gStaRes.ulNdisRxBytes - rx0) / 1024UL), (unsigned long)ms,
                   (unsigned long)(((gStaRes.ulNdisRxBytes - rx0) / ms) * 1000UL / 1024UL),
                   (unsigned long)(((gStaRes.ulNdisRxBytes - rx0) / ms) * 8UL),
                   (unsigned long)(gStaRes.ulRxEthDelivered - rf0));
            printf("  Senden:  %lu KB = %lu KB/s, %lu Frames | verworfen: Puffer voll=%lu Vorfilter=%lu Unicast-Vorrang=%lu\n",
                   (unsigned long)((gStaRes.ulNdisTxBytes - tx0) / 1024UL),
                   (unsigned long)(((gStaRes.ulNdisTxBytes - tx0) / ms) * 1000UL / 1024UL),
                   (unsigned long)(gStaRes.ulDataTxFrames - tf0),
                   (unsigned long)(gStaRes.ulRxDropFull - full0), (unsigned long)(gStaRes.ulRxFiltered - filt0),
                   (unsigned long)(gStaRes.ulRxDropGroupPrio - prio0));
            printf("  Rueckstau-Ereignisse=%lu, Zusatzrunden=%lu\n",
                   (unsigned long)(gStaRes.ulRxBackpressure - bp0), (unsigned long)(gStaRes.ulLinkRounds - lr0));
            printf("ERGEBNIS TEMPO: %lu KB/s Empfang, %lu KB/s Senden\n",
                   (unsigned long)(((gStaRes.ulNdisRxBytes - rx0) / ms) * 1000UL / 1024UL),
                   (unsigned long)(((gStaRes.ulNdisTxBytes - tx0) / ms) * 1000UL / 1024UL));
        }
        gStaReq.ulFlags = gOptNdisLk;
        (void)StaCall(hfile, MT7922_STA_OP_STATUS, "STATUS");
        gStaReq.ulFlags = 0UL;
        if (gOptNdisLk != 0UL)
            printf("  NDIS-Lookahead-Reihenfolge jetzt: %s\n", (gStaRes.ulNdisCfgFlags & 0x1000UL) ? "STANDARD (BytesAvail, FrameSize)" : "ALT (FrameSize, BytesAvail) - nur Diagnose");
        FetchSpeed(hfile); PrintLinkCounters("Link"); PrintSpeed("Link");
        PrintLastJoin(hfile);                      /* R0.9.5.3 */
        if (gStaRes.ulSessionActive == 0UL || gStaRes.ulLinkState != MT7922_STA_LINK_UP) {
            printf("ERGEBNIS LINKSTAT: keine aktive Verbindung im Treiber.\n");
            result = 3;
        } else {
            printf("ERGEBNIS LINKSTAT: Verbindung aktiv, Hintergrunddienst %s, %lu Takte, %lu Ethernet-Frames empfangen.\n",
                   gStaRes.ulPersistent ? "aktiv" : "AUS", (unsigned long)gStaRes.ulServiceTicks,
                   (unsigned long)gStaRes.ulRxEthQueued);
            if (gStaRes.ulDeauthSeen) {
                printf("WARNUNG: Der AP hat die Verbindung beendet (Grund %lu).\n",
                       (unsigned long)gStaRes.ulDeauthReason);
                result = 3;
            } else if (gStaRes.ulLinkLost) {             /* R0.9.7.0: for WLANAUTO.CMD */
                printf("WARNUNG: AP nicht mehr erreichbar (keine ACKs) - neu verbinden.\n");
                result = 4;
            }
            if (gOptDhcp && result == 0) {
                memcpy(gOwnMac, gStaRes.ownMac, 6);
                gOwnMacValid = 1;
                gStaReq.ulFlags = MT7922_STA_FLAG_FLUSH_RX;
                (void)StaCall(hfile, MT7922_STA_OP_STATUS, "LEEREN");
                gStaReq.ulFlags = 0UL;
                printf("Datenpfad ueber die gehaltene Verbindung (neuer Prozess):\n");
                if (RunIpTest(hfile, &pingOk, &pingNoRoc) != 0 || pingNoRoc == 0UL) result = 3;
                printf("ERGEBNIS DATENPFAD UEBER GEHALTENE VERBINDUNG: %s - Ping %lu/4 und %lu/4\n",
                       result == 0 ? "ERFOLGREICH" : "NICHT ERFOLGREICH",
                       (unsigned long)pingOk, (unsigned long)pingNoRoc);
            }
        }
    } else {
        printf("\nVERBINDUNG ABBAUEN:\n");
        (void)StaCall(hfile, MT7922_STA_OP_STATUS, "STATUS");
        if (!gStaRes.ulSessionActive && !gStaRes.ulPersistent)      /* R0.9.9.9 */
            printf("Hinweis: keine Verbindung gehalten (z. B. nach Funk ein / /FWONLY) - es wird nur WFDMA gestoppt.\n");
        FetchSpeed(hfile); PrintLinkCounters("vorher"); PrintSpeed("vorher");
        (void)StaCall(hfile, MT7922_STA_OP_STOP, "STOP");
        if (StopDma(hfile) != 0) {
            printf("WARNUNG: DMA_STOP nicht bestaetigt.\n");
            result = 9;
        } else {
            printf("ERGEBNIS LINKDOWN: Verbindung abgemeldet, WFDMA gestoppt.\n");
        }
    }
    DosClose(hfile);
    return result;
}

/* 1.0: work in the program's own folder, so RUN=, STARTUP.CMD and the
 * manager find firmware, MT7922WPA.CFG and write the log in the same place,
 * whatever the current directory of the caller is. */
static void GoHome(void)
{
    PTIB ptib;
    PPIB ppib;
    char path[260];
    char *cut;
    if (DosGetInfoBlocks(&ptib, &ppib) != 0) return;
    if (DosQueryModuleName(ppib->pib_hmte, sizeof(path), path) != 0) return;
    cut = strrchr(path, '\\');
    if (cut == 0) return;
    if (cut == path + 2) cut[1] = 0; else *cut = 0;   /* "C:\" stays a root */
    if (path[1] == ':') (void)DosSetDefaultDisk((ULONG)(UpperChar((unsigned char)path[0]) - 'A' + 1));
    (void)DosSetCurrentDir(path);
}

/* 1.0: firmware next to the package (..\firmware), in the program folder
 * (firmware\ or mediatek\) - the first file that exists wins. */
static const char *FwPath(const char *name, char *buf)
{
    static const char *dirs[3] = { "..\\firmware\\mediatek\\", "firmware\\mediatek\\", "mediatek\\" };
    int i;
    FILE *f;
    for (i = 0; i < 3; ++i) {
        strcpy(buf, dirs[i]);
        strcat(buf, name);
        f = fopen(buf, "rb");
        if (f != 0) { fclose(f); return buf; }
    }
    strcpy(buf, dirs[0]);
    strcat(buf, name);
    return buf;
}

int main(int argc, char **argv)
{
    const char *patchPath;
    const char *ramPath;
    MT7922_FW_U8 *patch;
    MT7922_FW_U8 *ram;
    MT7922_FW_U32 patchLength;
    MT7922_FW_U32 ramLength;
    MT7922_FW_IMAGE_INFO patchInfo;
    MT7922_FW_IMAGE_INFO ramInfo;
    MT7922_FW_TRANSPORT transport;
    MT7922_PCI_DIAG_PACKET dmaPacket;
    MT7922_PCI_DIAG_PACKET barPacket;
    HFILE hfile;
    ULONG action = 0UL;
    APIRET rc;
    int downloadRc;
    int firmwareAlreadyReady;
    int scanFound;
    MT7922_U32 firmwareReadyRegister;
    char token[32];
    static char patchBuf[96], ramBuf[96];

    GoHome();                                     /* 1.0 */
    {
        int k;
        for (k = 1; k < argc; ++k)
            if ((argv[k][0] == '/' || argv[k][0] == '-') && OptionIs(argv[k] + 1, "NOLOG")) gNoLog = 1;
    }
    {
        int k;
        for (k = 1; k < argc; ++k)
            if ((argv[k][0] == '/' || argv[k][0] == '-') && OptionIs(argv[k] + 1, "XWLAND"))
                return RunXwlanDaemon();          /* R0.9.5.2: no log file */
    }
    LogStart();
    printf("Protokoll: %s (wird bei jedem Start neu angelegt)\n", MT7922_LOG_FILE);
    {
        int k;
        for (k = 1; k < argc; ++k)
            if ((argv[k][0] == '/' || argv[k][0] == '-') && OptionIs(argv[k] + 1, "SAETEST")) {
                unsigned long t0 = MsNow();                /* R0.9.9.3: crypto check only */
                int st = mt7922_sae_selftest();
                printf("ERGEBNIS SAE-SELBSTTEST (WPA3, IEEE 802.11-2020 Anhang J.10 und H2E): %s (%lu ms)\n",
                       st == 0 ? "BESTANDEN" : "FEHLGESCHLAGEN", MsNow() - t0);
                return FinishProgram(st == 0 ? 0 : 1);
            }
    }
    patchPath = FwPath("WIFI_MT7922_patch_mcu_1_1_hdr.bin", patchBuf);   /* 1.0 */
    ramPath = FwPath("WIFI_RAM_CODE_MT7922_1.bin", ramBuf);
    {
        int argi;
        int positional;
        positional = 0;
        for (argi = 1; argi < argc; ++argi) {
            const char *a;
            a = argv[argi];
            if (a[0] == '/' || a[0] == '-') {
                if (OptionIs(a + 1, "EFUSE")) gOptReadEfuse = 1;
                else if (OptionIs(a + 1, "YES")) gOptYes = 1;
                else if (OptionIs(a + 1, "CHSW")) gOptScanFlags |= MT7922_SCAN_FLAG_LEGACY_CHANNEL_SWITCH;
                else if (OptionIs(a + 1, "NOREASSERT")) gOptScanFlags |= MT7922_SCAN_FLAG_NO_SNIFFER_REASSERT;
                else if (OptionIs(a + 1, "5GFIRST")) gOptScanFlags |= MT7922_SCAN_FLAG_5GHZ_FIRST;
                else if (OptionIs(a + 1, "NODOMAIN")) gOptScanFlags |= MT7922_SCAN_FLAG_NO_CHAN_DOMAIN;
                else if (OptionPrefix(a + 1, "Q17TEST")) {
                    gOptQ17TestCount = OptionValue(a + 1 + 7, 400UL);
                    if (gOptQ17TestCount < 1UL || gOptQ17TestCount > 5000UL) gOptQ17TestCount = 400UL;
                } else if (OptionPrefix(a + 1, "Q17REBASE")) {
                    gOptQ17Rebase = OptionValue(a + 1 + 9, 192UL);
                    if (gOptQ17Rebase < MT7922_Q17_REBASE_MIN_THRESHOLD ||
                        gOptQ17Rebase > MT7922_Q17_REBASE_MAX_THRESHOLD) gOptQ17Rebase = 192UL;
                } else if (OptionPrefix(a + 1, "CONNECT") && a[8] == ':' && a[9] == '*' && a[10] == 0) {
                    gOptAuto = 1;                 /* R0.9.7.0: chosen after the scan */
                    gOptConnect = 1;
                    gOptTxSsid[0] = 0;
                    gOptTxSsidLen = 0UL;
                } else if (OptionIs(a + 1, "AUTORATE") || OptionIs(a + 1, "AUTORATE:1")) {
                    gOptAutoRate = 1; gTuneSet |= MT7922_STA_TUNE_AUTORATE; gTuneVal |= MT7922_STA_TUNE_AUTORATE;
                } else if (OptionIs(a + 1, "AUTORATE:0")) {
                    gOptAutoRate = 0; gTuneSet |= MT7922_STA_TUNE_AUTORATE; gTuneVal &= ~MT7922_STA_TUNE_AUTORATE;
                } else if (OptionIs(a + 1, "RXFILTER") || OptionIs(a + 1, "RXFILTER:1")) {
                    gTuneSet |= MT7922_STA_TUNE_RXFILTER; gTuneVal |= MT7922_STA_TUNE_RXFILTER;
                } else if (OptionIs(a + 1, "RXFILTER:0")) {
                    gTuneSet |= MT7922_STA_TUNE_RXFILTER; gTuneVal &= ~MT7922_STA_TUNE_RXFILTER;
                } else if (OptionIs(a + 1, "UCPRIO") || OptionIs(a + 1, "UCPRIO:1")) {
                    gTuneSet |= MT7922_STA_TUNE_UCPRIO; gTuneVal |= MT7922_STA_TUNE_UCPRIO;
                } else if (OptionIs(a + 1, "UCPRIO:0")) {
                    gTuneSet |= MT7922_STA_TUNE_UCPRIO; gTuneVal &= ~MT7922_STA_TUNE_UCPRIO;
                } else if (OptionIs(a + 1, "IRQ") || OptionIs(a + 1, "IRQ:MSI") ||
                           OptionIs(a + 1, "IRQ:B")) {   /* R0.9.9.0: convention B is the G14-proven default */
                    gOptIrq = (int)(MT7922_STA_IRQ_ON | MT7922_STA_IRQ_INVERT);
                } else if (OptionIs(a + 1, "IRQ:A")) {         /* R0.9.9.0: old convention, diagnosis only */
                    gOptIrq = (int)MT7922_STA_IRQ_ON;
                } else if (OptionIs(a + 1, "IRQ:INTXA")) {
                    gOptIrq = (int)(MT7922_STA_IRQ_ON | MT7922_STA_IRQ_INTX);
                } else if (OptionIs(a + 1, "IRQ:INTX") || OptionIs(a + 1, "IRQ:INTXB")) {
                    gOptIrq = (int)(MT7922_STA_IRQ_ON | MT7922_STA_IRQ_INTX | MT7922_STA_IRQ_INVERT);
                } else if (OptionIs(a + 1, "IRQ:AUS") || OptionIs(a + 1, "IRQ:0")) {
                    gOptIrq = 0;
                } else if (OptionIs(a + 1, "FWONLY")) {         /* R0.9.9.2 */
                    gOptFwOnly = 1;
                    gOptYes = 1;
                } else if (OptionIs(a + 1, "HT")) {             /* R0.9.9.2 */
                    gOptHt = 1; gOptPhyGiven = 1;
                } else if (OptionIs(a + 1, "VHT")) {            /* R0.9.9.7 */
                    gOptVht = 1; gOptHt = 1; gOptPhyGiven = 1;
                } else if (OptionIs(a + 1, "WMM")) {
                    gOptWmm = 1; gOptPhyGiven = 1;
                } else if (OptionIs(a + 1, "BA")) {
                    gOptBa = 1; gOptPhyGiven = 1;
                } else if (OptionIs(a + 1, "BATX")) {
                    gOptBaTx = 1; gOptPhyGiven = 1;
                } else if (OptionIs(a + 1, "BASIS") || OptionIs(a + 1, "STUFE:BASIS") ||
                           OptionIs(a + 1, "STUFE:STANDARD") || OptionIs(a + 1, "STUFE:1")) {
                    gOptStufe = 1;                             /* R0.9.9.8: old a/g path, WBINVD */
                } else if (OptionIs(a + 1, "STUFE:SCHNELL") || OptionIs(a + 1, "STUFE:2")) {
                    gOptStufe = 2;                             /* R0.9.9.8: HT + WMM + Block-Ack receive */
                } else if (OptionIs(a + 1, "STUFE:TURBO") || OptionIs(a + 1, "STUFE:3")) {
                    gOptStufe = 3;
                } else if (OptionIs(a + 1, "BW20")) {
                    gOptBw20 = 1;
                } else if (OptionIs(a + 1, "HE:0") || OptionIs(a + 1, "WLAN6:0")) {
                    gOptHe = -1;                               /* R0.9.13.1: no 802.11ax even in TURBO */
                } else if (OptionIs(a + 1, "HE") || OptionIs(a + 1, "WLAN6")) {
                    gOptHe = 1;                                /* R0.9.13.0 */
                } else if (OptionPrefix(a + 1, "KANAL") && a[6] == ':') {
                    gOptKanal = OptionValue(a + 1 + 5, 0UL);   /* 1.0 Test 2: quick connect channel */
                    if (gOptKanal > 196UL) gOptKanal = 0UL;
                } else if (OptionIs(a + 1, "WAKERX:0")) {
                    gOptIrqExtra |= (int)MT7922_STA_IRQ_NOWAKE;   /* 1.0 Test 3: Linux wake path off */
                } else if (OptionIs(a + 1, "RXWACHE:0")) {
                    gOptIrqExtra |= (int)MT7922_STA_IRQ_NORXWD;   /* 1.0 Test 3: stall watchdog off */
                } else if (OptionIs(a + 1, "L1:0")) {
                    gOptIrqExtra |= (int)MT7922_STA_IRQ_NOL1;     /* 1.0 Test 3: PCIe ASPM L1 off (opt-in) */
                } else if (OptionIs(a + 1, "DIAG")) {
                    gOptDiag = 1;                              /* 1.0 Test 2: full detail */
                } else if (OptionIs(a + 1, "VOLLSCAN")) {
                    gOptVollscan = 1;                          /* 1.0 Test 2: never quick connect */
                } else if (OptionIs(a + 1, "ALTBSS")) {
                    gOptAltBss = 1;                            /* R0.9.13.0 */
                } else if (OptionIs(a + 1, "KOHAERENT") || OptionIs(a + 1, "KOHAERENT:1")) {
                    gTuneSet |= MT7922_STA_TUNE_COHERENT; gTuneVal |= MT7922_STA_TUNE_COHERENT;
                } else if (OptionIs(a + 1, "KOHAERENT:0")) {
                    gTuneSet |= MT7922_STA_TUNE_COHERENT; gTuneVal &= ~MT7922_STA_TUNE_COHERENT;
                } else if (OptionIs(a + 1, "GANZRAHMEN") || OptionIs(a + 1, "GANZRAHMEN:1")) {
                    gTuneSet |= MT7922_STA_TUNE_FULLLOOK; gTuneVal |= MT7922_STA_TUNE_FULLLOOK;
                } else if (OptionIs(a + 1, "GANZRAHMEN:0")) {
                    gTuneSet |= MT7922_STA_TUNE_FULLLOOK; gTuneVal &= ~MT7922_STA_TUNE_FULLLOOK;
                } else if (OptionIs(a + 1, "TURBO")) {          /* R0.9.9.7: everything for speed */
                    gOptHt = gOptVht = gOptBa = gOptBaTx = 1; gOptPhyGiven = 1; gOptStufe = 3;
                    if (gOptHe >= 0) gOptHe = 1;               /* R0.9.13.1: WLAN 6 proven on the G14 */
                    gTuneSet |= MT7922_STA_TUNE_AUTORATE | MT7922_STA_TUNE_COHERENT | MT7922_STA_TUNE_FULLLOOK;
                    gTuneVal |= MT7922_STA_TUNE_AUTORATE | MT7922_STA_TUNE_COHERENT | MT7922_STA_TUNE_FULLLOOK;
                } else if (OptionIs(a + 1, "WPA3")) {           /* R0.9.9.3 */
                    gOptWpa = 3;
                } else if (OptionIs(a + 1, "WPA2")) {
                    gOptWpa = 2;
                } else if (OptionIs(a + 1, "H2E")) {            /* R0.9.9.4 */
                    gOptH2e = 1;
                } else if (OptionIs(a + 1, "WACH") || OptionIs(a + 1, "WACH:1")) {   /* R0.9.8.0 */
                    gOptPower = 1;
                } else if (OptionIs(a + 1, "WACH:0")) {
                    gOptPower = 0;
                } else if (OptionIs(a + 1, "SCHNELL")) {       /* R0.9.6.1: all tuning on */
                    gOptAutoRate = 1;
                    gOptPower = 1;                             /* R0.9.8.0 */
                    gTuneSet = MT7922_STA_TUNE_AUTORATE | MT7922_STA_TUNE_RXFILTER | MT7922_STA_TUNE_UCPRIO;
                    gTuneVal = gTuneSet;
                } else if (OptionPrefix(a + 1, "TEMPO") && a[6] == ':') {
                    gOptTempo = OptionValue(a + 1 + 5, 20UL);
                    if (gOptTempo == 0UL || gOptTempo > 600UL) gOptTempo = 20UL;
                    gOptLinkStat = 1;
                } else if (OptionPrefix(a + 1, "CONNECT") && a[8] == ':' && a[9] != 0) {
                    MT7922_U32 n;
                    for (n = 0UL; a[9 + n] != 0 && n < 32UL; ++n) gOptTxSsid[n] = a[9 + n];
                    gOptTxSsid[n] = 0;
                    gOptTxSsidLen = n;
                    gOptConnect = 1;
                } else if (OptionIs(a + 1, "DHCP")) {
                    gOptDhcp = 1;
                } else if (OptionIs(a + 1, "LINKUP")) {
                    gOptLinkUp = 1;
                } else if (OptionIs(a + 1, "NOLOG")) {
                    gNoLog = 1;                                /* 1.0: handled before the log opens */
                } else if (OptionIs(a + 1, "BOOT")) {           /* 1.0: firmware only, no questions */
                    gOptBoot = 1; gOptYes = 1; gOptFwOnly = 1;
                } else if (OptionPrefix(a + 1, "BOOT") && a[5] == ':' && a[6] != 0) {
                    MT7922_U32 n;                              /* 1.0: /BOOT:* or /BOOT:SSID - connect and keep */
                    gOptBoot = 1; gOptYes = 1; gOptConnect = 1; gOptLinkUp = 1;
                    if (a[6] == '*' && a[7] == 0) { gOptAuto = 1; gOptTxSsid[0] = 0; gOptTxSsidLen = 0UL; }
                    else {
                        for (n = 0UL; a[6 + n] != 0 && n < 32UL; ++n) gOptTxSsid[n] = a[6 + n];
                        gOptTxSsid[n] = 0;
                        gOptTxSsidLen = n;
                    }
                } else if (OptionIs(a + 1, "LINKSTAT")) {
                    gOptLinkStat = 1;
                } else if (OptionIs(a + 1, "NDISLK:STANDARD")) {
                    gOptNdisLk = MT7922_STA_FLAG_NDIS_LK_STANDARD;
                } else if (OptionIs(a + 1, "NDISLK:ALT")) {
                    gOptNdisLk = MT7922_STA_FLAG_NDIS_LK_ALT;
                } else if (OptionIs(a + 1, "LINKDOWN")) {
                    gOptLinkDown = 1;
                } else if (OptionIs(a + 1, "XWLANINIT")) {
                    gOptXwlanInit = 1;
                } else if (OptionIs(a + 1, "GMTEST")) {
                    gOptGmTest = 1;
                } else if (OptionPrefix(a + 1, "GMCONNECT") && a[10] == ':' && a[11] != 0) {
                    MT7922_U32 n;
                    for (n = 0UL; a[11 + n] != 0 && n < 32UL; ++n) gOptGmSsid[n] = a[11 + n];
                    gOptGmSsid[n] = 0;
                    gOptGmSsidLen = n;
                    gOptGmConnect = 1;
                } else if (OptionIs(a + 1, "GMDISCONNECT")) {
                    gOptGmDisconnect = 1;
                } else if (OptionPrefix(a + 1, "WAIT")) {
                    gOptWaitSeconds = OptionValue(a + 1 + 4, 0UL);
                    if (gOptWaitSeconds > 3600UL) gOptWaitSeconds = 3600UL;
                } else if (OptionPrefix(a + 1, "STAY")) {
                    gOptStaySeconds = OptionValue(a + 1 + 4, 20UL);
                    if (gOptStaySeconds > 100UL) gOptStaySeconds = 100UL;
                } else if (OptionPrefix(a + 1, "TXPROBE") && a[8] == ':' && a[9] != 0) {
                    MT7922_U32 n;
                    for (n = 0UL; a[9 + n] != 0 && n < 32UL; ++n) gOptTxSsid[n] = a[9 + n];
                    gOptTxSsid[n] = 0;
                    gOptTxSsidLen = n;
                } else if (OptionIs(a + 1, "TXINJECT")) gOptTxInject = 1;
                else if (OptionIs(a + 1, "TXBSSID")) gOptTxBssid = 1;
                else if (OptionPrefix(a + 1, "TXBAND")) {
                    gOptTxBand = OptionValue(a + 1 + 6, 0UL);
                    if (gOptTxBand != 2UL && gOptTxBand != 5UL) gOptTxBand = 0UL;
                }
                else if (OptionPrefix(a + 1, "TXCH")) {
                    gOptTxChannel = OptionValue(a + 1 + 4, 0UL);
                    if (!IsValidRxProbeChannel((int)gOptTxChannel)) gOptTxChannel = 0UL;
                } else if (OptionPrefix(a + 1, "TXCOUNT")) {
                    gOptTxCount = OptionValue(a + 1 + 7, 3UL);
                    if (gOptTxCount < 1UL || gOptTxCount > 5UL) gOptTxCount = 3UL;
                } else {
                    printf("Unbekannte Option: %s\n", a);
                    PrintUsage();
                    return FinishProgram(1);
                }
            } else if (positional == 0) { patchPath = a; ++positional; }
            else if (positional == 1) { ramPath = a; ++positional; }
            else {
                printf("Zu viele Dateiargumente: %s\n", a);
                PrintUsage();
                return FinishProgram(1);
            }
        }
    }
    /* R0.9.9.8: a new connection uses the tempo level; TURBO is the default since
     * R0.9.9.7 ran it stable on the G14 (VHT80, 2 streams, Block-Ack both ways).
     * Explicit /HT /VHT /WMM /BA /BATX keep their meaning; /BASIS restores the old path.
     * Explicit /KOHAERENT:x /GANZRAHMEN:x /AUTORATE:x always win over the level. */
    if (gOptConnect && !gOptPhyGiven && gOptStufe >= 2) {
        gOptHt = 1; gOptBa = 1;
        if (gOptStufe >= 3) {
            MT7922_U32 add = 0UL;
            gOptVht = 1; gOptBaTx = 1;
            if (gOptHe >= 0) gOptHe = 1;               /* R0.9.13.1: TURBO asks for 802.11ax (G14 26.11.2026: 60 Mbit/s) */
            if ((gTuneSet & MT7922_STA_TUNE_COHERENT) == 0UL) add |= MT7922_STA_TUNE_COHERENT;
            if ((gTuneSet & MT7922_STA_TUNE_FULLLOOK) == 0UL) add |= MT7922_STA_TUNE_FULLLOOK;
            if ((gTuneSet & MT7922_STA_TUNE_AUTORATE) == 0UL) add |= MT7922_STA_TUNE_AUTORATE;
            gTuneSet |= add; gTuneVal |= add;
        }
    }
    if (gOptAuto) {                                      /* R0.9.7.0 */
        LoadCfgSsids();
        printf("Automatische Netzwahl (/CONNECT:*): %d Netze in MT7922WPA.CFG.\n", gCfgSsidCount);
    }
    printf("Optionen: EFUSE-Blocklesen=%s YES=%d Scan-Flags=0x%lX Q17TEST=%lu Q17REBASE=%lu\n",
           gOptReadEfuse ? "ja" : "nein", gOptYes, (unsigned long)gOptScanFlags,
           (unsigned long)gOptQ17TestCount, (unsigned long)gOptQ17Rebase);
    if (gOptTxSsidLen != 0UL)
        printf("Optionen: STUFE=%s LINKUP=%s DHCP=%s %s=\"%s\" Modus=%s BSSID/RLM=%s TXBAND=%lu TXCH=%lu TXCOUNT=%lu\n", gOptPhyGiven ? "einzeln" : (gOptStufe == 1 ? "BASIS" : (gOptStufe == 2 ? "SCHNELL" : "TURBO")), gOptLinkUp ? "ja" : "nein", gOptDhcp ? "ja" : "nein", gOptConnect ? "CONNECT" : "TXPROBE", gOptTxSsid,
               gOptTxInject ? "INJECT" : "STATION", gOptTxBssid ? "ja" : "nein",
               (unsigned long)gOptTxBand, (unsigned long)gOptTxChannel,
               (unsigned long)gOptTxCount);
    printf("Patch-Datei: %s\n", patchPath);
    printf("RAM-Datei:   %s\n", ramPath);
    patch = 0;
    ram = 0;
    hfile = 0;
    scanFound = 0;

    printf("MT7922 Firmware Loader 1.0 Test 3 - Scan, WPA2/WPA3-Verbindung, verschluesselter Datenpfad\n");
    printf("Target: MediaTek 14C3:0616 / ASUS subsystem 105B:E0DF\n");
    printf("Transport: MCU-WM TX q17, FW_SCATTER TX q16, RX-event q0 pre-FW / MCU-WA RX ring4 post-FW\n");
    printf("Order: PCIe LPCTL / ASIC / WFSYS reset / DMA rings / TOP driver-own / L0s disable / MCU\n\n");
    printf("Hinweis: DMA nutzt die physischen Adressen von D32AllocMem; die AMD-IOMMU wird vorher geprueft.\n\n");


    if (gOptLinkStat || gOptLinkDown || gOptGmTest || gOptGmConnect || gOptGmDisconnect)
        return FinishProgram(RunLinkOnly());
    patch = ReadFile(patchPath, &patchLength);
    if (patch == 0) { printf("Patchdatei nicht lesbar: %s\n", patchPath); return FinishProgram(2); }
    ram = ReadFile(ramPath, &ramLength);
    if (ram == 0) {
        printf("RAM-Datei nicht lesbar: %s\n", ramPath);
        free(patch); return FinishProgram(3);
    }
    if (mt7922_fw_parse_patch(patch, patchLength, &patchInfo) != 0 ||
        mt7922_fw_parse_ram(ram, ramLength, &ramInfo) != 0) {
        printf("Firmwareformat konnte nicht validiert werden.\n");
        free(patch); free(ram); return FinishProgram(4);
    }
    if (patchInfo.crc32 != 0x4593F5A5UL || ramInfo.crc32 != 0x2144DF1CUL) {
        printf("Firmware-CRC stimmt nicht mit den geprueften Dateien ueberein.\n");
        free(patch); free(ram); return FinishProgram(5);
    }
    printf("Patch: %lu Bytes CRC32=%08lX Version=%s\n",
           (unsigned long)patchLength, (unsigned long)patchInfo.crc32,
           patchInfo.version);
    printf("WM RAM: %lu Bytes CRC32=%08lX Version=%s Build=%s\n",
           (unsigned long)ramLength, (unsigned long)ramInfo.crc32,
           ramInfo.version, ramInfo.build_date);
    printf("Transferdaten: Patch=%lu Bytes, WM=%lu Bytes\n\n",
           (unsigned long)patchInfo.transfer_bytes,
           (unsigned long)ramInfo.transfer_bytes);

    (void)action;
    rc = OpenDriver(&hfile);
    if (rc != 0) {
        printf("MT7922$/WRND32$ kann nicht geoeffnet werden: DosOpen=%lu\n", (unsigned long)rc);
        free(patch); free(ram); return FinishProgram(8);
    }

    /* Probe the actual 64-bit BAR aperture separately. This is a reversible
     * PCI BAR sizing transaction: both BAR dwords are restored and verified.
     * DMA_VERIFY remains read-only with respect to PCI/MMIO and device DMA. */
    {
        int barTry;
        for (barTry = 0; barTry < 2; ++barTry) {
            memset(&barPacket, 0, sizeof(barPacket));
            barPacket.ulMagic = MT7922_IOCTL_MAGIC;
            barPacket.ulVersion = MT7922_IOCTL_VERSION;
            barPacket.ulCommand = MT7922_IOCTL_COMMAND_PROBE_BAR0_SIZE;
            rc = SendPciIoctl(hfile, &barPacket);
            if (barPacket.ulStatus != MT7922_IOCTL_STATUS_DEVICE_ACTIVE || barTry != 0) break;
            /* R0.9.9.8: WFDMA is still running, e.g. after /FWONLY ("Funk ein") or a
             * session that ended without /LINKDOWN. A held link is never touched;
             * otherwise stop WFDMA and size BAR0 again (G14: GUI "Funk ein" ->
             * Scan/Verbinden failed with status 6). */
            gStaReq.ulFlags = 0UL;
            (void)StaCallEx(hfile, MT7922_STA_OP_STATUS, "STATUS", 1);
            if (gStaRes.ulPersistent) {
                printf("Eine Verbindung wird im Treiber gehalten (/LINKUP).\n");
                printf("Zuerst trennen: MT7922FWLOAD /LINKDOWN (WLAN Manager: Trennen).\n");
                DosClose(hfile); free(patch); free(ram); return FinishProgram(16);
            }
            printf("WFDMA ist noch aktiv (Funk ein / Boot mit /FWONLY). Stoppe WFDMA und starte neu.\n");
            (void)StaCallEx(hfile, MT7922_STA_OP_STOP, "STOP", 1);
            if (StopDma(hfile) != 0) break;
        }
    }
    if (rc != 0 || barPacket.ulStatus != MT7922_IOCTL_STATUS_OK ||
        barPacket.ulRestoreStatus != MT7922_RESTORE_VERIFIED ||
        barPacket.ulBar0SizeHigh != 0UL ||
        barPacket.ulBar0SizeLow < MT7922_FW_BAR0_DRIVER_MAP_SIZE ||
        barPacket.ulBar0SizeLow < MT7922_REGMAP_REQUIRED_BAR0_SIZE) {
        printf("PCI BAR0-Groessenpruefung fehlgeschlagen: IOCTL=%lu Status=%lu size=0x%08lX%08lX restore=%lu\n",
               (unsigned long)rc, (unsigned long)barPacket.ulStatus,
               (unsigned long)barPacket.ulBar0SizeHigh,
               (unsigned long)barPacket.ulBar0SizeLow,
               (unsigned long)barPacket.ulRestoreStatus);
        printf("Erforderlich: mindestens 0x%08lX Byte; keine DMA-/WFDMA-Aktivierung.\n",
               (unsigned long)MT7922_REGMAP_REQUIRED_BAR0_SIZE);
        DosClose(hfile); free(patch); free(ram); return FinishProgram(9);
    }
    printf("PCI BAR0: raw=0x%08lX size=0x%08lX%08lX restore=VERIFIED; Band1-fixed-map-Ende=0x%08lX\n",
           (unsigned long)barPacket.ulBar0Raw,
           (unsigned long)barPacket.ulBar0SizeHigh,
           (unsigned long)barPacket.ulBar0SizeLow,
           (unsigned long)MT7922_REGMAP_REQUIRED_BAR0_SIZE);

    /* First perform a no-device-DMA preflight using the exact pool sizes. */
    memset(&dmaPacket, 0, sizeof(dmaPacket));
    dmaPacket.ulMagic = MT7922_IOCTL_MAGIC;
    dmaPacket.ulVersion = MT7922_IOCTL_VERSION;
    dmaPacket.ulCommand = MT7922_IOCTL_COMMAND_DMA_VERIFY;
    rc = SendPciIoctl(hfile, &dmaPacket);
    if (rc != 0 || dmaPacket.ulStatus != MT7922_IOCTL_STATUS_OK ||
        dmaPacket.ulDmaAddressCheckStatus != MT7922_DMA_ADDR_CHECK_CPU_PHYS_MATCH) {
        printf("DMA-Adresspruefung fehlgeschlagen: IOCTL=%lu Status=%lu\n",
               (unsigned long)rc, (unsigned long)dmaPacket.ulStatus);
        printf("Pool=%lu Offset=0x%08lX erwartet=0x%08lX erhalten=0x%08lX\n",
               (unsigned long)dmaPacket.ulDmaAddressCheckBadPool,
               (unsigned long)dmaPacket.ulDmaAddressCheckBadOffset,
               (unsigned long)dmaPacket.ulDmaAddressCheckExpected,
               (unsigned long)dmaPacket.ulDmaAddressCheckActual);
        printf("DMA-VERIFY-ABI: erwartet=%lu Byte Magic=0x%08lX Version=%lu Command=%lu\n",
               (unsigned long)sizeof(dmaPacket), (unsigned long)dmaPacket.ulMagic,
               (unsigned long)dmaPacket.ulVersion, (unsigned long)dmaPacket.ulCommand);
        if (rc != 0 && dmaPacket.ulStatus == 0UL)
            printf("HINWEIS: Treiber hat das Diagnosepaket nicht bestaetigt; zuerst IOCTL-Laenge/ABI bzw. Strategy-Rueckgabecode pruefen.\n");
        printf("Abbruch: WFDMA und PCI Bus Master bleiben unangetastet.\n");
        if (dmaPacket.ulStatus == MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL) {
            printf("Ein Preflight-Pool blieb reserviert; versuche DMA_STOP zur Bereinigung.\n");
            if (StopDma(hfile) != 0)
                printf("Bitte Treiberstatus pruefen; DMA_STOP konnte nicht bereinigen.\n");
        }
        DosClose(hfile); free(patch); free(ram); return FinishProgram(9);
    }
    printf("CPU-Adresspruefung: PASS, %lu Seiten-/Randpruefungen.\n",
           (unsigned long)dmaPacket.ulDmaAddressCheckCount);
    printf("Descriptor=0x%08lX RX=0x%08lX TX=0x%08lX\n",
           (unsigned long)dmaPacket.ulDescPoolPhysical,
           (unsigned long)dmaPacket.ulRxBufferPoolPhysical,
           (unsigned long)dmaPacket.ulTxBufferPoolPhysical);
    printf("AMD-Vi/IOMMU-Hardwarestatus: ");
    if (dmaPacket.ulDmaIommuState == MT7922_DMA_IOMMU_STATE_DISABLED) {
        printf("Alle %lu erkannten AMD-IOMMU-Einheiten sind laut Hardwarestatus nicht aktiv.\n",
               (unsigned long)dmaPacket.ulDmaIommuUnitCount);
        printf("PCI-Funktion=0x%04lX Cap=0x%02lX MMIO-Basis=0x%08lX Control=0x%08lX\n",
               (unsigned long)dmaPacket.ulDmaIommuBdf,
               (unsigned long)dmaPacket.ulDmaIommuCapOffset,
               (unsigned long)dmaPacket.ulDmaIommuBase,
               (unsigned long)dmaPacket.ulDmaIommuControl);
        if (dmaPacket.ulDmaIommuControl == 0xFFFFFFFFUL) {
            printf("AMD-Vi-MMIO-Basisfenster: Enable=0. Das Control-Register wurde nicht gelesen.\n");
            printf("Laut AMD-Spezifikation ist dieses Enable-Bit RW1S mit Resetwert 0;\n");
            printf("der Standard-IOMMU-Startpfad war in diesem Boot daher nicht aktiviert.\n");
        } else {
            printf("AMD-Vi-Control.IommuEn wurde direkt gelesen und ist 0.\n");
        }
    } else if (dmaPacket.ulDmaIommuState == MT7922_DMA_IOMMU_STATE_ACTIVE) {
        printf("AKTIV (IommuEn=1).\n");
        printf("PCI-Funktion=0x%04lX Cap=0x%02lX MMIO-Basis=0x%08lX Control=0x%08lX\n",
               (unsigned long)dmaPacket.ulDmaIommuBdf,
               (unsigned long)dmaPacket.ulDmaIommuCapOffset,
               (unsigned long)dmaPacket.ulDmaIommuBase,
               (unsigned long)dmaPacket.ulDmaIommuControl);
        printf("ABBRUCH: Kein WFDMA-Start und keine PCI Bus-Master-Freigabe.\n");
        DosClose(hfile); free(patch); free(ram); return FinishProgram(12);
    } else {
        printf("UNBEKANNT / NICHT VOLLSTAENDIG LESBAR.\n");
        printf("Einheiten=%lu PCI-Funktion=0x%04lX Cap=0x%02lX MMIO-Basis=0x%08lX Control=0x%08lX\n",
               (unsigned long)dmaPacket.ulDmaIommuUnitCount,
               (unsigned long)dmaPacket.ulDmaIommuBdf,
               (unsigned long)dmaPacket.ulDmaIommuCapOffset,
               (unsigned long)dmaPacket.ulDmaIommuBase,
               (unsigned long)dmaPacket.ulDmaIommuControl);
        printf("ABBRUCH: Kein manueller Bypass ist vorgesehen.\n");
        DosClose(hfile); free(patch); free(ram); return FinishProgram(13);
    }
    printf("Die CPU-Seitenpruefung und der AMD-Vi-Control-Status sind PASS.\n");
    printf("Der direkte DMA-Pfad ist freigegeben.\n");
    printf("Tippe FWLOAD, um WFDMA und den Firmware-Upload zu starten: ");
    if (gOptYes) {
        printf("/YES gesetzt.\n");
    } else if (fgets(token, sizeof(token), stdin) == 0 || strcmp(token, "FWLOAD\n") != 0) {
        printf("Abgebrochen.\n");
        DosClose(hfile); free(patch); free(ram); return FinishProgram(11);
    }

    printf("Bediener bestaetigte FWLOAD. Firmwaretransfer wird gestartet.\n");

    /* DMA_INITIALIZE repeats the page checks on the real, retained allocations
     * before it programs descriptors or enables PCI Bus Master. */
    memset(&dmaPacket, 0, sizeof(dmaPacket));
    dmaPacket.ulMagic = MT7922_IOCTL_MAGIC;
    dmaPacket.ulVersion = MT7922_IOCTL_VERSION;
    dmaPacket.ulCommand = MT7922_IOCTL_COMMAND_DMA_INITIALIZE;
    dmaPacket.ulDmaConfirm = 0UL; /* The driver performs the hardware check itself. */
    rc = SendPciIoctl(hfile, &dmaPacket);
    if (rc != 0 || dmaPacket.ulStatus != MT7922_IOCTL_STATUS_OK) {
        printf("WFDMA-Initialisierung fehlgeschlagen: DosDevIOCtl=%lu Status=%lu\n",
               (unsigned long)rc, (unsigned long)dmaPacket.ulStatus);
        PrintDmaInitFailure(&dmaPacket);
        printf("Versuche, eventuell verbliebene Ressourcen mit DMA_STOP freizugeben.\n");
        if (StopDma(hfile) != 0)
            printf("DMA_STOP war nicht erfolgreich; Treiberstatus muss geprueft werden.\n");
        DosClose(hfile); free(patch); free(ram); return FinishProgram(9);
    }
    gTxBufferPoolBase = dmaPacket.ulTxBufferPoolPhysical;
    printf("Sechs WFDMA-Ringe initialisiert; Bus Master aktiv.\n");
    printf("TX-Pufferpool q16/q17: physisch=0x%08lX Groesse=%lu Bytes; q17-Slot=128+Descriptorindex.\n",
           (unsigned long)gTxBufferPoolBase,
           (unsigned long)MT7922_DMA_TX_POOL_BYTES);
    printf("TOP_LPCR driver-own wird erst nach WFSYS-/DMA-Setup unmittelbar vor dem ersten MCU-Kommando ausgefuehrt.\n");
    printf("PCI-Command: BDF=0x%04lX Original=0x%04lX Aktiv=0x%04lX "
           "Memory=%lu BusMaster=%lu\n",
           (unsigned long)dmaPacket.ulBdf,
           (unsigned long)dmaPacket.ulPciCommand,
           (unsigned long)dmaPacket.ulDmaPciCommandAfter,
           (unsigned long)((dmaPacket.ulDmaPciCommandAfter & 0x0002UL) != 0UL),
           (unsigned long)((dmaPacket.ulDmaPciCommandAfter & 0x0004UL) != 0UL));
    printf("TOP-OWN pre-firmware snapshot (read-only; driver-own is deferred): LPCR=0x%08lX FW_OWN=%lu DRV_OWN=%lu "
           "TOP_MISC=0x%08lX FW_STATE=%lu valid=0x%02lX RemapRestore=%lu\n",
           (unsigned long)dmaPacket.ulTopLpcrValue,
           (unsigned long)dmaPacket.ulHostFwOwn,
           (unsigned long)dmaPacket.ulHostDrvOwn,
           (unsigned long)dmaPacket.ulTopMiscValue,
           (unsigned long)dmaPacket.ulFirmwareState,
           (unsigned long)dmaPacket.ulOwnershipValidMask,
           (unsigned long)dmaPacket.ulL1RemapRestoreStatus);
    printf("PCIe-Link: Cap=0x%02lX Control=0x%04lX Status=0x%04lX SpeedCode=%lu Width=x%lu\n",
           (unsigned long)dmaPacket.ulPcieCapabilityOffset,
           (unsigned long)dmaPacket.ulPcieLinkControl,
           (unsigned long)dmaPacket.ulPcieLinkStatus,
           (unsigned long)(dmaPacket.ulPcieLinkStatus & 0x000FUL),
           (unsigned long)((dmaPacket.ulPcieLinkStatus >> 4) & 0x003FUL));
    printf("PCIe-LPCTL: BAR0+0x%05lX Before=0x%08lX SET_OWN=0x%08lX CLR_OWN=0x%08lX After=0x%08lX polls=%lu/%lu valid=0x%02lX\n",
           (unsigned long)dmaPacket.ulPcieLpctlOffset,
           (unsigned long)dmaPacket.ulPcieLpctlBefore,
           (unsigned long)dmaPacket.ulPcieLpctlAfterSetOwn,
           (unsigned long)dmaPacket.ulPcieLpctlAfterClrOwn,
           (unsigned long)dmaPacket.ulPcieLpctlAfter,
           (unsigned long)dmaPacket.ulPcieLpctlSetPollCount,
           (unsigned long)dmaPacket.ulPcieLpctlClrPollCount,
           (unsigned long)dmaPacket.ulPcieLpctlValidMask);
    printf("ASIC identity: CHIPID=0x%04lX HW_REV=0x%02lX HW_BOUND=0x%08lX valid=0x%02lX ASIC_REV=0x%04lX%04lX\n",
           (unsigned long)dmaPacket.ulHwChipId,
           (unsigned long)dmaPacket.ulHwRevision,
           (unsigned long)dmaPacket.ulHwBound,
           (unsigned long)dmaPacket.ulHwIdentityValidMask,
           (unsigned long)dmaPacket.ulHwChipId,
           (unsigned long)dmaPacket.ulHwRevision);

    downloadRc = FirmwareIsReady(hfile, &firmwareAlreadyReady,
                                 &firmwareReadyRegister);
    if (downloadRc != 0) {
        printf("Firmwarestatus konnte nicht gelesen werden: rc=%d. Stoppe WFDMA.\n",
               downloadRc);
        StopDma(hfile);
        DosClose(hfile); free(patch); free(ram); return FinishProgram(10);
    }
    printf("MT_CONN_ON_MISC=0x%08lX\n", (unsigned long)firmwareReadyRegister);
    if (firmwareAlreadyReady) {
        printf("Firmware meldet bereits N9_READY=3; erneuter Upload wird uebersprungen.\n");
        printf("WFDMA bleibt aktiv. Dies ist noch kein betriebsfaehiges WLAN.\n");
        downloadRc = QueryNicCapabilities(hfile);
        if (downloadRc == 0) ApplyQ17Policy(hfile);
        if (downloadRc == 0) downloadRc = InitializeAndReadEfuse(hfile);
        if (downloadRc == 0 && gOptFwOnly) {             /* R0.9.9.2 */
            printf("ERGEBNIS FWONLY: Firmware war bereits geladen; WFDMA bleibt aktiv, es wird NICHT verbunden.\n");
            DosClose(hfile); free(patch); free(ram);
            return FinishProgram(0);
        }
        if (downloadRc == 0) downloadRc = RunScanAndOptionalQ17Test(hfile, &scanFound);
        if (downloadRc == 0 && gOptXwlanInit) XwlanReady(hfile);
        if (gLinkKept)
            printf("WFDMA bleibt aktiv: die Verbindung wird vom Treiber gehalten (/LINKDOWN baut sie ab).\n");
        else if (gXwlanKept)
            printf("WFDMA bleibt aktiv fuer XWLAN (/LINKDOWN stoppt).\n");
        else if (StopDma(hfile) != 0)
            printf("WARNUNG: DMA_STOP nach dem N9_READY-Lauf nicht bestaetigt; keine erneute Warmstart-Freigabe annehmen.\n");
        DosClose(hfile); free(patch); free(ram);
        return FinishProgram(downloadRc == 0 ? 0 : 15);
    }

    gFirmwareChunkNumber = 0UL;
    transport.context = &hfile;
    transport.send_command = FirmwareCommand;
    transport.send_firmware_chunk = FirmwareChunk;
    transport.wait_firmware_ready = FirmwareReady;
    printf("Starte ROM-Patch und WM-Firmwaretransfer ...\n");
    downloadRc = mt7922_fw_download(patch, patchLength, ram, ramLength, &transport);
    if (downloadRc != 0) {
        printf("Firmwaretransfer fehlgeschlagen: rc=%d. Stoppe WFDMA.\n", downloadRc);
        StopDma(hfile);
        DosClose(hfile);
        free(patch); free(ram);
        return FinishProgram(10);
    }

    printf("FIRMWARE READY: Patch/WM-Uebertragung erfolgreich bestaetigt.\n");
    printf("Firmware uebertragen: %lu Bloecke, %lu Bytes (Einzelheiten mit /DIAG).\n",
           (unsigned long)gFirmwareChunkNumber, gChunkBytes);
    downloadRc = QueryNicCapabilities(hfile);
    if (downloadRc != 0) {
        printf("Firmware laeuft, aber NIC-Capability-Abfrage ist fehlgeschlagen; sichere WFDMA-Abschaltung folgt.\n");
        if (StopDma(hfile) != 0)
            printf("WARNUNG: DMA_STOP fehlgeschlagen; Ressourcen verbleiben fail-closed im Treiber.\n");
        DosClose(hfile); free(patch); free(ram);
        return FinishProgram(11);
    }
    printf("GET_NIC_CAPABILITY erfolgreich; WFDMA bleibt aktiv.\n");
    ApplyQ17Policy(hfile);
    downloadRc = InitializeAndReadEfuse(hfile);
    if (downloadRc != 0) {
        printf("EEPROM/EFUSE-Initialisierung fehlgeschlagen; sichere WFDMA-Abschaltung folgt.\n");
        if (StopDma(hfile) != 0)
            printf("WARNUNG: DMA_STOP fehlgeschlagen; Ressourcen verbleiben fail-closed im Treiber.\n");
        DosClose(hfile); free(patch); free(ram);
        return FinishProgram(14);
    }
    printf("EEPROM/EFUSE-Initialisierung und MAC_INIT erfolgreich%s.\n",
           gOptReadEfuse ? " (inklusive EEPROM-Blocklesen)" : "");
    if (gOptFwOnly) {                    /* R0.9.9.2: boot step - no scan, no connection */
        printf("ERGEBNIS FWONLY: Firmware geladen, MAC initialisiert; WFDMA bleibt aktiv, es wird NICHT verbunden.\n");
        printf("Spaeter verbinden: MT7922FWLOAD /CONNECT:... /LINKUP oder SFWLANM.EXE (Upload wird dann uebersprungen).\n");
        DosClose(hfile); free(patch); free(ram);
        return FinishProgram(0);
    }
    downloadRc = RunScanAndOptionalQ17Test(hfile, &scanFound);
    if (downloadRc != 0) {
        printf("WLAN-Scan abgebrochen nach %d bereits bestaetigten Beacon/Probe-Response-Erkennungen; ein Setup-/MCU-Fehler ist kein 'Netz nicht gefunden'.\n",
               scanFound);
        if (StopDma(hfile) != 0)
            printf("WARNUNG: DMA_STOP fehlgeschlagen; Ressourcen verbleiben fail-closed im Treiber.\n");
        DosClose(hfile); free(patch); free(ram);
        return FinishProgram(15);
    }
    printf("Hardware-Empfang in Ordnung.\n");
    if (gOptXwlanInit) XwlanReady(hfile);
    if (gLinkKept)
        printf("WFDMA bleibt aktiv: die Verbindung wird vom Treiber gehalten (/LINKDOWN baut sie ab).\n");
    else if (gXwlanKept)
        printf("WFDMA bleibt aktiv: der Treiber ist bereit fuer XWLAN (/LINKDOWN stoppt).\n");
    else if (StopDma(hfile) != 0)
        printf("WARNUNG: RX-Capture erfolgreich, aber DMA_STOP nicht bestaetigt; Ressourcen bleiben fail-closed.\n");
    DosClose(hfile);
    free(patch);
    free(ram);
    return FinishProgram(0);
}
