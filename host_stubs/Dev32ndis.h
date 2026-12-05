/* (c) Sigurd Fastenrath - 2026 */
/* HOST-TEST STAND-IN ONLY. Not the DRV32 kit header and not derived from it:
 * a minimal set of NDIS 2.0.1 MAC types (field names as in the public NDIS
 * 2.0.1 specification) so the driver's NDIS frontend compiles for the gcc
 * host tests. The Open Watcom build on ArcaOS uses the licensed
 * Dev32ndis.h from %DRV32KIT%, which is never copied into this project. */
#ifndef HOST_STUB_DEV32NDIS_H
#define HOST_STUB_DEV32NDIS_H
#include "Dev32lib.h"

#define SUCCESS              0x0000
#define WAIT_FOR_RELEASE     0x0001
#define FRAME_NOT_RECOGNIZED 0x0003
#define OUT_OF_RESOURCE      0x0006
#define INVALID_PARAMETER    0x0007
#define INVALID_FUNCTION     0x0008
#define NOT_SUPPORTED        0x0009
#define GENERAL_FAILURE      0x00FF

#define BROADCAST_SUPP       0x00000001
#define MULTICAST_SUPP       0x00000002
#define GDT_ADDRESS_SUPP     0x00004000
#define HW_OK                0x0007
#define MAX_DATABLK          8
#define MAX_LOOKAHEAD        256
#define FAR16DATA

struct MCastBuf;
struct MACSpecChar {
    USHORT MscSize; char MscType[16]; USHORT MscStnAdrSz;
    UCHAR MscPermStnAdr[16]; UCHAR MscCurrStnAdr[16]; ULONG MscCurrFncAdr;
    struct MCastBuf *MscMCp; ULONG MscLinkSpd; ULONG MscService; USHORT MscMaxFrame;
    ULONG MscTBufCap; USHORT MscTBlkSz; ULONG MscRBufCap; USHORT MscRBlkSz;
    UCHAR MscVenCode[3]; UCHAR MscVenAdapter; char *MscVenAdaptDesc;
    USHORT MscInterrupt; USHORT MscTxQDepth; USHORT MscMaxDataBlocks;
};
struct MACSpecStat {
    USHORT MssSize; ULONG MssDiagDT; ULONG MssStatus; USHORT MssFilter; void *MssM8Sp;
    ULONG MssClearDT; ULONG MssFR; ULONG MssRFCRC; ULONG MssFRByt; ULONG MssRFLack;
    ULONG MssFRMC; ULONG MssFRBC; ULONG MssRFErr; ULONG MssRFMax; ULONG MssRFMin;
    ULONG MssFRMCByt; ULONG MssFRBCByt; ULONG MssRFHW; ULONG MssFS; ULONG MssFSByt;
    ULONG MssFSMC; ULONG MssFSBC; ULONG MssFSBCByt; ULONG MssFSMCByt; ULONG MssSFTime; ULONG MssSFHW;
};
struct TxDataBlock { UCHAR TxPtrType; UCHAR TxRsvdByte; USHORT TxDataLen; UCHAR *TxDataPtr; };
struct TxBufDesc { USHORT TxImmedLen; UCHAR *TxImmedPtr; USHORT TxDataCount; struct TxDataBlock TxDataBlk[MAX_DATABLK]; };
struct TDDataBlock { UCHAR TDPtrType; UCHAR TDRsvdByte; USHORT TDDataLen; UCHAR *TDDataPtr; };
struct TDBufDesc { USHORT TDDataCount; struct TDDataBlock TDDataBlk[MAX_DATABLK]; };
/* R0.9.12.0: ReceiveChain buffer descriptor (public NDIS 2.0.1 spec layout) */
struct RxDataBlock { USHORT RxDataLen; UCHAR *RxDataPtr; };
struct RxBufDesc { USHORT RxDataCount; struct RxDataBlock RxDataBlk[MAX_DATABLK]; };
/* NDIS 2.0.1 PROTOCOL.INI image (public spec layout); host stand-in */
struct Param { USHORT ParamType; USHORT ParamLen; };
struct KeywordEntry { struct KeywordEntry *NextKeywordEntry; struct KeywordEntry *PrevKeywordEntry;
                      char KeyWord[16]; USHORT NumParams; struct Param Params[1]; };
struct ModCfg { struct ModCfg *NextModCfg; struct ModCfg *PrevModCfg; char ModName[16]; };
struct CommChar {
    USHORT CcSize; USHORT CcLvl; USHORT CcSpLvl; UCHAR CcMjrVer; UCHAR CcMnrVer;
    ULONG CcBindFnc; char CcName[16]; UCHAR CcUPLevel; UCHAR CcUIType; UCHAR CcLPLevel;
    UCHAR CcLIType; USHORT CcModuleID; USHORT CcDataSeg;
};

int NdisDriverInitAdapter(void);
int NdisDriverStartIrq(void);
int NdisDriverOpen(void);
int NdisDriverProcessParms(struct ModCfg *pConfig);
void NdisDriverSetMcast(ULONG Flags);
void NdisDriverGetHwStats(void);
void NdisDriverSetMac(UCHAR *Mac, ULONG ulLen);
int NdisDriverStartXmit(struct TxBufDesc *pDsc, ULONG ProtID_ReqHandle);
int NdisDriverXferRx(USHORT *pcopied, USHORT frameOffset, struct TDBufDesc *pd);
int NdisDriverReleaseRx(USHORT pos);

char *GetConfigString(struct KeywordEntry *pEntry);
struct KeywordEntry *FindKey(struct ModCfg *pConfig, char *pKey);
int NdisInit(char *pArgMsgFile);
int NdisRegisterDriver(void);
ULONG NdisIndicationsOn(void);
ULONG NdisIndicationsOff(void);
ULONG NdisIndicationsTestAndOff(void);
ULONG NdisRcvLkAhead(UCHAR *pInd, void *pRxBuf, ULONG ulLen1, ULONG ulLen2);
ULONG NdisIndicationsComplete(void);
ULONG NdisTransmitConfirm(USHORT usStatus, ULONG ProtID_ReqHandle);
/* R0.9.12.0: ReceiveChain and the indication state (documented DRV32 API names) */
#define NDISINFO_Indications 4
ULONG NdisRcvChain(UCHAR *pInd, void *pRxBuf, ULONG ulCurRx, ULONG ulLen);
ULONG NdisGetInfo(ULONG ulItem);
#endif
