/* (c) Sigurd Fastenrath - 2026 */
/* HOST-TEST STAND-IN ONLY: minimal DRV32 library types and helper prototypes with the identifier names the
 * driver uses, written for the gcc host tests (interface declarations for
 * interoperability; constant values are those of the documented API, no kit
 * comments or code). The native ArcaOS build uses the licensed
 * header from %DRV32KIT%, which is never part of this project. */
#ifndef HOST_STUB_DEV32LIB_H
#define HOST_STUB_DEV32LIB_H
#include <stdint.h>
#include <string.h>
#define FAR16NULL ((void *)0)
typedef uint32_t ULONG;
typedef uint16_t USHORT;
typedef uint8_t UCHAR;
typedef struct _IOCTL_PACKET { UCHAR bCategory; UCHAR bFunction; void *pvParm; void *pvData; USHORT usSysFileNum; USHORT usParmLen; USHORT usDataLen; } IOCTL_PACKET;
typedef struct _INIT_IN_PACKET { char *szArgs; } INIT_IN_PACKET;
typedef struct _REQPACKET { USHORT usStatus; UCHAR bCommand; union { INIT_IN_PACKET init_in; IOCTL_PACKET ioctl; }; } REQPACKET;
#define RPDONE 0x0100
#define RPERR 0x8000
#define RPERR_BADCOMMAND 0x0001
#define RPERR_GENERAL 0x0002
#define RPERR_NOTREADY 0x8002
#define STRATEGY_INIT 0x00
#define STRATEGY_OPEN 0x0D
#define STRATEGY_CLOSE 0x0E
#define STRATEGY_INITCOMPLETE 0x1F
#define STRATEGY_SAVERESTORE 0x0C
#define STRATEGY_DEINSTALL 0x1C
#define STRATEGY_GENIOCTL 0x10
USHORT PciFindDevice(USHORT, USHORT, USHORT);
USHORT PciFindClass(ULONG, USHORT);
int PciReadConfig(USHORT, UCHAR, UCHAR, void *);
int PciWriteConfig(USHORT, UCHAR, UCHAR, ULONG);
void UtSetDriverName(char *);
void iprintf(const char *, ...);
void *Far16ToFlat(void *Pointer);
int Rm1CreateDriver(void *);
void Rm1Destroy(int);
int Rm1AddMem(ULONG, ULONG);
int Rm1AddIrq(USHORT, USHORT, USHORT);
int Rm1CreateAdapter(void *);
void *MapPhysToLin(ULONG, ULONG);
int D32UnMap(void *);
void *D32AllocMem(ULONG, ULONG *, ULONG);
int D32FreeMem(void *);
void DevMfence(void);
void DevWbinvd(void);
void Dev32Help_Yield(void);
ULONG Dev32Help_TickCount(void *HandlerOffset, ULONG Count);
ULONG Dev32Help_ResetTimer(void *HandlerOffset);
ULONG Dev32Help_SetIRQ(void *HandlerOffset, USHORT IRQ, UCHAR SharableFlag, ULONG ulIntData);   /* R0.9.7.0 host stand-in */
void Dev32Help_EOI(ULONG Irq);
ULONG Dev32Help_OpenEventSem(ULONG hEvent);    /* R0.9.11.0 host stand-in (indication helper) */
ULONG Dev32Help_PostEventSem(ULONG hEvent);
ULONG Dev32Help_CloseEventSem(ULONG hEvent);
int PsdMsiAlloc(USHORT usBusDevFunc, ULONG *pulCount, UCHAR *pucIrq);
ULONG Dev32Help_LinToPhys(void *LinearAddress, ULONG Size, ULONG *PhysicalAddress);
ULONG Dev32Help_AllocGDTSelector(USHORT *pSelectors, ULONG Count);           /* R0.9.12.0 host stand-in */
ULONG Dev32Help_LinToGDTSelector(USHORT Selector, ULONG LinearAddr, ULONG Size);
#endif
