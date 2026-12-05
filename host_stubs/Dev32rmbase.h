/* (c) Sigurd Fastenrath - 2026 */
/* HOST-TEST STAND-IN ONLY: minimal Resource Manager types with the identifier names the
 * driver uses, written for the gcc host tests (interface declarations for
 * interoperability; constant values are those of the documented API, no kit
 * comments or code). The native ArcaOS build uses the licensed
 * header from %DRV32KIT%, which is never part of this project. */
#ifndef HOST_STUB_DEV32RMBASE_H
#define HOST_STUB_DEV32RMBASE_H
#include <stdint.h>
typedef struct { uint16_t Year; uint8_t Month; uint8_t Day; } DATESTAMP;
typedef struct {
    void *DrvrName;
    void *DrvrDescript;
    void *VendorName;
    uint8_t MajorVer;
    uint8_t MinorVer;
    DATESTAMP Date;
    uint16_t DrvrFlags;
    uint16_t DrvrType;
    uint16_t DrvrSubType;
    void *DrvrCallback;
} DRIVERSTRUCT;
typedef struct _ADJUNCT {
    struct _ADJUNCT *pNextAdj;
    uint16_t AdjLength;
    uint16_t AdjType;
    uint16_t Adapter_Number;
} ADJUNCT;
typedef struct {
    void *AdaptDescriptName;
    uint16_t AdaptFlags;
    uint16_t BaseType;
    uint16_t SubType;
    uint16_t InterfaceType;
    uint16_t HostBusType;
    uint16_t HostBusWidth;
    void *pAdjunctList;
    uint32_t Reserved;
} ADAPTERSTRUCT;
#define DRF_STATIC 0
#define DRT_NETWORK 4
#define DRS_UNDEFINED 0
#define AS_NO16MB_ADDRESS_LIMIT 0
#define AS_BASE_NETWORK 2
#define AS_SUB_OTHER 0x80
#define AS_INTF_GENERIC 1
#define AS_HOSTBUS_PCI 0x04
#define AS_BUSWIDTH_32BIT 0x30
#define ADJ_ADAPTER_NUMBER 2
#define RS_IRQ_SHARED 0x04
#define RS_PCI_INT_A 1
#define RS_PCI_INT_D 4
#endif
