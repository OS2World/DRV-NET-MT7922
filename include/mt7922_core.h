/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_CORE_H
#define MT7922_CORE_H

#define MT7922_CORE_VERSION "0.0.6-dev"

/* PCI configuration-space offsets. */
#define MT7922_PCI_VENDOR_DEVICE 0x00u
#define MT7922_PCI_REVISION      0x08u
#define MT7922_PCI_SUBSYS        0x2Cu
#define MT7922_PCI_BAR0          0x10u
#define MT7922_PCI_INTERRUPT     0x3Cu

#define MT7922_STATE_DETACHED       0u
#define MT7922_STATE_PCI_MATCHED    1u
#define MT7922_STATE_RESOURCES      2u
#define MT7922_STATE_FW_READY       3u
#define MT7922_STATE_DMA_READY      4u
#define MT7922_STATE_RUNNING        5u
#define MT7922_STATE_FAILED         0xFFu

#define MT7922_OK                    0
#define MT7922_ERR_ARGUMENT         -1
#define MT7922_ERR_NO_DEVICE        -2
#define MT7922_ERR_UNSUPPORTED_REV  -3
#define MT7922_ERR_NOT_IMPLEMENTED  -4

struct mt7922_pci_identity {
    unsigned short vendor;
    unsigned short device;
    unsigned short subvendor;
    unsigned short subdevice;
    unsigned char  revision;
};

struct mt7922_adapter {
    struct mt7922_pci_identity pci;
    unsigned char state;
    unsigned char reserved[3];
};

/* Pure identification/state helper. It does not touch hardware. */
int mt7922_core_identify(const struct mt7922_pci_identity *pci,
                         struct mt7922_adapter *adapter);

const char *mt7922_state_name(unsigned char state);

#endif /* MT7922_CORE_H */
