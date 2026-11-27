/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include "mt7922_core.h"
#include "mt7922_match.h"

int mt7922_core_identify(const struct mt7922_pci_identity *pci,
                         struct mt7922_adapter *adapter)
{
    if (pci == 0 || adapter == 0)
        return MT7922_ERR_ARGUMENT;

    adapter->state = MT7922_STATE_DETACHED;
    adapter->reserved[0] = 0;
    adapter->reserved[1] = 0;
    adapter->reserved[2] = 0;

    if (!mt7922_match_chip(pci->vendor, pci->device))
        return MT7922_ERR_NO_DEVICE;

    /* Do not require the OEM subsystem ID for the silicon match. Retain it
       for diagnostics; other MT7922 board variants use different IDs. */
    adapter->pci = *pci;
    adapter->state = MT7922_STATE_PCI_MATCHED;
    return MT7922_OK;
}

const char *mt7922_state_name(unsigned char state)
{
    switch (state) {
    case MT7922_STATE_DETACHED:    return "detached";
    case MT7922_STATE_PCI_MATCHED: return "pci-matched";
    case MT7922_STATE_RESOURCES:   return "resources-ready";
    case MT7922_STATE_FW_READY:    return "firmware-ready";
    case MT7922_STATE_DMA_READY:   return "dma-ready";
    case MT7922_STATE_RUNNING:     return "running";
    case MT7922_STATE_FAILED:      return "failed";
    default:                       return "unknown";
    }
}
