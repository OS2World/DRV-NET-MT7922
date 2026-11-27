/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include "mt7922_ids.h"
#include "mt7922_match.h"

int mt7922_match_exact(unsigned short vendor, unsigned short device,
                       unsigned short subvendor, unsigned short subdevice)
{
    return (vendor == MT7922_VENDOR_ID &&
            device == MT7922_DEVICE_ID &&
            subvendor == MT7922_SUBVENDOR_ID &&
            subdevice == MT7922_SUBDEVICE_ID);
}

int mt7922_match_chip(unsigned short vendor, unsigned short device)
{
    return (vendor == MT7922_VENDOR_ID && device == MT7922_DEVICE_ID);
}
