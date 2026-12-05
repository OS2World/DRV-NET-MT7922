/* (c) Sigurd Fastenrath - 2026 */
#include "mt7922_ids.h"
#include "mt7922_match.h"

static const MT7922_PCI_ID_ENTRY kIds[MT7922_PCI_ID_COUNT] = MT7922_PCI_ID_TABLE_INIT;

int mt7922_match_exact(unsigned short vendor, unsigned short device,
                       unsigned short subvendor, unsigned short subdevice)
{
    return (vendor == MT7922_VENDOR_ID &&
            device == MT7922_DEVICE_ID &&
            subvendor == MT7922_SUBVENDOR_ID &&
            subdevice == MT7922_SUBDEVICE_ID);
}

/* 1.2 GA: any vendor/device pair from the MT7922 table (subsystem not checked) */
int mt7922_match_chip(unsigned short vendor, unsigned short device)
{
    int i;
    for (i = 0; i < MT7922_PCI_ID_COUNT; ++i)
        if (vendor == kIds[i].vendor && device == kIds[i].device) return 1;
    return 0;
}

/* 1 = the tested reference board (14C3:0616, 105B:E0DF), 0 = any other accepted board */
int mt7922_is_reference(unsigned short vendor, unsigned short device,
                        unsigned short subvendor, unsigned short subdevice)
{
    return mt7922_match_exact(vendor, device, subvendor, subdevice);
}
