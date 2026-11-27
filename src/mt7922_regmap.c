/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
/* MT7921/MT7922 PCI register translation, ported from Linux mt7921/pci.c. */
#include "mt7922_regmap.h"

typedef struct _MT7922_FIXED_MAP {
    MT7922_REGMAP_U32 physical;
    MT7922_REGMAP_U32 mapped;
    MT7922_REGMAP_U32 size;
} MT7922_FIXED_MAP;

static const MT7922_FIXED_MAP gFixedMap[] = {
    { 0x820D0000UL, 0x30000UL, 0x10000UL }, /* WTBLON */
    { 0x820ED000UL, 0x24800UL, 0x00800UL }, /* MIB B0 */
    { 0x820E4000UL, 0x21000UL, 0x00400UL }, /* TMAC B0 */
    { 0x820E7000UL, 0x21E00UL, 0x00200UL }, /* DMA B0 */
    { 0x820EB000UL, 0x24200UL, 0x00400UL }, /* LPON B0 */
    { 0x820E2000UL, 0x20800UL, 0x00400UL }, /* AGG B0 */
    { 0x820E3000UL, 0x20C00UL, 0x00400UL }, /* ARB B0 */
    { 0x820E5000UL, 0x21400UL, 0x00800UL }, /* RMAC B0 */
    { 0x00400000UL, 0x80000UL, 0x10000UL }, /* MCU SYSRAM */
    { 0x00410000UL, 0x90000UL, 0x10000UL }, /* MCU config registers */
    { 0x40000000UL, 0x70000UL, 0x10000UL }, /* UMAC SYSRAM */
    { 0x54000000UL, 0x02000UL, 0x01000UL }, /* WFDMA PCIe0 MCU DMA0 */
    { 0x55000000UL, 0x03000UL, 0x01000UL }, /* WFDMA PCIe0 MCU DMA1 */
    { 0x58000000UL, 0x06000UL, 0x01000UL }, /* WFDMA PCIe1 MCU DMA0 */
    { 0x59000000UL, 0x07000UL, 0x01000UL }, /* WFDMA PCIe1 MCU DMA1 */
    { 0x7C000000UL, 0xF0000UL, 0x10000UL }, /* CONN_INFRA */
    { 0x7C020000UL, 0xD0000UL, 0x10000UL }, /* CONN_INFRA WFDMA */
    { 0x7C060000UL, 0xE0000UL, 0x10000UL }, /* conn_host_csr_top */
    { 0x80020000UL, 0xB0000UL, 0x10000UL }, /* WF_TOP_MISC_OFF */
    { 0x81020000UL, 0xC0000UL, 0x10000UL }, /* WF_TOP_MISC_ON */
    { 0x820C0000UL, 0x08000UL, 0x04000UL }, /* PLE */
    { 0x820C8000UL, 0x0C000UL, 0x02000UL }, /* PSE */
    { 0x820CC000UL, 0x0E000UL, 0x01000UL }, /* PP */
    { 0x820CD000UL, 0x0F000UL, 0x01000UL }, /* MDP */
    { 0x74030000UL, 0x10000UL, 0x10000UL }, /* PCIe MAC indirect */
    { 0x820CE000UL, 0x21C00UL, 0x00200UL }, /* SEC */
    { 0x820CF000UL, 0x22000UL, 0x01000UL }, /* PF */
    { 0x820E0000UL, 0x20000UL, 0x00400UL }, /* CFG B0 */
    { 0x820E1000UL, 0x20400UL, 0x00200UL }, /* TRB B0 */
    { 0x820E9000UL, 0x23400UL, 0x00200UL }, /* WTBLOFF B0 */
    { 0x820EA000UL, 0x24000UL, 0x00200UL }, /* ETBF B0 */
    { 0x820EC000UL, 0x24600UL, 0x00200UL }, /* INT B0 */
    { 0x820F0000UL, 0xA0000UL, 0x00400UL }, /* CFG B1 */
    { 0x820F1000UL, 0xA0600UL, 0x00200UL }, /* TRB B1 */
    { 0x820F2000UL, 0xA0800UL, 0x00400UL }, /* AGG B1 */
    { 0x820F3000UL, 0xA0C00UL, 0x00400UL }, /* ARB B1 */
    { 0x820F4000UL, 0xA1000UL, 0x00400UL }, /* TMAC B1 */
    { 0x820F5000UL, 0xA1400UL, 0x00800UL }, /* RMAC B1 */
    { 0x820F7000UL, 0xA1E00UL, 0x00200UL }, /* DMA B1 */
    { 0x820F9000UL, 0xA3400UL, 0x00200UL }, /* WTBLOFF B1 */
    { 0x820FA000UL, 0xA4000UL, 0x00200UL }, /* ETBF B1 */
    { 0x820FB000UL, 0xA4200UL, 0x00400UL }, /* LPON B1 */
    { 0x820FC000UL, 0xA4600UL, 0x00200UL }, /* INT B1 */
    { 0x820FD000UL, 0xA4800UL, 0x00800UL }  /* MIB B1 */
};

int mt7922_regmap_resolve(MT7922_REGMAP_U32 physical,
                          MT7922_REGMAP_U32 *barOffset,
                          MT7922_REGMAP_U32 *accessType)
{
    unsigned int i;
    MT7922_REGMAP_U32 offset;

    if (barOffset != 0) *barOffset = 0UL;
    if (accessType != 0) *accessType = MT7922_REGMAP_ACCESS_NONE;
    if (barOffset == 0 || accessType == 0 || (physical & 3UL) != 0UL)
        return 0;

    /* Linux __mt7921_reg_addr(): low addresses are BAR0-relative directly. */
    if (physical < 0x00100000UL) {
        *barOffset = physical;
        *accessType = MT7922_REGMAP_ACCESS_DIRECT;
        return 1;
    }

    for (i = 0U; i < sizeof(gFixedMap) / sizeof(gFixedMap[0]); ++i) {
        if (physical < gFixedMap[i].physical)
            continue;
        offset = physical - gFixedMap[i].physical;
        /* Deliberately use ofs > size, matching Linux exactly. */
        if (offset > gFixedMap[i].size)
            continue;
        *barOffset = gFixedMap[i].mapped + offset;
        *accessType = MT7922_REGMAP_ACCESS_FIXED;
        return 1;
    }

    if ((physical >= 0x18000000UL && physical < 0x18C00000UL) ||
        (physical >= 0x70000000UL && physical < 0x78000000UL) ||
        (physical >= 0x7C000000UL && physical < 0x7C400000UL)) {
        *barOffset = 0x00040000UL + (physical & 0x0000FFFFUL);
        *accessType = MT7922_REGMAP_ACCESS_L1;
        return 1;
    }

    return 0;
}
