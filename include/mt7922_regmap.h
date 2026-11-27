/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_REGMAP_H
#define MT7922_REGMAP_H

/* Linux mt7921/pci.c __mt7921_reg_addr() mapping classes. */
/* The highest Band-1 fixed-map window is WF_MIB at BAR0+0xA4800, size 0x800. */
#define MT7922_REGMAP_REQUIRED_BAR0_SIZE 0x000A5000UL
#define MT7922_REGMAP_ACCESS_NONE    0UL
#define MT7922_REGMAP_ACCESS_DIRECT  1UL
#define MT7922_REGMAP_ACCESS_FIXED   2UL
#define MT7922_REGMAP_ACCESS_L1      3UL

typedef unsigned int MT7922_REGMAP_U32;

/* Returns 1 and a BAR0 offset/access class, or 0 for unsupported addresses.
 * The fixed_map ranges and boundary test mirror upstream Linux mt7921/pci.c.
 */
int mt7922_regmap_resolve(MT7922_REGMAP_U32 physical,
                          MT7922_REGMAP_U32 *barOffset,
                          MT7922_REGMAP_U32 *accessType);

#endif
