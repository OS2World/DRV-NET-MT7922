/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include "mt7922_ioctl.h"

static int IsPowerOfTwo32(MT7922_U32 value)
{
    return (value != 0UL) && ((value & (value - 1UL)) == 0UL);
}

/* Convert the address-bit mask returned by a 64-bit memory BAR sizing
 * operation into a 64-bit size represented as high/low 32-bit words.
 * maskLowRaw still contains the low four BAR attribute bits.
 */
int mt7922_bar64_calculate_size(MT7922_U32 maskLowRaw,
                                MT7922_U32 maskHigh,
                                MT7922_U32 *sizeLow,
                                MT7922_U32 *sizeHigh)
{
    MT7922_U32 maskLow;
    MT7922_U32 inverseLow;
    MT7922_U32 inverseHigh;
    MT7922_U32 calculatedLow;
    MT7922_U32 calculatedHigh;

    if (sizeLow == 0 || sizeHigh == 0)
        return 0;

    /* A 64-bit memory BAR has SPACE=0 and MEM_TYPE=10b in bits 2:0. */
    if ((maskLowRaw & 0x07UL) != 0x04UL)
        return 0;

    maskLow = maskLowRaw & 0xFFFFFFF0UL;
    if (maskLow == 0UL && maskHigh == 0UL)
        return 0;

    inverseLow = ~maskLow;
    inverseHigh = ~maskHigh;
    calculatedLow = inverseLow + 1UL;
    calculatedHigh = inverseHigh + ((calculatedLow == 0UL) ? 1UL : 0UL);

    /* PCI BAR apertures must decode a power-of-two size. */
    if (calculatedHigh == 0UL) {
        if (calculatedLow < 16UL || !IsPowerOfTwo32(calculatedLow))
            return 0;
    } else {
        if (calculatedLow != 0UL || !IsPowerOfTwo32(calculatedHigh))
            return 0;
    }

    *sizeLow = calculatedLow;
    *sizeHigh = calculatedHigh;
    return 1;
}

/* Check that a 64-bit BAR base is aligned to the decoded aperture size. */
int mt7922_bar64_base_aligned(MT7922_U32 baseLowRaw,
                              MT7922_U32 baseHigh,
                              MT7922_U32 sizeLow,
                              MT7922_U32 sizeHigh)
{
    MT7922_U32 baseLow;

    baseLow = baseLowRaw & 0xFFFFFFF0UL;
    if (sizeHigh == 0UL) {
        if (sizeLow == 0UL)
            return 0;
        return ((baseLow & (sizeLow - 1UL)) == 0UL);
    }

    if (sizeLow != 0UL || baseLow != 0UL)
        return 0;
    return ((baseHigh & (sizeHigh - 1UL)) == 0UL);
}
