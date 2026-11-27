/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_BAR_H
#define MT7922_BAR_H
#include "mt7922_ioctl.h"
int mt7922_bar64_calculate_size(MT7922_U32 maskLowRaw,
                                MT7922_U32 maskHigh,
                                MT7922_U32 *sizeLow,
                                MT7922_U32 *sizeHigh);
int mt7922_bar64_base_aligned(MT7922_U32 baseLowRaw,
                              MT7922_U32 baseHigh,
                              MT7922_U32 sizeLow,
                              MT7922_U32 sizeHigh);
#endif
