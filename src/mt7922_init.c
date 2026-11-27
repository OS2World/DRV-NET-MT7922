/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include "mt7922_init.h"

int mt7922_init_build_eeprom_mode_request(MT7922_INIT_U8 *out,
                                          MT7922_INIT_U16 capacity)
{
    if (out == 0 || capacity < MT7922_EEPROM_MODE_REQUEST_BYTES)
        return -1;
    out[0] = MT7922_EE_MODE_EFUSE;
    out[1] = MT7922_EE_FORMAT_WHOLE;
    out[2] = 0U;
    out[3] = 0U;
    return 0;
}
