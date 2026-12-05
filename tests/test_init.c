/* (c) Sigurd Fastenrath - 2026 */
#include <stdio.h>
#include "mt7922_init.h"
int main(void)
{
    MT7922_INIT_U8 req[4] = {0xff,0xff,0xff,0xff};
    if (mt7922_init_build_eeprom_mode_request(req, 4) != 0) return 1;
    if (req[0] != 0 || req[1] != 1 || req[2] != 0 || req[3] != 0) return 2;
    if (mt7922_init_build_eeprom_mode_request(req, 3) == 0) return 3;
    if (mt7922_init_build_eeprom_mode_request(0, 4) == 0) return 4;
    puts("PASS: Linux EFUSE_BUFFER_MODE request layout and bounds");
    return 0;
}
