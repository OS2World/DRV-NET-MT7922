/* (c) Sigurd Fastenrath - 2026 */
#include <stdio.h>
#include "mt7922_regmap.h"

struct map_case {
    MT7922_REGMAP_U32 physical;
    MT7922_REGMAP_U32 bar;
    MT7922_REGMAP_U32 type;
};

int main(void)
{
    static const struct map_case cases[] = {
        { 0x0000E000UL, 0x0000E000UL, MT7922_REGMAP_ACCESS_DIRECT },
        { 0x0041F23CUL, 0x0009F23CUL, MT7922_REGMAP_ACCESS_FIXED },
        { 0x820CD004UL, 0x0000F004UL, MT7922_REGMAP_ACCESS_FIXED },
        { 0x820CD000UL, 0x0000F000UL, MT7922_REGMAP_ACCESS_FIXED },
        { 0x820D4230UL, 0x00034230UL, MT7922_REGMAP_ACCESS_FIXED },
        { 0x820E40F4UL, 0x000210F4UL, MT7922_REGMAP_ACCESS_FIXED },
        { 0x820E53C4UL, 0x000217C4UL, MT7922_REGMAP_ACCESS_FIXED },
        { 0x820ED004UL, 0x00024804UL, MT7922_REGMAP_ACCESS_FIXED },
        { 0x820E7000UL, 0x00021E00UL, MT7922_REGMAP_ACCESS_FIXED },
        { 0x820E9008UL, 0x00023408UL, MT7922_REGMAP_ACCESS_FIXED },
        { 0x820F40F4UL, 0x000A10F4UL, MT7922_REGMAP_ACCESS_FIXED },
        { 0x820F53C4UL, 0x000A17C4UL, MT7922_REGMAP_ACCESS_FIXED },
        { 0x820FD004UL, 0x000A4804UL, MT7922_REGMAP_ACCESS_FIXED },
        { 0x820F7000UL, 0x000A1E00UL, MT7922_REGMAP_ACCESS_FIXED },
        { 0x820F9008UL, 0x000A3408UL, MT7922_REGMAP_ACCESS_FIXED },
        { 0x70010200UL, 0x00040200UL, MT7922_REGMAP_ACCESS_L1 },
        { 0x18000140UL, 0x00040140UL, MT7922_REGMAP_ACCESS_L1 },
        { 0x7C061234UL, 0x000E1234UL, MT7922_REGMAP_ACCESS_FIXED }
    };
    unsigned int i;
    unsigned int failures = 0U;
    MT7922_REGMAP_U32 offset, type;

    for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        int ok = mt7922_regmap_resolve(cases[i].physical, &offset, &type);
        if (!ok || offset != cases[i].bar || type != cases[i].type) {
            printf("FAIL: phys=0x%08lX got=%d BAR=0x%08lX type=%lu expected BAR=0x%08lX type=%lu\n",
                   (unsigned long)cases[i].physical, ok,
                   (unsigned long)offset, (unsigned long)type,
                   (unsigned long)cases[i].bar, (unsigned long)cases[i].type);
            ++failures;
        }
    }
    offset = 0xFFFFFFFFUL;
    type = 0xFFFFFFFFUL;
    if (mt7922_regmap_resolve(0x82000000UL, &offset, &type) != 0 ||
        offset != 0UL || type != MT7922_REGMAP_ACCESS_NONE) {
        printf("FAIL: unsupported address was not rejected\n");
        ++failures;
    }
    if (mt7922_regmap_resolve(0x820CD002UL, &offset, &type) != 0) {
        printf("FAIL: unaligned address was not rejected\n");
        ++failures;
    }
    if (failures != 0U) {
        printf("Register map: %u failures\n", failures);
        return 1;
    }
    printf("Register map: %u PASS cases; unsupported/unaligned guards PASS\n",
           (unsigned int)(sizeof(cases) / sizeof(cases[0])));
    return 0;
}
