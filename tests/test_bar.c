#include <stdio.h>
#include "mt7922_bar.h"

static int check(const char *name, int condition)
{
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", name);
        return 1;
    }
    printf("PASS: %s\n", name);
    return 0;
}

int main(void)
{
    MT7922_U32 sizeLow;
    MT7922_U32 sizeHigh;
    int failures;

    failures = 0;
    sizeLow = 0;
    sizeHigh = 0;
    failures += check("1 MiB 64-bit BAR mask",
        mt7922_bar64_calculate_size(0xFFF0000CUL, 0xFFFFFFFFUL, &sizeLow, &sizeHigh) &&
        sizeLow == 0x00100000UL && sizeHigh == 0UL);

    sizeLow = 0;
    sizeHigh = 0;
    failures += check("4 GiB 64-bit BAR mask",
        mt7922_bar64_calculate_size(0x0000000CUL, 0xFFFFFFFFUL, &sizeLow, &sizeHigh) &&
        sizeLow == 0UL && sizeHigh == 1UL);

    failures += check("reject zero/unimplemented mask",
        !mt7922_bar64_calculate_size(0x0000000CUL, 0UL, &sizeLow, &sizeHigh));

    failures += check("reject invalid BAR attribute bits",
        !mt7922_bar64_calculate_size(0xFFFFFFFFUL, 0xFFFFFFFFUL, &sizeLow, &sizeHigh));

    failures += check("reject non-power-of-two aperture",
        !mt7922_bar64_calculate_size(0xFFB0000CUL, 0xFFFFFFFFUL, &sizeLow, &sizeHigh));

    failures += check("observed 0xA6000000 base aligned to 1 MiB",
        mt7922_bar64_base_aligned(0xA600000CUL, 0UL, 0x00100000UL, 0UL));

    failures += check("reject misaligned 1 MiB base",
        !mt7922_bar64_base_aligned(0xA600100CUL, 0UL, 0x00100000UL, 0UL));

    failures += check("4 GiB alignment requires low dword zero",
        !mt7922_bar64_base_aligned(0xA600000CUL, 0UL, 0UL, 1UL));

    return failures ? 1 : 0;
}
