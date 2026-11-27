/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
/* Minimal freestanding memset for the native 32-bit ArcaOS driver.
 * DRV32.lib and the selected DDK libraries do not provide this symbol.
 * Volatile byte stores prevent the compiler from folding this loop back
 * into a call to memset itself.
 */
#include <stddef.h>

void *memset(void *destination, int value, size_t count)
{
    void *result = destination;
    volatile unsigned char *out = (volatile unsigned char *)destination;
    unsigned char byte_value = (unsigned char)value;

    while (count != 0U) {
        *out++ = byte_value;
        --count;
    }
    return result;
}
