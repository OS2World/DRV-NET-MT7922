#include <stddef.h>
void *memset(void *destination, int value, size_t count);
int main(void)
{
    unsigned char bytes[7] = {1, 2, 3, 4, 5, 6, 7};
    unsigned int i;
    void *result;
    result = memset(bytes + 1, 0x1ab, 5);
    if (result != (void *)(bytes + 1)) return 1;
    if (bytes[0] != 1 || bytes[6] != 7) return 2;
    for (i = 1; i < 6; ++i) if (bytes[i] != 0xab) return 3;
    if (memset((void *)0, 0, 0) != (void *)0) return 4;
    return 0;
}
