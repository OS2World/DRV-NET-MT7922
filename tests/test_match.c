#include <stdio.h>
#include "mt7922_ids.h"
#include "mt7922_match.h"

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
    int failures = 0;
    failures += check("exact ASUS subsystem matches",
        mt7922_match_exact(0x14C3u, 0x0616u, 0x105Bu, 0xE0DFu));
    failures += check("wrong subsystem rejected by exact match",
        !mt7922_match_exact(0x14C3u, 0x0616u, 0x105Bu, 0xE0DEu));
    failures += check("other vendor rejected",
        !mt7922_match_chip(0x8086u, 0x0616u));
    failures += check("other device rejected",
        !mt7922_match_chip(0x14C3u, 0x0615u));
    failures += check("MT7922 matched regardless of subsystem",
        mt7922_match_chip(0x14C3u, 0x0616u));
    return failures ? 1 : 0;
}
