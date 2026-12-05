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
    failures += check("14C3:7922 accepted (pci-ids)", mt7922_match_chip(0x14C3u, 0x7922u));
    failures += check("0B48:7922 accepted (ITTIM, Linux)", mt7922_match_chip(0x0B48u, 0x7922u));
    failures += check("MT7921 14C3:7961 rejected", !mt7922_match_chip(0x14C3u, 0x7961u));
    failures += check("MT7921K/RZ608 14C3:0608 rejected", !mt7922_match_chip(0x14C3u, 0x0608u));
    failures += check("MT7925 14C3:7925 rejected", !mt7922_match_chip(0x14C3u, 0x7925u));
    failures += check("0B48:0616 rejected (not in table)", !mt7922_match_chip(0x0B48u, 0x0616u));
    failures += check("reference board is reference",
        mt7922_is_reference(0x14C3u, 0x0616u, 0x105Bu, 0xE0DFu));
    failures += check("AMD RZ616-like (other subsystem) is not reference",
        !mt7922_is_reference(0x14C3u, 0x0616u, 0x17AAu, 0x0001u));
    failures += check("14C3:7922 is not reference",
        !mt7922_is_reference(0x14C3u, 0x7922u, 0x105Bu, 0xE0DFu));
    return failures ? 1 : 0;
}
