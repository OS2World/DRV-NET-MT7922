/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
/* MT7922LXCHK - R0.9.3.1 build guard for MT7922.SYS.
 *
 * An OS/2 physical device driver built with DRV32 keeps its data in an LX
 * object with the 16:16 alias flag (0x1000). Such an object must stay below
 * 64 KiB; WLINK does not complain, but the kernel rejects the driver at boot
 * with SYS1719 ("keinen gueltigen Einheitentreiber"). R0.9.3.0 hit exactly
 * this (data object 79,896 bytes). This tool reads the LX object table and
 * fails the build before such a driver can be installed.
 *
 * Exit codes: 0 ok, 1 alias object too large, 2 file/format error. */
#include <stdio.h>
#include <stdlib.h>

#define LX_ALIAS_LIMIT   65535UL
#define LX_WARN_LIMIT    61440UL   /* keep 4 KiB headroom for later releases */

static unsigned long Le32(const unsigned char *p)
{
    return (unsigned long)p[0] | ((unsigned long)p[1] << 8) |
           ((unsigned long)p[2] << 16) | ((unsigned long)p[3] << 24);
}

int main(int argc, char **argv)
{
    static unsigned char buf[262144];
    FILE *f;
    size_t n;
    unsigned long lx, objtab, objcnt, i, vsize, flags;
    int rc = 0;
    const char *name = (argc > 1) ? argv[1] : "MT7922.SYS";

    f = fopen(name, "rb");
    if (f == NULL) { printf("MT7922LXCHK: %s nicht lesbar.\n", name); return 2; }
    n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    if (n < 0xC4UL) {
        printf("MT7922LXCHK: %s ist zu kurz fuer ein LX-Modul.\n", name);
        return 2;
    }
    if (buf[0] == 'L' && buf[1] == 'X') lx = 0UL;            /* WLINK: bare LX */
    else if (buf[0] == 'M' && buf[1] == 'Z') lx = Le32(buf + 0x3C);
    else {
        printf("MT7922LXCHK: %s ist keine MZ/LX-Datei.\n", name);
        return 2;
    }
    if (lx + 0xC4UL > n || buf[lx] != 'L' || buf[lx + 1] != 'X') {
        printf("MT7922LXCHK: %s hat keinen LX-Kopf.\n", name);
        return 2;
    }
    objtab = Le32(buf + lx + 0x40);
    objcnt = Le32(buf + lx + 0x44);
    if (objcnt == 0UL || objcnt > 32UL || lx + objtab + objcnt * 24UL > n) {
        printf("MT7922LXCHK: ungueltige Objekttabelle in %s.\n", name);
        return 2;
    }
    printf("MT7922LXCHK: %s, %lu Bytes, %lu LX-Objekte\n", name, (unsigned long)n, objcnt);
    for (i = 0UL; i < objcnt; ++i) {
        const unsigned char *o = buf + lx + objtab + i * 24UL;
        vsize = Le32(o);
        flags = Le32(o + 8);
        printf("  Objekt %lu: Groesse %6lu Bytes Flags 0x%04lX %s %s%s\n", i + 1UL, vsize, flags,
               (flags & 0x0004UL) ? "CODE" : "DATA",
               (flags & 0x2000UL) ? "32-Bit" : "16-Bit",
               (flags & 0x1000UL) ? " 16:16-Alias" : "");
        if ((flags & 0x1000UL) != 0UL && vsize > LX_ALIAS_LIMIT) {
            printf("  FEHLER: Objekt %lu ist %lu Bytes gross; 16:16-Alias-Objekte duerfen hoechstens %lu Bytes haben.\n",
                   i + 1UL, vsize, LX_ALIAS_LIMIT);
            printf("  OS/2 wuerde den Treiber beim Booten mit SYS1719 ablehnen.\n");
            rc = 1;
        } else if ((flags & 0x1000UL) != 0UL && (flags & 0x0004UL) == 0UL && vsize > LX_WARN_LIMIT) {
            printf("  WARNUNG: Datenobjekt %lu hat nur noch %lu Bytes Reserve bis 64 KiB.\n",
                   i + 1UL, LX_ALIAS_LIMIT + 1UL - vsize);
        }
    }
    printf("MT7922LXCHK: %s\n", rc == 0 ? "OK - Datensegment passt in 64 KiB." : "FEHLER - Treiber nicht installieren.");
    return rc;
}
