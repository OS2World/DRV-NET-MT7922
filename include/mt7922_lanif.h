/* mt7922_lanif.h - which TCP/IP interface (lan0, lan1 ...) belongs to the MT7922 adapter.
 * (c) Sigurd Fastenrath - 2026 - BSD-2-Clause
 *
 * OS/2 numbers the TCP/IP interfaces by the position in the "Bindings" list of [TCPIP_nif] in \IBMCOM\PROTOCOL.INI:
 * "Bindings = ,DE22X_nif" makes DE22X_nif lan1 (empty entries count). Seen in published PROTOCOL.INI examples and in
 * the NetBind messages ("logical adapter 0 ... lan0"); not taken from an IBM specification. [UNGEPRUEFT]
 * The setup does not store the number: programs read it from PROTOCOL.INI each time, so a later MPTS change is
 * followed. Override: environment variable MT7922_LANIF=lan1.
 * C89, no operating system calls (the caller supplies the boot drive letter). */
#ifndef MT7922_LANIF_H
#define MT7922_LANIF_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int LanUp(int c) { return (c >= 'a' && c <= 'z') ? c - 'a' + 'A' : c; }

static int LanEq(const char *a, size_t n, const char *b)
{
    size_t i;
    if (strlen(b) != n) return 0;
    for (i = 0; i < n; ++i) if (LanUp((unsigned char)a[i]) != LanUp((unsigned char)b[i])) return 0;
    return 1;
}

/* position of MT7922_nif in the Bindings list of [TCPIP_nif], or -1 (file missing, not bound, not listed) */
static int Mt7922LanFromIni(const char *path)
{
    FILE *f = fopen(path, "r");
    char line[512];
    int inSec = 0, found = -1;
    if (f == NULL) return -1;
    while (found < 0 && fgets(line, sizeof(line), f) != NULL) {
        char *p = line, *e;
        while (*p == ' ' || *p == '\t') ++p;
        e = p + strlen(p);
        while (e > p && (e[-1] == '\r' || e[-1] == '\n' || e[-1] == ' ' || e[-1] == '\t')) --e;
        *e = 0;
        if (*p == '[') {
            char *q = strchr(p, ']');
            inSec = (q != NULL && LanEq(p + 1, (size_t)(q - p - 1), "TCPIP_nif"));
        } else if (inSec && (LanUp((unsigned char)p[0]) == 'B') && strchr(p, '=') != NULL) {
            char *eq = strchr(p, '='), *k = eq;
            int idx = 0;
            while (k > p && (k[-1] == ' ' || k[-1] == '\t')) --k;
            if (!LanEq(p, (size_t)(k - p), "Bindings")) continue;
            p = eq + 1;
            for (;;) {                                   /* slots separated by ',', names inside a slot by blanks */
                char *s = p, *t;
                while (*p && *p != ',') ++p;
                t = p;
                while (s < t && (*s == ' ' || *s == '\t')) ++s;
                if (s == t) { ++idx; }                   /* empty slot still counts */
                else {
                    while (s < t) {
                        char *w = s;
                        while (w < t && *w != ' ' && *w != '\t') ++w;
                        if (LanEq(s, (size_t)(w - s), "MT7922_nif")) { found = idx; break; }
                        ++idx;
                        s = w;
                        while (s < t && (*s == ' ' || *s == '\t')) ++s;
                    }
                }
                if (found >= 0 || *p == 0) break;
                ++p;                                     /* skip ',' */
            }
        }
    }
    fclose(f);
    return found;
}

/* name of the interface for MT7922: environment override, else PROTOCOL.INI of the boot drive, else "lan0" */
static void Mt7922LanName(char bootLetter, char *out, size_t cap)
{
    char path[64];
    const char *env = getenv("MT7922_LANIF");
    int n;
    if (cap < 8) { if (cap) out[0] = 0; return; }
    if (env != NULL && strlen(env) >= 4 && strlen(env) < 7 && LanEq(env, 3, "lan") && env[3] >= '0' && env[3] <= '9') {
        strcpy(out, env);
        return;
    }
    sprintf(path, "%c:\\IBMCOM\\PROTOCOL.INI", bootLetter ? bootLetter : 'C');
    n = Mt7922LanFromIni(path);
    if (n < 0 || n > 9) n = 0;
    sprintf(out, "lan%d", n);
}

#endif
