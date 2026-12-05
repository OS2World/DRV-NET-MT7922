/* (c) Sigurd Fastenrath - 2026 - tests include/mt7922_lanif.h: interface number from PROTOCOL.INI */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mt7922_lanif.h"

static int fails = 0, passes = 0;

static void check(int ok, const char *what) { if (ok) { ++passes; printf("PASS: %s\n", what); } else { ++fails; printf("FAIL: %s\n", what); } }

static int lan_of(const char *text)
{
    const char *path = "test_lanif.tmp.ini";
    FILE *f = fopen(path, "w");
    int n;
    if (f == NULL) return -99;
    fputs(text, f);
    fclose(f);
    n = Mt7922LanFromIni(path);
    remove(path);
    return n;
}

int main(void)
{
    check(lan_of("[IBMLXCFG]\r\n  TCPIP_nif = TCPIP.nif\r\n[TCPIP_nif]\r\n  DriverName = TCPIP$\r\n  Bindings = NULLNDIS_nif,MT7922_nif\r\n") == 1,
          "dummy adapter first, MT7922 second: lan1");
    check(lan_of("[TCPIP_nif]\r\n   Bindings = ,MT7922_nif\r\n") == 1, "empty first slot counts: lan1");
    check(lan_of("[TCPIP_nif]\r\n   Bindings = MT7922_nif\r\n") == 0, "alone: lan0");
    check(lan_of("[TCPIP_nif]\r\n   Bindings = A_nif,B_nif,MT7922_nif\r\n") == 2, "third slot: lan2");
    check(lan_of("[tcpip_NIF]\r\nBINDINGS=x_nif, mt7922_NIF\r\n") == 1, "case-insensitive, no blanks around '='");
    check(lan_of("[NETBEUI_nif]\r\n  Bindings = MT7922_nif\r\n[TCPIP_nif]\r\n  Bindings = DUMMY_nif\r\n") == -1,
          "MT7922 bound only to another protocol: not found");
    check(lan_of("[TCPIP_nif]\r\n  Bindings = A_nif MT7922_nif\r\n") == 1, "blank-separated list");
    check(lan_of("[IBMLXCFG]\r\n  MT7922_nif = MT7922.nif\r\n") == -1, "listed but not bound: not found");
    check(Mt7922LanFromIni("does_not_exist.ini") == -1, "missing file: -1");
    {
        char name[16];
        Mt7922LanName('Z', name, sizeof(name));          /* no PROTOCOL.INI on Z: fallback */
        check(strcmp(name, "lan0") == 0, "fallback lan0 when PROTOCOL.INI cannot be read");
    }
    printf("\nlanif: %d PASS, %d FAIL\n", passes, fails);
    return fails ? 1 : 0;
}
