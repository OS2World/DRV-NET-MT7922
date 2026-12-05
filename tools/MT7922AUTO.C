/* MT7922AUTO.EXE - 1.0: WLAN beim Systemstart, ohne Fenster und ohne Skript.
 *
 * (c) Sigurd Fastenrath - 2026
 *
 * CONFIG.SYS (nach DEVICE=...\MT7922.SYS):
 *   RUN=C:\MT7922\OS2\MT7922AUTO.EXE
 *
 * Ablauf: MT7922FWLOAD /BOOT:* verbindet mit dem staerksten Netz aus
 * MT7922WPA.CFG (Stufe TURBO, also auch WLAN 6) und uebergibt die Verbindung
 * an den Treiber. Danach prueft MT7922AUTO alle 30 s mit /LINKSTAT:
 *   Exitcode 0 = Verbindung steht       -> weiter pruefen
 *   Exitcode 4 = Router verloren oder Empfang steht seit mehr als 10 s still
 *                (Senden wird noch bestaetigt)      -> abbauen und neu verbinden
 *                (wie Linux: Firmware neu laden, hier ueber LINKDOWN und /BOOT).
 *                Laeuft der SF MT7922 WLAN Manager, baut zuerst er neu auf; MT7922AUTO
 *                wartet dann bis zu 2 x 45 s und greift erst danach ein.
 *                Hoechstens ein Neuaufbau je 60 s.
 *   Exitcode 3 = keine Verbindung (z. B. im Manager getrennt oder Funk aus)
 *                                       -> nichts tun, nur weiter beobachten
 * So stoert MT7922AUTO den SF MT7922 WLAN Manager nicht: Wer im Manager trennt,
 * bleibt getrennt.
 *
 * Schalter:
 *   /NETZ:SSID   dieses Netz statt des staerksten bekannten
 *   /DHCP        nach jedem Verbinden DHCPSTRT -i lanN -d 30 aufrufen (lanN = Schnittstelle des MT7922 laut
 *                PROTOCOL.INI, nicht fest lan0; Ueberschreiben: SET MT7922_LANIF=lan1)
 *                (nur noetig, wenn die Schnittstelle in TCP/IP nicht schon auf DHCP steht)
 *   /EINMAL      nur einmal verbinden, nicht beobachten
 *   /WARTEN:s    vor dem ersten Verbinden s Sekunden warten (Standard 0)
 *
 * Protokoll: MT7922AUTO.LOG im Programmordner (nur Ereignisse, angehaengt).
 * Die Passphrasen stehen nur in MT7922WPA.CFG und werden nie protokolliert.
 */
#define INCL_DOSPROCESS
#define INCL_DOSMISC
#define INCL_DOSFILEMGR
#define INCL_BASE
#include <os2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "mt7922_lanif.h"     /* 1.2 GA: interface number from PROTOCOL.INI */

#define AUTO_VERSION "1.2 GA"
#define AUTO_CHECK_S 30UL
#define AUTO_RETRY_S 20UL

#define AUTO_MIN_REBUILD_S 60UL
#define AUTO_MANAGER_WAIT_S 45UL

static char gNet[40] = "*";
static int gDhcp = 0, gOnce = 0;
static unsigned long gDelay = 0UL;

static int Upper(int c) { return (c >= 'a' && c <= 'z') ? c - 'a' + 'A' : c; }

static int Is(const char *a, const char *name)
{
    while (*name) { if (Upper((unsigned char)*a) != *name) return 0; ++a; ++name; }
    return *a == 0;
}

static int Prefix(const char *a, const char *name)
{
    while (*name) { if (Upper((unsigned char)*a) != *name) return 0; ++a; ++name; }
    return 1;
}

static void Log(const char *text)
{
    FILE *f = fopen("MT7922AUTO.LOG", "a");
    time_t now = time(0);
    struct tm *t = localtime(&now);
    if (f == 0) return;
    if (t != 0)
        fprintf(f, "%04d-%02d-%02d %02d:%02d:%02d %s\n", t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
                t->tm_hour, t->tm_min, t->tm_sec, text);
    else
        fprintf(f, "%s\n", text);
    fclose(f);
}

static void GoHome(void)
{
    PTIB ptib;
    PPIB ppib;
    char path[260];
    char *cut;
    if (DosGetInfoBlocks(&ptib, &ppib) != 0) return;
    if (DosQueryModuleName(ppib->pib_hmte, sizeof(path), path) != 0) return;
    cut = strrchr(path, '\\');
    if (cut == 0) return;
    if (cut == path + 2) cut[1] = 0; else *cut = 0;
    if (path[1] == ':') (void)DosSetDefaultDisk((ULONG)(Upper((unsigned char)path[0]) - 'A' + 1));
    (void)DosSetCurrentDir(path);
}

/* run a program synchronously; returns its exit code or -1 */
static int Run(const char *prog, const char *args)
{
    char buf[400], fail[64];
    RESULTCODES rc;
    size_t n = strlen(prog);
    if (n + strlen(args) + 4 > sizeof(buf)) return -1;
    strcpy(buf, prog);                       /* "prog\0args\0\0" */
    strcpy(buf + n + 1, args);
    buf[n + 1 + strlen(args) + 1] = 0;
    if (DosExecPgm(fail, sizeof(fail), EXEC_SYNC, buf, 0, &rc, (PSZ)prog) != 0) return -1;   /* 1.0 Test 2: W1179 */
    return (int)rc.codeResult;
}

/* 1.2 GA: the manager holds this named event semaphore while it runs (SFWSINGLE.H) */
static int ManagerRuns(void)
{
    HEV hev = 0;
    if (DosOpenEventSem((PSZ)"\\SEM32\\SFWIFIM\\RUNNING", &hev) != 0) return 0;
    (void)DosCloseEventSem(hev);
    return 1;
}

static int Loader(const char *args)
{
    return Run("MT7922FWLOAD.EXE", args);
}

static void Dhcp(void)
{
    char full[260];
    int rc;
    if (!gDhcp) return;
    if (DosSearchPath(SEARCH_ENVIRONMENT | SEARCH_IGNORENETERRS, "PATH", "DHCPSTRT.EXE", (PBYTE)full, sizeof(full)) != 0) {
        Log("DHCPSTRT.EXE nicht im PATH gefunden - DHCP uebersprungen.");
        return;
    }
    {
        char lan[12], args[40];
        ULONG boot = 3;
        DosQuerySysInfo(QSV_BOOT_DRIVE, QSV_BOOT_DRIVE, &boot, sizeof(boot));
        Mt7922LanName((char)('A' + (boot > 0 && boot < 27 ? boot : 3) - 1), lan, sizeof(lan));
        sprintf(args, "-i %s -d 30", lan);
        Log(args);
        rc = Run(full, args);
    }
    Log(rc == 0 ? "DHCP: Adresse bezogen." : "DHCP: keine Antwort (DHCPSTRT meldet einen Fehler).");
}

static int Connect(void)
{
    char args[64];
    int rc;
    sprintf(args, "/BOOT:%s", gNet);
    rc = Loader(args);
    if (rc == 0) {
        Log("Verbunden (Verbindung an den Treiber uebergeben).");
        Dhcp();
        return 1;
    }
    {
        char msg[96];
        sprintf(msg, "Verbinden fehlgeschlagen (Exitcode %d) - neuer Versuch in %lu s.", rc, AUTO_RETRY_S);
        Log(msg);
    }
    return 0;
}

int main(int argc, char **argv)
{
    int i, rc, up, defer = 0;
    time_t lastRebuild = 0;
    char msg[96];
    GoHome();
    for (i = 1; i < argc; ++i) {
        const char *a = argv[i];
        if (a[0] != '/' && a[0] != '-') continue;
        ++a;
        if (Prefix(a, "NETZ:") && a[5] != 0) { strncpy(gNet, a + 5, sizeof(gNet) - 1); gNet[sizeof(gNet) - 1] = 0; }
        else if (Is(a, "DHCP")) gDhcp = 1;
        else if (Is(a, "EINMAL")) gOnce = 1;
        else if (Prefix(a, "WARTEN:")) gDelay = strtoul(a + 7, 0, 10);
        else if (Is(a, "?") || Is(a, "HILFE")) {
            printf("MT7922AUTO %s - WLAN beim Systemstart (c) Sigurd Fastenrath - 2026\n", AUTO_VERSION);
            printf("CONFIG.SYS: RUN=C:\\...\\OS2\\MT7922AUTO.EXE [/NETZ:SSID] [/DHCP] [/EINMAL] [/WARTEN:s]\n");
            return 0;
        }
    }
    sprintf(msg, "MT7922AUTO %s gestartet (Netz %s%s).", AUTO_VERSION, gNet[0] == '*' ? "staerkstes bekanntes" : gNet,
            gDhcp ? ", DHCP" : "");
    Log(msg);
    if (gDelay > 0UL && gDelay <= 600UL) DosSleep(gDelay * 1000UL);
    up = Connect();
    if (gOnce) return up ? 0 : 1;
    for (;;) {
        if (!up) {
            DosSleep(AUTO_RETRY_S * 1000UL);
            /* only reconnect when nobody else holds or stopped the link on purpose */
            rc = Loader("/LINKSTAT /NOLOG");
            if (rc == 0) { up = 1; continue; }
            up = Connect();
            continue;
        }
        rc = Loader("/LINKSTAT /WAIT:30 /NOLOG");
        if (rc == 0) { defer = 0; continue; }
        if (rc == 4) {
            time_t now = time(0);
            if (ManagerRuns() && defer < 2) {
                ++defer;
                Log("Router verloren oder Empfang steht still - der Manager laeuft und baut zuerst neu auf, AUTO wartet.");
                DosSleep(AUTO_MANAGER_WAIT_S * 1000UL);
                continue;
            }
            defer = 0;
            if (lastRebuild != 0 && (unsigned long)(now - lastRebuild) < AUTO_MIN_REBUILD_S)
                DosSleep((AUTO_MIN_REBUILD_S - (unsigned long)(now - lastRebuild)) * 1000UL);
            Log("Router verloren oder Empfang steht still - Verbindung wird neu aufgebaut.");
            (void)Loader("/LINKDOWN /NOLOG");
            lastRebuild = time(0);
            up = Connect();
        } else if (rc == 3) {
            /* disconnected on purpose (manager, Funk aus): just watch */
            DosSleep(AUTO_CHECK_S * 1000UL);
        } else {
            DosSleep(AUTO_CHECK_S * 1000UL);
        }
    }
}
