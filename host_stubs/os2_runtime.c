#include "os2.h"

/* Link-only OS/2 API stubs for host-side log smoke tests.
 * The tested early-error path must not reach these functions.
 */
APIRET DosOpen(PSZ name, HFILE *handle, ULONG *action, ULONG size,
               ULONG attributes, ULONG openAction, ULONG mode, void *ea)
{
    (void)name;
    (void)handle;
    (void)action;
    (void)size;
    (void)attributes;
    (void)openAction;
    (void)mode;
    (void)ea;
    return 2;
}

APIRET DosClose(HFILE handle)
{
    (void)handle;
    return 0;
}

APIRET DosDevIOCtl(HFILE handle, ULONG category, ULONG function,
                   PVOID param1, ULONG param1Length, PULONG param1Actual,
                   PVOID param2, ULONG param2Length, PULONG param2Actual)
{
    (void)handle;
    (void)category;
    (void)function;
    (void)param1;
    (void)param1Length;
    (void)param1Actual;
    (void)param2;
    (void)param2Length;
    (void)param2Actual;
    return 1;
}

APIRET DosSleep(ULONG ms)
{
    (void)ms;
    return 0;
}

/* 1.0: own folder of the program - not available in the host run (stay in the current directory) */
APIRET DosGetInfoBlocks(PTIB *t, PPIB *p) { (void)t; (void)p; return 1; }
APIRET DosQueryModuleName(HMODULE m, ULONG n, char *b) { (void)m; (void)n; (void)b; return 1; }
APIRET DosSetDefaultDisk(ULONG d) { (void)d; return 0; }
APIRET DosSetCurrentDir(PCSZ p) { (void)p; return 0; }
APIRET DosCreateEventSem(PCSZ n, HEV *h, ULONG f, ULONG s) { (void)n; (void)h; (void)f; (void)s; return 0; }
APIRET DosExecPgm(char *a, long b, ULONG c, PCSZ d, PCSZ e, RESULTCODES *f, PCSZ g) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; return 1; }
APIRET DosQueryFHState(HFILE h, ULONG *s) { (void)h; (void)s; return 6; }
APIRET DosSetFHState(HFILE h, ULONG s) { (void)h; (void)s; return 0; }
