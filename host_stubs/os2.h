#ifndef HOST_STUB_OS2_H
#define HOST_STUB_OS2_H
#include <stdint.h>
typedef uint32_t ULONG;
typedef uint32_t APIRET;
typedef uint16_t HFILE;
typedef char *PSZ;
typedef void *PVOID;
typedef ULONG *PULONG;
#define OPEN_ACTION_OPEN_IF_EXISTS 1
#define OPEN_FLAGS_FAIL_ON_ERROR 2
#define OPEN_SHARE_DENYNONE 4
#define OPEN_ACCESS_READWRITE 8
#define FILE_NORMAL 0
APIRET DosOpen(PSZ, HFILE *, ULONG *, ULONG, ULONG, ULONG, ULONG, void *);
APIRET DosClose(HFILE);
APIRET DosSleep(ULONG);
APIRET DosDevIOCtl(HFILE, ULONG, ULONG, PVOID, ULONG, PULONG, PVOID, ULONG, PULONG);
/* 1.0: own folder of the program (MT7922FWLOAD, MT7922AUTO) */
typedef ULONG HMODULE;
typedef const char *PCSZ;
typedef struct { ULONG pib_ulpid, pib_ulppid; HMODULE pib_hmte; } PIB, *PPIB;
typedef struct { ULONG tib_x; } TIB, *PTIB;
APIRET DosGetInfoBlocks(PTIB *, PPIB *);
APIRET DosQueryModuleName(HMODULE, ULONG, char *);
APIRET DosSetDefaultDisk(ULONG);
APIRET DosSetCurrentDir(PCSZ);
/* 1.0: MT7922AUTO.C */
typedef struct { ULONG codeTerminate, codeResult; } RESULTCODES;
#define EXEC_SYNC 0
#define EXEC_BACKGROUND 2
#ifndef FALSE
#define FALSE 0
#endif
typedef ULONG HEV;
APIRET DosCreateEventSem(PCSZ, HEV *, ULONG, ULONG);
APIRET DosOpenEventSem(PCSZ, HEV *); APIRET DosCloseEventSem(HEV);
APIRET DosQueryFHState(HFILE, ULONG *);
APIRET DosSetFHState(HFILE, ULONG);
#define SEARCH_ENVIRONMENT 2
#define SEARCH_IGNORENETERRS 4
APIRET DosExecPgm(char *, long, ULONG, PCSZ, PCSZ, RESULTCODES *, PCSZ);
typedef unsigned char *PBYTE;
APIRET DosSearchPath(ULONG, PCSZ, PCSZ, PBYTE, ULONG);
#define QSV_BOOT_DRIVE 5
APIRET DosQuerySysInfo(ULONG, ULONG, PVOID, ULONG);
#endif
