@ECHO OFF
REM SPDX-License-Identifier: BSD-2-Clause
REM WLANAUTO.CMD - MT7922 Autostart mit Wiederverbinden (R0.9.6.0-R0.9.9.1) (c) Sigurd Fastenrath - 2026
REM Seit R0.9.9.1: Interrupts und Ratenanpassung schalten sich beim Verbinden selbst ein;
REM das TCP-Empfangsfenster wird auf 246723 gesetzt (vorher 32768: ca. 150 KB/s).
REM Verbindet mit dem staerksten Netz aus MT7922WPA.CFG, holt per DHCP eine Adresse
REM und prueft alle 30 s die Verbindung; ist sie weg, wird neu verbunden.
REM Eintrag in STARTUP.CMD (Pfad anpassen):
REM   START "WLAN" /MIN /C C:\MT7922\OS2\WLANAUTO.CMD
REM Hinweis: MT7922FWLOAD.LOG wird dabei alle 30 s neu geschrieben.
REM Die Passphrasen stehen nur lokal in MT7922WPA.CFG - NICHT MT7922WPA.CFG versenden.
REM === Diese zwei Zeilen an den eigenen OS2-Ordner anpassen ===
C:
CD \MT7922\OS2
REM === Optionen: SET WAOPT=/SCHNELL fuer alle Tempo-Optionen (R0.9.6.1), /TXBAND:5 nur 5 GHz ===
SET WAOPT=
IF NOT EXIST MT7922FWLOAD.EXE GOTO ORDNER
ECHO WLANAUTO gestartet >> WLANAUTO.LOG
INETCFG -s winscale 1 > NUL 2>&1
INETCFG -s tcprwinsize 246723 > NUL 2>&1
:VERBINDEN
ECHO Verbinde (bestes bekanntes Netz) ...
MT7922FWLOAD /YES /CONNECT:* /LINKUP %WAOPT% > WLANAUTO_CONNECT.LOG 2>&1
IF ERRORLEVEL 1 GOTO WARTEN
ECHO Verbunden, DHCP ... >> WLANAUTO.LOG
DHCPSTRT -i lan0 -d 30 > NUL 2>&1
IFCONFIG lan0
:PRUEFEN
MT7922FWLOAD /LINKSTAT /WAIT:30 > NUL 2>&1
IF ERRORLEVEL 1 GOTO NEU
GOTO PRUEFEN
:NEU
ECHO Verbindung verloren - neu verbinden >> WLANAUTO.LOG
ECHO Verbindung verloren - neu verbinden ...
MT7922FWLOAD /LINKDOWN > NUL 2>&1
:WARTEN
ECHO Kein Netz verbunden - neuer Versuch in 20 s ... >> WLANAUTO.LOG
MT7922FWLOAD /LINKSTAT /WAIT:20 > NUL 2>&1
GOTO VERBINDEN
:ORDNER
ECHO WLANAUTO.CMD: Ordner stimmt nicht - bitte die CD-Zeile anpassen.
PAUSE
