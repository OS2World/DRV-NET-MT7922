@ECHO OFF
REM SPDX-License-Identifier: BSD-2-Clause
REM WLAN.CMD - MT7922 ohne XWLAN ins Netz (c) Sigurd Fastenrath - 2026
REM Aufruf im OS2-Ordner des Builds:  WLAN <SSID|*> [2|5|0] [SCHNELL]   Trennen: WLAN AUS
REM  *        = staerkstes Netz aus MT7922WPA.CFG (R0.9.6.0)
REM  0        = beide Baender (nur sinnvoll mit *)
REM  SCHNELL  = /SCHNELL: Ratenanpassung + Empfangsfilter + Unicast-Vorrang (R0.9.6.1, opt-in)
REM Die Passphrase steht nur lokal in MT7922WPA.CFG (Zeile SSID=Passphrase).
REM MT7922WPA.CFG bleibt auf diesem Rechner - NICHT MT7922WPA.CFG versenden.
IF "%1"=="" GOTO HILFE
IF "%1"=="AUS" GOTO AUS
IF "%1"=="aus" GOTO AUS
SET WBAND=%2
IF "%WBAND%"=="" SET WBAND=5
SET WBOPT=/TXBAND:%WBAND%
IF "%WBAND%"=="0" SET WBOPT=
SET WRATE=
IF "%3"=="SCHNELL" SET WRATE=/SCHNELL
IF "%3"=="schnell" SET WRATE=/SCHNELL
IF NOT EXIST MT7922FWLOAD.EXE GOTO ORDNER
ECHO Verbinde mit %1 (Band %WBAND%) %WRATE% ...
MT7922FWLOAD /YES /CONNECT:%1 %WBOPT% /LINKUP %WRATE% > WLAN_CONNECT.LOG 2>&1
IF ERRORLEVEL 1 GOTO FEHLER
ECHO Verbunden. Hole Adresse per DHCP ...
DHCPSTRT -i lan0 -d 30 > NUL 2>&1
IFCONFIG lan0
NETSTAT -r
ECHO Fertig. Zustand: MT7922FWLOAD /LINKSTAT   Tempo: MT7922FWLOAD /TEMPO:20   Trennen: WLAN AUS
GOTO ENDE
:AUS
MT7922FWLOAD /LINKDOWN
GOTO ENDE
:FEHLER
ECHO Verbindung fehlgeschlagen. Details in WLAN_CONNECT.LOG
ECHO Pruefen: SSID genau so geschrieben? Band richtig? Eintrag in MT7922WPA.CFG?
GOTO ENDE
:ORDNER
ECHO Bitte im OS2-Ordner des Builds starten (dort liegt MT7922FWLOAD.EXE).
GOTO ENDE
:HILFE
ECHO Aufruf: WLAN SSID [2 oder 5] [SCHNELL]   Beispiel: WLAN MeinNetz 5
ECHO         WLAN * 0 SCHNELL   (bestes bekanntes Netz, beide Baender, alle Tempo-Optionen)
ECHO Trennen: WLAN AUS
:ENDE
SET WBAND=
SET WBOPT=
SET WRATE=
