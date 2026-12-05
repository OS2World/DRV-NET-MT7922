@ECHO OFF
REM MT7922 1.2 GA (Skripte b) - EIN Testkommando fuer alles   (c) Sigurd Fastenrath - 2026
REM Aufruf: TESTALLES SSID Gateway-IP [2 oder 5] [KURZ]
REM Zusatzoptionen fuer das Verbinden (Versuch): vorher SET TO=/L1:0   (mehrere Optionen mit Leerzeichen; leer = Standard)
REM   Ohne KURZ: Dauerlauf mit 10 Bloecken (etwa 2 Stunden). Mit KURZ: 2 Bloecke (etwa 25 Minuten).
REM Ablauf: 1 Verbinden, 2 Ping nahe am Router (Punkt 1: 100 Pings, Treiber-Messung, Signal), 3 Internet-Tempotest, 4 Trennen + Schnellverbinden,
REM         5 Dauerlauf (je Block 6 Runden zu 100 Pings; steht der Empfang, wird automatisch neu verbunden und gezaehlt; dann Zaehler, Tempotest),
REM         6 Endstand + Abbau. Alles Wichtige steht in TA_ERGEBNIS.TXT (ohne FIND-Trennzeilen), die Rohdaten in TA_*.LOG.
REM NICHT MT7922WPA.CFG versenden. Abbrechen mit Strg+C, die Dateien bis dahin bleiben erhalten.
REM Umleitungen ohne Leerzeichen (>DATEI).
SET SSID=%1
SET GW=%2
SET BAND=
SET KURZ=
IF "%3"=="2" SET BAND=2
IF "%3"=="5" SET BAND=5
IF "%3"=="KURZ" SET KURZ=1
IF "%3"=="kurz" SET KURZ=1
IF "%4"=="KURZ" SET KURZ=1
IF "%4"=="kurz" SET KURZ=1
IF "%SSID%"=="" GOTO HILFE
IF "%GW%"=="" GOTO HILFE
IF NOT EXIST MT7922FWLOAD.EXE GOTO OHNEFW
IF NOT EXIST SFWTEMPO.EXE GOTO OHNEPM
IF NOT EXIST TESTBLOCK.CMD GOTO OHNEBLOCK
IF NOT EXIST MT7922WPA.CFG GOTO OHNECFG
SET TB=
IF "%BAND%"=="2" SET TB=/TXBAND:2
IF "%BAND%"=="5" SET TB=/TXBAND:5
SET S=TA_ROH.TXT
SET NB=10
IF "%KURZ%"=="1" SET NB=2
ECHO MT7922 1.2 GA Gesamttest: %SSID% Band=%BAND% Gateway %GW% Bloecke=%NB% Zusatzoptionen=%TO% >%S%
ECHO ===== 1 von 6: Verbinden =====
ECHO ===== 1 Verbinden ===== >>%S%
MT7922FWLOAD /LINKDOWN >NUL 2>&1
MT7922FWLOAD /YES /CONNECT:%SSID% %TB% %TO% /LINKUP >TA_1CONNECT.LOG 2>&1 <NUL
IF NOT ERRORLEVEL 1 GOTO VERBUNDEN
ECHO Verbinden mit WLAN 6 fehlgeschlagen - neuer Versuch mit /HE:0 >>%S%
MT7922FWLOAD /LINKDOWN >NUL 2>&1
MT7922FWLOAD /YES /CONNECT:%SSID% %TB% %TO% /HE:0 /LINKUP >TA_1CONOHNE.LOG 2>&1 <NUL
IF ERRORLEVEL 1 GOTO KEINE
:VERBUNDEN
ECHO Verbindung hergestellt. >>%S%
FIND "MT7922WPA.CFG:" TA_1CONNECT.LOG >>%S%
FIND "Ziel: BSSID" TA_1CONNECT.LOG >>%S%
REM DHCPSTRT nur ein einziges Mal (DHCPCD.EXE laeuft danach weiter)
DHCPSTRT -i lan0 -d 30 >NUL 2>&1
ECHO ===== 2 von 6: Punkt 1 - Ping nahe am Router (100 Pings) =====
ECHO ===== 2 Punkt 1: Ping nahe am Router (100 Pings, Vergleich: Test 7 in 5 m Abstand etwa 28 ms, Signal -77 dBm) ===== >>%S%
PING %GW% 56 100 >TA_2PING.LOG 2>&1
FIND "packet loss" TA_2PING.LOG >>%S%
FIND "round-trip" TA_2PING.LOG >>%S%
MT7922FWLOAD /LINKSTAT >TA_2STAT.LOG 2>&1
FIND "Funkstandard" TA_2STAT.LOG >>%S%
FIND "Senderate" TA_2STAT.LOG >>%S%
FIND "Ping im Treiber" TA_2STAT.LOG >>%S%
FIND "Laufzeiten" TA_2STAT.LOG >>%S%
ECHO ===== 3 von 6: Internet-Tempotest =====
ECHO ===== 3 Internet-Tempotest ===== >>%S%
SFWTEMPO /LOG:TA_3TEMPO.LOG /GW:%GW%
TYPE TA_3TEMPO.LOG >>%S%
MT7922FWLOAD /LINKSTAT >TA_3STAT.LOG 2>&1
FIND "Empfangswaechter" TA_3STAT.LOG >>%S%
FIND "Wiederherstellung" TA_3STAT.LOG >>%S%
ECHO ===== 4 von 6: Trennen und Schnellverbinden =====
ECHO ===== 4 Trennen und Schnellverbinden ===== >>%S%
MT7922FWLOAD /LINKDOWN >TA_4DOWN.LOG 2>&1
MT7922FWLOAD /YES /CONNECT:%SSID% %TB% %TO% /LINKUP >TA_4QUICK.LOG 2>&1 <NUL
IF ERRORLEVEL 1 GOTO K4
FIND "SCHNELLVERBINDEN" TA_4QUICK.LOG >>%S%
FIND "Start:" TA_4QUICK.LOG >>%S%
PING %GW% 56 5 >TA_4PING.LOG 2>&1
FIND "round-trip" TA_4PING.LOG >>%S%
GOTO DAUER
:K4
ECHO Schnellverbinden FEHLGESCHLAGEN, siehe TA_4QUICK.LOG >>%S%
:DAUER
ECHO ===== 5 von 6: Dauerlauf, %NB% Bloecke zu je etwa 12 Minuten =====
ECHO ===== 5 Dauerlauf ===== >>%S%
IF "%KURZ%"=="1" GOTO DKURZ
FOR %%B IN (01 02 03 04 05 06 07 08 09 10) DO CALL TESTBLOCK.CMD %%B
GOTO ENDSTAND
:DKURZ
FOR %%B IN (01 02) DO CALL TESTBLOCK.CMD %%B
:ENDSTAND
ECHO ===== 6 von 6: Endstand =====
ECHO ===== 6 Endstand ===== >>%S%
MT7922FWLOAD /LINKSTAT >TA_9STAT.LOG 2>&1
FIND "Funkeinrichtung" TA_9STAT.LOG >>%S%
FIND "Zustellung" TA_9STAT.LOG >>%S%
FIND "Rueckstau" TA_9STAT.LOG >>%S%
FIND "Ping im Treiber" TA_9STAT.LOG >>%S%
FIND "Empfangswaechter" TA_9STAT.LOG >>%S%
FIND "Wiederherstellung" TA_9STAT.LOG >>%S%
FIND "Stillstand-Schnappschuss" TA_9STAT.LOG >>%S%
FIND "Sperre" TA_9STAT.LOG >>%S%
MT7922FWLOAD /LINKDOWN >TA_9DOWN.LOG 2>&1
ECHO Abbau ohne Absturz. >>%S%
ECHO ===== Anzahl erkannter Stillstaende: die Zahl hinter dem Doppelpunkt der letzten Zeile ===== >>%S%
FIND /C "STILLSTAND erkannt" TA_ROH.TXT >TA_ZAEHL.TXT
TYPE TA_ROH.TXT | FIND /V "----------" >TA_ERGEBNIS.TXT
TYPE TA_ZAEHL.TXT >>TA_ERGEBNIS.TXT
TYPE TA_ERGEBNIS.TXT
ECHO Fertig. Bitte TA_*.* senden oder im Manager Hilfe - Fehlerbericht erstellen (NICHT MT7922WPA.CFG).
GOTO ENDE
:KEINE
ECHO Verbindung FEHLGESCHLAGEN, siehe TA_1CONNECT.LOG und TA_1CONOHNE.LOG >>%S%
FIND "im Scan nicht gefunden" TA_1CONNECT.LOG >>%S%
TYPE TA_ROH.TXT | FIND /V "----------" >TA_ERGEBNIS.TXT
TYPE TA_ERGEBNIS.TXT
GOTO ENDE
:OHNEFW
ECHO MT7922FWLOAD.EXE fehlt - bitte im OS2-Ordner des Builds starten.
GOTO ENDE
:OHNEPM
ECHO SFWTEMPO.EXE fehlt - bitte zuerst BUILDPM.CMD ausfuehren und BUILDPM.LOG pruefen.
GOTO ENDE
:OHNEBLOCK
ECHO TESTBLOCK.CMD fehlt - bitte neben TESTALLES.CMD in den OS2-Ordner legen.
GOTO ENDE
:OHNECFG
ECHO MT7922WPA.CFG fehlt in diesem Ordner. Bitte aus dem alten Ordner hierher kopieren (Zeile SSID=Kennwort).
GOTO ENDE
:HILFE
ECHO Aufruf: TESTALLES SSID Gateway-IP [2 oder 5] [KURZ]
ECHO z. B. TESTALLES MeinWLAN 192.168.2.1 5        (Dauerlauf 2 Stunden)
ECHO      TESTALLES MeinWLAN 192.168.2.1 5 KURZ    (etwa 25 Minuten)
:ENDE
