@ECHO OFF
REM MT7922 Gesamttest - eine Runde (100 Pings) im Dauerlauf-Block, wird von TESTBLOCK.CMD aufgerufen   (c) Sigurd Fastenrath - 2026
REM Nutzt GW, S, SSID, TB und TO aus TESTALLES.CMD. NICHT MT7922WPA.CFG versenden.
REM %1 = Blocknummer, %2 = Rundennummer. Stillstand = LINKSTAT meldet Exitcode 3 oder 4 (kein Empfang) oder kein einziger Ping kam an.
SET DEAD=
PING %GW% 56 100 >TA_P%1_%2.LOG 2>&1
FIND ", 0 packets received" TA_P%1_%2.LOG >NUL
IF NOT ERRORLEVEL 1 SET DEAD=1
MT7922FWLOAD /LINKSTAT >TA_R%1_%2.LOG 2>&1
IF ERRORLEVEL 3 SET DEAD=1
ECHO Block %1 Runde %2: >>%S%
FIND "packet loss" TA_P%1_%2.LOG >>%S%
FIND "round-trip" TA_P%1_%2.LOG >>%S%
IF "%DEAD%"=="" GOTO ENDE
ECHO Block %1 Runde %2: STILLSTAND erkannt - Verbindung wird neu aufgebaut >>%S%
FIND "RX Ethernet" TA_R%1_%2.LOG >>%S%
FIND "Interrupts:" TA_R%1_%2.LOG >>%S%
FIND "Empfangswaechter" TA_R%1_%2.LOG >>%S%
FIND "Stillstand-Schnappschuss" TA_R%1_%2.LOG >>%S%
FIND "Wiederherstellung" TA_R%1_%2.LOG >>%S%
FIND "Paketpuffer" TA_R%1_%2.LOG >>%S%
FIND "Rueckstau" TA_R%1_%2.LOG >>%S%
MT7922FWLOAD /LINKDOWN >TA_N%1_%2D.LOG 2>&1
MT7922FWLOAD /YES /CONNECT:%SSID% %TB% %TO% /LINKUP >TA_N%1_%2C.LOG 2>&1 <NUL
IF ERRORLEVEL 1 GOTO NEUFEHL
DHCPSTRT -i lan0 -d 30 >NUL 2>&1
PING %GW% 56 5 >TA_N%1_%2P.LOG 2>&1
ECHO Block %1 Runde %2: NEUVERBUNDEN, Ping danach: >>%S%
FIND "packet loss" TA_N%1_%2P.LOG >>%S%
GOTO ENDE
:NEUFEHL
ECHO Block %1 Runde %2: Neu verbinden FEHLGESCHLAGEN, siehe TA_N%1_%2C.LOG >>%S%
:ENDE
