@ECHO OFF
REM MT7922 Gesamttest, ein Dauerlauf-Block (wird von TESTALLES.CMD aufgerufen)   (c) Sigurd Fastenrath - 2026
REM Nutzt GW, S, SSID, TB und TO aus TESTALLES.CMD. NICHT MT7922WPA.CFG versenden.
REM 6 Runden zu je 100 Pings (TESTRUNDE.CMD): nach jeder Runde pruefen, ob der Empfang steht, und dann neu verbinden.
ECHO Block %1: 6 Runden zu je 100 Pings, danach Zaehler und Tempotest
ECHO ===== Block %1 ===== >>%S%
FOR %%R IN (1 2 3 4 5 6) DO CALL TESTRUNDE.CMD %1 %%R
MT7922FWLOAD /LINKSTAT >TA_S%1.LOG 2>&1
FIND "Funkeinrichtung" TA_S%1.LOG >>%S%
FIND "Senderate" TA_S%1.LOG >>%S%
FIND "Zustellung" TA_S%1.LOG >>%S%
FIND "Ping im Treiber" TA_S%1.LOG >>%S%
FIND "Ping-Wiederholung" TA_S%1.LOG >>%S%
FIND "Empfangswaechter" TA_S%1.LOG >>%S%
FIND "Wiederherstellung" TA_S%1.LOG >>%S%
FIND "Stillstand-Schnappschuss" TA_S%1.LOG >>%S%
FIND "Sperre" TA_S%1.LOG >>%S%
SFWTEMPO /LOG:TA_T%1.LOG /GW:%GW%
TYPE TA_T%1.LOG >>%S%
