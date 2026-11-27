MT7922 1.0 Test 3 - NDIS-Anbindung an OS/2 TCP/IP (opt-in, auf dem G14 bestaetigt seit R0.9.4.4)
(c) Sigurd Fastenrath - 2026

Ablauf
1. MT7922.SYS und MT7922.MSG (NDIS-Meldungsdatei, falls vorhanden) in das Verzeichnis der
   DEVICE=-Zeile kopieren. MT7922.NIF nach \IBMCOM\MACS.
2. CONFIG.SYS: DEVICE=...\MT7922.SYS /NDIS NACH PROTMAN.OS2 (siehe CONFIG.SYS.example).
3. PROTOCOL.INI um den Abschnitt [MT7922_nif] ergaenzen und an TCPIP_nif binden
   (siehe PROTOCOL.INI.example). NETADDRESS = Chip-MAC (Beispiel: 001122334455).
   Alternativ: MPTS -> Adapter "MediaTek MT7922 PCIe WLAN (1.0 Test 2)" + Protokoll TCP/IP.
4. Neustart. Beim Booten meldet MT7922.SYS "NDIS ... NdisInit=.. NdisRegisterDriver=..".
   NetBind muss das Binden ohne Fehler melden (LANTRAN.LOG).
5. WLAN verbinden und die Verbindung dem Treiber uebergeben:
      MT7922FWLOAD /CONNECT:MeinNetz /TXBAND:5 /LINKUP
   Danach laeuft der Verkehr ueber OS/2 TCP/IP: DHCPSTRT -i lan0, PING, Browser ...
6. Zustand: MT7922FWLOAD /LINKSTAT (zeigt NDIS-Zustand und Zaehler). Abbau: /LINKDOWN.

XWLAN (seit R0.9.5.0; Verbinden seit R0.9.5.1)
- CONFIG.SYS: DEVICE=...\MT7922.SYS /NDIS /XWLAN  (Treibername dann WRND32$).
- MT7922.NIF neu nach \IBMCOM\MACS kopieren (Titel im Widget).
- Nach dem Booten: MT7922FWLOAD /YES /XWLANINIT
                   DETACH MT7922FWLOAD /XWLAND   (Hintergrunddienst fuer Netzsuche/Verbinden)
  danach im XWLAN-Widget verbinden (Profil mit WPA2-Personal).
- Pruefen ohne XWLAN: MT7922FWLOAD /GMTEST bzw. /GMCONNECT:SSID.

Hinweise
- Ohne Verbindung nimmt der Treiber Sendeauftraege an und verwirft sie (kein Fehler fuer den Stack).
- Die Schnittstellennummer (lan0, lan1 ...) haengt von der Bindungsreihenfolge ab.
- MT7922WPA.CFG (Passphrasen) bleibt auf dem Rechner und wird nie zurueckgesendet.
