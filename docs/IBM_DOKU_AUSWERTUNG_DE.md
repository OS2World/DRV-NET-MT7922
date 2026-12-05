> **Hinweis 1.2 GA:** Die XWLAN-/GenMAC-Schnittstelle (Gerät `WRND32$`, Kategorie 0x99) wurde aus dem Projekt entfernt. Abschnitte dazu sind nur noch Archiv und beschreiben nicht den ausgelieferten Stand.

# Auswertung IBM-Dokumentation zu MPTS und TCP/IP (19.11.2026)

(c) Sigurd Fastenrath - 2026

Die IBM-Dokumente selbst kommen nicht ins Projektpaket (IBM-Copyright). Hier stehen nur die Erkenntnisse mit Fundstelle.

## Geprüfte Dateien

| Datei | Inhalt | Relevanz |
|---|---|---|
| `tcpp9mst.inf` (2× identisch) | TCP/IP for OS/2 Warp Programming Reference (Sockets, ioctl, sysctl) | **hoch** |
| `mptscfg1.inf` | MPTS Configuration Guide, Version 6.00 | **hoch** |
| `mptscfg.inf` | dasselbe für MPTS 5.30 (fast identisch) | nur Dublette |
| SG24-5393 | Inside OS/2 Warp Server for e-business (1999) | mittel (inetcfg, PROTOCOL.INI) |
| SG24-4730 | TCP/IP Implementation in an OS/2 Warp Environment (1996, TCP/IP 3.1) | gering |
| GG24-3376 | TCP/IP Tutorial and Technical Overview (1998) | gering (allgemein) |
| tcpipserverenhancements.pdf (2× identisch) | 8-seitiges Marketingpapier TCP/IP 4.21 | gering |

Methode: Die INF-Dateien wurden mit einem eigenen Dekoder in Text umgewandelt. Danach wurde nach den projektrelevanten Themen gesucht und die Treffer-Abschnitte vollständig gelesen. Nicht jede der über 2000 Seiten wurde gelesen.

## 1. Direkt nutzbar für die Tempo-Tests

- **RFC 1323 heißt in inetcfg `winscale` bzw. `timestmp`, nicht `rfc1323`** (Programming Reference, Abschnitt „TCP Extensions for High Performance“).
  - `inetcfg -set winscale 1` schaltet Window Scaling ein; nach IBM ist es standardmäßig an.
  - `inetcfg -set timestmp 1` schaltet Zeitstempel ein; standardmäßig aus.
  - Ohne Window Scaling bleibt das Fenster unter 64 KB, egal was `tcprwinsize` sagt.
- **`tcprwinsize` / `tcpswinsize`** entsprechen sysctl `TCPCTL_TCPRWIN` / `TCPCTL_TCPSWIN`. `inetcfg -g` zeigt Standard und Maximum (bei uns 32768 / 246723).
- **Dauerhaft speichern:**
  - `inetcfg -get all` schreibt alle Werte nach `\MPTN\ETC\INETCFG.INI`.
  - `inetcfg -set all` übernimmt sie aus dieser Datei (SG24-5393, 7.15.2).
  - Sicherer Weg: `inetcfg -s tcprwinsize …` in `\MPTN\BIN\SETUP.CMD` oder in `WLANAUTO.CMD` eintragen.
- **Messwerkzeuge ohne neuen Build:**
  - `iptrace lan0` und `ipformat > datei` zeichnen jedes Paket mit Zeitstempel auf. Damit sieht man die angekündigte TCP-Fenstergröße, ob Window Scaling verhandelt wurde und das ACK-Muster.
  - `netstat -n` zeigt die Schnittstellenzähler. „packets received in unsupported protocols“ entspricht unseren abgelehnten IPv6-Frames (Status 0x0003).
  - `inetver` zeigt die Stack-Version.
- **MTU:** Laut IBM bringt eine größere MTU nur bei Token-Ring etwas. Bei Ethernet-Framing bleibt sie bei 1500, für uns also kein Hebel.
- **mbufs** (`CNTRL.EXE /SM /LM`) und `SOCKETS.SYS mem:` sind nach IBM für normale Last ausreichend und kein wahrscheinlicher Engpass.

## 2. XWLAN / wpa_supplicant

- Die Loopback-Schnittstelle entsteht erst mit `ifconfig lo 127.0.0.1` (MPTS 6.00, „Configuring the Network Interface“). Fehlt die Zeile in `SETUP.CMD`, scheitert `bind(AF_INET)` auf 127.0.0.1.
- Genau dieser Fehler stoppt den Supplicant. **Prüfen:** `ifconfig lo` bzw. `netstat -n`.

## 3. WarpIN / NAPS (später)

- **NIF-Dateien:**
  - Adapter-NIFs liegen in `\IBMCOM\MACS`, Protokoll-NIFs in `\IBMCOM\PROTOCOL`.
  - Ein NIF beschreibt jeden Parameter mit `DISPLAY`, `Type`, `StrLength`, `Set`, `Scope`, `Optional`, `Editable`, `Help` usw.
  - MPTS unterstützt MAC-Treiber bis NDIS 2.02.
- **Unbeaufsichtigte Installation:** Über eine MPTS-Antwortdatei mit den Schlüsseln `prot_section`, `nif=`, `section_name`, `drivername`, `bindings` kann ein Installer den Adapter eintragen, ohne PROTOCOL.INI von Hand zu bearbeiten (MPTS 6.00, „Unattended Installation and Configuration“). Das ist ein möglicher Weg für das WarpIN-Paket.
- **Namensregel:** Die zweite Karte desselben Typs bekommt den Abschnitt `<name>_nif2` und meist `DriverName <name>2$`.

## 4. Eigenes PM-Programm (später)

- `os2_ioctl(SIOSTATIF / SIOSTATIF42)` liefert Schnittstellenstatistik (`ifmib`), `SIOSTATAT` die Adressen.
- `ioctl(SIOCGIFCONF / SIOCGIFFLAGS)` liefert Schnittstellenliste und Status.
- `sysctl(NET_RT_IFLIST)` liefert Schnittstellen und Routen.
- `sysctl(TCPCTL_TCPRWIN)` würde das TCP-Fenster aus dem Programm heraus setzen.

## 5. Nicht enthalten

- Die eigentliche NDIS-2.0.1-MAC-Spezifikation (TransferData, IndicationComplete, Statistik-Tabellen) steht in keinem der Dokumente. IBM verweist auf ein gesondertes „NDIS package“.
- Zu WLAN/802.11 nur allgemeine Erwähnungen (Tutorial 1998).
