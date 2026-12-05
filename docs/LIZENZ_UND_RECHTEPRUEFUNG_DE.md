> **Hinweis zum Open-Source-Paket 1.2 GA:** Dieser Prüfbericht stammt vom Vollpaket (Stand R0.9.9.5). Das Open-Source-Paket enthält davon nur Treiber, Loader, Werkzeuge, Tests und Doku. `references/`, `hardware_evidence/`, `os2/MT7922_EEPROM.BIN`, die MediaTek-Firmware und alle Manager-/Installer-Teile sind weggelassen (Empfehlungen 2 und 5 unten sind damit umgesetzt: Lizenz = `LICENSE`, BSD-2-Clause). Offen bleibt Empfehlung 3 (Bestätigung durch David Azarewicz, dass seine Erlaubnis zum MiniDDK auch die Veröffentlichung des Quelltexts deckt) und die Prüfung von `LICENCE.mediatek` für jeden, der die Firmware weitergibt.

> **Hinweis 1.2 GA:** Die XWLAN-/GenMAC-Schnittstelle (Gerät `WRND32$`, Kategorie 0x99) wurde aus dem Projekt entfernt. Abschnitte dazu sind nur noch Archiv und beschreiben nicht den ausgelieferten Stand.

# Lizenz- und Rechteprüfung – MT7922-Treiber und SF WLAN Manager (Stand R0.9.9.5, 23.11.2026)

(c) Sigurd Fastenrath - 2026

Technische Prüfung, keine Rechtsberatung. Geprüft wurden alle 673 Dateien von `MT7922_R0995.zip` und die Quellen, die bei der Entwicklung genutzt wurden. Fremdbestandteile und Lizenztexte stehen in `DRITTANBIETER_HINWEISE_DE.md`.

## Ergebnis in Kürze

Treiber, MT7922FWLOAD, Kryptografie und SF WLAN Manager sind **eigene Entwicklungen**. Es fand sich kein übernommener fremder Programmcode. Gefunden wurden vier Lücken bei Hinweisen und Paketinhalt:

| | Befund | Gewicht | Stand |
|---|---|---|---|
| 1 | `host_stubs/pci_regs.h` enthielt 7 Zeilen aus dem DRV32-Kit mit dem Kommentar „copied from … Kit“ | gering (reine PCI-Normwerte), aber gegen den Wortlaut der Kit-Lizenz | behoben im Arbeitsstand, neu geschrieben aus der PCI-Spezifikation |
| 2 | MediaTek-Firmware ohne beiliegenden Lizenztext `LICENCE.mediatek` | gering, Weitergabe ist erlaubt | Hinweis ergänzt; Originaltext beilegen (Entscheidung des Nutzers, `firmware/` ist geschützt) |
| 3 | Kein Hinweis auf Linux mt76 (ISC) als Vorlage für Registerkarte und Abläufe | gering | ISC-Hinweis vorsorglich in `DRITTANBIETER_HINWEISE_DE.md` |
| 4 | GPL-2.0-Referenzen im Paket (`references/`: RTL-Quell-ZIP und `RTL8821AU.OS2`) | gering, Weitergabe nach GPL zulässig | Empfehlung: aus künftigen Paketen nehmen (Entscheidung des Nutzers) |

## Prüfmethode

- Inventar aller Dateien, insbesondere Binärdateien, Bilder, PDFs und Archive.
- Zeilenvergleich (normalisiert, Zeilen ab 28–30 Zeichen) unseres Quelltexts mit:
  - DRV32-Kit (alle Header, Beispiele, ReadMe);
  - OS2World DRV-NET-RTLUSBWifi (GPL-2.0);
  - abwillis/iwm (GPL-2.0);
  - QCA6174-Treiber (GPL-2.0);
  - claude-os2-toolkit (MIT);
  - den vorliegenden IBM-Unterlagen (TCP/IP-Handbücher, Redbooks).
- Lizenztexte: DRV32 `ReadMe.txt`, `COPYING` der GPL-Projekte, MediaTek-Firmware-Lizenz (Zusammenfassung über öffentliche Lizenzdatenbanken), SPDX-Kennung von Linux mt76 (ISC, MediaTek Inc. / Felix Fietkau).
- Datenschutz am Rande: Logs und Bilder auf Passphrasen geprüft.

## Einzelergebnisse

### A. Treiber und Werkzeuge (eigener Code)

- **Linux-Code:** keine Linux-Zeile übernommen. Vorbild war mt76 (ISC): Registeradressen, Befehlsnummern, TLV-Formate, Abläufe.
  - Solche Schnittstellenangaben sind funktionale Fakten zur Ansteuerung der Hardware.
  - Die ISC-Lizenz erlaubt ohnehin jede Nutzung, solange der Hinweis beiliegt; das ist jetzt erfüllt.
- **GPL-Projekte:** 0 gleiche Zeilen mit RTLUSBWifi und QCA6174. Mit abwillis/iwm 4 gleiche Zeilen, alles Allerweltsformen wie `int main(int argc, char **argv)` oder die vorgeschriebene Strategy-Routine.
- **DRV32-Kit:**
  - 6 gleiche Zeilen in `MT7922.c`: die Strategy-Routine, deren Form das Kit vorschreibt („must be defined this way“).
  - R0.9.12.0 (`/NDISEIGEN`): genutzt werden nur Funktionen, die im öffentlichen Kit-Header `Dev32ndis.h` bzw. `Dev32Help.h` deklariert sind (`NdisRcvChain`, `NdisGetInfo`, `NdisDriverReleaseRx`, `Dev32Help_AllocGDTSelector`, `Dev32Help_LinToGDTSelector`, Makro `GDTTOFAR16`). Ihr Verhalten wurde nicht durch Untersuchen von `Drv32.lib` ermittelt (kein Reverse Engineering), sondern aus der NDIS-2.0.1-Spezifikation abgeleitet; offene Annahmen stehen in der Projektdokumentation. Die Host-Stand-ins (`RxBufDesc`, `NDISINFO_Indications`, Prototypen) sind eigene Zeilen nach Spezifikation bzw. dokumentierter Schnittstelle. Kein Kit-Teil im Paket.
  - Die Host-Stubs: Befund 1 (`pci_regs.h`) ist behoben. In `Dev32ndis.h` und `Dev32rmbase.h` stimmen nur einzelne `#define`-Zeilen überein: NDIS-2.0.1-Statuscodes bzw. dokumentierte Werte der Resource-Manager-Schnittstelle. Herkunftshinweise sind ergänzt.
- **Kryptografie:** SHA-1/256, HMAC, PBKDF2, AES, CMAC, P-256, SAE, H2E selbst geschrieben nach IEEE 802.11-2020, RFC 4231/4493/9380.
  - Geprüft wird mit veröffentlichten Prüfwerten (IEEE Anhang J.10, H2E-Vektor über die BSD-lizenzierten hostapd-Tests, RFC-Werte). Nur Zahlen, kein Code.
  - Eine Patentrecherche zu SAE/H2E wurde nicht gemacht. Bekannte Hindernisse für freie Implementierungen gibt es nicht; hostapd/wpa_supplicant setzen beides offen um.
- **GenMAC-/XWLAN-Schicht (opt-in, bleibt wie sie ist):** eigene Umsetzung aus öffentlichen NDIS-802.11-OIDs und Schnittstellenfakten. Kein Code aus GPL-Quellen.

### B. DRV32-Kit (David Azarewicz)

- **Weitergabe des Treibers:** erlaubt. Die Lizenz gestattet, damit gebaute OS/2-Gerätetreiber im **Objektcode** weiterzugeben. `MT7922.SYS` (auch der Beleg `MT7922_R0930_ABGELEHNT.SYS`) fällt darunter.
- **Kit-Dateien:** sind nicht im Paket (geprüft: kein `Drv32.lib`, keine Kit-Header).
- **Voraussetzung laut Kit:** eine **IBM-DDK-Lizenz** muss vorhanden sein. Bitte prüfen; das IBM DDK wurde früher kostenlos nach Registrierung abgegeben. (Stand der Prüfung; inzwischen MiniDDK mit Erlaubnis des Autors, siehe Punkt 3 unten.)
- **Veröffentlichung des Quelltexts:** Die Lizenz spricht nur von Objektcode. Unser Quelltext enthält keinen Kit-Code, nur Aufrufe der Kit-Schnittstelle und die vorgeschriebene Strategy-Form. Wer den Quelltext öffentlich stellen will, sollte sich das vorsichtshalber kurz von David Azarewicz bestätigen lassen.
- **Kit im Cloud-Arbeitsbereich:** Das Kit wurde in diesen privaten Arbeitsbereich hochgeladen. Die Lizenz untersagt das Bereitstellen auf anderen Seiten. Ein privater Arbeitsbereich für die eigene Entwicklung ist kein Bereitstellen für Dritte; das Kit sollte aber nie in geteilte Projektdokumente oder Pakete gelangen. Bisher ist es das nicht.

### C. MediaTek-Firmware

- **Herkunft:** linux-firmware, unverändert; Lizenz `LICENCE.mediatek`.
- **Erlaubt:** Nutzung und Weitergabe für Geräte mit MediaTek-Chipsatz.
- **Nicht erlaubt:** Weitergabe als Teil des Linux-Kernels oder in einer Form, die die Dateien unter GPL/LGPL stellen würde. Beides trifft hier nicht zu.
- **Empfehlung:** Originaltext `LICENCE.mediatek` beilegen. Er konnte von hier nicht geladen werden; bitte aus linux-firmware holen.
- Die Coredumps unter `hardware_evidence/R0913_*` enthalten Firmware-Speicherinhalte. Für Diagnose unbedenklich; für eine öffentliche Ausgabe weglassen.

### D. GPL-2.0-Referenzen (`references/`)

- **`DRV-NET-RTLUSBWifi-main.zip`:** liegt unverändert mit `COPYING` bei. Die Weitergabe ist nach GPL erlaubt.
- **`RTL8821AU.OS2`:** GPL-Binärdatei; ihr Quelltext liegt im selben Paket bei.
- **Wirkung auf unseren Code:** Beides liegt nur nebeneinander im Paket (bloße Zusammenstellung) und macht unseren Code nicht GPL-pflichtig.
- **Empfehlung:** Für Ausgaben an Dritte beides weglassen. Es wird nicht gebraucht und vermeidet jede Diskussion. Der Ordner ist nach den Projektregeln geschützt, daher entscheidest du.

### E. IBM-Unterlagen

Keine IBM-Dokumente im Paket. Die deutschen Auswertungen enthalten keine wörtlich übernommenen Zeilen (Vergleich mit 37.816 Textzeilen der IBM-Unterlagen).

### F. SF WLAN Manager

- **Symbol und Entwurf:** vom Nutzer.
- **Schriftzug:** mit DejaVu Sans Bold gerendert; als Bild frei verwendbar.
- **claude-os2-toolkit (MIT):** nur Nachschlagewerk. Gemeinsam sind 5 Allerweltszeilen der PM-Programmierung.
- **Bitmaps und Symbole:** selbst gezeichnet (`mkres.py`).

### G. Marken

- Hinweise für OS/2 (IBM), ArcaOS (Arca Noae), MediaTek, ASUS/ROG und Wi-Fi/WPA2/WPA3 (Wi-Fi Alliance) sind ergänzt.
- Wichtig: den Treiber nie als „WPA3-zertifiziert“ oder „Wi-Fi CERTIFIED“ bezeichnen; das setzt eine Zertifizierung voraus.

### H. Datenschutz (keine Lizenzfrage, aber für eine Veröffentlichung wichtig)

- **Passphrasen:** in keinem Log und keinem Bild (wpa_supplicant-Logs sind geschwärzt, Hotspot-Fotos zeigen kein Kennwort).
- **Persönliche Daten in den Belegen:**
  - eigene MAC-Adresse;
  - `os2/MT7922_EEPROM.BIN` (Kalibrierdaten und MAC der eigenen Karte);
  - Heim-IP;
  - Namen und BSSIDs von Nachbarnetzen;
  - Bildschirmfotos fremder Programmoberflächen (XWLAN, Android, Firefox) als Testbeleg.
- **Empfehlung:** Für ein öffentliches Paket `hardware_evidence/` und die EEPROM-Datei weglassen.

## Empfohlene Schritte vor einer öffentlichen Ausgabe

1. `LICENCE.mediatek` beilegen.
2. `references/` und `hardware_evidence/` (samt Coredumps und `MT7922_EEPROM.BIN`) nicht ins öffentliche Paket.
3. Gebaut wird mit dem MiniDDK von David Azarewicz (Nutzungserlaubnis laut Entwickler vorhanden; keine IBM-DDK-Lizenz nötig). Vor Veröffentlichung des Quelltexts bestätigen lassen, dass die Erlaubnis auch dies abdeckt.
4. `DRITTANBIETER_HINWEISE_DE.md` beilegen (ab R0.9.9.6 im Paket).
5. Eine eigene Lizenz für den Treiber festlegen (bisher nur „(c) Sigurd Fastenrath - 2026“). Für eine Weitergabe an andere braucht es eine Nutzungserlaubnis.
