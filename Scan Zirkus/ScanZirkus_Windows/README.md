# SCAN-ZIRKUS

## Deutsch

### Beschreibung

SCAN-ZIRKUS ist ein Windows-Honeypot und Port-Scan-Beobachter. Das Programm öffnet ausgewählte TCP- und UDP-Ports mit simulierten Diensten und protokolliert Zugriffe von Scanner-IP-Adressen.

Der Banner lautet:

```text
SCAN-ZIRKUS
Die Show beginnt, sobald jemand nmap sagt.
```

Die normalen Listener arbeiten mit IPv4 und IPv6. Die zusätzliche Scan- und
ICMP-Rohpaketerkennung benötigt Administratorrechte.

### Aktuelle Dateien

- `ScannerZirkus.py` – Python-Programm
- `scannerfalle3.bat` – empfohlener Starter mit Administratorabfrage
- `scanner_falle.log` – Logdatei im gleichen Ordner
- `scanner_falle_events.csv` – Ereignisse für Excel/LibreOffice und Auswertungen
- `scanner_falle_events.jsonl` – ein JSON-Ereignis pro Zeile für Skripte
- `scanner_falle_reports\` – Tagesberichte als TXT und JSON

### Start per Doppelklick

Die empfohlene Methode:

1. `scannerfalle3.bat` doppelklicken.
2. Die Windows-Abfrage mit **Ja** bestätigen.
3. Bei der Log-Abfrage `yes`/`ja` oder `no`/`nein` eingeben.
4. Interfaces und Ports auswählen.

Die BAT-Datei prüft zuerst `py -3`. Falls dieser Python-Launcher nicht funktioniert, wird automatisch `python` verwendet.

### Start aus der Eingabeaufforderung (CMD)

```bat
"C:\Users\STUDENT\Desktop\scannerfalle3.bat"
```

Die BAT-Datei fordert Administratorrechte selbstständig an.

### Start aus PowerShell als Administrator

```powershell
Start-Process "C:\Users\STUDENT\Desktop\scannerfalle3.bat" -Verb RunAs
```

`Start-Process` ist ein PowerShell-Befehl und funktioniert nicht direkt in einer normalen CMD. In CMD muss stattdessen der BAT-Pfad direkt aufgerufen werden.

### Python direkt starten

Mit dem Python-3-Launcher:

```bat
py -3 "C:\Users\STUDENT\Desktop\ScannerZirkus.py"
```

Oder mit `python`:

```bat
python "C:\Users\STUDENT\Desktop\ScannerZirkus.py"
```

Die Python-Version kann geprüft werden mit:

```bat
py -3 --version
```

Falls dabei keine Python-Version gefunden wird:

```bat
python --version
```

### Administratorrechte

Ohne Administratorrechte funktionieren die normalen TCP-/UDP-Listener möglicherweise trotzdem. Die Erkennung halboffener SYN-Scans und bestimmter UDP-Scans kann dann jedoch eingeschränkt sein.

Beim Start sollte möglichst Folgendes erscheinen:

```text
Scan-/ICMP-Erkennung: aktiv (..., IPv4 + IPv6)
```

## Vollständiger Funktionsumfang

Die normalen Listener nehmen echte TCP-Verbindungen und UDP-Datagramme an. Mit
Administratorrechten werden zusätzlich Rohpakete ausgewertet. Dadurch kann das
Programm verschiedene Scanprofile voneinander unterscheiden:

- TCP Connect (`nmap -sT`) – vollständiger Verbindungsaufbau
- TCP SYN (`nmap -sS`) – halboffener Standardscan
- UDP (`nmap -sU`) – UDP-Pakete und UDP-Probes
- FIN (`nmap -sF`), NULL (`nmap -sN`), XMAS (`nmap -sX`) und ACK (`nmap -sA`)
- ICMPv4-/ICMPv6-Echo-Requests für Host-Discovery und Ping
- IPv4 und IPv6, sofern Windows Rohpakete auf dem jeweiligen Interface zulässt
- Dienst- und Versionstests, wenn ein Fake-Dienst eine Anfrage, einen Befehl,
  einen Handshake oder ein Client-Hello empfängt

Ein Scanprofil wird zusätzlich pro Scanner-IP in der Zusammenfassung und im
Tagesbericht gespeichert. Die Erkennung erfolgt nur für Pakete, die zu den
geöffneten Ports beziehungsweise zu ICMP gehören.

### Warnstufen

Die Anzahl verschiedener Ports wird innerhalb des konfigurierten Zeitfensters
gezählt. Standardmäßig gelten folgende Stufen:

- **WARNUNG** – ab 3 verschiedenen Ports in 60 Sekunden
- **ALARM** – ab 8 verschiedenen Ports
- **KRITISCH** – ab 20 Ports oder mindestens 8 Ports in höchstens 5 Sekunden

Die Werte können im Abschnitt `Konfiguration` am Anfang der Python-Datei
geändert werden. Ein einzelner normaler Zugriff löst keinen Portscan-Alarm aus.

### Erzeugte Protokolle und Berichte

Alle Dateien liegen neben `ScannerZirkus.py`:

- `scanner_falle.log` – lesbares Hauptlog mit Zeitstempel
- `scanner_falle_events.csv` – Zeitstempel, Logstufe und Ereignistext
- `scanner_falle_events.jsonl` – dieselben Ereignisse als JSON Lines
- `scanner_falle_reports\scanner_falle_report_YYYY-MM-DD.txt` – lesbarer Tagesbericht
- `scanner_falle_reports\scanner_falle_report_YYYY-MM-DD.json` – Tagesbericht für weitere Tools

Beim Beenden werden Zusammenfassung und Tagesberichte geschrieben. Wird das
Programm hart beendet, kann der aktuelle Tagesbericht fehlen; das Hauptlog und
die strukturierten Ereignisdateien werden während des Betriebs fortlaufend
geschrieben.

### Signal- und Desktop-Hinweise

Bei einem Portscan-Alarm ertönt unter Windows optional ein kurzer Signalton.
Ein Desktop-Toast ist ebenfalls vorbereitet, benötigt aber das optionale
Paket `win10toast`:

```bat
py -3 -m pip install win10toast
```

Die Installation ist nicht erforderlich. Ohne das Paket bleiben Terminal,
Hauptlog, CSV und JSONL vollständig nutzbar. Die Optionen
`ENABLE_BEEP`, `ENABLE_DESKTOP_NOTIFICATIONS` und
`ENABLE_WINDOWS_EVENT_LOG` können in der Konfiguration auf `False` gesetzt
werden. Warnungen und Fehler werden – sofern die Windows-Python-Erweiterungen
verfügbar sind – zusätzlich in der Ereignisanzeige protokolliert.

### Logdatei löschen

Beim Start fragt das Programm:

```text
Clear all old logs? / Alle alten Logs loeschen?
```

- `yes` oder `ja` leert die aktuelle Logdatei und Rotationsdateien.
- `no` oder `nein` behält die bisherigen Logs.

Die Funktion leert außerdem CSV-/JSONL-Ereignisdateien und vorhandene
Tagesberichte. Die Dateien werden nicht benötigt, damit der Listener startet.

### Unterstützte Standardports

TCP: `21, 22, 23, 25, 80, 110, 143, 443, 445, 3306, 3389, 5432, 5900`

UDP: `53, 69, 111, 123, 161, 500, 1434, 5060`

Einzelne Ports können bereits durch Windows oder andere Programme belegt sein. In diesem Fall zeigt die Tabelle einen Fehler oder einen Teilstatus an.

### Nmap-Test

TCP-SYN-Scan:

```bash
sudo nmap -sS 192.168.178.47
```

TCP-Connect-Scan:

```bash
nmap -sT 192.168.178.47
```

UDP-Scan:

```bash
sudo nmap -sU 192.168.178.47
```

IPv6-Scan:

```bash
sudo nmap -6 -sS DEINE_IPV6_ADRESSE
```

Ein Ziel wie `192.168.178.47` ist ausschließlich IPv4. Für IPv6 muss eine echte IPv6-Adresse mit `-6` verwendet werden.

Weitere Scanprofile:

```bash
sudo nmap -sF 192.168.178.47          # FIN-Scan
sudo nmap -sN 192.168.178.47          # NULL-Scan
sudo nmap -sX 192.168.178.47          # XMAS-Scan
sudo nmap -sA 192.168.178.47          # ACK-Scan
sudo nmap -sn 192.168.178.47          # Host-Discovery/ICMP
sudo nmap -sV 192.168.178.47          # Dienst-/Versionserkennung
sudo nmap -O 192.168.178.47           # Betriebssystem-Erkennung
sudo nmap -6 -sU DEINE_IPV6_ADRESSE   # UDP über IPv6
```

Für Tests nur eigene oder ausdrücklich freigegebene Ziele verwenden. Einige
Nmap-Scanarten brauchen auf dem Scanner selbst erhöhte Rechte. `-sT` braucht
meist keine Rohpaketrechte und sollte deshalb auch ohne Administratorrechte
als Verbindung im Terminal sichtbar sein.

### Tests ohne Nmap

PowerShell:

```powershell
Test-NetConnection 192.168.178.47 -Port 22
Test-Connection 192.168.178.47 -Count 1
```

Der erste Befehl erzeugt einen TCP-Connect-Treffer, der zweite einen ICMP-
Ping, sofern ICMP nicht durch eine Firewall blockiert wird. Für mehrere TCP-
Ports kann PowerShell beispielsweise so verwendet werden:

```powershell
22,80,443 | ForEach-Object {
    Test-NetConnection 192.168.178.47 -Port $_ -InformationLevel Quiet
}
```

Weitere mögliche Werkzeuge sind `curl` für HTTP/HTTPS, `telnet` oder `nc`
für TCP-Verbindungen, `PortQry` für Windows-Porttests sowie `hping3` für
gezielte TCP-/ICMP-Testpakete. Diese Programme sind nicht Bestandteil des
Projekts und müssen separat installiert werden.

### Fehlersuche

1. **Nur Connect-Treffer sichtbar:** BAT-Datei mit **Ja** bestätigen und
   prüfen, ob `Scan-/ICMP-Erkennung: aktiv` angezeigt wird. Ohne Rohsocket-
   Rechte kann `-sS`, `-sU`, `-sF`, `-sN`, `-sX`, `-sA` oder ICMP fehlen.
2. **Nur IPv4 sichtbar:** In der Startausgabe muss `IPv4 + IPv6` stehen. Eine
   echte lokale IPv6-Adresse und ein aktiviertes IPv6-Interface sind nötig;
   `::` allein ist keine Zieladresse für Nmap.
3. **Port ist belegt:** Die Porttabelle zeigt `teilweise` oder `FEHLER`. Den
   belegenden Dienst prüfen oder einen anderen Port auswählen.
4. **Keine Ausgabe bei UDP:** Das Ziel muss den Port tatsächlich erreichen,
   und eine lokale oder entfernte Firewall darf das Paket nicht verwerfen.
   Mit Administratorrechten werden UDP-Probes zusätzlich am Rohsocket geprüft.
5. **Fenster schließt sich:** Die BAT-Datei verwenden oder in PowerShell
   starten. Bei direktem Python-Aufruf bleibt das Ergebnis im geöffneten
   Terminal sichtbar.

### Sicherheit

Das Programm nur auf eigenen Geräten oder mit ausdrücklicher Genehmigung einsetzen. Die geöffneten Ports sind simulierte Köderdienste und ersetzen keine Firewall oder andere Sicherheitsmaßnahmen.

---

## English

### Description

SCAN-ZIRKUS is a Windows honeypot and port-scan monitor. It opens selected TCP and UDP ports with simulated services and records access attempts together with scanner IP addresses.

The banner is:

```text
SCAN-ZIRKUS
Die Show beginnt, sobald jemand nmap sagt.
```

The normal listeners support IPv4 and IPv6. Additional SYN/UDP raw-packet detection requires administrator privileges.

### Current files

- `ScannerZirkus.py` – Python program
- `scannerfalle3.bat` – recommended launcher with elevation prompt
- `scanner_falle.log` – log file in the same folder
- `scanner_falle_events.csv` – structured CSV events
- `scanner_falle_events.jsonl` – one JSON event per line
- `scanner_falle_reports\` – daily TXT and JSON reports

### Start by double-clicking

Recommended procedure:

1. Double-click `scannerfalle3.bat`.
2. Confirm the Windows administrator prompt with **Yes**.
3. At the log prompt, enter `yes`/`ja` or `no`/`nein`.
4. Select interfaces and ports.

The BAT file first checks `py -3`. If that Python launcher is unavailable, it automatically falls back to `python`.

### Start from Command Prompt (CMD)

```bat
"C:\Users\STUDENT\Desktop\scannerfalle3.bat"
```

The BAT file requests administrator privileges automatically.

### Start from PowerShell as administrator

```powershell
Start-Process "C:\Users\STUDENT\Desktop\scannerfalle3.bat" -Verb RunAs
```

`Start-Process` is a PowerShell command and does not work directly in a normal CMD window. In CMD, call the BAT path directly instead.

### Start Python directly

Using the Python 3 launcher:

```bat
py -3 "C:\Users\STUDENT\Desktop\ScannerZirkus.py"
```

Or using `python`:

```bat
python "C:\Users\STUDENT\Desktop\ScannerZirkus.py"
```

Check the Python version with:

```bat
py -3 --version
```

If no Python version is found:

```bat
python --version
```

### Administrator privileges

Without administrator privileges, the normal TCP/UDP listeners may still work. Detection of half-open SYN scans and certain UDP scans may be limited.

The startup status should preferably show:

```text
Scan-/ICMP-Erkennung: aktiv (..., IPv4 + IPv6)
```

## Full feature set

The normal listeners accept real TCP connections and UDP datagrams. With
administrator privileges, raw packets are inspected as well. This allows the
program to distinguish several scan profiles:

- TCP Connect (`nmap -sT`) – complete connection establishment
- TCP SYN (`nmap -sS`) – half-open default scan
- UDP (`nmap -sU`) – UDP packets and probes
- FIN (`nmap -sF`), NULL (`nmap -sN`), XMAS (`nmap -sX`) and ACK (`nmap -sA`)
- ICMPv4/ICMPv6 echo requests for host discovery and ping
- IPv4 and IPv6 when Windows permits raw packet capture on the interface
- Service and version probes when a fake service receives a request, command,
  handshake or client hello

Each scanner IP receives a profile in the final summary and daily report. The
detector only counts packets for opened ports, plus ICMP discovery packets.

### Alert levels

Different ports are counted within the configured time window. By default:

- **WARNING** – 3 or more different ports in 60 seconds
- **ALERT** – 8 or more different ports
- **CRITICAL** – 20 or more ports, or at least 8 ports within 5 seconds

These values can be changed in the `Configuration` section near the top of
the Python file. A single normal connection does not trigger a port-scan alert.

### Logs and reports

All files are stored next to `ScannerZirkus.py`:

- `scanner_falle.log` – readable main log with timestamps
- `scanner_falle_events.csv` – timestamp, level and event text
- `scanner_falle_events.jsonl` – the same events as JSON Lines
- `scanner_falle_reports\scanner_falle_report_YYYY-MM-DD.txt` – readable report
- `scanner_falle_reports\scanner_falle_report_YYYY-MM-DD.json` – machine-readable report

The reports are written when the program exits. If the process is forcibly
terminated, the current report may be missing; the main log and structured
event files are written continuously during operation.

### Sound and desktop notifications

On Windows a scan alert can optionally play a short beep. A desktop toast is
also supported when the optional package `win10toast` is installed:

```bat
py -3 -m pip install win10toast
```

The package is optional. Terminal output, the main log, CSV and JSONL remain
available without it. Set `ENABLE_BEEP`, `ENABLE_DESKTOP_NOTIFICATIONS` or
`ENABLE_WINDOWS_EVENT_LOG` to `False` in the configuration to disable those
features. Warnings and errors may additionally be sent to Windows Event Log
when the required Python Windows extensions are available.

### Clearing the log file

At startup the program asks:

```text
Clear all old logs? / Alle alten Logs loeschen?
```

- `yes` or `ja` clears the current log file and rotation files.
- `no` or `nein` keeps the existing logs.

The same prompt also clears CSV/JSONL event files and existing daily reports.

### Supported standard ports

TCP: `21, 22, 23, 25, 80, 110, 143, 443, 445, 3306, 3389, 5432, 5900`

UDP: `53, 69, 111, 123, 161, 500, 1434, 5060`

Some ports may already be occupied by Windows or another application. The table then reports an error or a partial status.

### Nmap testing

TCP SYN scan:

```bash
sudo nmap -sS 192.168.178.47
```

TCP connect scan:

```bash
nmap -sT 192.168.178.47
```

UDP scan:

```bash
sudo nmap -sU 192.168.178.47
```

IPv6 scan:

```bash
sudo nmap -6 -sS YOUR_IPV6_ADDRESS
```

A target such as `192.168.178.47` is IPv4 only. For IPv6, use an actual IPv6 address together with `-6`.

Additional scan profiles:

```bash
sudo nmap -sF 192.168.178.47          # FIN scan
sudo nmap -sN 192.168.178.47          # NULL scan
sudo nmap -sX 192.168.178.47          # XMAS scan
sudo nmap -sA 192.168.178.47          # ACK scan
sudo nmap -sn 192.168.178.47          # host discovery/ICMP
sudo nmap -sV 192.168.178.47          # service/version detection
sudo nmap -O 192.168.178.47           # OS detection
sudo nmap -6 -sU YOUR_IPV6_ADDRESS    # UDP over IPv6
```

Use these commands only against systems you own or are explicitly authorized
to test. Some Nmap scan modes require elevated privileges on the scanning
machine. `-sT` usually does not need raw-packet privileges and should therefore
still appear as a connection in the terminal without administrator rights.

### Tests without Nmap

PowerShell:

```powershell
Test-NetConnection 192.168.178.47 -Port 22
Test-Connection 192.168.178.47 -Count 1
```

The first command creates a TCP connect event; the second sends an ICMP ping
when ICMP is not blocked by a firewall. For several TCP ports:

```powershell
22,80,443 | ForEach-Object {
    Test-NetConnection 192.168.178.47 -Port $_ -InformationLevel Quiet
}
```

Other possible tools include `curl` for HTTP/HTTPS, `telnet` or `nc` for TCP,
`PortQry` for Windows port tests, and `hping3` for targeted TCP/ICMP packets.
These tools are not included in this project and must be installed separately.

### Troubleshooting

1. **Only connect events appear:** Start the BAT file and confirm the UAC
   prompt with **Yes**. Check for `Scan-/ICMP-Erkennung: aktiv`. Without raw
   socket privileges, `-sS`, `-sU`, `-sF`, `-sN`, `-sX`, `-sA` or ICMP may be absent.
2. **Only IPv4 appears:** Startup must show `IPv4 + IPv6`. A real local IPv6
   address and an enabled IPv6 interface are required; `::` alone is not an
   Nmap target address.
3. **A port is occupied:** The table reports `partial` or `ERROR`. Check the
   owning service or select another port.
4. **No UDP output:** The packet must reach the target and must not be dropped
   by a local or remote firewall. Administrator mode adds raw UDP inspection.
5. **The window closes:** Use the BAT launcher or start it from PowerShell.
   A direct Python start keeps the result in the current terminal.

### Security

Use this program only on systems you own or are explicitly authorized to test. The open ports are simulated decoy services and are not a replacement for a firewall or other security controls.
