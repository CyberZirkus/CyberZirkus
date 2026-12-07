# ScannerZirkus 6

ScannerZirkus ist ein lokaler Netzwerk-Decoy/Honeypot für autorisierte Tests. Das Programm öffnet simulierte TCP-/UDP-Dienste, erkennt Zugriffe und Scanversuche und schreibt lokale Ereignisprotokolle.

Die normalen Listener arbeiten mit IPv4 und IPv6. Die zusätzliche Scan- und ICMP-Rohpaketerkennung benötigt Administratorrechte.

Important – Administrator / Root Privileges

For full scan detection and access to all available scanning capabilities, the script must be executed with elevated privileges.

Windows: Run the script as Administrator.

Linux: Run the script with root privileges (using sudo or as root).
Die normalen Listener arbeiten mit IPv4 und IPv6. Die zusätzliche Scan- und ICMP-Rohpaketerkennung benötigt Administratorrechte.
## Plattformen

- Windows: `Windows/ScannerZirkus6.py` und `Windows/ScannerZirkus6.bat`
- Linux: `Linux/scannerzirkus6.py` und `Linux/scannerzirkus6.sh`

## Funktionen

- IPv4- und IPv6-Interfaces auswählen
- TCP- und UDP-Ports öffnen
- Alle Ports, meistgenutzte Ports oder eigene Ports wählen
- Portmenü: Ports aus der Gesamtliste ausschließen
- Mehrsprachige Auswahl: Deutsch, Englisch, Französisch, Spanisch, Italienisch, Portugiesisch, Polnisch, Niederländisch und Russisch
- Modernes farbiges Intro mit „Welcome to Port Circus“
- Bereitschaftsstimme: „Scan Circus ready. Waiting for scanner.“
- Sprachwarnungen bei Scan-Stufen: „Scan detected. Be cautious.“
- Mehrsprachige Abfrage nach einer Scan-Warnung: Ports schließen oder geöffnet lassen
- Rückkehr ins Auswahlmenü mit `m + Enter`
- Nach einer Scan-Warnung mit `c + Enter` nur die erkannten TCP-/UDP-Listener schließen
- Beenden mit `q + Enter`
- CSV-, JSONL- und Tagesberichte für lokale Auswertung

## Windows starten

PowerShell:

```powershell
cd "C:\Users\STUDENT\Desktop\ScannerZirkus6\Windows"
py -3 .\ScannerZirkus6.py
```

Alternativ `Windows/ScannerZirkus6.bat` doppelklicken. Für Scan-/ICMP-Erkennung sollte das Programm mit Administratorrechten gestartet werden.

## Linux starten

```bash
cd ~/ScannerZirkus6/Linux
chmod +x scannerzirkus6.sh
./scannerzirkus6.sh
```

Für die Scan-/ICMP-Erkennung sind Root-Rechte erforderlich. Die Begrüßungsstimme nutzt optional `espeak-ng`, `espeak`, `spd-say` oder `festival`.

## Ports ausschließen

Im Portmenü `4` wählen. Die Eingabe wird von der Gesamtliste abgezogen:

```text
22          TCP und UDP 22 ausschließen
tcp:22      nur TCP 22 ausschließen
udp:53      nur UDP 53 ausschließen
8000-8010   einen Portbereich ausschließen
```

## Ports nach einem Scan schließen

Nach einer Scan-Warnung zeigt das laufende Programm `c` als Aktion an. Mit
`c + Enter` werden nur die TCP-/UDP-Listener geschlossen, die in der letzten
erkannten Scan-Aktivität gespeichert wurden. Die Scan-Erkennung selbst bleibt
aktiv. Das ist eine manuelle Aktion; ein automatisches Schließen ist nicht
standardmäßig eingeschaltet.

Zusätzlich erscheint direkt nach der Scan-Warnung eine Abfrage in der gewählten
Sprache, zum Beispiel `Gescannte Ports schliessen? [ja/nein]:`. Mit `ja` werden
die Ports geschlossen, mit `nein` bleiben sie geöffnet.

Die erste Scan-Warnung wird ab zwei verschiedenen erkannten Ports innerhalb des
Scan-Zeitfensters ausgelöst.

## Test mit Nmap

Nur auf eigenen oder ausdrücklich freigegebenen Systemen testen. Beispielziel ist die lokale Scanner-Adresse `192.168.178.44`:

```powershell
nmap -Pn -sT --reason -p 21,22,80,443 myIP
nmap -Pn -sU --reason -p 53,123,161 myIP
```

Linux/Kali:

```bash
sudo nmap -Pn -sT --reason -p 21,22,80,443 myIP
sudo nmap -Pn -sU --reason -p 53,123,161 myIP
```

## Logs

Logs und Berichte werden nur lokal in den jeweiligen Plattformordnern gespeichert und durch `.gitignore` vom Git-Upload ausgeschlossen.

Weitere Startinformationen stehen in [STARTEN.txt](STARTEN.txt).
