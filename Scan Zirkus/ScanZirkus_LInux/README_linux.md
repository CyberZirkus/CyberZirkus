# SCAN-ZIRKUS LINUX

## Zweck

`scannerfalle3_linux.py` ist die getrennte Linux-Version des SCAN-ZIRKUS.
Sie öffnet ausgewählte TCP- und UDP-Ports mit simulierten Antworten und
protokolliert Zugriffe, Scanprofile und Scanner-IP-Adressen. Es werden keine
echten FTP-, SSH-, HTTP-, DNS- oder anderen Produktivdienste gestartet.

Die Linux-Dateien verwenden eigene Namen und eigene Logs. Dadurch vermischen
sie sich nicht mit der Windows-Version.

## Dateien

- `scannerfalle3_linux.py` – Linux-Python-Programm
- `scannerfalle3_linux.sh` – Linux-Starter mit automatischer sudo-Abfrage
- `README_linux.md` – diese Anleitung
- `scanner_falle_linux.log` – Hauptlog
- `scanner_falle_linux_events.csv` – CSV-Ereignisse
- `scanner_falle_linux_events.jsonl` – JSONL-Ereignisse
- `scanner_falle_linux_reports/` – TXT- und JSON-Tagesberichte

## Unterstützte Distributionen

Die Version verwendet Python-Standardbibliothek und Linux-Raw-Sockets. Sie
ist für gängige Distributionen und Derivate vorgesehen, insbesondere:

- Debian, Ubuntu, Linux Mint, Pop!_OS und Kali Linux
- Fedora, RHEL, Rocky Linux, AlmaLinux und CentOS Stream
- Arch Linux, Manjaro und EndeavourOS
- openSUSE Leap/Tumbleweed
- Alpine Linux, sofern Python 3 und Raw-Sockets verfügbar sind

## Installation der Grundlagen

### Debian, Ubuntu, Mint, Kali und Derivate

```bash
sudo apt update
sudo apt install python3 nmap iproute2
```

### Fedora, RHEL, Rocky, AlmaLinux und CentOS Stream

```bash
sudo dnf install python3 nmap iproute
```

### Arch, Manjaro und EndeavourOS

```bash
sudo pacman -Syu python nmap iproute2
```

### openSUSE

```bash
sudo zypper install python3 nmap iproute2
```

### Alpine

```bash
sudo apk add python3 py3-pip nmap iproute2
```

Das Programm benötigt keine externen Python-Pakete. Für Desktop-Hinweise ist
optional `notify-send` aus dem Paket `libnotify` möglich:

```bash
# Debian/Ubuntu/Kali
sudo apt install libnotify-bin
```

## Dateien auf Linux kopieren

Kopiere mindestens diese beiden Dateien in denselben Ordner:

```text
scannerfalle3_linux.py
scannerfalle3_linux.sh
```

Beispiel mit einem USB-Stick oder einem bereits entpackten Ordner:

```bash
cd ~/scanner-zirkus-linux
chmod +x scannerfalle3_linux.sh
```

## Start

### Empfohlen: Shell-Starter

```bash
cd ~/scanner-zirkus-linux
./scannerfalle3_linux.sh
```

Der Starter prüft Python 3 und fordert mit `sudo` Root-Rechte an. Diese
Rechte sind für Raw-Sockets nötig, damit SYN-, UDP-, FIN-, NULL-, XMAS-, ACK-
und ICMP-Pakete erkannt werden.

### Python direkt

```bash
sudo python3 scannerfalle3_linux.py
```

Ohne Root-Rechte kann das Programm mit höheren Ports trotzdem TCP- und UDP-
Listener starten. Die Raw-Socket-Erkennung wird dann jedoch wahrscheinlich
nicht aktiv sein. Ports unter 1024 benötigen auf Linux ebenfalls Root-Rechte
oder eine spezielle Capability.

### Start im Hintergrund

Für einen einfachen Hintergrundstart:

```bash
nohup ./scannerfalle3_linux.sh > scannerfalle3_linux_terminal.log 2>&1 &
```

Beenden:

```bash
pkill -f scannerfalle3_linux.py
```

Für einen produktiven Dauerbetrieb ist ein eigener systemd-Service besser als
`nohup`; dabei nur den gewünschten lokalen Benutzer und die benötigten Rechte
verwenden.

## Startauswahl

Nach dem Start fragt das Programm:

1. alle lokalen Interfaces oder eine Auswahl
2. alle Ports, meistgenutzte Ports oder eigene Ports
3. ob alte Linux-Logs gelöscht werden sollen

Bei der Logfrage:

- `yes` oder `ja` leert die Linux-Logs und vorhandene Linux-Tagesberichte
- `no` oder `nein` behält sie

Die Windows-Logs `scanner_falle.log`, `scanner_falle_events.csv` und
`scanner_falle_reports/` werden von der Linux-Version nicht verwendet.

## Erfolgreicher Start

Bei Root-Start sollte ungefähr Folgendes erscheinen:

```text
SCAN-ZIRKUS LINUX
Scan-/ICMP-Erkennung: aktiv (..., IPv4 + IPv6)
Warte auf Scanner ...
```

Unter Linux wird für jedes IP-Protokoll ein eigener Raw-Socket geöffnet. Im
Hauptlog können deshalb mehrere Einträge pro Interface erscheinen:

```text
Scan-Sniffer aktiv auf 0.0.0.0 (IPv4, TCP)
Scan-Sniffer aktiv auf 0.0.0.0 (IPv4, UDP)
Scan-Sniffer aktiv auf 0.0.0.0 (IPv4, ICMP)
```

## Erkennung und Tests mit Nmap

Ersetze `LINUX_ZIEL_IP` durch die IP-Adresse des Linux-Rechners, auf dem der
Scanner läuft. Nmap kann auf demselben Rechner oder von einem zweiten Rechner
ausgeführt werden.

### TCP Connect

```bash
nmap -sT -Pn -p 21,22,23,25,80,110,143,443,445,3306,3389,5432,5900 LINUX_ZIEL_IP
```

Erwartete Terminalmeldung:

```text
TCP-Treffer: Verbindung angenommen (Connect-Scan)
```

### TCP SYN

```bash
sudo nmap -sS -Pn -p 21,22,80,443,3389 LINUX_ZIEL_IP
```

Erwartete Meldung:

```text
SYN-Paket empfangen (Verbindungsversuch / SYN-Scan)
```

### UDP

```bash
sudo nmap -sU -Pn -T4 --max-retries 0 \
  -p 53,69,111,123,161,500,1434,5060 LINUX_ZIEL_IP
```

Der UDP-Scan dauert oft länger als ein TCP-Scan. Erwartet wird:

```text
UDP-Paket erkannt (UDP-Scan/Probe, ...)
```

### FIN, NULL, XMAS und ACK

```bash
sudo nmap -sF -Pn -p 21,22,80,443 LINUX_ZIEL_IP
sudo nmap -sN -Pn -p 21,22,80,443 LINUX_ZIEL_IP
sudo nmap -sX -Pn -p 21,22,80,443 LINUX_ZIEL_IP
sudo nmap -sA -Pn -p 21,22,80,443 LINUX_ZIEL_IP
```

Die Linux-Version meldet die jeweilige erkannte TCP-Flag-Kombination direkt
im Terminal und im Log.

### ICMP und Host-Discovery

```bash
nmap -sn -PE -Pn LINUX_ZIEL_IP
```

Je nach Firewall kann ICMP blockiert werden. Bei einem zugestellten Echo-
Request erscheint eine ICMP-v4- oder ICMP-v6-Meldung.

### Dienst- und Versionserkennung

```bash
nmap -sV -Pn -p 21,22,25,80,443,3389 LINUX_ZIEL_IP
```

Dabei können zusätzlich FTP-Befehle, SSH-Client-Hellos, HTTP-Requests,
SMTP-Befehle oder RDP-Handshakes protokolliert werden. Es werden nur kurze
Vorschauen beziehungsweise Längen gespeichert; mögliche Passwörter werden
nicht als vollständige Nutzdaten protokolliert.

### IPv6

Lokale IPv6-Adressen anzeigen:

```bash
ip -6 addr
```

Dann mit einer echten IPv6-Adresse testen:

```bash
sudo nmap -6 -sS -Pn -p 22,80,443 DEINE_IPV6_ADRESSE
sudo nmap -6 -sU -Pn -p 53,123,161 DEINE_IPV6_ADRESSE
```

Bei Link-Local-Adressen kann zusätzlich ein Interface nötig sein, zum
Beispiel `fe80::1234%eth0`.

## Tests ohne Nmap

TCP-Connect mit Netcat:

```bash
nc -vz LINUX_ZIEL_IP 22
nc -vz LINUX_ZIEL_IP 80
```

HTTP-Test:

```bash
curl -v http://LINUX_ZIEL_IP:80/
```

ICMP-Test:

```bash
ping -c 1 LINUX_ZIEL_IP
ping6 -c 1 DEINE_IPV6_ADRESSE
```

Mit `socat` oder einem kleinen UDP-Client können UDP-Datagramme gesendet
werden. Ein einfacher Netcat-Aufruf ist je nach Distribution unterschiedlich;
prüfe deshalb vorher `nc --help`.

## Warnstufen

Die Standardwerte sind:

- **WARNUNG** – ab 3 verschiedenen Ports innerhalb von 60 Sekunden
- **ALARM** – ab 8 verschiedenen Ports
- **KRITISCH** – ab 20 Ports oder mindestens 8 Ports in höchstens 5 Sekunden

Die Werte stehen oben in `scannerfalle3_linux.py` und können angepasst
werden. Die Erkennung zählt pro Scanner-IP und speichert zusätzlich die
Methoden wie `SYN`, `UDP`, `TCP-Connect`, `ICMP-Ping`, `FIN`, `NULL`, `XMAS`
und `ACK`.

## Logs und Tagesberichte

Alle Linux-Dateien bleiben getrennt:

- `scanner_falle_linux.log` – lesbares Hauptlog
- `scanner_falle_linux_events.csv` – CSV für Tabellenprogramme
- `scanner_falle_linux_events.jsonl` – JSON Lines für Skripte
- `scanner_falle_linux_reports/scanner_falle_report_YYYY-MM-DD.txt`
- `scanner_falle_linux_reports/scanner_falle_report_YYYY-MM-DD.json`

Die Tagesberichte werden beim normalen Beenden mit `Strg+C` geschrieben.
Die Ereignisdateien werden während des Betriebs fortlaufend ergänzt.

## Fehlerbehebung

### `Scan-/ICMP-Erkennung: NICHT aktiv`

Starte erneut über:

```bash
sudo ./scannerfalle3_linux.sh
```

Prüfe außerdem:

```bash
id -u
python3 --version
ip addr
```

`id -u` muss beim direkten Start `0` ausgeben. Bei Verwendung des Starters
übernimmt `sudo` diese Aufgabe.

### Ports sind belegt

Belegte Ports anzeigen:

```bash
sudo ss -lntup
```

Wähle im Programm andere Ports oder stoppe nur einen von dir kontrollierten
Dienst. Keine fremden Systemdienste ohne Rücksprache beenden.

### Nur TCP-Connect wird erkannt

Das bedeutet meist, dass die Raw-Sockets ohne Root-Rechte nicht geöffnet
werden konnten. Prüfe die Startmeldung und starte mit `sudo`.

### IPv6 fehlt

Prüfe:

```bash
sysctl net.ipv6.conf.all.disable_ipv6
ip -6 addr
```

Wenn IPv6 systemweit deaktiviert ist, kann das Programm nur IPv4 verwenden.

### Firewall

Eine lokale Firewall kann eingehende Pakete blockieren. Prüfe nur die eigenen
Regeln, zum Beispiel mit `sudo nft list ruleset` oder `sudo ufw status`.
Öffne Ports nur so lange und so eng wie für den Test notwendig.

## Sicherheit

Das Programm nur auf eigenen Systemen oder mit ausdrücklicher Genehmigung
verwenden. Die geöffneten Ports sind absichtliche Köder und können einen
Rechner sichtbar machen. Für ein öffentlich erreichbares System sollte der
Scanner in einer isolierten Test- oder Laborumgebung laufen.
