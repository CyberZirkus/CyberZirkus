

# ScannerZirkus 6

ScannerZirkus is a local network decoy / honeypot designed for authorized testing. It simulates TCP and UDP services, detects incoming connections and scanning attempts, and records network activity in local event logs.

The standard listeners support both IPv4 and IPv6. Additional scan detection and raw ICMP packet inspection require elevated system privileges.

## Important – Administrator / Root Privileges

For full scan detection and access to all available packet inspection capabilities, the script must be executed with elevated privileges.

- **Windows:** Run the script as Administrator.
- **Linux:** Run the script with root privileges (using `sudo` or as root).

**Note:** The standard TCP and UDP listeners can operate without elevated privileges on supported ports. However, full scan detection, including raw packet and ICMP inspection, requires administrator or root permissions.

## Supported Platforms

- **Windows:** `Windows/ScannerZirkus6.py` and `Windows/ScannerZirkus6.bat`
- **Linux:** `Linux/scannerzirkus6.py` and `Linux/scannerzirkus6.sh`

## Features

- Select IPv4 and IPv6 network interfaces
- Open simulated TCP and UDP ports
- Choose all ports, commonly used ports, or custom ports
- Port exclusion menu to remove specific ports from the selection
- Multilingual interface: German, English, French, Spanish, Italian, Portuguese, Polish, Dutch, and Russian
- Modern, colorful introduction featuring "Welcome to Port Circus"
- Ready notification: "Scan Circus ready. Waiting for scanner."
- Voice alerts for scan detection: "Scan detected. Be cautious."
- Multilingual prompt after a scan warning, allowing users to close detected ports or leave them open
- Return to the selection menu using `m + Enter`
- Close only the detected TCP/UDP listeners using `c + Enter`
- Exit the program using `q + Enter`
- CSV, JSONL, and daily reports for local analysis

## Starting on Windows

Open PowerShell:

```powershell
cd "C:\Users\STUDENT\Desktop\ScannerZirkus6\Windows"
py -3 .\ScannerZirkus6.py
```

Alternatively, double-click `Windows/ScannerZirkus6.bat`.

**For full scan and ICMP detection, run PowerShell or the script as Administrator.**

## Starting on Linux

```bash
cd ~/ScannerZirkus6/Linux
chmod +x scannerzirkus6.sh
sudo ./scannerzirkus6.sh
```

Root privileges are required for full scan and ICMP detection.

The welcome voice optionally supports `espeak-ng`, `espeak`, `spd-say`, or `festival`.

## Excluding Ports

Select option `4` in the port menu.

The specified ports are removed from the complete port selection.

```text
22          Exclude TCP and UDP port 22
tcp:22      Exclude TCP port 22 only
udp:53      Exclude UDP port 53 only
8000-8010   Exclude a range of ports
```

## Closing Ports After a Scan

After a scan warning, the running program displays `c` as an available action.

Press `c + Enter` to close only the TCP/UDP listeners associated with the most recently detected scan activity.

The scan detection mechanism itself remains active.

This is a manual action. Automatic port closure is not enabled by default.

Immediately after a scan warning, the program also displays a confirmation prompt in the selected language, for example:

```text
Close scanned ports? [yes/no]:
```

- `yes`: Close the detected ports.
- `no`: Leave the ports open.

The first scan warning is triggered when at least two different ports are detected within the configured scan detection time window.

## Testing with Nmap

Only test systems that you own or are explicitly authorized to assess.

The example target is the local ScannerZirkus address `myIP`.

**TCP scan:**

```bash
nmap -Pn -sT --reason -p 21,22,80,443 myIP
```

**UDP scan:**

```bash
nmap -Pn -sU --reason -p 53,123,161 myIP
```

On Linux / Kali, run Nmap with elevated privileges when required:

```bash
sudo nmap -Pn -sT --reason -p 21,22,80,443 myIP
sudo nmap -Pn -sU --reason -p 53,123,161 myIP
```
Replace `myIP` with the IP address of the target system running ScannerZirkus 6. 
Nmap can be executed locally or from another network device, 
provided the target is reachable and the test is authorized.

## Logs and Reports

All logs and reports are stored locally in the respective platform directories.

The `.gitignore` configuration prevents these local log files and reports from being uploaded to GitHub.

## Additional Information

For further installation and startup instructions, see:

[STARTEN.txt – Startup Instructions](https://github.com/CyberZirkus/CyberZirkus/blob/main/ScannerZirkus6/STARTEN.txt)
