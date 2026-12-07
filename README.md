
# Hey, I'm CyberZirkus 👋

<img width="1254" height="1254" alt="Neon-Cyberzirkus mit Sicherheits-Pinguin" src="https://github.com/user-attachments/assets/fc08dc50-e528-4fe5-83d7-5bd371275d6b" />


I'm passionate about networking, Python development, and defensive cybersecurity. I enjoy building practical security tools, experimenting with network protocols, and exploring how systems behave under real-world network conditions.

## 🎪 Featured Project: ScannerZirkus6

**ScannerZirkus6 – A Python-based Network Honeypot & Scan Detection Tool**

ScannerZirkus6 is a cross-platform defensive network security project designed to detect suspicious network activity, identify port scanning behavior, and simulate exposed network services.

It combines active TCP/UDP listeners, simulated services, decoy ports, and raw packet inspection to provide multiple layers of network visibility.

### 🔍 Core Capabilities

- **Port Scan Detection:** Identifies common scanning patterns, including TCP SYN, FIN, NULL, XMAS, and ACK scans.
- **ICMP Detection:** Monitors IPv4 and IPv6 ICMP Echo Requests for host discovery activity.
- **Raw Packet Inspection:** An additional detection layer for identifying scan traffic that does not establish a complete TCP connection.
- **TCP & UDP Monitoring:** Monitors incoming connections and UDP traffic on configured ports.
- **Honeypot Services:** Simulates services such as FTP, SSH, SMTP, HTTP, RDP, DNS, NTP, and SNMP.
- **Decoy Ports:** Exposes additional simulated ports to make reconnaissance activity more visible.
- **Network Activity Logging:** Records source addresses, targeted ports, protocols, connection events, and detected scan activity.
- **IPv4 & IPv6 Support:** Supports monitoring across available network interfaces.
- **Cross-Platform:** Designed to run on Windows and Linux.

### 🛡️ Detection Beyond Standard Connections

One of the main goals of ScannerZirkus6 is to go beyond traditional connection-based monitoring.

A standard TCP listener can detect completed connections, but it cannot reliably identify every half-open SYN scan.

ScannerZirkus6 therefore uses an additional raw-socket detection mechanism to inspect incoming network packets and identify scanning patterns that may otherwise remain invisible to normal application-level listeners.

### ⚙️ Administrator / Root Privileges

**Important:** For full scan detection and access to all available packet-inspection capabilities, the script must be executed with elevated privileges.

- **Windows:** Run the script as Administrator.
- **Linux:** Run the script with root privileges (`sudo` or root).

Without elevated privileges, raw-packet inspection may be unavailable. Standard TCP/UDP listeners and connection monitoring can still operate, depending on the system and permissions.

### 🚀 Project Goals

ScannerZirkus6 is an ongoing learning and development project focused on:

- Defensive network monitoring and reconnaissance detection.
- Understanding TCP/IP behavior and network protocols.
- Exploring honeypot and deception techniques.
- Improving visibility into suspicious network activity.
- Testing detection capabilities against different scanning methods.
- Developing practical cybersecurity skills with Python.

I'm continuously improving the project, testing new detection approaches, and exploring the possibilities of Python-based network security.

**Learn. Build. Test. Detect. 🎪**

For educational purposes and authorized security testing only. Use on systems and networks you own or have explicit permission to monitor.
