"""
SCANNER-FALLE 3000 - Windows-Honeypot mit simulierten TCP- und UDP-Diensten.

Die Ports werden absichtlich geoeffnet. Die Antworten sind jedoch nur
simulierte Banner bzw. Testdaten; es werden keine echten Dienste gestartet.

Funktionen:
    - Beim Start Auswahl: 1 = alle Interfaces, 2 = Interfaces auswaehlen
    - Beim Start Auswahl der Ports: 1 = alle, 2 = meistgenutzte, 3 = selbst waehlen
    - TCP- und UDP-Ports (Fake-Dienste und Decoy-Ports), IPv4 und IPv6
    - Erkennt SYN- und UDP-Scans, wenn als Administrator gestartet
    - Scanner-IP wird in Logdatei UND Terminal ausgegeben
    - Portscan-Erkennung mit deutlicher Meldung im Terminal
    - Port-Tabelle (aufsteigend sortiert) mit Dienst und Status

Start:
    Doppelklick auf scannerfalle.bat          (empfohlen, Fenster bleibt offen)
    oder: py -3 scannerfalle.py3

Beenden:
    Strg+C

Name und Farben lassen sich unten im Abschnitt "Aussehen" aendern.
"""

from __future__ import annotations

import errno
import ipaddress
import logging
from logging.handlers import RotatingFileHandler
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import signal
import socket
import struct
import sys
import threading
import time
from typing import Callable


# ----------------------------------------------------------------------
# Aussehen: Name und Farben
# ----------------------------------------------------------------------

APP_NAME = "SCAN-ZIRKUS"
APP_TAGLINE = "Die Show beginnt, sobald jemand nmap sagt."

# Farbschema waehlen: "klassik" (rot/gruen/blau), "ocean" oder "party"
THEME_NAME = "klassik"

COLOR_CODES = {
    "red": "\033[91m",
    "green": "\033[92m",
    "yellow": "\033[93m",
    "blue": "\033[94m",
    "magenta": "\033[95m",
    "cyan": "\033[96m",
    "white": "\033[97m",
    "bold": "\033[1m",
    "dim": "\033[2m",
}
RESET = "\033[0m"

# banner = (obere Linie, Titel, untere Linie)
# ok = lauscht | conn = neue Verbindung | data = Scanner-Daten
# alert = Fehler/Abweisung | info = sonstiges
THEMES = {
    "klassik": {
        "banner": ("red", "green", "blue"),
        "ok": "green", "conn": "blue", "data": "yellow",
        "alert": "red", "info": "magenta",
    },
    "ocean": {
        "banner": ("blue", "cyan", "blue"),
        "ok": "cyan", "conn": "blue", "data": "white",
        "alert": "red", "info": "cyan",
    },
    "party": {
        "banner": ("magenta", "yellow", "cyan"),
        "ok": "green", "conn": "cyan", "data": "yellow",
        "alert": "red", "info": "magenta",
    },
}
THEME = THEMES.get(THEME_NAME, THEMES["klassik"])


def enable_ansi() -> bool:
    """Schaltet Farbausgabe ein (Windows 10/11: VT-Modus der Konsole)."""
    if not sys.stdout.isatty():
        return False  # Umleitung in Datei/Pipe: keine Farbcodes
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_ulong()
            if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                return False
            # 0x0004 = ENABLE_VIRTUAL_TERMINAL_PROCESSING
            if not kernel32.SetConsoleMode(handle, mode.value | 0x0004):
                return False
            kernel32.SetConsoleTitleW(APP_NAME)
        except Exception:
            return False
    return True


USE_COLOR = enable_ansi()


def paint(text: str, *names: str) -> str:
    """Faerbt Text (z. B. paint("Hallo", "green", "bold")); ohne Farbe unveraendert."""
    if not USE_COLOR:
        return text
    prefix = "".join(COLOR_CODES[name] for name in names)
    return f"{prefix}{text}{RESET}"


# ----------------------------------------------------------------------
# Konfiguration
# ----------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "scanner_falle.log"

# Lauschadressen: 0.0.0.0 = alle lokalen IPv4-Interfaces, :: = alle IPv6-Interfaces.
BIND_HOST_V4 = "0.0.0.0"
BIND_HOST_V6 = "::"
ENABLE_IPV4 = True
ENABLE_IPV6 = True  # wird automatisch uebersprungen, falls IPv6 nicht verfuegbar ist
TIMEOUT = 10
BACKLOG = 32
MAX_CONNECTIONS = 64
UDP_BUFFER = 2048

# Portscan-Erkennung: so viele verschiedene Ports (TCP/UDP zusammen) von
# derselben IP innerhalb des Zeitfensters (Sekunden) gelten als Scan.
SCAN_THRESHOLD = 3
SCAN_WINDOW = 60
MAX_TRACKED_IPS = 5000

# --- TCP ---
FAKE_SERVICES = {
    21: "fake_ftp",
    22: "fake_ssh",
    25: "fake_smtp",
    80: "fake_http",
    443: "fake_http",  # Kein TLS; nur eine simulierte HTTP-Antwort.
    3389: "fake_rdp",
}

DECOY_PORTS = [
    23,
    110,
    143,
    445,
    3306,
    5432,
    5900,
]

# --- UDP ---
FAKE_UDP_SERVICES = {
    53: "udp_dns",
    123: "udp_ntp",
    161: "udp_snmp",
}

UDP_DECOY_PORTS = [
    69,
    111,
    500,
    1434,
    5060,
]

# Port-Auswahl beim Start:
#   1 = alle konfigurierten Ports (siehe oben)
#   2 = die meistgenutzten Ports (445 fehlt absichtlich: unter Windows durch SMB belegt)
#   3 = Ports selbst waehlen
ALL_PORTS = {
    "tcp": sorted(set(FAKE_SERVICES) | set(DECOY_PORTS)),
    "udp": sorted(set(FAKE_UDP_SERVICES) | set(UDP_DECOY_PORTS)),
}
MOST_USED_PORTS = {
    "tcp": [21, 22, 23, 25, 80, 110, 143, 443, 3389],
    "udp": [53, 123, 161],
}
MAX_CUSTOM_PORTS = 200  # maximale Anzahl selbst gewaehlter Ports (TCP + UDP zusammen)

# Anzeigenamen der Dienste fuer Terminal, Tabelle und Log.
SERVICE_NAMES = {
    ("tcp", 21): "FTP",
    ("tcp", 22): "SSH",
    ("tcp", 23): "Telnet",
    ("tcp", 25): "SMTP",
    ("tcp", 80): "HTTP",
    ("tcp", 110): "POP3",
    ("tcp", 143): "IMAP",
    ("tcp", 443): "HTTPS (ohne TLS)",
    ("tcp", 445): "SMB",
    ("tcp", 3306): "MySQL",
    ("tcp", 3389): "RDP",
    ("tcp", 5432): "PostgreSQL",
    ("tcp", 5900): "VNC",
    ("udp", 53): "DNS",
    ("udp", 69): "TFTP",
    ("udp", 111): "RPC/Portmapper",
    ("udp", 123): "NTP",
    ("udp", 161): "SNMP",
    ("udp", 500): "IKE/IPsec",
    ("udp", 1434): "MSSQL Browser",
    ("udp", 5060): "SIP",
}


def service_name(proto: str, port: int) -> str:
    name = SERVICE_NAMES.get((proto, port))
    if name:
        return name
    try:  # selbst gewaehlte Ports: Name aus der Systemdatei "services"
        return socket.getservbyport(port, proto).upper()
    except (OSError, OverflowError):
        return "unbekannt"


def port_label(proto: str, port: int) -> str:
    """z. B. 'TCP/22 (SSH)'"""
    return f"{proto.upper()}/{port} ({service_name(proto, port)})"


# ----------------------------------------------------------------------
# Laufzeitstatus und Logging
# ----------------------------------------------------------------------

stop_event = threading.Event()
connection_slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
server_sockets: set[socket.socket] = set()
server_sockets_lock = threading.Lock()
executor = ThreadPoolExecutor(
    max_workers=MAX_CONNECTIONS,
    thread_name_prefix="honeypot-client",
)

DATA_MARKERS = (
    "-Befehl", "-Request", "-Handshake", "-Client-Hello", "Decoy-Port",
    "-Anfrage", "Paket empfangen", "SYN-Paket", "TCP-Treffer",
)


class RouteFilter(logging.Filter):
    """Steuert, ob ein Eintrag in Datei, Konsole oder beides erscheint.

    Mit extra={"route": "file"} bzw. {"route": "console"} wird der Eintrag
    nur dort ausgegeben; ohne Angabe erscheint er ueberall.
    """

    def __init__(self, target: str) -> None:
        super().__init__()
        self.target = target

    def filter(self, record: logging.LogRecord) -> bool:
        return getattr(record, "route", "both") in ("both", self.target)


class ColorFormatter(logging.Formatter):
    """Faerbt Konsolenzeilen nach Ereignisart. Die Logdatei bleibt farblos."""

    def format(self, record: logging.LogRecord) -> str:
        text = super().format(record)
        if not USE_COLOR:
            return text

        message = record.getMessage()
        if (
            record.levelno >= logging.WARNING
            or "abgewiesen" in message
            or "Fehler:" in message
            or "PORTSCAN" in message
        ):
            return paint(text, THEME["alert"], "bold")
        if message.startswith(">>>"):
            return paint(text, THEME["data"], "bold")
        if message.startswith("Lausche auf"):
            return paint(text, THEME["ok"])
        if "Verbindung angenommen" in message:
            return paint(text, THEME["conn"])
        if "Verbindung geschlossen" in message:
            return paint(text, "dim")
        if any(marker in message for marker in DATA_MARKERS):
            return paint(text, THEME["data"])
        return paint(text, THEME["info"])


def setup_logging() -> logging.Logger:
    logger = logging.getLogger("honeypot")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    date_format = "%Y-%m-%d %H:%M:%S"
    line_format = "[%(asctime)s] %(message)s"

    file_handler = RotatingFileHandler(
        LOG_FILE,
        maxBytes=1_000_000,
        backupCount=5,
        encoding="utf-8",
    )
    file_handler.setFormatter(logging.Formatter(line_format, datefmt=date_format))
    file_handler.addFilter(RouteFilter("file"))

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(ColorFormatter(line_format, datefmt=date_format))
    console_handler.addFilter(RouteFilter("console"))

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    return logger


LOGGER = setup_logging()


def clear_log_file() -> bool:
    """Leert die aktuelle Logdatei und alle vorhandenen Rotationsdateien."""
    file_handlers = [
        handler for handler in LOGGER.handlers
        if isinstance(handler, RotatingFileHandler)
    ]
    log_files = [LOG_FILE]
    log_files.extend(
        path for path in LOG_FILE.parent.glob(f"{LOG_FILE.name}.*")
        if path.is_file()
    )

    for handler in file_handlers:
        handler.acquire()
        try:
            handler.flush()
            handler.close()
            for path in log_files:
                path.write_text("", encoding="utf-8")
            handler.stream = handler._open()
        except OSError:
            try:
                if handler.stream is None:
                    handler.stream = handler._open()
            except OSError:
                pass
            return False
        finally:
            handler.release()
        return True

    try:
        for path in log_files:
            path.write_text("", encoding="utf-8")
        return True
    except OSError:
        return False


def ask_clear_logs() -> None:
    """Fragt beim Start, ob alte Log-Eintraege geloescht werden sollen."""
    print()
    print(" Clear all old logs? / Alle alten Logs loeschen?")
    print("   yes/ja = Logdateien leeren")
    print("   no/nein = Logdateien behalten")
    print()

    while True:
        choice = input(" Auswahl [yes/no bzw. ja/nein]: ").strip().lower()
        if choice in {"yes", "y", "ja", "j"}:
            if clear_log_file():
                print(" Alle alten Log-Eintraege wurden geloescht.")
            else:
                print(" Logdateien konnten nicht vollstaendig geleert werden.")
            return
        if choice in {"no", "n", "nein"}:
            print(" Alte Log-Eintraege bleiben erhalten.")
            return
        print(" Bitte yes/ja oder no/nein eingeben.")


def safe_text(value: str, limit: int = 160) -> str:
    """Begrenzt Logdaten und verhindert mehrzeilige Log-Eintraege."""
    value = value.replace("\r", "\\r").replace("\n", "\\n")
    value = "".join(char if char.isprintable() else "?" for char in value)
    return value[:limit]


def format_endpoint(host: str, port: int) -> str:
    """Formatiert Adresse und Port; IPv6 bekommt eckige Klammern: [::1]:80."""
    if ":" in host:
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def event_text(proto: str, port: int, client_ip: str, message: str) -> str:
    return f"Scanner-IP={client_ip} | {port_label(proto, port)} | {safe_text(message)}"


def log_event(
    proto: str,
    port: int,
    client_ip: str,
    message: str,
    route: str = "both",
) -> None:
    """Loggt ein Ereignis inkl. Scanner-IP, Protokoll, Port und Dienst."""
    LOGGER.info(
        "Scanner-IP=%s | %s | %s",
        client_ip,
        port_label(proto, port),
        safe_text(message),
        extra={} if route == "both" else {"route": route},
    )


def print_event(
    proto: str,
    port: int,
    client_ip: str,
    message: str,
    color: str,
) -> None:
    """Gibt einen wichtigen Netzwerk-Treffer sofort und unbuffered aus."""
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    print(paint(f"[{timestamp}] {event_text(proto, port, client_ip, message)}", color, "bold"), flush=True)


# ----------------------------------------------------------------------
# Portscan-Erkennung
# ----------------------------------------------------------------------

class ScanTracker:
    """Merkt sich pro IP, welche Ports zuletzt angesprochen wurden."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._recent: dict[str, dict[tuple[str, int], float]] = {}
        self._seen: dict[str, dict] = {}
        self._last_alert: dict[str, float] = {}

    def record(self, ip: str, proto: str, port: int):
        """Gibt (ist_neue_ip, alarm) zurueck.

        alarm ist None oder (liste_der_ports, sekunden_zeitspanne).
        """
        now = time.monotonic()
        with self._lock:
            is_new = ip not in self._seen
            if is_new and len(self._seen) >= MAX_TRACKED_IPS:
                return False, None  # Speicher begrenzen (z. B. UDP-Flut)

            info = self._seen.setdefault(
                ip, {"hits": 0, "ports": set(), "scan": False}
            )
            info["hits"] += 1
            info["ports"].add((proto, port))

            recent = self._recent.setdefault(ip, {})
            recent[(proto, port)] = now
            for key in [k for k, ts in recent.items() if now - ts > SCAN_WINDOW]:
                del recent[key]

            alert = None
            if len(recent) >= SCAN_THRESHOLD:
                info["scan"] = True
                last = self._last_alert.get(ip)
                if last is None or now - last >= SCAN_WINDOW:
                    self._last_alert[ip] = now
                    ports = sorted(recent, key=lambda item: (item[1], item[0]))
                    alert = (ports, now - min(recent.values()))
            return is_new, alert

    def summary(self) -> list[tuple[str, dict]]:
        with self._lock:
            return [
                (ip, {
                    "hits": info["hits"],
                    "scan": info["scan"],
                    "ports": sorted(info["ports"], key=lambda item: (item[1], item[0])),
                })
                for ip, info in self._seen.items()
            ]


TRACKER = ScanTracker()


def format_ports(ports: list[tuple[str, int]], limit: int = 200) -> str:
    return safe_text(", ".join(f"{proto.upper()}/{port}" for proto, port in ports), limit)


def announce_scan(ip: str, ports: list[tuple[str, int]], seconds: float) -> None:
    port_text = format_ports(ports)
    # Logdatei: eine einzelne Zeile
    LOGGER.warning(
        "PORTSCAN ERKANNT | Scanner-IP=%s | %d Ports in %.0f s | %s",
        ip, len(ports), seconds, port_text,
        extra={"route": "file"},
    )
    # Terminal: auffaellige Meldung
    banner = "\n".join([
        "=" * 64,
        f" !!! PORTSCAN ERKANNT - {APP_NAME} wird gerade gescannt !!!",
        f" Scanner-IP : {ip}",
        f" Ports      : {len(ports)} in {seconds:.0f} s ({port_text})",
        "=" * 64,
    ])
    LOGGER.warning("\n%s", banner, extra={"route": "console"})


SYN_DEDUPE_SECONDS = 5
_SYN_SEEN: dict[tuple[str, int], float] = {}
_SYN_LOCK = threading.Lock()


def note_contact(proto: str, port: int, ip: str, via: str = "accept") -> None:
    """Wird bei jeder Verbindung/jedem Paket aufgerufen.

    via="syn"    : ein SYN-Paket wurde mitgelesen (auch halboffene Scans)
    via="accept" : eine vollstaendige TCP-Verbindung wurde angenommen
    Ein SYN, das kurz darauf als Verbindung ankommt, wird nur einmal gezaehlt.
    """
    if proto == "tcp":
        now = time.monotonic()
        with _SYN_LOCK:
            if via == "syn":
                if len(_SYN_SEEN) > 5000:
                    for key in [k for k, ts in _SYN_SEEN.items() if now - ts > SYN_DEDUPE_SECONDS]:
                        del _SYN_SEEN[key]
                _SYN_SEEN[(ip, port)] = now
            elif now - _SYN_SEEN.get((ip, port), -1e9) < SYN_DEDUPE_SECONDS:
                return  # wurde schon ueber das SYN-Paket gezaehlt
    is_new, alert = TRACKER.record(ip, proto, port)
    if is_new:
        LOGGER.info(
            ">>> Zugriff von neuer IP: Scanner-IP=%s | erster Treffer: %s",
            ip, port_label(proto, port),
        )
    if alert:
        ports, seconds = alert
        announce_scan(ip, ports, seconds)


def log_summary() -> None:
    entries = TRACKER.summary()
    if not entries:
        LOGGER.info("Zusammenfassung: keine Zugriffe registriert")
        return
    LOGGER.info("Zusammenfassung der Zugriffe (%d IP-Adressen):", len(entries))
    for ip, info in sorted(entries, key=lambda item: -item[1]["hits"]):
        kind = "PORTSCAN" if info["scan"] else "Zugriff"
        LOGGER.info(
            "  Scanner-IP=%s | %s | %d Zugriffe | %d Ports | %s",
            ip, kind, info["hits"], len(info["ports"]), format_ports(info["ports"]),
        )


# ----------------------------------------------------------------------
# Simulierte TCP-Dienste
# ----------------------------------------------------------------------

FAKE_SSH_BANNER = b"SSH-2.0-OpenSSH_4.3p2\r\n"
FAKE_FTP_BANNER = (
    b"220 ftp01 FTP server (Microsoft FTP Service, Version 5.0) ready.\r\n"
)
FAKE_SMTP_BANNER = b"220 mail.localdomain ESMTP Postfix (2.3.3)\r\n"
FAKE_HTTP_BODY = (
    b"<html><head><title>Index of /</title></head>"
    b"<body><h1>It works!</h1>"
    b"<p>This is a simulated web server.</p></body></html>\r\n"
)
FAKE_HTTP_RESPONSE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Server: Apache/2.2.8 (Unix) mod_ssl/2.2.8 OpenSSL/0.9.8g\r\n"
    b"Content-Type: text/html\r\n"
    + f"Content-Length: {len(FAKE_HTTP_BODY)}\r\n".encode("ascii")
    + b"Connection: close\r\n\r\n"
    + FAKE_HTTP_BODY
)
FAKE_RDP_BANNER = b"\x03\x00\x00\x0b\x06\xd0\x00\x00\x12\x34\x00"


def command_preview(data: bytes) -> str:
    """Loggt nur eine kurze Befehlsvorschau und keine moeglichen Passwoerter."""
    text = data.decode(errors="replace").strip()
    first_line = text.splitlines()[0] if text else "<leer>"
    upper = first_line.upper()
    if upper.startswith(("PASS ", "AUTH ")):
        return first_line.split(maxsplit=1)[0] + " <redacted>"
    return safe_text(first_line)


def fake_ftp(conn: socket.socket, ip: str, port: int) -> None:
    conn.sendall(FAKE_FTP_BANNER)
    try:
        data = conn.recv(1024)
        if data:
            log_event("tcp", port, ip, f"FTP-Befehl: {command_preview(data)}")
            conn.sendall(b"530 Please login with USER and PASS.\r\n")
    except (socket.timeout, ConnectionError, OSError):
        pass


def fake_ssh(conn: socket.socket, ip: str, port: int) -> None:
    conn.sendall(FAKE_SSH_BANNER)
    try:
        data = conn.recv(1024)
        if data:
            log_event("tcp", port, ip, f"SSH-Client-Hello: {len(data)} bytes")
            conn.sendall(b"\x00\x00\x00\x08\x04\x14\x00\x00")
    except (socket.timeout, ConnectionError, OSError):
        pass


def fake_smtp(conn: socket.socket, ip: str, port: int) -> None:
    conn.sendall(FAKE_SMTP_BANNER)
    try:
        data = conn.recv(1024)
        if data:
            log_event("tcp", port, ip, f"SMTP-Befehl: {command_preview(data)}")
            conn.sendall(b"250 mail.localdomain\r\n")
    except (socket.timeout, ConnectionError, OSError):
        pass


def fake_http(conn: socket.socket, ip: str, port: int) -> None:
    try:
        data = conn.recv(4096)
        if data:
            first_line = data.decode(errors="replace").splitlines()[0]
            log_event("tcp", port, ip, f"HTTP-Request: {first_line}")
    except (socket.timeout, ConnectionError, OSError, IndexError):
        pass
    conn.sendall(FAKE_HTTP_RESPONSE)


def fake_rdp(conn: socket.socket, ip: str, port: int) -> None:
    try:
        data = conn.recv(1024)
        if data:
            log_event("tcp", port, ip, f"RDP-Handshake: {len(data)} bytes")
    except (socket.timeout, ConnectionError, OSError):
        pass
    conn.sendall(FAKE_RDP_BANNER)


def dummy(conn: socket.socket, ip: str, port: int) -> None:
    """Laesst den Port offen, liefert aber keine echte Dienstantwort."""
    try:
        data = conn.recv(1024)
        if data:
            log_event("tcp", port, ip, f"Daten auf Decoy-Port: {len(data)} bytes")
            conn.sendall(b"\x00" * 16)
    except (socket.timeout, ConnectionError, OSError):
        pass


HANDLERS: dict[str, Callable[[socket.socket, str, int], None]] = {
    "fake_ftp": fake_ftp,
    "fake_ssh": fake_ssh,
    "fake_smtp": fake_smtp,
    "fake_http": fake_http,
    "fake_rdp": fake_rdp,
    "dummy": dummy,
}


# ----------------------------------------------------------------------
# Simulierte UDP-Dienste
# ----------------------------------------------------------------------
# Wichtig: UDP-Absenderadressen lassen sich faelschen. Deshalb sind alle
# Antworten klein und nie groesser als die Anfrage (kein Reflection-Missbrauch).

def parse_dns_name(data: bytes) -> str:
    labels: list[str] = []
    i = 12
    while i < len(data) and len(labels) < 20:
        length = data[i]
        if length == 0 or length & 0xC0:
            break
        labels.append(data[i + 1:i + 1 + length].decode("ascii", "replace"))
        i += 1 + length
    return ".".join(labels) or "<leer>"


def udp_dns(ip: str, port: int, data: bytes) -> bytes | None:
    if len(data) < 12:
        return None
    log_event("udp", port, ip, f"DNS-Anfrage: {parse_dns_name(data)}")
    # Antwort: gleiche ID, QR=1, RD=1, RA=1, RCODE=5 (REFUSED), keine Eintraege
    return data[:2] + b"\x81\x85" + b"\x00" * 8


def udp_ntp(ip: str, port: int, data: bytes) -> bytes | None:
    if len(data) < 48 or (data[0] & 0x07) != 3:  # nur NTP-Client-Anfragen
        return None
    log_event("udp", port, ip, "NTP-Client-Anfrage")
    # 48 Byte: LI=0, VN=4, Mode=4 (Server), Stratum 2, Transmit-Zeit der
    # Anfrage als Originate-Timestamp zurueckspiegeln.
    return (
        bytes([0x24, 0x02, data[2], 0xEC])
        + b"\x00" * 20
        + data[40:48]
        + b"\x00" * 16
    )


def udp_snmp(ip: str, port: int, data: bytes) -> bytes | None:
    log_event("udp", port, ip, f"SNMP-Anfrage: {len(data)} bytes (keine Antwort)")
    return None


def udp_dummy(ip: str, port: int, data: bytes) -> bytes | None:
    """Decoy-Port: Paket wird nur protokolliert, es gibt keine Antwort."""
    return None


UDP_HANDLERS: dict[str, Callable[[str, int, bytes], "bytes | None"]] = {
    "udp_dns": udp_dns,
    "udp_ntp": udp_ntp,
    "udp_snmp": udp_snmp,
    "udp_dummy": udp_dummy,
}


# ----------------------------------------------------------------------
# Netzwerk und kontrolliertes Beenden
# ----------------------------------------------------------------------

def close_server_sockets() -> None:
    with server_sockets_lock:
        sockets = list(server_sockets)
        server_sockets.clear()

    for server in sockets:
        try:
            server.close()
        except OSError:
            pass


def handle_connection(conn: socket.socket, addr: tuple, port: int) -> None:
    client_ip = addr[0]
    try:
        with conn:
            conn.settimeout(TIMEOUT)
            handler_name = FAKE_SERVICES.get(port, "dummy")
            handler = HANDLERS[handler_name]
            log_event("tcp", port, client_ip, f"Fake-Dienst bearbeitet Verbindung ({handler_name})")
            handler(conn, client_ip, port)
    except Exception as error:  # Einzelne Clients duerfen den Listener nicht beenden.
        log_event("tcp", port, client_ip, f"Fehler: {type(error).__name__}")
    finally:
        connection_slots.release()
        log_event("tcp", port, client_ip, "Verbindung geschlossen")


def ipv6_available() -> bool:
    """Prueft einmalig, ob ein IPv6-Listener auf diesem Rechner moeglich ist."""
    if not socket.has_ipv6:
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as test:
            test.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            test.bind((BIND_HOST_V6, 0))
        return True
    except OSError:
        return False


def get_bind_addresses() -> list[tuple[socket.AddressFamily, str]]:
    """Liefert die zu nutzenden (Adressfamilie, Lauschadresse)-Paare."""
    addresses: list[tuple[socket.AddressFamily, str]] = []
    if ENABLE_IPV4:
        addresses.append((socket.AF_INET, BIND_HOST_V4))
    if ENABLE_IPV6 and ipv6_available():
        addresses.append((socket.AF_INET6, BIND_HOST_V6))
    return addresses


def short_error(error: OSError) -> str:
    code = getattr(error, "winerror", None) or error.errno
    if code in (10048, 10013, errno.EADDRINUSE, errno.EACCES):
        return "Port belegt / Zugriff verweigert"
    if code in (10049, errno.EADDRNOTAVAIL):
        return "IP-Adresse nicht verfuegbar"
    return safe_text(str(error), 40)


def set_bind_policy(sock: socket.socket, family: socket.AddressFamily) -> None:
    """Unter Windows erlaubt SO_REUSEADDR, dass bind() auch auf bereits
    belegten Ports "gelingt" (z. B. 445 durch SMB). Deshalb wird dort
    SO_EXCLUSIVEADDRUSE verwendet: Ist der Port belegt, schlaegt bind() klar
    fehl und der Fehler steht in der Tabelle und im Log.

    IPv6-Sockets sind auf IPv6 beschraenkt (IPV6_V6ONLY), damit IPv4 und IPv6
    je einen eigenen Listener haben und sich nicht ueberschneiden.
    """
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):  # nur Windows
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    else:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)


def create_server_socket(family: socket.AddressFamily, host: str, port: int) -> socket.socket:
    """Erstellt den TCP-Listener-Socket fuer IPv4 oder IPv6."""
    server = socket.socket(family, socket.SOCK_STREAM)
    try:
        set_bind_policy(server, family)
        server.bind((host, port))
        server.listen(BACKLOG)
        server.settimeout(1.0)
    except OSError:
        server.close()
        raise
    return server


def create_udp_socket(family: socket.AddressFamily, host: str, port: int) -> socket.socket:
    """Erstellt den UDP-Socket fuer IPv4 oder IPv6."""
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        set_bind_policy(sock, family)
        sock.bind((host, port))
        sock.settimeout(1.0)
    except OSError:
        sock.close()
        raise
    return sock


def remove_socket(sock: socket.socket) -> None:
    with server_sockets_lock:
        server_sockets.discard(sock)
    try:
        sock.close()
    except OSError:
        pass


def tcp_accept_loop(server: socket.socket, host: str, port: int) -> None:
    endpoint = format_endpoint(host, port)
    try:
        while not stop_event.is_set():
            try:
                conn, addr = server.accept()
            except socket.timeout:
                continue
            except OSError:
                if not stop_event.is_set():
                    LOGGER.exception("Listener auf %s/tcp wurde unerwartet beendet", endpoint)
                break

            note_contact("tcp", port, addr[0])
            message = "TCP-Treffer: Verbindung angenommen (Connect-Scan)"
            log_event("tcp", port, addr[0], message, route="file")
            print_event("tcp", port, addr[0], message, THEME["conn"])

            if not connection_slots.acquire(blocking=False):
                log_event("tcp", port, addr[0], "Verbindung wegen Limit abgewiesen")
                conn.close()
                continue

            try:
                executor.submit(handle_connection, conn, addr, port)
            except RuntimeError:
                connection_slots.release()
                conn.close()
                break
    finally:
        remove_socket(server)
        LOGGER.info("Listener auf %s/tcp beendet", endpoint, extra={"route": "file"})


def udp_loop(sock: socket.socket, host: str, port: int) -> None:
    endpoint = format_endpoint(host, port)
    handler = UDP_HANDLERS[FAKE_UDP_SERVICES.get(port, "udp_dummy")]
    try:
        while not stop_event.is_set():
            try:
                data, addr = sock.recvfrom(UDP_BUFFER)
            except socket.timeout:
                continue
            except ConnectionResetError:
                continue  # Windows meldet hier ICMP "Port unreachable" frueherer Antworten
            except OSError:
                if not stop_event.is_set():
                    LOGGER.exception("Listener auf %s/udp wurde unerwartet beendet", endpoint)
                break

            ip = addr[0]
            note_contact("udp", port, ip)
            log_event("udp", port, ip, f"Paket empfangen ({len(data)} bytes)")
            try:
                reply = handler(ip, port, data)
                if reply and len(reply) <= len(data):
                    sock.sendto(reply, addr)
            except Exception as error:
                log_event("udp", port, ip, f"Fehler: {type(error).__name__}")
    finally:
        remove_socket(sock)
        LOGGER.info("Listener auf %s/udp beendet", endpoint, extra={"route": "file"})


def open_all_sockets(
    addresses: list[tuple[socket.AddressFamily, str]], ports: dict[str, list[int]]
):
    """Oeffnet alle gewaehlten Sockets und merkt sich pro Port, was geklappt hat."""
    entries = [(proto, port) for proto in ("tcp", "udp") for port in ports[proto]]
    results: dict[tuple[int, str], dict] = {}
    opened: list[tuple[str, socket.AddressFamily, str, int, socket.socket]] = []

    for proto, port in sorted(entries, key=lambda item: (item[1], item[0])):
        result = results.setdefault((port, proto), {"ok": [], "fail": []})
        for family, host in addresses:
            try:
                if proto == "tcp":
                    sock = create_server_socket(family, host, port)
                else:
                    sock = create_udp_socket(family, host, port)
            except OSError as error:
                result["fail"].append(short_error(error))
                LOGGER.error(
                    "Adresse %s/%s konnte nicht geoeffnet werden: %s",
                    format_endpoint(host, port), proto, error,
                    extra={"route": "file"},
                )
                continue

            result["ok"].append((family, host))
            with server_sockets_lock:
                server_sockets.add(sock)
            opened.append((proto, family, host, port, sock))
            LOGGER.info(
                "Lausche auf %s/%s (%s)",
                format_endpoint(host, port), proto, service_name(proto, port),
                extra={"route": "file"},
            )

    return results, opened


# ----------------------------------------------------------------------
# SYN-/UDP-Scan-Erkennung (Raw-Socket)
# ----------------------------------------------------------------------
# Der nmap-Standardscan (-sS) baut keine vollstaendige Verbindung auf; accept()
# meldet sich dabei nie. Deshalb liest ein Raw-Socket zusaetzlich die
# ankommenden TCP-SYN- und UDP-Pakete mit. Das braucht Administrator- bzw.
# Root-Rechte; unter Windows wird dafuer je ein IPv4- und IPv6-Raw-Socket
# pro konkretem Interface verwendet.

def parse_ipv4_tcp_syn(packet: bytes):
    """Gibt (quell_ip, ziel_ip, ziel_port) zurueck, wenn es ein reines SYN ist."""
    if len(packet) < 40 or packet[0] >> 4 != 4:
        return None
    header_len = (packet[0] & 0x0F) * 4
    if packet[9] != 6 or len(packet) < header_len + 14:
        return None
    if struct.unpack("!H", packet[6:8])[0] & 0x1FFF:  # Fragment
        return None
    if packet[header_len + 13] & 0x12 != 0x02:  # SYN gesetzt, ACK nicht
        return None
    src = socket.inet_ntoa(packet[12:16])
    dst = socket.inet_ntoa(packet[16:20])
    dport = struct.unpack("!H", packet[header_len + 2:header_len + 4])[0]
    return src, dst, dport


def parse_ipv4_udp(packet: bytes):
    """Gibt (quell_ip, ziel_ip, ziel_port, datenlaenge) fuer UDP zurueck."""
    if len(packet) < 28 or packet[0] >> 4 != 4:
        return None
    header_len = (packet[0] & 0x0F) * 4
    if packet[9] != 17 or len(packet) < header_len + 8:
        return None
    if struct.unpack("!H", packet[6:8])[0] & 0x1FFF:  # Fragment
        return None
    src = socket.inet_ntoa(packet[12:16])
    dst = socket.inet_ntoa(packet[16:20])
    dport = struct.unpack("!H", packet[header_len + 2:header_len + 4])[0]
    data_length = max(0, len(packet) - header_len - 8)
    return src, dst, dport, data_length


def parse_ipv6_tcp_syn(packet: bytes):
    """Gibt den Zielport eines reinen IPv6-SYN-Pakets zurueck.

    Windows liefert bei einem IPv6-Raw-Socket normalerweise nur den
    Transportteil ohne IPv6-Header. Der 40-Byte-Header wird ebenfalls
    akzeptiert, damit die Funktion auf anderen Systemen robuster ist.
    """
    offset = 40 if len(packet) >= 60 and packet[0] >> 4 == 6 else 0
    if len(packet) < offset + 20:
        return None
    if packet[offset + 13] & 0x12 != 0x02:  # SYN gesetzt, ACK nicht
        return None
    return struct.unpack("!H", packet[offset + 2:offset + 4])[0]


def parse_ipv6_udp(packet: bytes):
    """Gibt (Zielport, Datenlaenge) eines IPv6-UDP-Pakets zurueck."""
    offset = 40 if len(packet) >= 48 and packet[0] >> 4 == 6 else 0
    if len(packet) < offset + 8:
        return None
    udp_length = struct.unpack("!H", packet[offset + 4:offset + 6])[0]
    if udp_length < 8 or udp_length > len(packet) - offset:
        return None
    dport = struct.unpack("!H", packet[offset + 2:offset + 4])[0]
    data_length = udp_length - 8
    return dport, data_length


def same_endpoint(left: str, right: str) -> bool:
    """Vergleicht IPv4/IPv6-Adressen ohne IPv6-Scope-ID."""
    return left.split("%", 1)[0].lower() == right.split("%", 1)[0].lower()


def create_sniffer_socket(family: socket.AddressFamily, host: str) -> socket.socket:
    if os.name == "nt":
        # Windows: alle IPv4- oder IPv6-Pakete des Interfaces mitlesen.
        protocol = socket.IPPROTO_IP if family == socket.AF_INET else socket.IPPROTO_IPV6
        sniffer = socket.socket(family, socket.SOCK_RAW, protocol)
        try:
            sniffer.bind((host, 0))
            if family == socket.AF_INET:
                sniffer.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        except OSError:
            sniffer.close()
            raise
    else:
        protocol = socket.IPPROTO_TCP if family == socket.AF_INET else socket.IPPROTO_IPV6
        sniffer = socket.socket(family, socket.SOCK_RAW, protocol)
        try:
            sniffer.bind((host, 0))
        except OSError:
            sniffer.close()
            raise
    sniffer.settimeout(1.0)
    return sniffer


def sniffer_hosts(
    addresses: list[tuple[socket.AddressFamily, str]],
) -> list[tuple[socket.AddressFamily, str]]:
    hosts: list[tuple[socket.AddressFamily, str]] = []

    def add(family: socket.AddressFamily, host: str) -> None:
        entry = (family, host)
        if entry not in hosts:
            hosts.append(entry)

    for family, host in addresses:
        if family == socket.AF_INET:
            if host == BIND_HOST_V4 and os.name == "nt":
                # Windows kann nur an eine konkrete Interface-IP binden.
                for fam, ip, _ in list_interface_addresses():
                    if fam == socket.AF_INET and not ip.startswith("127."):
                        add(fam, ip)
            else:
                add(family, host)
        elif family == socket.AF_INET6:
            if host == BIND_HOST_V6 and os.name == "nt":
                # Dasselbe gilt fuer IPv6; Scope-IDs bleiben bei Link-Local-
                # Adressen erhalten (z. B. fe80::1%12).
                for fam, ip, _ in list_interface_addresses():
                    if fam == socket.AF_INET6 and ip != "::1":
                        add(fam, ip)
            else:
                add(family, host)
    return hosts


def sniffer_error_text(error: OSError) -> str:
    code = getattr(error, "winerror", None) or error.errno
    if isinstance(error, PermissionError) or code in (10013, errno.EPERM, errno.EACCES):
        return "Administrator-/Root-Rechte noetig"
    return safe_text(str(error), 50)


def open_sniffers(addresses: list[tuple[socket.AddressFamily, str]]):
    """Gibt ([(familie, host, socket), ...], fehlertext_oder_None) zurueck."""
    hosts = sniffer_hosts(addresses)
    if not hosts:
        return [], "kein IPv4-/IPv6-Interface gewaehlt"

    sniffers: list[tuple[socket.AddressFamily, str, socket.socket]] = []
    error_text: str | None = None
    for family, host in hosts:
        try:
            sniffer = create_sniffer_socket(family, host)
        except OSError as error:
            error_text = sniffer_error_text(error)
            LOGGER.error(
                "SYN-/UDP-Sniffer auf %s nicht moeglich: %s",
                format_endpoint(host, 0), error,
                extra={"route": "file"},
            )
            continue
        with server_sockets_lock:
            server_sockets.add(sniffer)
        sniffers.append((family, host, sniffer))
        version = "IPv6" if family == socket.AF_INET6 else "IPv4"
        LOGGER.info(
            "SYN-/UDP-Sniffer aktiv auf %s (%s)", host, version,
            extra={"route": "file"},
        )
    return sniffers, (None if sniffers else error_text)


def report_syn(ip: str, port: int) -> None:
    note_contact("tcp", port, ip, via="syn")
    message = "SYN-Paket empfangen (Verbindungsversuch / SYN-Scan)"
    log_event("tcp", port, ip, message, route="file")
    print_event("tcp", port, ip, message, THEME["data"])


def report_udp(ip: str, port: int, data_length: int) -> None:
    note_contact("udp", port, ip)
    message = f"UDP-Paket erkannt (UDP-Scan/Probe, {data_length} bytes)"
    log_event("udp", port, ip, message, route="file")
    print_event("udp", port, ip, message, THEME["data"])


def sniff_loop(
    sniffer: socket.socket,
    family: socket.AddressFamily,
    host: str,
    open_ports: dict[str, set[int]],
) -> None:
    try:
        while not stop_event.is_set():
            try:
                packet, peer = sniffer.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                if not stop_event.is_set():
                    LOGGER.exception("SYN-Sniffer auf %s wurde unerwartet beendet", host)
                break

            if family == socket.AF_INET:
                syn = parse_ipv4_tcp_syn(packet)
                if syn is not None:
                    src, dst, dport = syn
                    if dport not in open_ports["tcp"]:
                        continue
                    if os.name == "nt" and (not same_endpoint(dst, host) or same_endpoint(src, host)):
                        continue  # eigene ausgehende Pakete ignorieren
                    report_syn(src, dport)
                    continue

                udp = parse_ipv4_udp(packet)
                if udp is None:
                    continue
                src, dst, dport, data_length = udp
                if dport not in open_ports["udp"]:
                    continue
                if os.name == "nt" and (not same_endpoint(dst, host) or same_endpoint(src, host)):
                    continue  # eigene ausgehende Pakete ignorieren
                report_udp(src, dport, data_length)
                continue

            src = peer[0]
            if same_endpoint(src, host):
                continue  # eigene ausgehende Pakete ignorieren
            udp = parse_ipv6_udp(packet)
            if udp is not None:
                dport, data_length = udp
                if dport in open_ports["udp"]:
                    report_udp(src, dport, data_length)
                continue
            dport = parse_ipv6_tcp_syn(packet)
            if dport is not None and dport in open_ports["tcp"]:
                report_syn(src, dport)
    finally:
        if os.name == "nt":
            try:
                sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except (OSError, ValueError):
                pass
        remove_socket(sniffer)
        LOGGER.info("SYN-/UDP-Sniffer auf %s beendet", host, extra={"route": "file"})


# ----------------------------------------------------------------------
# Interface-Auswahl
# ----------------------------------------------------------------------

def list_interface_addresses() -> list[tuple[socket.AddressFamily, str, str]]:
    """Gibt [(familie, ip, beschreibung), ...] der lokalen Adressen zurueck.

    Mit installiertem 'psutil' (pip install psutil) erscheinen die echten
    Adapternamen und alle Adapter; ohne psutil wird eine Naeherung genutzt.
    """
    v6_ok = ENABLE_IPV6 and ipv6_available()
    found: dict[tuple[int, str], str] = {}

    def add(family: int, host: str, name: str) -> None:
        if family == socket.AF_INET and ENABLE_IPV4:
            found.setdefault((family, host), name)
        elif family == socket.AF_INET6 and v6_ok:
            found.setdefault((family, host), name)

    add(socket.AF_INET, "127.0.0.1", "Loopback")
    add(socket.AF_INET6, "::1", "Loopback")

    try:
        import psutil  # type: ignore
    except ImportError:
        psutil = None

    if psutil is not None:
        try:
            for name, addrs in psutil.net_if_addrs().items():
                for addr in addrs:
                    if addr.family == socket.AF_INET:
                        add(socket.AF_INET, addr.address, name)
                    elif addr.family == socket.AF_INET6:
                        host = addr.address.split("%")[0]
                        if host.lower().startswith("fe80"):  # Link-Local braucht Scope-ID
                            try:
                                host = f"{host}%{socket.if_nametoindex(name)}"
                            except (OSError, AttributeError):
                                continue
                        add(socket.AF_INET6, host, name)
        except Exception:
            pass
    else:
        try:
            for fam, _, _, _, sockaddr in socket.getaddrinfo(
                socket.gethostname(), None, socket.AF_UNSPEC, socket.SOCK_STREAM
            ):
                host = sockaddr[0].split("%")[0]
                if fam == socket.AF_INET6 and host.lower().startswith("fe80"):
                    scope = sockaddr[3] if len(sockaddr) > 3 else 0
                    if not scope:
                        continue
                    host = f"{host}%{scope}"
                add(fam, host, "Netzwerkadapter")
        except OSError:
            pass
        for fam, target in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
            try:
                # Es wird kein Paket gesendet; das ermittelt nur die Standard-Route.
                with socket.socket(fam, socket.SOCK_DGRAM) as probe:
                    probe.connect((target, 9))
                    host = probe.getsockname()[0].split("%")[0]
                    if not host.lower().startswith("fe80"):
                        found[(fam, host)] = "Standard-Route"
            except OSError:
                pass

    def sort_key(item: tuple[tuple[int, str], str]):
        (fam, host), _ = item
        return (fam != socket.AF_INET, ipaddress.ip_address(host.split("%")[0]))

    return [(fam, host, name) for (fam, host), name in sorted(found.items(), key=sort_key)]


def parse_selection(
    raw: str, interfaces: list[tuple[socket.AddressFamily, str, str]]
) -> list[tuple[socket.AddressFamily, str]]:
    """Wandelt '1,3' oder eine IP in (familie, ip)-Paare um ([] = ungueltig)."""
    selected: list[tuple[socket.AddressFamily, str]] = []
    v6_ok = ENABLE_IPV6 and ipv6_available()
    for token in raw.replace(",", " ").split():
        if token.isdigit() and 1 <= int(token) <= len(interfaces):
            fam, host, _ = interfaces[int(token) - 1]
            entry = (fam, host)
        else:
            try:
                ip = ipaddress.ip_address(token.split("%")[0])
            except ValueError:
                return []
            if ip.version == 4 and ENABLE_IPV4:
                entry = (socket.AF_INET, token)
            elif ip.version == 6 and v6_ok:
                entry = (socket.AF_INET6, token)
            else:
                return []
        if entry not in selected:
            selected.append(entry)
    return selected


def choose_addresses() -> tuple[list[tuple[socket.AddressFamily, str]], bool]:
    """Fragt beim Start nach den Interfaces. Rueckgabe: (adressen, alle_interfaces)."""
    all_addresses = get_bind_addresses()
    all_text = ", ".join(host for _, host in all_addresses) or "-"

    print()
    print(" Auf welchen Interfaces soll gelauscht werden?")
    print()
    print(f"   {paint('1)', THEME['ok'], 'bold')} Alle Interfaces ({all_text})")
    print(f"   {paint('2)', THEME['ok'], 'bold')} Interfaces auswaehlen")
    print()

    while True:
        choice = input(" Auswahl [1/2]: ").strip()
        if choice == "1":
            return all_addresses, True
        if choice == "2":
            break
        print(paint(" Bitte 1 oder 2 eingeben.", THEME["alert"]))

    interfaces = list_interface_addresses()
    if not interfaces:
        print(paint(" Keine Interfaces gefunden - es wird auf allen gelauscht.", THEME["alert"]))
        return all_addresses, True

    print()
    print(" Verfuegbare Interfaces:")
    for number, (fam, host, name) in enumerate(interfaces, start=1):
        version = "IPv6" if fam == socket.AF_INET6 else "IPv4"
        print(f"   {paint(f'{number})', THEME['ok'], 'bold')} {host:<28} {version}  {name}")
    print()

    while True:
        raw = input(" Nummern waehlen (z. B. 1,3) oder IP eingeben: ")
        selected = parse_selection(raw, interfaces)
        if selected:
            return selected, False
        print(paint(" Ungueltige Eingabe, bitte erneut versuchen.", THEME["alert"]))


# ----------------------------------------------------------------------
# Port-Auswahl
# ----------------------------------------------------------------------

def parse_port_input(raw: str) -> dict[str, list[int]]:
    """Wandelt z. B. '22 80-90 udp:53 tcp:8080' in {'tcp': [...], 'udp': [...]} um.

    Ohne Praefix wird ein Port auf TCP und UDP geoeffnet. Bei Fehlern wird ein
    ValueError mit einer verstaendlichen Meldung ausgeloest.
    """
    plan: dict[str, set[int]] = {"tcp": set(), "udp": set()}
    tokens = raw.replace(",", " ").split()
    if not tokens:
        raise ValueError("Bitte mindestens einen Port angeben.")

    for token in tokens:
        protos = ("tcp", "udp")
        text = token.lower()
        if ":" in text:
            prefix, text = text.split(":", 1)
            if prefix not in ("tcp", "udp"):
                raise ValueError(f"Unbekanntes Protokoll '{prefix}' (erlaubt: tcp, udp).")
            protos = (prefix,)
        try:
            if "-" in text:
                first, last = text.split("-", 1)
                start, end = int(first), int(last)
            else:
                start = end = int(text)
        except ValueError:
            raise ValueError(f"'{token}' ist kein gueltiger Port.") from None
        if not (1 <= start <= end <= 65535):
            raise ValueError(f"'{token}': Ports muessen zwischen 1 und 65535 liegen.")
        if end - start + 1 > MAX_CUSTOM_PORTS:
            raise ValueError(f"'{token}': zu viele Ports (maximal {MAX_CUSTOM_PORTS}).")
        for proto in protos:
            plan[proto].update(range(start, end + 1))

    if len(plan["tcp"]) + len(plan["udp"]) > MAX_CUSTOM_PORTS:
        raise ValueError(f"Zu viele Ports (maximal {MAX_CUSTOM_PORTS} TCP + UDP zusammen).")
    return {proto: sorted(ports) for proto, ports in plan.items()}


def choose_ports() -> tuple[dict[str, list[int]], str]:
    """Fragt beim Start nach den Ports. Rueckgabe: (ports, name_der_auswahl)."""
    def count(plan: dict[str, list[int]]) -> str:
        return f"{len(plan['tcp'])} TCP + {len(plan['udp'])} UDP"

    print()
    print(" Welche Ports sollen geoeffnet werden?")
    print()
    print(f"   {paint('1)', THEME['ok'], 'bold')} Alle Ports ({count(ALL_PORTS)})")
    print(f"   {paint('2)', THEME['ok'], 'bold')} Die meistgenutzten Ports ({count(MOST_USED_PORTS)})")
    print(f"   {paint('3)', THEME['ok'], 'bold')} Ports selbst waehlen")
    print()

    while True:
        choice = input(" Auswahl [1/2/3]: ").strip()
        if choice == "1":
            return ALL_PORTS, "alle"
        if choice == "2":
            return MOST_USED_PORTS, "meistgenutzte"
        if choice == "3":
            break
        print(paint(" Bitte 1, 2 oder 3 eingeben.", THEME["alert"]))

    print()
    print(" Beispiele:  22,80,443   |   8000-8010   |   udp:53   |   tcp:2222")
    print(" Ohne Praefix wird der Port auf TCP und UDP geoeffnet.")
    print()
    while True:
        raw = input(" Ports: ")
        try:
            return parse_port_input(raw), "selbst gewaehlt"
        except ValueError as error:
            print(paint(f" {error}", THEME["alert"]))


# ----------------------------------------------------------------------
# Ausgabe
# ----------------------------------------------------------------------

def request_shutdown(_signum: int, _frame: object) -> None:
    stop_event.set()
    close_server_sockets()


def print_title() -> None:
    top, title, bottom = THEME["banner"]
    line = "=" * 64
    print(paint(line, top, "bold"))
    print(paint(f" {APP_NAME}", title, "bold"))
    print(paint(f" {APP_TAGLINE}", title))
    print(paint(line, bottom, "bold"))


def print_details(
    addresses: list[tuple[socket.AddressFamily, str]], all_interfaces: bool, port_text: str
) -> None:
    _, _, bottom = THEME["banner"]
    hosts = ", ".join(host for _, host in addresses)
    families = " + ".join(
        name for name, fam in (("IPv4", socket.AF_INET), ("IPv6", socket.AF_INET6))
        if any(f == fam for f, _ in addresses)
    )
    scope = "alle lokalen Interfaces" if all_interfaces else "ausgewaehlte Interfaces"
    line = "=" * 64
    print()
    print(paint(line, bottom, "bold"))
    print(f" Lauschen auf: {paint(hosts, THEME['ok'])} ({scope}, {families})")
    print(f" Ports:        {port_text}")
    print(f" Logdatei:     {LOG_FILE}")
    print(f" Scan-Alarm:   ab {SCAN_THRESHOLD} verschiedenen Ports in {SCAN_WINDOW} s")
    print(
        " Legende:      "
        f"{paint('lauscht', THEME['ok'])} | "
        f"{paint('Verbindung', THEME['conn'])} | "
        f"{paint('Scanner-Daten', THEME['data'])} | "
        f"{paint('Fehler/Scan-Alarm', THEME['alert'], 'bold')}"
    )
    print(" Beenden:      Strg+C")
    print(paint(line, bottom, "bold"))


def print_sniffer_status(sniffers: list, error_text: str | None) -> None:
    if sniffers:
        families = []
        if any(family == socket.AF_INET for family, _, _ in sniffers):
            families.append("IPv4")
        if any(family == socket.AF_INET6 for family, _, _ in sniffers):
            families.append("IPv6")
        detail = " + ".join(families) or "unbekannt"
        if error_text:
            detail += f"; Hinweis: {error_text}"
        print(paint(
            f" SYN-/UDP-Scan-Erkennung: aktiv ({len(sniffers)} Interface(s), {detail})",
            THEME["ok"],
        ))
        return
    print(paint(f" SYN-/UDP-Scan-Erkennung: NICHT aktiv ({error_text})", THEME["data"], "bold"))
    print(" Ohne sie werden nur vollstaendige TCP-Verbindungen und direkt")
    print(" zugestellte UDP-Pakete erkannt. Abhilfe: als Administrator starten.")


def print_port_table(results: dict[tuple[int, str], dict]) -> None:
    print()
    header = f" {'Port':<7}{'Proto':<7}{'Dienst':<20}{'Modus':<13}Status"
    print(paint(header, THEME["info"], "bold"))
    print(paint(" " + "-" * 70, THEME["info"]))

    for (port, proto) in sorted(results):  # nach Portnummer, dann TCP vor UDP
        result = results[(port, proto)]
        fake = FAKE_SERVICES if proto == "tcp" else FAKE_UDP_SERVICES
        mode = "Fake-Dienst" if port in fake else "Decoy"
        proto_color = "blue" if proto == "tcp" else "cyan"
        mode_color = "yellow" if mode == "Fake-Dienst" else "magenta"
        service = service_name(proto, port)

        ok, fail = result["ok"], result["fail"]
        families = " + ".join(
            name for name, fam in (("IPv4", socket.AF_INET), ("IPv6", socket.AF_INET6))
            if any(f == fam for f, _ in ok)
        )
        if ok and not fail:
            text = f"laeuft ({families}" + (f", {len(ok)} Adressen)" if len(ok) > len(families.split(" + ")) else ")")
            status = paint(text, THEME["ok"])
        elif ok:
            status = paint(
                f"teilweise ({len(ok)}/{len(ok) + len(fail)}): {fail[0]}", THEME["data"]
            )
        else:
            status = paint(f"FEHLER: {fail[0] if fail else 'unbekannt'}", THEME["alert"], "bold")

        print(
            f" {paint(f'{port:<7}', proto_color, 'bold')}"
            f"{paint(f'{proto.upper():<7}', proto_color, 'bold')}"
            f"{paint(f'{service:<20}', proto_color)}"
            f"{paint(f'{mode:<13}', mode_color)}"
            f"{status}"
        )

    print(paint(" " + "-" * 70, THEME["info"]))


def main() -> None:
    print_title()
    try:
        ask_clear_logs()
        addresses, all_interfaces = choose_addresses()
        ports, port_mode = choose_ports()
    except (KeyboardInterrupt, EOFError):
        print("\n Abgebrochen.")
        return

    signal.signal(signal.SIGINT, request_shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, request_shutdown)

    ipv6_missing = (
        all_interfaces and ENABLE_IPV6 and not any(f == socket.AF_INET6 for f, _ in addresses)
    )
    port_text = f"{len(ports['tcp'])} TCP + {len(ports['udp'])} UDP ({port_mode})"

    print_details(addresses, all_interfaces, port_text)
    if ipv6_missing:
        LOGGER.warning(
            "IPv6 ist auf diesem Rechner nicht verfuegbar - nur IPv4 aktiv",
        )
    if not addresses:
        LOGGER.error("Keine Lauschadresse aktiv (ENABLE_IPV4/ENABLE_IPV6 pruefen)")
        return

    results, opened = open_all_sockets(addresses, ports)
    print_port_table(results)
    print()

    if not opened:
        LOGGER.error("Kein einziger Port konnte geoeffnet werden - bitte als Administrator starten")
        return

    open_ports = {
        "tcp": {
            port for (port, proto), result in results.items()
            if proto == "tcp" and result["ok"]
        },
        "udp": {
            port for (port, proto), result in results.items()
            if proto == "udp" and result["ok"]
        },
    }
    if any(open_ports.values()):
        sniffers, sniffer_error = open_sniffers(addresses)
    else:
        sniffers, sniffer_error = [], "keine TCP-/UDP-Ports offen"
    print_sniffer_status(sniffers, sniffer_error)
    print()

    listener_threads = [
        threading.Thread(
            target=tcp_accept_loop if proto == "tcp" else udp_loop,
            args=(sock, host, port),
            name=f"listener-{proto}-{port}-{'v6' if family == socket.AF_INET6 else 'v4'}",
            daemon=True,
        )
        for proto, family, host, port, sock in opened
    ] + [
        threading.Thread(
            target=sniff_loop,
            args=(sock, family, host, open_ports),
            name=f"sniffer-{host}",
            daemon=True,
        )
        for family, host, sock in sniffers
    ]
    for thread in listener_threads:
        thread.start()

    LOGGER.info("%s gestartet auf %s", APP_NAME, ", ".join(host for _, host in addresses))
    print(paint(" Warte auf Scanner ...", THEME["info"]))
    print()

    try:
        # Kurzes Timeout, damit Strg+C unter Windows sofort greift
        # (Event.wait() ohne Timeout ist dort nicht zuverlaessig unterbrechbar).
        while not stop_event.wait(0.5):
            pass
    except KeyboardInterrupt:
        request_shutdown(signal.SIGINT, None)
    finally:
        stop_event.set()
        close_server_sockets()
        for thread in listener_threads:
            thread.join(timeout=2)
        executor.shutdown(wait=True, cancel_futures=True)
        log_summary()
        LOGGER.info("%s beendet", APP_NAME)


if __name__ == "__main__":
    main()
