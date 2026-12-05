#!/usr/bin/env bash
# SCAN-ZIRKUS LINUX – sicherer Starter ohne Endlosschleife

set -u

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
SCRIPT="$SCRIPT_DIR/scannerfalle3_linux.py"

if [[ ! -f "$SCRIPT" ]]; then
    echo "Fehler: $SCRIPT wurde nicht gefunden."
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "Fehler: Python 3 wurde nicht gefunden."
    echo "Installiere es z. B. mit: sudo apt install python3"
    exit 1
fi

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    if command -v sudo >/dev/null 2>&1; then
        echo "Root-Rechte werden fuer die Raw-Socket-Scan-Erkennung angefordert ..."
        exec sudo -E python3 "$SCRIPT"
    fi
    echo "Hinweis: sudo wurde nicht gefunden. Start ohne Root-Rechte."
    echo "SYN-/UDP-/FIN-/NULL-/XMAS-/ACK-/ICMP-Erkennung kann fehlen."
fi

exec python3 "$SCRIPT"
