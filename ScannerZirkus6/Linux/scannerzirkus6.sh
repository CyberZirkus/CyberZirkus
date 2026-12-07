#!/usr/bin/env bash
# Startet ScannerZirkus 6 per Doppelklick oder aus dem Terminal.

set -u
export PYTHONUTF8=1
export PYTHONUNBUFFERED=1

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
SCRIPT="$SCRIPT_DIR/scannerzirkus6.py"

if [[ ! -f "$SCRIPT" ]]; then
    echo "Fehler: $SCRIPT wurde nicht gefunden."
    read -r -p "Enter zum Schliessen ..." _
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "Python 3 wurde nicht gefunden."
    echo "Installiere es z. B. mit: sudo apt install python3"
    read -r -p "Enter zum Schliessen ..." _
    exit 1
fi

if [[ "${EUID:-$(id -u)}" -ne 0 ]] && command -v sudo >/dev/null 2>&1; then
    echo "Root-Rechte werden fuer die Rohpaket-Erkennung angefordert ..."
    sudo -E python3 "$SCRIPT"
    STATUS=$?
else
    python3 "$SCRIPT"
    STATUS=$?
fi

echo
echo "ScannerZirkus 6 wurde beendet."
read -r -p "Enter zum Schliessen ..." _
exit "$STATUS"
