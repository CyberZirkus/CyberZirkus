"""
SCAN-ZIRKUS LINUX - Linux-Honeypot mit simulierten TCP- und UDP-Diensten.

Die Ports werden absichtlich geoeffnet. Die Antworten sind jedoch nur
simulierte Banner bzw. Testdaten; es werden keine echten Dienste gestartet.

Funktionen:
    - Beim Start Auswahl: 1 = alle Interfaces, 2 = Interfaces auswaehlen
    - Beim Start Auswahl der Ports: 1 = alle, 2 = meistgenutzte, 3 = selbst waehlen
    - TCP- und UDP-Ports (Fake-Dienste und Decoy-Ports), IPv4 und IPv6
    - Erkennt SYN-, Connect-, UDP-, FIN-, NULL-, XMAS-, ACK- und ICMP-Scans
    - Erkennt IPv4 und IPv6 mit Linux-Raw-Sockets (Root-Rechte fuer Scan-Erkennung)
    - Scanner-IP wird in Logdatei UND Terminal ausgegeben
    - Portscan-Erkennung mit deutlicher Meldung im Terminal
    - CSV-/JSONL-Ereignisprotokoll, Tagesberichte und optionale Linux-Benachrichtigungen
    - Port-Tabelle (aufsteigend sortiert) mit Dienst und Status

Start:
    chmod +x scannerfalle3_linux.sh
    sudo ./scannerfalle3_linux.sh
    oder: sudo python3 scannerfalle3_linux.py

Beenden:
    Strg+C

Name und Farben lassen sich unten im Abschnitt "Aussehen" aendern.
"""

from __future__ import annotations

import errno
import csv
import json
import ipaddress
import logging
from logging.handlers import RotatingFileHandler
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
import os
import signal
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Callable


# ----------------------------------------------------------------------
# Aussehen: Name und Farben
# ----------------------------------------------------------------------

APP_NAME = "SCAN-ZIRKUS LINUX"
APP_TAGLINE = "Modernes Netzwerk-Monitoring mit simulierten Diensten."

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


LANGUAGE_ORDER = ("de", "en", "fr", "es", "it", "pt", "pl", "nl", "ru")
LANGUAGES = {
    "de": {
        "name": "Deutsch", "intro_monitor": "TCP/UDP-MONITORING", "intro_scan": "SCAN-ERKENNUNG",
        "stage_core": "Initialisiere Monitor-Kern", "stage_listener": "Bereite TCP-/UDP-Listener vor",
        "stage_detection": "Aktiviere Scan- und ICMP-Erkennung", "ready": "Warte auf deine Auswahl...",
        "clear_title": "Alte Logdateien loeschen?", "clear_yes": "ja = Logdateien leeren",
        "clear_no": "nein = Logdateien behalten", "clear_prompt": "Auswahl [ja/nein]:",
        "clear_done": "Alle alten Log-Eintraege wurden geloescht.",
        "clear_fail": "Logdateien konnten nicht vollstaendig geleert werden.",
        "clear_keep": "Alte Log-Eintraege bleiben erhalten.",
    },
    "en": {
        "name": "English", "intro_monitor": "TCP/UDP MONITORING", "intro_scan": "SCAN DETECTION",
        "stage_core": "Initializing monitoring core", "stage_listener": "Preparing TCP/UDP listeners",
        "stage_detection": "Enabling scan and ICMP detection", "ready": "Waiting for your selection...",
        "clear_title": "Delete old log files?", "clear_yes": "yes = clear log files",
        "clear_no": "no = keep log files", "clear_prompt": "Selection [yes/no]:",
        "clear_done": "All old log entries were deleted.",
        "clear_fail": "Log files could not be cleared completely.",
        "clear_keep": "Old log entries are kept.",
    },
    "fr": {
        "name": "Francais", "intro_monitor": "SURVEILLANCE TCP/UDP", "intro_scan": "DETECTION DE SCAN",
        "stage_core": "Initialisation du coeur de surveillance", "stage_listener": "Preparation des ecouteurs TCP/UDP",
        "stage_detection": "Activation de la detection des scans et ICMP", "ready": "En attente de votre choix...",
        "clear_title": "Supprimer les anciens journaux ?", "clear_yes": "oui = vider les journaux",
        "clear_no": "non = conserver les journaux", "clear_prompt": "Choix [oui/non] :",
        "clear_done": "Les anciennes entrees ont ete supprimees.",
        "clear_fail": "Les journaux n'ont pas pu etre entierement effaces.",
        "clear_keep": "Les anciennes entrees sont conservees.",
    },
    "es": {
        "name": "Espanol", "intro_monitor": "MONITORIZACION TCP/UDP", "intro_scan": "DETECCION DE ESCANEO",
        "stage_core": "Inicializando el nucleo de monitorizacion", "stage_listener": "Preparando escuchas TCP/UDP",
        "stage_detection": "Activando deteccion de escaneos e ICMP", "ready": "Esperando tu seleccion...",
        "clear_title": "Eliminar registros antiguos?", "clear_yes": "si = vaciar registros",
        "clear_no": "no = conservar registros", "clear_prompt": "Seleccion [si/no]:",
        "clear_done": "Se eliminaron las entradas antiguas.",
        "clear_fail": "No se pudieron vaciar todos los registros.",
        "clear_keep": "Se conservan las entradas antiguas.",
    },
    "it": {
        "name": "Italiano", "intro_monitor": "MONITORAGGIO TCP/UDP", "intro_scan": "RILEVAMENTO SCAN",
        "stage_core": "Inizializzazione del monitor", "stage_listener": "Preparazione degli ascoltatori TCP/UDP",
        "stage_detection": "Attivazione del rilevamento scan e ICMP", "ready": "In attesa della selezione...",
        "clear_title": "Eliminare i vecchi log?", "clear_yes": "si = svuota i log",
        "clear_no": "no = conserva i log", "clear_prompt": "Scelta [si/no]:",
        "clear_done": "Le vecchie voci dei log sono state eliminate.",
        "clear_fail": "I log non sono stati svuotati completamente.",
        "clear_keep": "Le vecchie voci dei log sono conservate.",
    },
    "pt": {
        "name": "Portugues", "intro_monitor": "MONITORIZACAO TCP/UDP", "intro_scan": "DETECAO DE SCAN",
        "stage_core": "A iniciar o nucleo de monitorizacao", "stage_listener": "A preparar escutas TCP/UDP",
        "stage_detection": "A ativar deteccao de scans e ICMP", "ready": "A aguardar a sua selecao...",
        "clear_title": "Apagar logs antigos?", "clear_yes": "sim = limpar logs",
        "clear_no": "nao = manter logs", "clear_prompt": "Selecao [sim/nao]:",
        "clear_done": "As entradas antigas foram apagadas.",
        "clear_fail": "Nao foi possivel limpar todos os logs.",
        "clear_keep": "As entradas antigas foram mantidas.",
    },
    "pl": {
        "name": "Polski", "intro_monitor": "MONITOROWANIE TCP/UDP", "intro_scan": "WYKRYWANIE SKANOW",
        "stage_core": "Uruchamianie rdzenia monitoringu", "stage_listener": "Przygotowywanie nasluchu TCP/UDP",
        "stage_detection": "Wlaczanie wykrywania skanow i ICMP", "ready": "Oczekiwanie na wybor...",
        "clear_title": "Usunac stare logi?", "clear_yes": "tak = wyczysc logi",
        "clear_no": "nie = zachowaj logi", "clear_prompt": "Wybor [tak/nie]:",
        "clear_done": "Stare wpisy logow zostaly usuniete.",
        "clear_fail": "Nie udalo sie wyczyscic wszystkich logow.",
        "clear_keep": "Stare wpisy logow zostaly zachowane.",
    },
    "nl": {
        "name": "Nederlands", "intro_monitor": "TCP/UDP-MONITORING", "intro_scan": "SCANDETECTIE",
        "stage_core": "Monitoringkern initialiseren", "stage_listener": "TCP/UDP-luisteraars voorbereiden",
        "stage_detection": "Scan- en ICMP-detectie inschakelen", "ready": "Wachten op je keuze...",
        "clear_title": "Oude logbestanden wissen?", "clear_yes": "ja = logbestanden wissen",
        "clear_no": "nee = logbestanden behouden", "clear_prompt": "Keuze [ja/nee]:",
        "clear_done": "Alle oude logboekregels zijn verwijderd.",
        "clear_fail": "De logbestanden konden niet volledig worden gewist.",
        "clear_keep": "Oude logboekregels blijven behouden.",
    },
    "ru": {
        "name": "Russisch", "intro_monitor": "МОНИТОРИНГ TCP/UDP", "intro_scan": "ОБНАРУЖЕНИЕ СКАНОВ",
        "stage_core": "Запуск ядра мониторинга", "stage_listener": "Подготовка TCP/UDP прослушивателей",
        "stage_detection": "Включение обнаружения сканов и ICMP", "ready": "Ожидание выбора...",
        "clear_title": "Удалить старые журналы?", "clear_yes": "да = очистить журналы",
        "clear_no": "нет = сохранить журналы", "clear_prompt": "Выбор [да/нет]:",
        "clear_done": "Старые записи журналов удалены.",
        "clear_fail": "Не удалось полностью очистить журналы.",
        "clear_keep": "Старые записи журналов сохранены.",
    },
}

MENU_TEXTS = {
    "de": {"interfaces_title": "Auf welchen Interfaces soll gelauscht werden?", "all_interfaces": "Alle Interfaces", "select_interfaces": "Interfaces auswaehlen", "choice12": "Auswahl [1/2]:", "available": "Verfuegbare Interfaces:", "select_prompt": "Nummern waehlen (z. B. 1,3) oder IP eingeben:", "invalid_interface": "Ungueltige Eingabe, bitte erneut versuchen.", "no_interfaces": "Keine Interfaces gefunden - es wird auf allen gelauscht.", "ports_title": "Welche Ports sollen geoeffnet werden?", "all_ports": "Alle Ports", "common_ports": "Die meistgenutzten Ports", "custom_ports": "Ports selbst waehlen", "choice123": "Auswahl [1/2/3]:", "examples": "Beispiele: 22,80,443 | 8000-8010 | udp:53 | tcp:2222", "port_prefix": "Ohne Praefix wird der Port auf TCP und UDP geoeffnet.", "ports_prompt": "Ports:", "invalid12": "Bitte 1 oder 2 eingeben.", "invalid123": "Bitte 1, 2 oder 3 eingeben."},
    "en": {"interfaces_title": "Which interfaces should listen?", "all_interfaces": "All interfaces", "select_interfaces": "Select interfaces", "choice12": "Selection [1/2]:", "available": "Available interfaces:", "select_prompt": "Choose numbers (e.g. 1,3) or enter an IP:", "invalid_interface": "Invalid input, please try again.", "no_interfaces": "No interfaces found - listening on all.", "ports_title": "Which ports should be opened?", "all_ports": "All ports", "common_ports": "Most common ports", "custom_ports": "Choose ports yourself", "choice123": "Selection [1/2/3]:", "examples": "Examples: 22,80,443 | 8000-8010 | udp:53 | tcp:2222", "port_prefix": "Without a prefix, the port opens on TCP and UDP.", "ports_prompt": "Ports:", "invalid12": "Please enter 1 or 2.", "invalid123": "Please enter 1, 2 or 3."},
    "fr": {"interfaces_title": "Sur quelles interfaces ecouter ?", "all_interfaces": "Toutes les interfaces", "select_interfaces": "Choisir les interfaces", "choice12": "Choix [1/2] :", "available": "Interfaces disponibles :", "select_prompt": "Choisissez les numeros (ex. 1,3) ou saisissez une IP :", "invalid_interface": "Entree invalide, veuillez recommencer.", "no_interfaces": "Aucune interface trouvee - ecoute sur toutes.", "ports_title": "Quels ports ouvrir ?", "all_ports": "Tous les ports", "common_ports": "Ports les plus utilises", "custom_ports": "Choisir les ports", "choice123": "Choix [1/2/3] :", "examples": "Exemples : 22,80,443 | 8000-8010 | udp:53 | tcp:2222", "port_prefix": "Sans prefixe, le port est ouvert en TCP et UDP.", "ports_prompt": "Ports :", "invalid12": "Entrez 1 ou 2.", "invalid123": "Entrez 1, 2 ou 3."},
    "es": {"interfaces_title": "En que interfaces se debe escuchar?", "all_interfaces": "Todas las interfaces", "select_interfaces": "Seleccionar interfaces", "choice12": "Seleccion [1/2]:", "available": "Interfaces disponibles:", "select_prompt": "Elige numeros (ej. 1,3) o introduce una IP:", "invalid_interface": "Entrada no valida, vuelve a intentarlo.", "no_interfaces": "No se encontraron interfaces - escuchando en todas.", "ports_title": "Que puertos se deben abrir?", "all_ports": "Todos los puertos", "common_ports": "Puertos mas usados", "custom_ports": "Elegir puertos", "choice123": "Seleccion [1/2/3]:", "examples": "Ejemplos: 22,80,443 | 8000-8010 | udp:53 | tcp:2222", "port_prefix": "Sin prefijo, el puerto se abre en TCP y UDP.", "ports_prompt": "Puertos:", "invalid12": "Introduce 1 o 2.", "invalid123": "Introduce 1, 2 o 3."},
    "it": {"interfaces_title": "Su quali interfacce ascoltare?", "all_interfaces": "Tutte le interfacce", "select_interfaces": "Seleziona interfacce", "choice12": "Scelta [1/2]:", "available": "Interfacce disponibili:", "select_prompt": "Scegli i numeri (es. 1,3) o inserisci un IP:", "invalid_interface": "Input non valido, riprova.", "no_interfaces": "Nessuna interfaccia trovata - ascolto su tutte.", "ports_title": "Quali porte aprire?", "all_ports": "Tutte le porte", "common_ports": "Porte piu usate", "custom_ports": "Scegli le porte", "choice123": "Scelta [1/2/3]:", "examples": "Esempi: 22,80,443 | 8000-8010 | udp:53 | tcp:2222", "port_prefix": "Senza prefisso, la porta viene aperta su TCP e UDP.", "ports_prompt": "Porte:", "invalid12": "Inserisci 1 o 2.", "invalid123": "Inserisci 1, 2 o 3."},
    "pt": {"interfaces_title": "Em quais interfaces escutar?", "all_interfaces": "Todas as interfaces", "select_interfaces": "Selecionar interfaces", "choice12": "Selecao [1/2]:", "available": "Interfaces disponiveis:", "select_prompt": "Escolha os numeros (ex. 1,3) ou introduza um IP:", "invalid_interface": "Entrada invalida, tente novamente.", "no_interfaces": "Nenhuma interface encontrada - a escutar em todas.", "ports_title": "Quais portas abrir?", "all_ports": "Todas as portas", "common_ports": "Portas mais usadas", "custom_ports": "Escolher portas", "choice123": "Selecao [1/2/3]:", "examples": "Exemplos: 22,80,443 | 8000-8010 | udp:53 | tcp:2222", "port_prefix": "Sem prefixo, a porta abre em TCP e UDP.", "ports_prompt": "Portas:", "invalid12": "Introduza 1 ou 2.", "invalid123": "Introduza 1, 2 ou 3."},
    "pl": {"interfaces_title": "Na ktorych interfejsach nasluchiwac?", "all_interfaces": "Wszystkie interfejsy", "select_interfaces": "Wybierz interfejsy", "choice12": "Wybor [1/2]:", "available": "Dostepne interfejsy:", "select_prompt": "Wybierz numery (np. 1,3) lub wpisz adres IP:", "invalid_interface": "Nieprawidlowe dane, sprobuj ponownie.", "no_interfaces": "Nie znaleziono interfejsow - nasluch na wszystkich.", "ports_title": "Ktore porty otworzyc?", "all_ports": "Wszystkie porty", "common_ports": "Najczesciej uzywane porty", "custom_ports": "Wybierz porty", "choice123": "Wybor [1/2/3]:", "examples": "Przyklady: 22,80,443 | 8000-8010 | udp:53 | tcp:2222", "port_prefix": "Bez prefiksu port zostanie otwarty dla TCP i UDP.", "ports_prompt": "Porty:", "invalid12": "Wpisz 1 lub 2.", "invalid123": "Wpisz 1, 2 lub 3."},
    "nl": {"interfaces_title": "Op welke interfaces moet worden geluisterd?", "all_interfaces": "Alle interfaces", "select_interfaces": "Interfaces kiezen", "choice12": "Keuze [1/2]:", "available": "Beschikbare interfaces:", "select_prompt": "Kies nummers (bijv. 1,3) of voer een IP in:", "invalid_interface": "Ongeldige invoer, probeer opnieuw.", "no_interfaces": "Geen interfaces gevonden - luisteren op alle.", "ports_title": "Welke poorten moeten worden geopend?", "all_ports": "Alle poorten", "common_ports": "Meest gebruikte poorten", "custom_ports": "Poorten zelf kiezen", "choice123": "Keuze [1/2/3]:", "examples": "Voorbeelden: 22,80,443 | 8000-8010 | udp:53 | tcp:2222", "port_prefix": "Zonder prefix wordt de poort op TCP en UDP geopend.", "ports_prompt": "Poorten:", "invalid12": "Voer 1 of 2 in.", "invalid123": "Voer 1, 2 of 3 in."},
    "ru": {"interfaces_title": "На каких интерфейсах слушать?", "all_interfaces": "Все интерфейсы", "select_interfaces": "Выбрать интерфейсы", "choice12": "Выбор [1/2]:", "available": "Доступные интерфейсы:", "select_prompt": "Выберите номера (например, 1,3) или введите IP:", "invalid_interface": "Неверный ввод, попробуйте снова.", "no_interfaces": "Интерфейсы не найдены — прослушивание всех.", "ports_title": "Какие порты открыть?", "all_ports": "Все порты", "common_ports": "Самые используемые порты", "custom_ports": "Выбрать порты", "choice123": "Выбор [1/2/3]:", "examples": "Примеры: 22,80,443 | 8000-8010 | udp:53 | tcp:2222", "port_prefix": "Без префикса порт открывается для TCP и UDP.", "ports_prompt": "Порты:", "invalid12": "Введите 1 или 2.", "invalid123": "Введите 1, 2 или 3."},
}

STATUS_TEXTS = {
    "de": {"listen_on": "Lauschen auf", "all_local": "alle lokalen Interfaces", "selected": "ausgewaehlte Interfaces", "ports": "Ports", "log": "Logdatei", "extra": "Zusatzlogs", "reports": "Berichte", "scan_levels": "Scan-Stufen", "warning": "Warnung ab", "alarm": "Alarm ab", "critical": "kritisch ab", "ports_word": "Ports", "legend": "Legende", "listening": "lauscht", "connection": "Verbindung", "scanner_data": "Scanner-Daten", "scan_alert": "Fehler/Scan-Alarm", "stop": "Beenden", "scan_icmp": "Scan-/ICMP-Erkennung", "active": "aktiv", "inactive": "NICHT aktiv", "interfaces": "Interface(s)", "unknown": "unbekannt", "hint": "Hinweis", "no_sniffer_1": "Ohne sie werden nur vollstaendige TCP-Verbindungen und direkt", "no_sniffer_2": "zugestellte UDP-Pakete erkannt. Abhilfe: als Administrator starten.", "port": "Port", "proto": "Proto", "service": "Dienst", "mode": "Modus", "status": "Status", "fake_service": "Fake-Dienst", "decoy": "Decoy", "running": "laeuft", "partial": "teilweise", "error": "FEHLER", "control_help": "Eingabe waehrend des Betriebs: m = Auswahlmenue | q = Beenden", "control_prompt": "Befehl [m/q]:", "control_invalid": "Bitte m fuer das Auswahlmenue oder q zum Beenden eingeben.", "back_menu": "Zurueck im Auswahlmenue. Neue Interfaces und Ports waehlen."},
    "en": {"listen_on": "Listening on", "all_local": "all local interfaces", "selected": "selected interfaces", "ports": "Ports", "log": "Log file", "extra": "Extra logs", "reports": "Reports", "scan_levels": "Scan levels", "warning": "Warning from", "alarm": "Alert from", "critical": "Critical from", "ports_word": "ports", "legend": "Legend", "listening": "listening", "connection": "Connection", "scanner_data": "Scanner data", "scan_alert": "Error/scan alert", "stop": "Stop", "scan_icmp": "Scan/ICMP detection", "active": "active", "inactive": "INACTIVE", "interfaces": "interface(s)", "unknown": "unknown", "hint": "Note", "no_sniffer_1": "Without it, only complete TCP connections and directly", "no_sniffer_2": "delivered UDP packets are detected. Run as administrator.", "port": "Port", "proto": "Proto", "service": "Service", "mode": "Mode", "status": "Status", "fake_service": "Fake service", "decoy": "Decoy", "running": "running", "partial": "partial", "error": "ERROR", "control_help": "Input while running: m = menu | q = quit", "control_prompt": "Command [m/q]:", "control_invalid": "Enter m for menu or q to quit.", "back_menu": "Back to the selection menu. Choose interfaces and ports again."},
    "fr": {"listen_on": "Ecoute sur", "all_local": "toutes les interfaces locales", "selected": "interfaces choisies", "ports": "Ports", "log": "Journal", "extra": "Journaux supplementaires", "reports": "Rapports", "scan_levels": "Niveaux de scan", "warning": "Avertissement a", "alarm": "Alerte a", "critical": "Critique a", "ports_word": "ports", "legend": "Legende", "listening": "ecoute", "connection": "Connexion", "scanner_data": "Donnees du scan", "scan_alert": "Erreur/alerte de scan", "stop": "Arret", "scan_icmp": "Detection scan/ICMP", "active": "active", "inactive": "INACTIVE", "interfaces": "interface(s)", "unknown": "inconnu", "hint": "Info", "no_sniffer_1": "Sans cela, seules les connexions TCP completes et les paquets UDP", "no_sniffer_2": "directs sont detectes. Lancez en administrateur.", "port": "Port", "proto": "Proto", "service": "Service", "mode": "Mode", "status": "Etat", "fake_service": "Service simule", "decoy": "Leurre", "running": "actif", "partial": "partiel", "error": "ERREUR", "control_help": "Pendant l'execution : m = menu | q = quitter", "control_prompt": "Commande [m/q] :", "control_invalid": "Entrez m pour le menu ou q pour quitter.", "back_menu": "Retour au menu. Choisissez a nouveau les interfaces et ports."},
    "es": {"listen_on": "Escuchando en", "all_local": "todas las interfaces locales", "selected": "interfaces seleccionadas", "ports": "Puertos", "log": "Archivo de registro", "extra": "Registros extra", "reports": "Informes", "scan_levels": "Niveles de escaneo", "warning": "Aviso desde", "alarm": "Alerta desde", "critical": "Critico desde", "ports_word": "puertos", "legend": "Leyenda", "listening": "escucha", "connection": "Conexion", "scanner_data": "Datos del escaneo", "scan_alert": "Error/alerta de escaneo", "stop": "Salir", "scan_icmp": "Deteccion de escaneo/ICMP", "active": "activa", "inactive": "INACTIVA", "interfaces": "interfaz(es)", "unknown": "desconocido", "hint": "Aviso", "no_sniffer_1": "Sin ella solo se detectan conexiones TCP completas y paquetes UDP", "no_sniffer_2": "entregados directamente. Ejecuta como administrador.", "port": "Puerto", "proto": "Proto", "service": "Servicio", "mode": "Modo", "status": "Estado", "fake_service": "Servicio simulado", "decoy": "Señuelo", "running": "activo", "partial": "parcial", "error": "ERROR", "control_help": "Durante la ejecucion: m = menu | q = salir", "control_prompt": "Comando [m/q]:", "control_invalid": "Escribe m para el menu o q para salir.", "back_menu": "Volviendo al menu. Elige de nuevo interfaces y puertos."},
    "it": {"listen_on": "In ascolto su", "all_local": "tutte le interfacce locali", "selected": "interfacce selezionate", "ports": "Porte", "log": "File di log", "extra": "Log aggiuntivi", "reports": "Rapporti", "scan_levels": "Livelli di scan", "warning": "Avviso da", "alarm": "Allarme da", "critical": "Critico da", "ports_word": "porte", "legend": "Legenda", "listening": "in ascolto", "connection": "Connessione", "scanner_data": "Dati dello scan", "scan_alert": "Errore/allarme scan", "stop": "Esci", "scan_icmp": "Rilevamento scan/ICMP", "active": "attivo", "inactive": "NON attivo", "interfaces": "interfaccia/e", "unknown": "sconosciuto", "hint": "Nota", "no_sniffer_1": "Senza di esso vengono rilevate solo connessioni TCP complete e pacchetti UDP", "no_sniffer_2": "consegnati direttamente. Avvia come amministratore.", "port": "Porta", "proto": "Proto", "service": "Servizio", "mode": "Modalita", "status": "Stato", "fake_service": "Servizio simulato", "decoy": "Esca", "running": "attivo", "partial": "parziale", "error": "ERRORE", "control_help": "Durante l'esecuzione: m = menu | q = esci", "control_prompt": "Comando [m/q]:", "control_invalid": "Inserisci m per il menu o q per uscire.", "back_menu": "Ritorno al menu. Scegli di nuovo interfacce e porte."},
    "pt": {"listen_on": "A escutar em", "all_local": "todas as interfaces locais", "selected": "interfaces selecionadas", "ports": "Portas", "log": "Ficheiro de log", "extra": "Logs adicionais", "reports": "Relatorios", "scan_levels": "Niveis de scan", "warning": "Aviso a partir de", "alarm": "Alerta a partir de", "critical": "Critico a partir de", "ports_word": "portas", "legend": "Legenda", "listening": "a escutar", "connection": "Ligacao", "scanner_data": "Dados do scan", "scan_alert": "Erro/alerta de scan", "stop": "Sair", "scan_icmp": "Detecao de scan/ICMP", "active": "ativa", "inactive": "INATIVA", "interfaces": "interface(s)", "unknown": "desconhecido", "hint": "Nota", "no_sniffer_1": "Sem isto, apenas ligacoes TCP completas e pacotes UDP", "no_sniffer_2": "entregues diretamente sao detetados. Execute como administrador.", "port": "Porta", "proto": "Proto", "service": "Servico", "mode": "Modo", "status": "Estado", "fake_service": "Servico simulado", "decoy": "Isca", "running": "ativa", "partial": "parcial", "error": "ERRO", "control_help": "Durante a execucao: m = menu | q = sair", "control_prompt": "Comando [m/q]:", "control_invalid": "Escreva m para o menu ou q para sair.", "back_menu": "A voltar ao menu. Escolha novamente interfaces e portas."},
    "pl": {"listen_on": "Nasluch na", "all_local": "wszystkich lokalnych interfejsach", "selected": "wybranych interfejsach", "ports": "Porty", "log": "Plik logu", "extra": "Dodatkowe logi", "reports": "Raporty", "scan_levels": "Poziomy skanowania", "warning": "Ostrzezenie od", "alarm": "Alarm od", "critical": "Krytyczny od", "ports_word": "portow", "legend": "Legenda", "listening": "nasluchuje", "connection": "Polaczenie", "scanner_data": "Dane skanera", "scan_alert": "Blad/alert skanowania", "stop": "Wyjscie", "scan_icmp": "Wykrywanie skanow/ICMP", "active": "aktywne", "inactive": "NIEAKTYWNE", "interfaces": "interfejs(y)", "unknown": "nieznany", "hint": "Uwaga", "no_sniffer_1": "Bez tego wykrywane sa tylko pelne polaczenia TCP i bezposrednio", "no_sniffer_2": "dostarczone pakiety UDP. Uruchom jako administrator.", "port": "Port", "proto": "Proto", "service": "Usluga", "mode": "Tryb", "status": "Stan", "fake_service": "Usluga symulowana", "decoy": "Przyneta", "running": "dziala", "partial": "czesciowo", "error": "BLAD", "control_help": "Podczas pracy: m = menu | q = wyjscie", "control_prompt": "Polecenie [m/q]:", "control_invalid": "Wpisz m dla menu lub q aby wyjsc.", "back_menu": "Powrot do menu. Wybierz ponownie interfejsy i porty."},
    "nl": {"listen_on": "Luisteren op", "all_local": "alle lokale interfaces", "selected": "geselecteerde interfaces", "ports": "Poorten", "log": "Logbestand", "extra": "Extra logs", "reports": "Rapporten", "scan_levels": "Scanniveaus", "warning": "Waarschuwing vanaf", "alarm": "Alarm vanaf", "critical": "Kritiek vanaf", "ports_word": "poorten", "legend": "Legenda", "listening": "luistert", "connection": "Verbinding", "scanner_data": "Scangegevens", "scan_alert": "Fout/scanalarm", "stop": "Stop", "scan_icmp": "Scan-/ICMP-detectie", "active": "actief", "inactive": "NIET actief", "interfaces": "interface(s)", "unknown": "onbekend", "hint": "Opmerking", "no_sniffer_1": "Zonder dit worden alleen volledige TCP-verbindingen en direct", "no_sniffer_2": "afgeleverde UDP-pakketten gedetecteerd. Start als administrator.", "port": "Poort", "proto": "Proto", "service": "Dienst", "mode": "Modus", "status": "Status", "fake_service": "Gesimuleerde dienst", "decoy": "Lokmiddel", "running": "actief", "partial": "gedeeltelijk", "error": "FOUT", "control_help": "Tijdens gebruik: m = menu | q = afsluiten", "control_prompt": "Opdracht [m/q]:", "control_invalid": "Voer m in voor menu of q om af te sluiten.", "back_menu": "Terug naar het menu. Kies interfaces en poorten opnieuw."},
    "ru": {"listen_on": "Прослушивание", "all_local": "всех локальных интерфейсов", "selected": "выбранных интерфейсов", "ports": "Порты", "log": "Файл журнала", "extra": "Дополнительные журналы", "reports": "Отчёты", "scan_levels": "Уровни сканирования", "warning": "Предупреждение от", "alarm": "Тревога от", "critical": "Критический от", "ports_word": "портов", "legend": "Обозначения", "listening": "прослушивается", "connection": "Соединение", "scanner_data": "Данные сканера", "scan_alert": "Ошибка/тревога скана", "stop": "Выход", "scan_icmp": "Обнаружение сканов/ICMP", "active": "активно", "inactive": "НЕ активно", "interfaces": "интерфейс(ов)", "unknown": "неизвестно", "hint": "Примечание", "no_sniffer_1": "Без этого обнаруживаются только полные TCP-соединения и напрямую", "no_sniffer_2": "доставленные UDP-пакеты. Запустите от имени администратора.", "port": "Порт", "proto": "Протокол", "service": "Служба", "mode": "Режим", "status": "Статус", "fake_service": "Симулированная служба", "decoy": "Приманка", "running": "работает", "partial": "частично", "error": "ОШИБКА", "control_help": "Во время работы: m = меню | q = выход", "control_prompt": "Команда [m/q]:", "control_invalid": "Введите m для меню или q для выхода.", "back_menu": "Возврат в меню. Выберите интерфейсы и порты снова."},
}

ERROR_TEXTS = {
    "de": {"port_busy": "Port belegt / Zugriff verweigert", "ip_unavailable": "IP-Adresse nicht verfuegbar"},
    "en": {"port_busy": "Port in use / access denied", "ip_unavailable": "IP address unavailable"},
    "fr": {"port_busy": "Port occupe / acces refuse", "ip_unavailable": "Adresse IP indisponible"},
    "es": {"port_busy": "Puerto ocupado / acceso denegado", "ip_unavailable": "Direccion IP no disponible"},
    "it": {"port_busy": "Porta occupata / accesso negato", "ip_unavailable": "Indirizzo IP non disponibile"},
    "pt": {"port_busy": "Porta ocupada / acesso negado", "ip_unavailable": "Endereco IP indisponivel"},
    "pl": {"port_busy": "Port zajety / odmowa dostepu", "ip_unavailable": "Adres IP niedostepny"},
    "nl": {"port_busy": "Poort bezet / toegang geweigerd", "ip_unavailable": "IP-adres niet beschikbaar"},
    "ru": {"port_busy": "Порт занят / доступ запрещён", "ip_unavailable": "IP-адрес недоступен"},
}

RUNTIME_TEXTS = {
    "de": {"admin_root": "Administrator-/Root-Rechte noetig", "no_interface": "kein IPv4-/IPv6-Interface gewaehlt", "aborted": "Abgebrochen.", "ipv6_missing": "IPv6 ist auf diesem Rechner nicht verfuegbar - nur IPv4 aktiv", "no_address": "Keine Lauschadresse aktiv (ENABLE_IPV4/ENABLE_IPV6 pruefen)", "no_port_open": "Kein einziger Port konnte geoeffnet werden - bitte als Administrator starten", "started_on": "gestartet auf", "stopped": "beendet", "wait_scanner": "Warte auf Scanner ..."},
    "en": {"admin_root": "Administrator/root privileges required", "no_interface": "no IPv4/IPv6 interface selected", "aborted": "Aborted.", "ipv6_missing": "IPv6 is unavailable on this system - IPv4 only", "no_address": "No listening address active (check ENABLE_IPV4/ENABLE_IPV6)", "no_port_open": "No port could be opened - run as administrator", "started_on": "started on", "stopped": "stopped", "wait_scanner": "Waiting for scanner ..."},
    "fr": {"admin_root": "Droits administrateur/root necessaires", "no_interface": "aucune interface IPv4/IPv6 selectionnee", "aborted": "Annule.", "ipv6_missing": "IPv6 indisponible sur ce systeme - IPv4 uniquement", "no_address": "Aucune adresse d'ecoute active (verifiez ENABLE_IPV4/ENABLE_IPV6)", "no_port_open": "Aucun port n'a pu etre ouvert - lancez en administrateur", "started_on": "demarre sur", "stopped": "arrete", "wait_scanner": "En attente du scanner..."},
    "es": {"admin_root": "Se requieren permisos de administrador/root", "no_interface": "no se selecciono ninguna interfaz IPv4/IPv6", "aborted": "Cancelado.", "ipv6_missing": "IPv6 no esta disponible - solo IPv4", "no_address": "No hay ninguna direccion de escucha activa (comprueba ENABLE_IPV4/ENABLE_IPV6)", "no_port_open": "No se pudo abrir ningun puerto - ejecuta como administrador", "started_on": "iniciado en", "stopped": "detenido", "wait_scanner": "Esperando al escaner..."},
    "it": {"admin_root": "Sono necessari i permessi di amministratore/root", "no_interface": "nessuna interfaccia IPv4/IPv6 selezionata", "aborted": "Annullato.", "ipv6_missing": "IPv6 non disponibile - solo IPv4", "no_address": "Nessun indirizzo di ascolto attivo (controlla ENABLE_IPV4/ENABLE_IPV6)", "no_port_open": "Nessuna porta aperta - avvia come amministratore", "started_on": "avviato su", "stopped": "terminato", "wait_scanner": "In attesa dello scanner..."},
    "pt": {"admin_root": "Sao necessarias permissoes de administrador/root", "no_interface": "nenhuma interface IPv4/IPv6 selecionada", "aborted": "Cancelado.", "ipv6_missing": "IPv6 indisponivel - apenas IPv4", "no_address": "Nenhum endereco de escuta ativo (verifique ENABLE_IPV4/ENABLE_IPV6)", "no_port_open": "Nao foi possivel abrir nenhuma porta - execute como administrador", "started_on": "iniciado em", "stopped": "terminado", "wait_scanner": "A aguardar o scanner..."},
    "pl": {"admin_root": "Wymagane uprawnienia administratora/root", "no_interface": "nie wybrano interfejsu IPv4/IPv6", "aborted": "Przerwano.", "ipv6_missing": "IPv6 niedostepne - tylko IPv4", "no_address": "Brak aktywnego adresu nasluchu (sprawdz ENABLE_IPV4/ENABLE_IPV6)", "no_port_open": "Nie mozna otworzyc portu - uruchom jako administrator", "started_on": "uruchomiono na", "stopped": "zatrzymano", "wait_scanner": "Oczekiwanie na skaner..."},
    "nl": {"admin_root": "Administrator-/rootrechten vereist", "no_interface": "geen IPv4/IPv6-interface geselecteerd", "aborted": "Afgebroken.", "ipv6_missing": "IPv6 is niet beschikbaar - alleen IPv4", "no_address": "Geen actief luisteradres (controleer ENABLE_IPV4/ENABLE_IPV6)", "no_port_open": "Geen poort kon worden geopend - start als administrator", "started_on": "gestart op", "stopped": "gestopt", "wait_scanner": "Wachten op scanner..."},
    "ru": {"admin_root": "Требуются права администратора/root", "no_interface": "интерфейс IPv4/IPv6 не выбран", "aborted": "Отменено.", "ipv6_missing": "IPv6 недоступен — только IPv4", "no_address": "Нет активного адреса прослушивания (проверьте ENABLE_IPV4/ENABLE_IPV6)", "no_port_open": "Не удалось открыть порт — запустите от имени администратора", "started_on": "запущен на", "stopped": "остановлен", "wait_scanner": "Ожидание сканера..."},
}

PORT_EXTRA_TEXTS = {
    "de": {"exclude_ports": "Ports ausschliessen", "choice1234": "Auswahl [1/2/3/4]:", "exclude_title": "Welche Ports sollen ausgeschlossen werden?", "exclude_prompt": "Ports ausschliessen:", "exclude_help": "Die Eingabe wird von der Gesamtliste abgezogen. tcp:22 oder udp:53 ist moeglich.", "excluded": "ausgeschlossen", "exclude_no_match": "Keine eingegebenen Ports aus der Gesamtliste gefunden.", "exclude_all": "Mindestens ein Port muss geoeffnet bleiben.", "invalid1234": "Bitte 1, 2, 3 oder 4 eingeben."},
    "en": {"exclude_ports": "Exclude ports", "choice1234": "Selection [1/2/3/4]:", "exclude_title": "Which ports should be excluded?", "exclude_prompt": "Exclude ports:", "exclude_help": "The input is removed from the full list. tcp:22 or udp:53 is supported.", "excluded": "excluded", "exclude_no_match": "None of the entered ports are in the full list.", "exclude_all": "At least one port must remain open.", "invalid1234": "Please enter 1, 2, 3 or 4."},
    "fr": {"exclude_ports": "Exclure des ports", "choice1234": "Choix [1/2/3/4] :", "exclude_title": "Quels ports exclure ?", "exclude_prompt": "Ports a exclure :", "exclude_help": "La saisie est retiree de la liste complete. tcp:22 ou udp:53 est accepte.", "excluded": "exclus", "exclude_no_match": "Aucun port saisi ne figure dans la liste complete.", "exclude_all": "Au moins un port doit rester ouvert.", "invalid1234": "Entrez 1, 2, 3 ou 4."},
    "es": {"exclude_ports": "Excluir puertos", "choice1234": "Seleccion [1/2/3/4]:", "exclude_title": "Que puertos se deben excluir?", "exclude_prompt": "Excluir puertos:", "exclude_help": "La entrada se quita de la lista completa. Se admite tcp:22 o udp:53.", "excluded": "excluidos", "exclude_no_match": "Ninguno de los puertos introducidos esta en la lista completa.", "exclude_all": "Debe quedar al menos un puerto abierto.", "invalid1234": "Introduce 1, 2, 3 o 4."},
    "it": {"exclude_ports": "Escludi porte", "choice1234": "Scelta [1/2/3/4]:", "exclude_title": "Quali porte escludere?", "exclude_prompt": "Escludi porte:", "exclude_help": "L'input viene rimosso dalla lista completa. Sono supportati tcp:22 o udp:53.", "excluded": "escluse", "exclude_no_match": "Nessuna porta inserita e nella lista completa.", "exclude_all": "Deve rimanere aperta almeno una porta.", "invalid1234": "Inserisci 1, 2, 3 o 4."},
    "pt": {"exclude_ports": "Excluir portas", "choice1234": "Selecao [1/2/3/4]:", "exclude_title": "Quais portas excluir?", "exclude_prompt": "Excluir portas:", "exclude_help": "A entrada e removida da lista completa. tcp:22 ou udp:53 e aceite.", "excluded": "excluidas", "exclude_no_match": "Nenhuma porta introduzida esta na lista completa.", "exclude_all": "Pelo menos uma porta deve permanecer aberta.", "invalid1234": "Introduza 1, 2, 3 ou 4."},
    "pl": {"exclude_ports": "Wyklucz porty", "choice1234": "Wybor [1/2/3/4]:", "exclude_title": "Ktore porty wykluczyc?", "exclude_prompt": "Wyklucz porty:", "exclude_help": "Wpisane porty zostana usuniete z pelnej listy. Obslugiwane sa tcp:22 lub udp:53.", "excluded": "wykluczone", "exclude_no_match": "Zaden wpisany port nie znajduje sie na pelnej liscie.", "exclude_all": "Co najmniej jeden port musi pozostac otwarty.", "invalid1234": "Wpisz 1, 2, 3 lub 4."},
    "nl": {"exclude_ports": "Poorten uitsluiten", "choice1234": "Keuze [1/2/3/4]:", "exclude_title": "Welke poorten moeten worden uitgesloten?", "exclude_prompt": "Poorten uitsluiten:", "exclude_help": "De invoer wordt uit de volledige lijst verwijderd. tcp:22 of udp:53 wordt ondersteund.", "excluded": "uitgesloten", "exclude_no_match": "Geen van de ingevoerde poorten staat in de volledige lijst.", "exclude_all": "Er moet minstens een poort open blijven.", "invalid1234": "Voer 1, 2, 3 of 4 in."},
    "ru": {"exclude_ports": "Исключить порты", "choice1234": "Выбор [1/2/3/4]:", "exclude_title": "Какие порты исключить?", "exclude_prompt": "Исключить порты:", "exclude_help": "Ввод удаляется из полного списка. Поддерживаются tcp:22 или udp:53.", "excluded": "исключено", "exclude_no_match": "Ни один введённый порт не найден в полном списке.", "exclude_all": "Открытым должен остаться хотя бы один порт.", "invalid1234": "Введите 1, 2, 3 или 4."},
}

ACTION_TEXTS = {
    "de": {"control_help_scan": "Eingabe: m = Auswahlmenue | c = gescannte Ports schliessen | q = Beenden", "control_prompt_scan": "Befehl [m/c/q]:", "control_invalid_scan": "Bitte m, c oder q eingeben.", "close_action": "Aktion: c = gescannte Ports schliessen", "no_scan_ports": "Noch keine Scan-Ports gespeichert.", "ports_closed": "Gescannte Ports geschlossen", "no_ports_closed": "Keine gescannten Listener konnten geschlossen werden."},
    "en": {"control_help_scan": "Input: m = menu | c = close scanned ports | q = quit", "control_prompt_scan": "Command [m/c/q]:", "control_invalid_scan": "Enter m, c or q.", "close_action": "Action: c = close scanned ports", "no_scan_ports": "No scan ports stored yet.", "ports_closed": "Scanned ports closed", "no_ports_closed": "No scanned listeners could be closed."},
    "fr": {"control_help_scan": "Entree : m = menu | c = fermer les ports scannes | q = quitter", "control_prompt_scan": "Commande [m/c/q] :", "control_invalid_scan": "Entrez m, c ou q.", "close_action": "Action : c = fermer les ports scannes", "no_scan_ports": "Aucun port scanne n'est encore memorise.", "ports_closed": "Ports scannes fermes", "no_ports_closed": "Aucun ecouteur scanne n'a pu etre ferme."},
    "es": {"control_help_scan": "Entrada: m = menu | c = cerrar puertos escaneados | q = salir", "control_prompt_scan": "Comando [m/c/q]:", "control_invalid_scan": "Escribe m, c o q.", "close_action": "Accion: c = cerrar puertos escaneados", "no_scan_ports": "Aun no hay puertos escaneados guardados.", "ports_closed": "Puertos escaneados cerrados", "no_ports_closed": "No se pudo cerrar ningun listener escaneado."},
    "it": {"control_help_scan": "Input: m = menu | c = chiudi porte scansionate | q = esci", "control_prompt_scan": "Comando [m/c/q]:", "control_invalid_scan": "Inserisci m, c o q.", "close_action": "Azione: c = chiudi porte scansionate", "no_scan_ports": "Nessuna porta scansionata salvata.", "ports_closed": "Porte scansionate chiuse", "no_ports_closed": "Nessun listener scansionato e stato chiuso."},
    "pt": {"control_help_scan": "Entrada: m = menu | c = fechar portas analisadas | q = sair", "control_prompt_scan": "Comando [m/c/q]:", "control_invalid_scan": "Escreva m, c ou q.", "close_action": "Acao: c = fechar portas analisadas", "no_scan_ports": "Ainda nao existem portas analisadas guardadas.", "ports_closed": "Portas analisadas fechadas", "no_ports_closed": "Nao foi possivel fechar listeners analisados."},
    "pl": {"control_help_scan": "Wejscie: m = menu | c = zamknij skanowane porty | q = wyjscie", "control_prompt_scan": "Polecenie [m/c/q]:", "control_invalid_scan": "Wpisz m, c lub q.", "close_action": "Akcja: c = zamknij skanowane porty", "no_scan_ports": "Brak zapisanych skanowanych portow.", "ports_closed": "Skanowane porty zamkniete", "no_ports_closed": "Nie mozna zamknac skanowanych nasluchow."},
    "nl": {"control_help_scan": "Invoer: m = menu | c = gescande poorten sluiten | q = afsluiten", "control_prompt_scan": "Opdracht [m/c/q]:", "control_invalid_scan": "Voer m, c of q in.", "close_action": "Actie: c = gescande poorten sluiten", "no_scan_ports": "Nog geen scanpoorten opgeslagen.", "ports_closed": "Gescande poorten gesloten", "no_ports_closed": "Geen gescande luisteraars konden worden gesloten."},
    "ru": {"control_help_scan": "Ввод: m = меню | c = закрыть просканированные порты | q = выход", "control_prompt_scan": "Команда [m/c/q]:", "control_invalid_scan": "Введите m, c или q.", "close_action": "Действие: c = закрыть просканированные порты", "no_scan_ports": "Просканированные порты ещё не сохранены.", "ports_closed": "Просканированные порты закрыты", "no_ports_closed": "Не удалось закрыть просканированные прослушиватели."},
}

CURRENT_LANGUAGE = "de"


def configure_output() -> None:
    """Stellt UTF-8 fuer deutsche, europaeische und kyrillische Texte ein."""
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass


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


configure_output()
USE_COLOR = enable_ansi()


def paint(text: str, *names: str) -> str:
    """Faerbt Text (z. B. paint("Hallo", "green", "bold")); ohne Farbe unveraendert."""
    if not USE_COLOR:
        return text
    prefix = "".join(COLOR_CODES[name] for name in names)
    return f"{prefix}{text}{RESET}"


def tr(key: str) -> str:
    """Liefert einen Text in der gewaehlten Sprache."""
    language = LANGUAGES.get(CURRENT_LANGUAGE, LANGUAGES["de"])
    if key in language:
        return language[key]
    menu = MENU_TEXTS.get(CURRENT_LANGUAGE, MENU_TEXTS["de"])
    if key in menu:
        return menu[key]
    status = STATUS_TEXTS.get(CURRENT_LANGUAGE, STATUS_TEXTS["de"])
    if key in status:
        return status[key]
    errors = ERROR_TEXTS.get(CURRENT_LANGUAGE, ERROR_TEXTS["de"])
    if key in errors:
        return errors[key]
    runtime = RUNTIME_TEXTS.get(CURRENT_LANGUAGE, RUNTIME_TEXTS["de"])
    if key in runtime:
        return runtime[key]
    port_extra = PORT_EXTRA_TEXTS.get(CURRENT_LANGUAGE, PORT_EXTRA_TEXTS["de"])
    if key in port_extra:
        return port_extra[key]
    action = ACTION_TEXTS.get(CURRENT_LANGUAGE, ACTION_TEXTS["de"])
    return action.get(key, ACTION_TEXTS["de"].get(key, key))


def choose_language() -> None:
    """Zeigt das Sprachmenue fuer die wichtigsten europaeischen Sprachen."""
    global CURRENT_LANGUAGE
    while True:
        print()
        print(paint(" +------------------------------------------------------------+", "cyan", "bold"))
        print(paint(" |                 SPRACHE AUSWAEHLEN                        |", "cyan", "bold"))
        print(paint(" +------------------------------------------------------------+", "cyan", "bold"))
        for number, code in enumerate(LANGUAGE_ORDER, start=1):
            print(f"   {paint(f'{number})', THEME['ok'], 'bold')} {LANGUAGES[code]['name']}")
        print()
        try:
            choice = input(paint(" Auswahl [1-9]: ", THEME["info"], "bold")).strip()
        except (EOFError, KeyboardInterrupt):
            CURRENT_LANGUAGE = "de"
            print()
            return
        if choice.isdigit() and 1 <= int(choice) <= len(LANGUAGE_ORDER):
            CURRENT_LANGUAGE = LANGUAGE_ORDER[int(choice) - 1]
            print(paint(f" Sprache: {tr('name')}\n", THEME["ok"], "bold"))
            return
        print(paint(" Ungueltige Auswahl. Bitte 1 bis 9 eingeben.", THEME["alert"]))


# ----------------------------------------------------------------------
# Modernes Start-Intro
# ----------------------------------------------------------------------

INTRO_CHAR_DELAY = 0.018
INTRO_STAGE_DELAY = 0.16


def _intro_type(text: str, color: str = "white") -> None:
    """Gibt eine kurze Zeile mit moderner Schreibmaschinen-Animation aus."""
    if not sys.stdout.isatty():
        print(paint(text, color))
        return
    for character in text:
        print(paint(character, color), end="", flush=True)
        time.sleep(INTRO_CHAR_DELAY)
    print()


def _intro_chime() -> None:
    """Ein dezentes Bereitschaftssignal ohne externe Abhaengigkeiten."""
    if not ENABLE_BEEP or not sys.stdout.isatty():
        return
    if os.name == "nt":
        try:
            import winsound

            winsound.Beep(880, 75)
        except Exception:
            pass
    else:
        print("\a", end="", flush=True)


VOICE_TEXT = "Welcome to Port Circus"
VOICE_READY_TEXT = "Scan Circus ready. Waiting for scanner."
VOICE_ALERT_TEXTS = {
    "warning": "Scan detected. Be cautious.",
    "alert": "Warning. Network scan detected.",
    "critical": "Critical alert. Network scan detected.",
}
VOICE_LOCK = threading.Lock()


def speak_text(text: str) -> None:
    """Spricht einen Text mit einer bevorzugt englischen Systemstimme."""
    if not ENABLE_VOICE or not sys.stdout.isatty():
        return
    speech_text = text.replace("'", "''")
    with VOICE_LOCK:
        try:
            if os.name == "nt":
                powershell_script = (
                    "Add-Type -AssemblyName System.Speech; "
                    "$s = New-Object System.Speech.Synthesis.SpeechSynthesizer; "
                    "$v = $s.GetInstalledVoices() | "
                    "Where-Object { $_.VoiceInfo.Culture.Name -like 'en-*' } | "
                    "Select-Object -First 1; "
                    "if ($v) { $s.SelectVoice($v.VoiceInfo.Name) }; "
                    "$s.Rate = -1; $s.Volume = 100; "
                    f"$s.Speak('{speech_text}'); $s.Dispose()"
                )
                subprocess.run(
                    ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", powershell_script],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=8,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    check=False,
                )
                return

            linux_voice_commands = (
                ("espeak-ng", ["espeak-ng", "-v", "en-us", "-s", "145", "-p", "45", text]),
                ("espeak", ["espeak", "-v", "en-us", "-s", "145", "-p", "45", text]),
                ("spd-say", ["spd-say", "-l", "en", "-r", "-2", text]),
            )
            for command, arguments in linux_voice_commands:
                if shutil.which(command):
                    subprocess.run(
                        arguments,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=8,
                        check=False,
                    )
                    return
            if shutil.which("festival"):
                subprocess.run(
                    ["festival", "--tts"],
                    input=(text + "\n").encode("utf-8"),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=8,
                    check=False,
                )
        except (OSError, subprocess.SubprocessError):
            pass


def speak_intro() -> None:
    """Spricht die Begruessung beim Programmstart."""
    speak_text(VOICE_TEXT)


def speak_scan_alert(severity: str) -> None:
    """Spricht eine Warnung, sobald eine Scan-Stufe erreicht wurde."""
    if not ENABLE_VOICE:
        return
    text = VOICE_ALERT_TEXTS.get(severity, VOICE_ALERT_TEXTS["warning"])
    threading.Thread(target=speak_text, args=(text,), name="voice-scan-alert", daemon=True).start()


def speak_ready_waiting() -> None:
    """Spricht die Bereitschaftsmeldung vor dem Warten auf Scan-Zugriffe."""
    if not ENABLE_VOICE:
        return
    threading.Thread(
        target=speak_text,
        args=(VOICE_READY_TEXT,),
        name="voice-ready-waiting",
        daemon=True,
    ).start()


def show_modern_intro() -> None:
    """Zeigt beim Programmstart ein kurzes, plattformuebergreifendes Intro."""
    if not sys.stdout.isatty():
        return

    line = " +" + "-" * 60 + "+"
    print()
    print(paint(line, "cyan", "bold"))
    _intro_type(" |  SCAN-ZIRKUS  //  MODERN DECOY MONITORING             |", "cyan")
    print(
        " |  "
        + paint(tr("intro_monitor"), "yellow", "bold")
        + paint("  //  ", "magenta", "bold")
        + paint("IPv4/IPv6", "green", "bold")
        + paint("  //  ", "magenta", "bold")
        + paint(tr("intro_scan"), "red", "bold")
        + "  |"
    )
    print(paint(" +" + "-" * 60 + "+", "cyan", "bold"))

    stages = (tr("stage_core"), tr("stage_listener"), tr("stage_detection"))
    for index, stage in enumerate(stages, start=1):
        bar = "#" * (index * 8) + "." * (24 - index * 8)
        print(f" {paint(f'[{bar}]', 'blue', 'bold')} {stage}", flush=True)
        time.sleep(INTRO_STAGE_DELAY)

    print(f" {paint('[ READY ]', 'green', 'bold')} {tr('ready')}\n")
    _intro_chime()
    speak_intro()


# ----------------------------------------------------------------------
# Konfiguration
# ----------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
# Linux-Dateien bleiben bewusst getrennt von der Windows-Version.
LOG_FILE = BASE_DIR / "scanner_falle_linux.log"
CSV_LOG_FILE = BASE_DIR / "scanner_falle_linux_events.csv"
JSON_LOG_FILE = BASE_DIR / "scanner_falle_linux_events.jsonl"
REPORT_DIR = BASE_DIR / "scanner_falle_linux_reports"

# Zusatzfunktionen. CSV/JSONL und der Tagesbericht sind standardmaessig aktiv.
ENABLE_WINDOWS_EVENT_LOG = True
ENABLE_DESKTOP_NOTIFICATIONS = True
ENABLE_BEEP = True
ENABLE_VOICE = True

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
SCAN_THRESHOLD = 2
SCAN_WINDOW = 60
MAX_TRACKED_IPS = 5000
SCAN_WARNING_PORTS = 2
SCAN_ALERT_PORTS = 8
SCAN_CRITICAL_PORTS = 20
SCAN_FAST_SECONDS = 5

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
    if proto == "icmp":
        return "ICMP/0 (Echo)"
    return f"{proto.upper()}/{port} ({service_name(proto, port)})"


# ----------------------------------------------------------------------
# Laufzeitstatus und Logging
# ----------------------------------------------------------------------

stop_event = threading.Event()
connection_slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
server_sockets: set[socket.socket] = set()
listener_sockets: dict[socket.socket, tuple[str, int]] = {}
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


class StructuredLogHandler(logging.Handler):
    """Schreibt kompakte Ereignisse parallel als CSV und JSONL."""

    def emit(self, record: logging.LogRecord) -> None:
        timestamp = datetime.fromtimestamp(record.created).isoformat(timespec="seconds")
        message = record.getMessage()
        row = {
            "timestamp": timestamp,
            "level": record.levelname,
            "message": message,
        }
        try:
            csv_exists = CSV_LOG_FILE.exists() and CSV_LOG_FILE.stat().st_size > 0
            with CSV_LOG_FILE.open("a", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=["timestamp", "level", "message"])
                if not csv_exists:
                    writer.writeheader()
                writer.writerow(row)
            with JSON_LOG_FILE.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        except OSError:
            # Das normale Log darf wegen eines optionalen Zusatzformats nie ausfallen.
            pass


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

    structured_handler = StructuredLogHandler()
    structured_handler.addFilter(RouteFilter("file"))
    logger.addHandler(structured_handler)

    if os.name == "nt" and ENABLE_WINDOWS_EVENT_LOG:
        try:
            # NTEventLogHandler gibt ohne pywin32 sonst eine Warnung auf stderr aus.
            import win32evtlog  # type: ignore  # noqa: F401
            import win32evtlogutil  # type: ignore  # noqa: F401
            from logging.handlers import NTEventLogHandler

            event_handler = NTEventLogHandler(APP_NAME)
            event_handler.setLevel(logging.WARNING)
            event_handler.addFilter(RouteFilter("file"))
            logger.addHandler(event_handler)
        except Exception:
            # Ereignisanzeige ist optional; Datei- und Terminal-Logs bleiben aktiv.
            pass
    return logger


LOGGER = setup_logging()


def clear_log_file() -> bool:
    """Leert die aktuelle Logdatei und alle vorhandenen Rotationsdateien."""
    file_handlers = [
        handler for handler in LOGGER.handlers
        if isinstance(handler, RotatingFileHandler)
    ]
    log_files = [LOG_FILE, CSV_LOG_FILE, JSON_LOG_FILE]
    log_files.extend(
        path for path in LOG_FILE.parent.glob(f"{LOG_FILE.name}.*")
        if path.is_file()
    )
    if REPORT_DIR.exists():
        log_files.extend(
            path for path in REPORT_DIR.glob("scanner_falle_report_*")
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
    print(paint(f" {tr('clear_title')}", THEME["info"], "bold"))
    print(paint(f"   {tr('clear_yes')}", THEME["ok"]))
    print(paint(f"   {tr('clear_no')}", THEME["data"]))
    print()

    while True:
        choice = input(paint(f" {tr('clear_prompt')} ", THEME["info"], "bold")).strip().lower()
        if choice in {"yes", "y", "ja", "j", "oui", "o", "si", "s", "sim", "tak", "да", "д"}:
            if clear_log_file():
                print(paint(f" {tr('clear_done')}", THEME["ok"]))
            else:
                print(paint(f" {tr('clear_fail')}", THEME["alert"]))
            return
        if choice in {"no", "n", "nein", "non", "nao", "nie", "nee", "нет", "н"}:
            print(paint(f" {tr('clear_keep')}", THEME["data"]))
            return
        print(paint(" Bitte ja oder nein eingeben.", THEME["alert"]))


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
    tracker = globals().get("TRACKER")
    if tracker is not None and any(
        marker in message
        for marker in ("Befehl", "Request", "Handshake", "Client-Hello", "Anfrage")
    ):
        tracker.note_method(client_ip, "Service-/Versionstest")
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
    """Merkt Zugriffe, Scanmethoden und Schweregrad pro Scanner-IP."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._recent: dict[str, dict[tuple[str, int], float]] = {}
        self._seen: dict[str, dict] = {}
        self._last_alert: dict[str, float] = {}
        self._last_alert_level: dict[str, int] = {}

    def record(self, ip: str, proto: str, port: int, method: str = "unbekannt"):
        """Gibt (ist_neue_ip, alarm) zurueck.

        alarm ist None oder (Ports, Zeitspanne, Schweregrad).
        """
        now = time.monotonic()
        wall_now = time.time()
        with self._lock:
            is_new = ip not in self._seen
            if is_new and len(self._seen) >= MAX_TRACKED_IPS:
                return False, None  # Speicher begrenzen (z. B. UDP-Flut)

            info = self._seen.setdefault(
                ip,
                {
                    "hits": 0,
                    "ports": set(),
                    "methods": set(),
                    "scan": False,
                    "severity": "none",
                    "first_seen": wall_now,
                    "last_seen": wall_now,
                },
            )
            info["hits"] += 1
            info["ports"].add((proto, port))
            info["methods"].add(method)
            info["last_seen"] = wall_now

            recent = self._recent.setdefault(ip, {})
            recent[(proto, port)] = now
            for key in [k for k, ts in recent.items() if now - ts > SCAN_WINDOW]:
                del recent[key]

            alert = None
            if len(recent) >= SCAN_THRESHOLD:
                info["scan"] = True
                elapsed = now - min(recent.values())
                if len(recent) >= SCAN_CRITICAL_PORTS or (
                    len(recent) >= SCAN_ALERT_PORTS and elapsed <= SCAN_FAST_SECONDS
                ):
                    severity = "critical"
                elif len(recent) >= SCAN_ALERT_PORTS:
                    severity = "alert"
                else:
                    severity = "warning"
                levels = {"none": 0, "warning": 1, "alert": 2, "critical": 3}
                if levels[severity] > levels[info["severity"]]:
                    info["severity"] = severity
                last = self._last_alert.get(ip)
                level = levels[severity]
                previous_level = self._last_alert_level.get(ip, 0)
                if (
                    last is None
                    or now - last >= SCAN_WINDOW
                    or level > previous_level
                ):
                    self._last_alert[ip] = now
                    self._last_alert_level[ip] = level
                    ports = sorted(recent, key=lambda item: (item[1], item[0]))
                    alert = (ports, elapsed, severity)
            return is_new, alert

    def note_method(self, ip: str, method: str) -> None:
        """Ergaenzt ein Profilmerkmal, ohne einen neuen Zugriff zu zaehlen."""
        with self._lock:
            info = self._seen.get(ip)
            if info is not None:
                info["methods"].add(method)

    def summary(self) -> list[tuple[str, dict]]:
        with self._lock:
            return [
                (ip, {
                    "hits": info["hits"],
                    "scan": info["scan"],
                    "severity": info["severity"],
                    "methods": sorted(info["methods"]),
                    "first_seen": datetime.fromtimestamp(info["first_seen"]).isoformat(timespec="seconds"),
                    "last_seen": datetime.fromtimestamp(info["last_seen"]).isoformat(timespec="seconds"),
                    "ports": sorted(info["ports"], key=lambda item: (item[1], item[0])),
                })
                for ip, info in self._seen.items()
            ]


TRACKER = ScanTracker()
last_scan_ports: set[tuple[str, int]] = set()
last_scan_ports_lock = threading.Lock()


def format_ports(ports: list[tuple[str, int]], limit: int = 200) -> str:
    return safe_text(", ".join(f"{proto.upper()}/{port}" for proto, port in ports), limit)


def notify_scan(severity: str, ip: str, ports: list[tuple[str, int]]) -> None:
    """Optionale lokale Benachrichtigung; fehlende Zusatzpakete sind unkritisch."""
    speak_scan_alert(severity)
    if ENABLE_BEEP and os.name == "nt":
        try:
            import winsound

            sound = {
                "warning": winsound.MB_ICONEXCLAMATION,
                "alert": winsound.MB_ICONHAND,
                "critical": winsound.MB_ICONHAND,
            }.get(severity, winsound.MB_ICONEXCLAMATION)
            winsound.MessageBeep(sound)
        except Exception:
            pass

    if ENABLE_BEEP and os.name != "nt" and sys.stdout.isatty():
        try:
            print("\a", end="", flush=True)
        except OSError:
            pass

    if ENABLE_DESKTOP_NOTIFICATIONS and os.name == "nt":
        try:
            from win10toast import ToastNotifier

            title = f"{APP_NAME}: {severity.upper()}"
            message = f"Scanner {ip} hat {len(ports)} Ports angesprochen."
            threading.Thread(
                target=lambda: ToastNotifier().show_toast(
                    title, message, duration=5, threaded=True
                ),
                daemon=True,
            ).start()
        except Exception:
            # Desktop-Toast ist optional; Terminal und Dateien bleiben aktiv.
            pass

    if ENABLE_DESKTOP_NOTIFICATIONS and os.name != "nt" and shutil.which("notify-send"):
        title = f"{APP_NAME}: {severity.upper()}"
        message = f"Scanner {ip} hat {len(ports)} Ports angesprochen."
        try:
            subprocess.Popen(
                ["notify-send", "-u", "critical" if severity == "critical" else "normal", title, message],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except OSError:
            pass


def announce_scan(
    ip: str,
    ports: list[tuple[str, int]],
    seconds: float,
    severity: str = "warning",
) -> None:
    port_text = format_ports(ports)
    severity_text = {
        "warning": "WARNUNG",
        "alert": "ALARM",
        "critical": "KRITISCH",
    }.get(severity, severity.upper())
    with last_scan_ports_lock:
        last_scan_ports.update(ports)
    notify_scan(severity, ip, ports)
    # Logdatei: eine einzelne Zeile
    LOGGER.warning(
        "PORTSCAN %s | Scanner-IP=%s | %d Ports in %.0f s | %s",
        severity_text, ip, len(ports), seconds, port_text,
        extra={"route": "file"},
    )
    # Terminal: auffaellige Meldung
    banner = "\n".join([
        "=" * 64,
        f" !!! PORTSCAN {severity_text} - {APP_NAME} wird gerade gescannt !!!",
        f" Scanner-IP : {ip}",
        f" Ports      : {len(ports)} in {seconds:.0f} s ({port_text})",
        f" {tr('close_action')}",
        "=" * 64,
    ])
    LOGGER.warning("\n%s", banner, extra={"route": "console"})


SYN_DEDUPE_SECONDS = 5
_SYN_SEEN: dict[tuple[str, int], float] = {}
_SYN_LOCK = threading.Lock()


def note_contact(proto: str, port: int, ip: str, via: str = "accept") -> None:
    """Wird bei jeder Verbindung/jedem Paket aufgerufen.

    via="syn"    : ein SYN-Paket wurde mitgelesen (auch halboffene Scans)
    via="connect": eine vollstaendige TCP-Verbindung wurde angenommen
    Weitere Werte beschreiben FIN, NULL, XMAS, ACK, UDP oder ICMP.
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
    method_names = {
        "accept": "TCP-Connect",
        "connect": "TCP-Connect",
        "syn": "SYN",
        "udp": "UDP",
        "fin": "FIN",
        "null": "NULL",
        "xmas": "XMAS",
        "ack": "ACK",
        "icmp": "ICMP-Ping",
    }
    is_new, alert = TRACKER.record(ip, proto, port, method_names.get(via, via))
    if is_new:
        LOGGER.info(
            ">>> Zugriff von neuer IP: Scanner-IP=%s | erster Treffer: %s",
            ip, port_label(proto, port),
        )
    if alert:
        ports, seconds, severity = alert
        announce_scan(ip, ports, seconds, severity)


def log_summary() -> None:
    entries = TRACKER.summary()
    if not entries:
        LOGGER.info("Zusammenfassung: keine Zugriffe registriert")
        return
    LOGGER.info("Zusammenfassung der Zugriffe (%d IP-Adressen):", len(entries))
    for ip, info in sorted(entries, key=lambda item: -item[1]["hits"]):
        kind = "PORTSCAN" if info["scan"] else "Zugriff"
        LOGGER.info(
            "  Scanner-IP=%s | %s/%s | %d Zugriffe | %d Ports | Methoden: %s | %s",
            ip,
            kind,
            info["severity"].upper(),
            info["hits"],
            len(info["ports"]),
            ", ".join(info["methods"]) or "unbekannt",
            format_ports(info["ports"]),
        )


def write_daily_report() -> None:
    """Schreibt eine menschenlesbare und eine maschinenlesbare Tagesauswertung."""
    entries = TRACKER.summary()
    now = datetime.now()
    try:
        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        text_path = REPORT_DIR / f"scanner_falle_report_{now:%Y-%m-%d}.txt"
        json_path = REPORT_DIR / f"scanner_falle_report_{now:%Y-%m-%d}.json"
        lines = [
            f"{APP_NAME} - Tagesbericht",
            f"Erstellt: {now:%Y-%m-%d %H:%M:%S}",
            f"Scanner-IP-Adressen: {len(entries)}",
            "",
        ]
        json_entries = []
        for ip, info in sorted(entries, key=lambda item: -item[1]["hits"]):
            lines.extend([
                f"Scanner-IP: {ip}",
                f"Status: {'PORTSCAN' if info['scan'] else 'Zugriff'} / {info['severity'].upper()}",
                f"Zugriffe: {info['hits']}",
                f"Zeitraum: {info['first_seen']} bis {info['last_seen']}",
                f"Methoden: {', '.join(info['methods']) or 'unbekannt'}",
                f"Ports: {format_ports(info['ports'], limit=1000)}",
                "",
            ])
            json_entries.append({
                "ip": ip,
                **info,
                "ports": [{"protocol": proto, "port": port} for proto, port in info["ports"]],
            })
        text_path.write_text("\n".join(lines), encoding="utf-8")
        json_path.write_text(
            json.dumps(
                {"application": APP_NAME, "generated_at": now.isoformat(timespec="seconds"), "entries": json_entries},
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        LOGGER.info("Tagesbericht geschrieben: %s und %s", text_path, json_path, extra={"route": "file"})
    except OSError as error:
        LOGGER.error("Tagesbericht konnte nicht geschrieben werden: %s", error, extra={"route": "file"})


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
        listener_sockets.clear()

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
        return tr("port_busy")
    if code in (10049, errno.EADDRNOTAVAIL):
        return tr("ip_unavailable")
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
        listener_sockets.pop(sock, None)
    try:
        sock.close()
    except OSError:
        pass


def close_listener_ports(ports: list[tuple[str, int]]) -> int:
    """Schliesst nur Listener fuer die zuletzt erkannten Scan-Ports."""
    targets = set(ports)
    with server_sockets_lock:
        sockets = [
            sock for sock, identity in listener_sockets.items()
            if identity in targets
        ]
        for sock in sockets:
            server_sockets.discard(sock)
            listener_sockets.pop(sock, None)

    for sock in sockets:
        try:
            sock.close()
        except OSError:
            pass
    return len(sockets)


def close_saved_scan_ports() -> tuple[list[tuple[str, int]], int]:
    """Schliesst die gespeicherten Scan-Ports und leert den Aktionsstatus."""
    with last_scan_ports_lock:
        targets = sorted(last_scan_ports, key=lambda item: (item[1], item[0]))
    if not targets:
        return [], 0
    closed = close_listener_ports(targets)
    if closed:
        with last_scan_ports_lock:
            last_scan_ports.clear()
    return targets, closed


def is_expected_listener_close(error: OSError) -> bool:
    """Erkennt das normale Socket-Fehlerbild beim bewussten Schliessen."""
    code = getattr(error, "winerror", None) or getattr(error, "errno", None)
    return code in {10038, getattr(errno, "EBADF", 9), getattr(errno, "ENOTSOCK", 10038)}


def tcp_accept_loop(server: socket.socket, host: str, port: int) -> None:
    endpoint = format_endpoint(host, port)
    try:
        while not stop_event.is_set():
            try:
                conn, addr = server.accept()
            except socket.timeout:
                continue
            except OSError as error:
                if not stop_event.is_set() and not is_expected_listener_close(error):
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
            except OSError as error:
                if not stop_event.is_set() and not is_expected_listener_close(error):
                    LOGGER.exception("Listener auf %s/udp wurde unerwartet beendet", endpoint)
                break

            ip = addr[0]
            note_contact("udp", port, ip, via="udp")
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
                listener_sockets[sock] = (proto, port)
            opened.append((proto, family, host, port, sock))
            LOGGER.info(
                "Lausche auf %s/%s (%s)",
                format_endpoint(host, port), proto, service_name(proto, port),
                extra={"route": "file"},
            )

    return results, opened


# ----------------------------------------------------------------------
# Scan- und Host-Discovery-Erkennung (Raw-Socket)
# ----------------------------------------------------------------------
# Der nmap-Standardscan (-sS) baut keine vollstaendige Verbindung auf; accept()
# meldet sich dabei nie. Deshalb liest ein Raw-Socket zusaetzlich die
# ankommenden TCP-SYN- und UDP-Pakete mit. Das braucht Administrator- bzw.
# Root-Rechte; unter Windows wird dafuer je ein IPv4- und IPv6-Raw-Socket
# pro konkretem Interface verwendet.

def ipv4_header_offset(packet: bytes) -> int | None:
    """Findet den IPv4-Header in IP- oder Ethernet-Rohdaten."""
    if len(packet) >= 20 and packet[0] >> 4 == 4:
        return 0
    if len(packet) >= 34 and struct.unpack("!H", packet[12:14])[0] == 0x0800:
        return 14
    if (
        len(packet) >= 38
        and struct.unpack("!H", packet[12:14])[0] in (0x8100, 0x88A8, 0x9100)
        and struct.unpack("!H", packet[16:18])[0] == 0x0800
    ):
        return 18
    return None


def tcp_scan_type(flags: int) -> str | None:
    """Ordnet typische Nmap-TCP-Flags einem Scanprofil zu."""
    flags &= 0x3F
    if flags & 0x29 == 0x29 and not flags & 0x16:  # FIN + PSH + URG
        return "XMAS"
    if flags == 0:
        return "NULL"
    if flags & 0x02 and not flags & 0x10:  # SYN ohne ACK
        return "SYN"
    if flags & 0x01 and not flags & (0x02 | 0x04 | 0x10):
        return "FIN"
    if flags & 0x10 and not flags & (0x01 | 0x02 | 0x04):
        return "ACK"
    return None


def parse_ipv4_tcp(packet: bytes):
    """Gibt (Quell-IP, Ziel-IP, Zielport, TCP-Flags) zurueck."""
    offset = ipv4_header_offset(packet)
    if offset is None or len(packet) < offset + 40:
        return None
    header_len = (packet[offset] & 0x0F) * 4
    if header_len < 20 or packet[offset + 9] != 6 or len(packet) < offset + header_len + 14:
        return None
    if struct.unpack("!H", packet[offset + 6:offset + 8])[0] & 0x1FFF:  # Fragment
        return None
    src = socket.inet_ntoa(packet[offset + 12:offset + 16])
    dst = socket.inet_ntoa(packet[offset + 16:offset + 20])
    dport = struct.unpack(
        "!H", packet[offset + header_len + 2:offset + header_len + 4]
    )[0]
    flags = packet[offset + header_len + 13]
    return src, dst, dport, flags


def parse_ipv4_tcp_syn(packet: bytes):
    """Gibt (quell_ip, ziel_ip, ziel_port) fuer ein reines SYN zurueck."""
    parsed = parse_ipv4_tcp(packet)
    if parsed is None:
        return None
    src, dst, dport, flags = parsed
    if tcp_scan_type(flags) != "SYN":
        return None
    return src, dst, dport


def parse_ipv4_udp(packet: bytes):
    """Gibt (quell_ip, ziel_ip, ziel_port, datenlaenge) fuer UDP zurueck."""
    offset = ipv4_header_offset(packet)
    if offset is None or len(packet) < offset + 28:
        return None
    header_len = (packet[offset] & 0x0F) * 4
    if packet[offset + 9] != 17 or len(packet) < offset + header_len + 8:
        return None
    if struct.unpack("!H", packet[offset + 6:offset + 8])[0] & 0x1FFF:  # Fragment
        return None
    src = socket.inet_ntoa(packet[offset + 12:offset + 16])
    dst = socket.inet_ntoa(packet[offset + 16:offset + 20])
    dport = struct.unpack(
        "!H", packet[offset + header_len + 2:offset + header_len + 4]
    )[0]
    data_length = max(0, len(packet) - offset - header_len - 8)
    return src, dst, dport, data_length


def parse_ipv6_tcp(packet: bytes):
    """Gibt (Zielport, TCP-Flags) eines IPv6-TCP-Pakets zurueck.

    Windows liefert bei einem IPv6-Raw-Socket normalerweise nur den
    Transportteil ohne IPv6-Header. Der 40-Byte-Header wird ebenfalls
    akzeptiert, damit die Funktion auf anderen Systemen robuster ist.
    """
    has_header = len(packet) >= 60 and packet[0] >> 4 == 6
    offset = 40 if has_header else 0
    if len(packet) < offset + 20:
        return None
    if has_header and packet[6] != 6:
        return None
    return (
        struct.unpack("!H", packet[offset + 2:offset + 4])[0],
        packet[offset + 13],
    )


def parse_ipv6_tcp_syn(packet: bytes):
    """Gibt den Zielport eines reinen IPv6-SYN-Pakets zurueck."""
    parsed = parse_ipv6_tcp(packet)
    if parsed is None:
        return None
    dport, flags = parsed
    return dport if tcp_scan_type(flags) == "SYN" else None


def parse_ipv6_udp(packet: bytes):
    """Gibt (Zielport, Datenlaenge) eines IPv6-UDP-Pakets zurueck."""
    has_header = len(packet) >= 48 and packet[0] >> 4 == 6
    offset = 40 if has_header else 0
    if has_header and packet[6] != 17:
        return None
    if len(packet) < offset + 8:
        return None
    udp_length = struct.unpack("!H", packet[offset + 4:offset + 6])[0]
    if udp_length < 8 or udp_length > len(packet) - offset:
        return None
    dport = struct.unpack("!H", packet[offset + 2:offset + 4])[0]
    data_length = udp_length - 8
    return dport, data_length


def parse_ipv4_icmp_echo(packet: bytes):
    """Gibt Quell- und Ziel-IP fuer einen IPv4-Echo-Request zurueck."""
    offset = ipv4_header_offset(packet)
    if offset is None or len(packet) < offset + 28:
        return None
    header_len = (packet[offset] & 0x0F) * 4
    if header_len < 20 or packet[offset + 9] != 1:
        return None
    if len(packet) < offset + header_len + 8:
        return None
    if packet[offset + header_len] != 8 or packet[offset + header_len + 1] != 0:
        return None
    return (
        socket.inet_ntoa(packet[offset + 12:offset + 16]),
        socket.inet_ntoa(packet[offset + 16:offset + 20]),
    )


def parse_ipv6_icmp_echo(packet: bytes) -> bool:
    """Erkennt einen IPv6-Echo-Request (ICMPv6 Typ 128)."""
    has_header = len(packet) >= 48 and packet[0] >> 4 == 6
    offset = 40 if has_header else 0
    if len(packet) < offset + 8:
        return False
    if has_header and packet[6] != 58:
        return False
    return packet[offset] == 128 and packet[offset + 1] == 0


def same_endpoint(left: str, right: str) -> bool:
    """Vergleicht IPv4/IPv6-Adressen ohne IPv6-Scope-ID."""
    return left.split("%", 1)[0].lower() == right.split("%", 1)[0].lower()


def create_sniffer_socket(
    family: socket.AddressFamily,
    host: str,
    capture_protocol: int | None = None,
) -> socket.socket:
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
        # Linux liefert mit je einem Raw-Socket pro IP-Protokoll verlaessliche
        # TCP-, UDP- und ICMP-Ereignisse. IPPROTO_RAW ist zum Empfangen nicht
        # geeignet; deshalb wird der konkrete Protokolltyp uebergeben.
        protocol = capture_protocol
        if protocol is None:
            protocol = socket.IPPROTO_IP if family == socket.AF_INET else socket.IPPROTO_IPV6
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
        return tr("admin_root")
    return safe_text(str(error), 50)


def open_sniffers(addresses: list[tuple[socket.AddressFamily, str]]):
    """Gibt ([(familie, host, socket), ...], fehlertext_oder_None) zurueck."""
    hosts = sniffer_hosts(addresses)
    if not hosts:
        return [], tr("no_interface")

    sniffers: list[tuple[socket.AddressFamily, str, socket.socket, str]] = []
    error_text: str | None = None
    for family, host in hosts:
        if os.name == "nt":
            capture_plans = [(None, "alle IP-Protokolle")]
        elif family == socket.AF_INET:
            capture_plans = [
                (socket.IPPROTO_TCP, "TCP"),
                (socket.IPPROTO_UDP, "UDP"),
                (socket.IPPROTO_ICMP, "ICMP"),
            ]
        else:
            capture_plans = [
                (socket.IPPROTO_TCP, "TCP"),
                (socket.IPPROTO_UDP, "UDP"),
                (socket.IPPROTO_ICMPV6, "ICMPv6"),
            ]

        for capture_protocol, capture_name in capture_plans:
            try:
                sniffer = create_sniffer_socket(family, host, capture_protocol)
            except OSError as error:
                error_text = sniffer_error_text(error)
                LOGGER.error(
                    "Scan-Sniffer auf %s (%s) nicht moeglich: %s",
                    format_endpoint(host, 0), capture_name, error,
                    extra={"route": "file"},
                )
                continue
            with server_sockets_lock:
                server_sockets.add(sniffer)
            sniffers.append((family, host, sniffer, capture_protocol if os.name != "nt" else None))
            version = "IPv6" if family == socket.AF_INET6 else "IPv4"
            LOGGER.info(
                "Scan-Sniffer aktiv auf %s (%s, %s)", host, version, capture_name,
                extra={"route": "file"},
            )
    return sniffers, (None if sniffers else error_text)


def report_tcp_scan(ip: str, port: int, scan_type: str) -> None:
    via = scan_type.lower()
    note_contact("tcp", port, ip, via=via)
    if scan_type == "SYN":
        message = "SYN-Paket empfangen (Verbindungsversuch / SYN-Scan)"
    else:
        message = f"{scan_type}-Scan-Paket erkannt (TCP-Flags)"
    log_event("tcp", port, ip, message, route="file")
    print_event("tcp", port, ip, message, THEME["data"])


def report_syn(ip: str, port: int) -> None:
    """Kompatibilitaetswrapper fuer den bisherigen SYN-Aufruf."""
    report_tcp_scan(ip, port, "SYN")


def report_udp(ip: str, port: int, data_length: int) -> None:
    note_contact("udp", port, ip, via="udp")
    message = f"UDP-Paket erkannt (UDP-Scan/Probe, {data_length} bytes)"
    log_event("udp", port, ip, message, route="file")
    print_event("udp", port, ip, message, THEME["data"])


def report_icmp(ip: str, version: str) -> None:
    note_contact("icmp", 0, ip, via="icmp")
    message = f"ICMP-{version}-Echo-Request erkannt (Host-Discovery/Ping)"
    log_event("icmp", 0, ip, message, route="file")
    print_event("icmp", 0, ip, message, THEME["data"])


def sniff_loop(
    sniffer: socket.socket,
    family: socket.AddressFamily,
    host: str,
    open_ports: dict[str, set[int]],
    capture_protocol: str | None = None,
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

            if capture_protocol is not None:
                if family == socket.AF_INET:
                    if capture_protocol == "TCP":
                        tcp = parse_ipv4_tcp(packet)
                        if tcp is not None:
                            src, dst, dport, flags = tcp
                            scan_type = tcp_scan_type(flags)
                            if scan_type and dport in open_ports["tcp"]:
                                report_tcp_scan(src, dport, scan_type)
                    elif capture_protocol == "UDP":
                        udp = parse_ipv4_udp(packet)
                        if udp is not None:
                            src, dst, dport, data_length = udp
                            if dport in open_ports["udp"]:
                                report_udp(src, dport, data_length)
                    elif capture_protocol == "ICMP":
                        icmp = parse_ipv4_icmp_echo(packet)
                        if icmp is not None:
                            report_icmp(icmp[0], "v4")
                else:
                    src = peer[0]
                    if capture_protocol == "TCP":
                        tcp = parse_ipv6_tcp(packet)
                        if tcp is not None:
                            dport, flags = tcp
                            scan_type = tcp_scan_type(flags)
                            if scan_type and dport in open_ports["tcp"]:
                                report_tcp_scan(src, dport, scan_type)
                    elif capture_protocol == "UDP":
                        udp = parse_ipv6_udp(packet)
                        if udp is not None:
                            dport, data_length = udp
                            if dport in open_ports["udp"]:
                                report_udp(src, dport, data_length)
                    elif capture_protocol == "ICMPv6" and parse_ipv6_icmp_echo(packet):
                        report_icmp(src, "v6")
                continue

            if family == socket.AF_INET:
                tcp = parse_ipv4_tcp(packet)
                if tcp is not None:
                    src, dst, dport, flags = tcp
                    scan_type = tcp_scan_type(flags)
                    if (
                        scan_type is not None
                        and dport in open_ports["tcp"]
                        and (os.name != "nt" or same_endpoint(dst, host))
                    ):
                        report_tcp_scan(src, dport, scan_type)
                    continue

                udp = parse_ipv4_udp(packet)
                if udp is not None:
                    src, dst, dport, data_length = udp
                    if dport in open_ports["udp"] and (
                        os.name != "nt" or same_endpoint(dst, host)
                    ):
                        report_udp(src, dport, data_length)
                    continue

                icmp = parse_ipv4_icmp_echo(packet)
                if icmp is not None:
                    src, dst = icmp
                    if os.name != "nt" or same_endpoint(dst, host):
                        report_icmp(src, "v4")
                continue

            src = peer[0]
            udp = parse_ipv6_udp(packet)
            if udp is not None:
                dport, data_length = udp
                if dport in open_ports["udp"]:
                    report_udp(src, dport, data_length)
                continue
            if parse_ipv6_icmp_echo(packet):
                report_icmp(src, "v6")
                continue
            tcp = parse_ipv6_tcp(packet)
            if tcp is not None:
                dport, flags = tcp
                scan_type = tcp_scan_type(flags)
                if scan_type is not None and dport in open_ports["tcp"]:
                    report_tcp_scan(src, dport, scan_type)
    finally:
        if os.name == "nt":
            try:
                sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except (OSError, ValueError):
                pass
        remove_socket(sniffer)
        LOGGER.info("Scan-Sniffer auf %s beendet", host, extra={"route": "file"})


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
    print(paint(f" {tr('interfaces_title')}", THEME["info"], "bold"))
    print()
    print(f"   {paint('1)', THEME['ok'], 'bold')} {tr('all_interfaces')} ({all_text})")
    print(f"   {paint('2)', THEME['ok'], 'bold')} {tr('select_interfaces')}")
    print()

    while True:
        choice = input(paint(f" {tr('choice12')} ", THEME["info"], "bold")).strip()
        if choice == "1":
            return all_addresses, True
        if choice == "2":
            break
        print(paint(f" {tr('invalid12')}", THEME["alert"]))

    interfaces = list_interface_addresses()
    if not interfaces:
        print(paint(f" {tr('no_interfaces')}", THEME["alert"]))
        return all_addresses, True

    print()
    print(paint(f" {tr('available')}", THEME["info"], "bold"))
    for number, (fam, host, name) in enumerate(interfaces, start=1):
        version = "IPv6" if fam == socket.AF_INET6 else "IPv4"
        print(f"   {paint(f'{number})', THEME['ok'], 'bold')} {host:<28} {version}  {name}")
    print()

    while True:
        raw = input(paint(f" {tr('select_prompt')} ", THEME["info"], "bold"))
        selected = parse_selection(raw, interfaces)
        if selected:
            return selected, False
        print(paint(f" {tr('invalid_interface')}", THEME["alert"]))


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


def choose_excluded_ports() -> tuple[dict[str, list[int]], str]:
    """Entfernt eingegebene Ports aus der Gesamtliste."""
    print()
    print(paint(f" {tr('exclude_title')}", THEME["info"], "bold"))
    print(paint(f" {tr('exclude_help')}", THEME["data"]))
    print()
    while True:
        raw = input(paint(f" {tr('exclude_prompt')} ", THEME["info"], "bold"))
        try:
            excluded = parse_port_input(raw)
        except ValueError as error:
            print(paint(f" {error}", THEME["alert"]))
            continue

        excluded_sets = {proto: set(excluded[proto]) for proto in ("tcp", "udp")}
        remaining = {
            proto: [port for port in ALL_PORTS[proto] if port not in excluded_sets[proto]]
            for proto in ("tcp", "udp")
        }
        removed = sum(
            1 for proto in ("tcp", "udp")
            for port in ALL_PORTS[proto]
            if port in excluded_sets[proto]
        )
        if removed == 0:
            print(paint(f" {tr('exclude_no_match')}", THEME["alert"]))
            continue
        if not any(remaining.values()):
            print(paint(f" {tr('exclude_all')}", THEME["alert"]))
            continue
        return remaining, f"{tr('all_ports')} - {removed} {tr('excluded')}"


def choose_ports() -> tuple[dict[str, list[int]], str]:
    """Fragt beim Start nach den Ports. Rueckgabe: (ports, name_der_auswahl)."""
    def count(plan: dict[str, list[int]]) -> str:
        return f"{len(plan['tcp'])} TCP + {len(plan['udp'])} UDP"

    print()
    print(paint(f" {tr('ports_title')}", THEME["info"], "bold"))
    print()
    print(f"   {paint('1)', THEME['ok'], 'bold')} {tr('all_ports')} ({count(ALL_PORTS)})")
    print(f"   {paint('2)', THEME['ok'], 'bold')} {tr('common_ports')} ({count(MOST_USED_PORTS)})")
    print(f"   {paint('3)', THEME['ok'], 'bold')} {tr('custom_ports')}")
    print(f"   {paint('4)', THEME['ok'], 'bold')} {tr('exclude_ports')}")
    print()

    while True:
        choice = input(paint(f" {tr('choice1234')} ", THEME["info"], "bold")).strip()
        if choice == "1":
            return ALL_PORTS, "alle"
        if choice == "2":
            return MOST_USED_PORTS, "meistgenutzte"
        if choice == "3":
            break
        if choice == "4":
            return choose_excluded_ports()
        print(paint(f" {tr('invalid1234')}", THEME["alert"]))

    print()
    print(paint(f" {tr('examples')}", THEME["data"]))
    print(paint(f" {tr('port_prefix')}", THEME["data"]))
    print()
    while True:
        raw = input(paint(f" {tr('ports_prompt')} ", THEME["info"], "bold"))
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
    scope = tr("all_local") if all_interfaces else tr("selected")
    line = "=" * 64
    print()
    print(paint(line, bottom, "bold"))
    print(f" {tr('listen_on')}: {paint(hosts, THEME['ok'])} ({scope}, {families})")
    print(f" {tr('ports')}: {port_text}")
    print(f" {tr('log')}: {LOG_FILE}")
    print(f" {tr('extra')}: {CSV_LOG_FILE.name}, {JSON_LOG_FILE.name}")
    print(f" {tr('reports')}: {REPORT_DIR.name}\\")
    print(
        f" {tr('scan_levels')}: {tr('warning')} {SCAN_WARNING_PORTS}, "
        f"{tr('alarm')} {SCAN_ALERT_PORTS}, {tr('critical')} {SCAN_CRITICAL_PORTS} {tr('ports_word')}"
    )
    print(
        f" {tr('legend')}:      "
        f"{paint(tr('listening'), THEME['ok'])} | "
        f"{paint(tr('connection'), THEME['conn'])} | "
        f"{paint(tr('scanner_data'), THEME['data'])} | "
        f"{paint(tr('scan_alert'), THEME['alert'], 'bold')}"
    )
    print(f" {tr('stop')}:      Strg+C")
    print(paint(line, bottom, "bold"))


def print_sniffer_status(sniffers: list, error_text: str | None) -> None:
    if sniffers:
        interfaces = {(family, host) for family, host, _, _ in sniffers}
        families = []
        if any(family == socket.AF_INET for family, _, _, _ in sniffers):
            families.append("IPv4")
        if any(family == socket.AF_INET6 for family, _, _, _ in sniffers):
            families.append("IPv6")
        detail = " + ".join(families) or tr("unknown")
        if error_text:
            detail += f"; {tr('hint')}: {error_text}"
        print(paint(
            f" {tr('scan_icmp')}: {tr('active')} ({len(interfaces)} {tr('interfaces')}, {detail})",
            THEME["ok"],
        ))
        return
    print(paint(f" {tr('scan_icmp')}: {tr('inactive')} ({error_text})", THEME["data"], "bold"))
    print(f" {tr('no_sniffer_1')}")
    print(f" {tr('no_sniffer_2')}")


def print_port_table(results: dict[tuple[int, str], dict]) -> None:
    print()
    header = f" {tr('port'):<7}{tr('proto'):<7}{tr('service'):<20}{tr('mode'):<13}{tr('status')}"
    print(paint(header, THEME["info"], "bold"))
    print(paint(" " + "-" * 70, THEME["info"]))

    for (port, proto) in sorted(results):  # nach Portnummer, dann TCP vor UDP
        result = results[(port, proto)]
        fake = FAKE_SERVICES if proto == "tcp" else FAKE_UDP_SERVICES
        mode = tr("fake_service") if port in fake else tr("decoy")
        proto_color = "blue" if proto == "tcp" else "cyan"
        mode_color = "yellow" if port in fake else "magenta"
        service = service_name(proto, port)

        ok, fail = result["ok"], result["fail"]
        families = " + ".join(
            name for name, fam in (("IPv4", socket.AF_INET), ("IPv6", socket.AF_INET6))
            if any(f == fam for f, _ in ok)
        )
        if ok and not fail:
            text = f"{tr('running')} ({families}" + (f", {len(ok)} Adressen)" if len(ok) > len(families.split(" + ")) else ")")
            status = paint(text, THEME["ok"])
        elif ok:
            status = paint(
                f"{tr('partial')} ({len(ok)}/{len(ok) + len(fail)}): {fail[0]}", THEME["data"]
            )
        else:
            status = paint(f"{tr('error')}: {fail[0] if fail else tr('unknown')}", THEME["alert"], "bold")

        print(
            f" {paint(f'{port:<7}', proto_color, 'bold')}"
            f"{paint(f'{proto.upper():<7}', proto_color, 'bold')}"
            f"{paint(f'{service:<20}', proto_color)}"
            f"{paint(f'{mode:<13}', mode_color)}"
            f"{status}"
        )

    print(paint(" " + "-" * 70, THEME["info"]))


return_to_menu = threading.Event()


def console_control_loop() -> None:
    """Allow changing interfaces and ports without closing the program."""
    print(f" {tr('control_help_scan')}")
    while not stop_event.is_set():
        try:
            command = input(paint(f" {tr('control_prompt_scan')} ", THEME["info"], "bold")).strip().lower()
        except (EOFError, KeyboardInterrupt):
            return
        if command in {"m", "menu", "menue"}:
            return_to_menu.set()
            request_shutdown(signal.SIGINT, None)
            return
        if command in {"q", "quit", "exit"}:
            request_shutdown(signal.SIGINT, None)
            return
        if command in {"c", "close", "schliessen", "closeports"}:
            targets, closed = close_saved_scan_ports()
            if not targets:
                print(paint(f" {tr('no_scan_ports')}", THEME["data"]))
                continue
            if closed:
                print(paint(
                    f" {tr('ports_closed')}: {format_ports(targets)}",
                    THEME["ok"],
                ))
            else:
                print(paint(f" {tr('no_ports_closed')}", THEME["alert"]))
            continue
        print(paint(f" {tr('control_invalid_scan')}", THEME["alert"]))


def main() -> None:
    signal.signal(signal.SIGINT, request_shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, request_shutdown)
    try:
        choose_language()
        show_modern_intro()
        while True:
            stop_event.clear()
            return_to_menu.clear()
            with last_scan_ports_lock:
                last_scan_ports.clear()
            print_title()
            try:
                ask_clear_logs()
                addresses, all_interfaces = choose_addresses()
                ports, port_mode = choose_ports()
            except (KeyboardInterrupt, EOFError):
                print(f"\n {tr('aborted')}")
                break

            ipv6_missing = (
                all_interfaces and ENABLE_IPV6 and not any(f == socket.AF_INET6 for f, _ in addresses)
            )
            mode_label = {"alle": tr("all_ports"), "meistgenutzte": tr("common_ports"), "selbst gewaehlt": tr("custom_ports")}.get(port_mode, port_mode)
            port_text = f"{len(ports['tcp'])} TCP + {len(ports['udp'])} UDP ({mode_label})"
            print_details(addresses, all_interfaces, port_text)
            if ipv6_missing:
                LOGGER.warning(tr("ipv6_missing"))
            if not addresses:
                LOGGER.error(tr("no_address"))
                break

            results, opened = open_all_sockets(addresses, ports)
            print_port_table(results)
            print()
            if not opened:
                LOGGER.error(tr("no_port_open"))
                break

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
                    args=(sock, family, host, open_ports, capture_protocol),
                    name=f"sniffer-{host}",
                    daemon=True,
                )
                for family, host, sock, capture_protocol in sniffers
            ]
            for thread in listener_threads:
                thread.start()

            control_thread = threading.Thread(target=console_control_loop, daemon=True)
            control_thread.start()
            LOGGER.info("%s %s %s", APP_NAME, tr("started_on"), ", ".join(host for _, host in addresses))
            print(paint(f" {tr('wait_scanner')}", THEME["info"]))
            speak_ready_waiting()
            print()

            try:
                while not stop_event.wait(0.5):
                    pass
            except KeyboardInterrupt:
                request_shutdown(signal.SIGINT, None)
            finally:
                stop_event.set()
                close_server_sockets()
                for thread in listener_threads:
                    thread.join(timeout=2)
                log_summary()
                write_daily_report()
                LOGGER.info("%s %s", APP_NAME, tr("stopped"))

            if not return_to_menu.is_set():
                break
            print(f"\n {tr('back_menu')}\n")
    finally:
        executor.shutdown(wait=True, cancel_futures=True)


if __name__ == "__main__":
    main()
