"""Network Guard: a read-only scanner for devices you own or may test."""

import datetime
import ftplib
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import threading
import time
import warnings
from concurrent.futures import ThreadPoolExecutor, as_completed

import flet as ft
import requests

try:
    from adb_shell.adb_device import AdbDeviceTcp
    from adb_shell.auth.keygen import keygen
    from adb_shell.auth.sign_pythonrsa import PythonRSASigner
    from adb_shell.exceptions import DeviceAuthError

    HAS_ADB = True
except ImportError:
    HAS_ADB = False

# port: (name, severity, fix). These ports are checked by the quick scan.
PORTS = {
    21: ("FTP", "High", "Disable it and use SFTP."),
    22: ("SSH", "Medium", "Use keys and disable root login."),
    23: ("Telnet", "High", "Close it now."),
    53: ("DNS", "Low", "Do not expose it to the internet."),
    80: ("HTTP", "Medium", "Use HTTPS."),
    139: ("NetBIOS", "Medium", "Disable file sharing if you do not need it."),
    443: ("HTTPS", "Low", "Keep the device and its certificates updated."),
    445: ("SMB", "High", "Never expose it to the internet; disable SMBv1."),
    515: ("LPD", "Medium", "Restrict access to the printer."),
    554: ("RTSP", "Medium", "Set a strong camera password."),
    631: ("IPP", "Low", "Update the printer firmware."),
    1883: ("MQTT", "High", "Require a password for smart devices."),
    3306: ("MySQL", "High", "Bind it to localhost."),
    3389: ("RDP", "High", "Put it behind a VPN."),
    5000: ("UPnP/Web", "Medium", "Make sure it requires authentication."),
    5555: ("ADB", "High", "Turn off wireless debugging now."),
    5900: ("VNC", "High", "Set a strong password or close it."),
    8009: ("Cast", "Low", "Keep the device updated."),
    8080: ("HTTP-Alt", "Medium", "Enable strong authentication."),
    8443: ("HTTPS-Alt", "Low", "Enable strong authentication."),
    9100: ("Printer", "Medium", "Restrict access to the printer."),
    62078: ("iPhone-sync", "Low", "Keep iOS updated."),
}
# Extra names used by the deep scan.
EXTRA_PORTS = {
    25: ("SMTP", "Medium", "Do not allow open relaying."),
    110: ("POP3", "Medium", "Use the encrypted version."),
    111: ("RPCbind", "Medium", "Block it if NFS is not used."),
    135: ("MS-RPC", "Medium", "Block it with the firewall."),
    143: ("IMAP", "Medium", "Use the encrypted version."),
    465: ("SMTPS", "Low", "Keep it updated."),
    548: ("AFP", "Medium", "Restrict file sharing."),
    636: ("LDAPS", "Low", "Restrict access."),
    993: ("IMAPS", "Low", "Keep it updated."),
    995: ("POP3S", "Low", "Keep it updated."),
    1433: ("MSSQL", "High", "Restrict database access."),
    1723: ("PPTP", "High", "Replace PPTP with a modern VPN."),
    2049: ("NFS", "High", "Limit which hosts may mount shares."),
    5432: ("PostgreSQL", "High", "Bind it to localhost."),
    6379: ("Redis", "High", "Require a password and bind to localhost."),
    27017: ("MongoDB", "High", "Enable authentication."),
}
ALL_PORTS = {**EXTRA_PORTS, **PORTS}
DEEP_PORTS = sorted(set(range(1, 1025)) | set(ALL_PORTS))
HTTP_PORTS = (80, 443, 5000, 8080, 8443)
TLS_PORTS = (443, 465, 636, 993, 995, 8443)

LEVELS = {
    "High": ft.Colors.RED,
    "Medium": ft.Colors.ORANGE,
    "Low": ft.Colors.GREEN,
}
PORT_COST = {"High": 20, "Medium": 7, "Low": 1}
ISSUE_COST = {"High": 10, "Medium": 5, "Low": 1}

# Old Android dialog style
BLACK = "#000000"
TITLE_BAR = "#333333"
PANEL = "#404040"
BORDER = "#E6E6E6"
ORANGE = "#F7B500"
TRACK = "#808080"
MUTED = "#BBBBBB"

STORE = os.path.join(os.getenv("FLET_APP_STORAGE_DATA", "."), "known.json")
ADB_KEY = os.path.join(os.getenv("FLET_APP_STORAGE_DATA", "."), "adbkey")
NVD_ENV_KEY = os.getenv("NVD_API_KEY", "").strip()
MAX_CIDR_HOSTS = 1024
ADB_TIMEOUT = 10
CVE_CACHE_TTL = 7 * 24 * 3600  # 7 days
CVE_LOOKUPS_PER_SCAN = 5  # NVD limits requests made without an API key
CVE_LOOKUPS_WITH_KEY = 30
HISTORY_LIMIT = 10
STORE_LOCK = threading.Lock()
STATE_LOCK = threading.Lock()


def load_store():
    try:
        with open(STORE, encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def update_store(change):
    """Load, modify and save in one step so threads do not overwrite each other."""
    with STORE_LOCK:
        data = load_store()
        result = change(data)
        try:
            tmp_path = STORE + ".tmp"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.replace(tmp_path, STORE)
        except OSError:
            pass
        return result


# ---------- Device identification ----------


def normalize_mac(text):
    parts = re.split(r"[:-]", text)
    mac = ":".join(p.zfill(2) for p in parts).upper()
    if mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF") or mac.startswith("01:00:5E"):
        return ""
    return mac


def parse_arp(text):
    """Read 'IP ... MAC' lines from arp -a, ip neigh or /proc/net/arp."""
    table = {}
    for line in text.splitlines():
        ip = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
        mac = re.search(r"\b([0-9A-Fa-f]{1,2}(?:[:-][0-9A-Fa-f]{1,2}){5})\b", line)
        if ip and mac:
            value = normalize_mac(mac[1])
            if value:
                table[ip[1]] = value
    return table


def read_arp():
    """IP to MAC table. Empty when the system blocks it (usual on Android)."""
    try:
        with open("/proc/net/arp", encoding="utf-8") as f:
            table = parse_arp(f.read())
        if table:
            return table
    except OSError:
        pass
    for cmd in (["ip", "neigh"], ["arp", "-a"]):
        try:
            done = subprocess.run(
                cmd, capture_output=True, text=True, errors="ignore", timeout=5
            )
            table = parse_arp(done.stdout)
            if table:
                return table
        except (OSError, subprocess.SubprocessError):
            pass
    return {}


def is_random_mac(mac):
    return bool(mac) and mac[1] in "26AE"


def find_vendors(macs, stop):
    """Manufacturer names. Only the first half of each MAC is sent out."""
    cache = load_store().get("vendors", {})
    fresh = {}
    for mac in macs:
        prefix = mac[:8]
        if is_random_mac(mac) or prefix in cache or prefix in fresh:
            continue
        if stop.is_set() or len(fresh) >= 20:
            break
        try:
