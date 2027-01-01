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
    from adb_shell.auth.sign_pythonrsa import PythonRSASigner
    from adb_shell.auth.keygen import keygen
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
ADB_TIMEOUT = 10
CVE_CACHE_TTL = 7 * 24 * 3600  # 7 days
CVE_LOOKUPS_PER_SCAN = 5  # NVD limits requests made without an API key
HISTORY_LIMIT = 10
STORE_LOCK = threading.Lock()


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
            # write a temporary file first so a crash cannot corrupt the store
            with open(STORE + ".tmp", "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.replace(STORE + ".tmp", STORE)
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
            r = requests.get(f"https://api.macvendors.com/{prefix}", timeout=5)
            if r.status_code == 200:
                fresh[prefix] = r.text.strip()[:50]
            elif r.status_code == 404:
                fresh[prefix] = ""
            else:
                break
        except requests.RequestException:
            break
        time.sleep(1.1)  # the free service allows about one request a second
    if fresh:
        update_store(lambda d: d.setdefault("vendors", {}).update(fresh))
    cache.update(fresh)
    return {m: cache.get(m[:8], "") for m in macs if not is_random_mac(m)}


def issue(level, text, fix):
    return {"level": level, "text": text, "fix": fix}


def clean_banner(port, text):
    if text.startswith("HTTP/") or port in HTTP_PORTS:
        m = re.search(r"(?im)^server:\s*(.+)$", text)
        text = m.group(1) if m else ""
    text = re.sub(r"^SSH-[\d.]+-", "", text.strip())
    text = "".join(c for c in text.split("\n")[0] if c.isprintable())
    return text.strip()[:60]


def tls_context():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # identification only, no secrets are sent
    return ctx


def grab_banner(host, port, deep=False):
    """Return (state, banner). State is open, closed or none."""
    try:
        s = socket.create_connection((host, port), timeout=0.6 if deep else 0.4)
    except ConnectionRefusedError:
        return "closed", ""
    except OSError:
        return "none", ""
    text = ""
    request = b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n"
    try:
        s.settimeout(1.2)
        if port in TLS_PORTS:
            s = tls_context().wrap_socket(s, server_hostname=host)
        if port in HTTP_PORTS:
            s.sendall(request)
        if deep or port in HTTP_PORTS or port in (21, 22):
            try:
                text = s.recv(512).decode(errors="ignore")
            except socket.timeout:
                if deep and port not in HTTP_PORTS:  # silent service: try HTTP
                    s.sendall(request)
                    text = s.recv(512).decode(errors="ignore")
    except OSError:
        pass
    finally:
        s.close()
    return "open", clean_banner(port, text)


def accepts_old_tls(host, port, version):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx = tls_context()
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")  # allow legacy handshakes
            ctx.minimum_version = version
            ctx.maximum_version = version
        with socket.create_connection((host, port), timeout=1.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except (OSError, ValueError):
        return False


def check_tls(host, port):
    """Read TLS settings and the certificate. Nothing is exploited."""
    issues = []
    old = [
        name
        for name, version in (
            ("TLS 1.0", ssl.TLSVersion.TLSv1),
            ("TLS 1.1", ssl.TLSVersion.TLSv1_1),
        )
        if accepts_old_tls(host, port, version)
    ]
    if old:
        issues.append(
            issue(
                "Medium",
                f"Port {port}: accepts outdated {' and '.join(old)}.",
                "Allow only TLS 1.2 or newer.",
            )
        )
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    try:
        with socket.create_connection((host, port), timeout=1.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert() or {}
        if cert.get("notAfter"):
            days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
            if days <= 14:
                issues.append(
                    issue(
                        "Medium",
                        f"Port {port}: certificate expires in {days} days.",
                        "Renew the certificate.",
                    )
                )
    except ssl.SSLCertVerificationError as err:
        if "expired" in (err.verify_message or ""):
            issues.append(
                issue("Medium", f"Port {port}: certificate has expired.", "Renew it.")
            )
        else:
            issues.append(
                issue(
                    "Low",
                    f"Port {port}: certificate is untrusted or self-signed.",
                    "Normal on many home devices; otherwise install a trusted one.",
                )
            )
    except (OSError, ValueError):
        pass
    return issues


def check_smb1(host):
    """Offer only the SMBv1 dialect and see whether the server accepts it."""
    header = (
        b"\xffSMB\x72" + b"\x00" * 4 + b"\x18\x01\x28" + b"\x00" * 12
        + b"\xff\xff\x2f\x4b\x00\x00\x00\x00"
    )
    dialect = b"\x02NT LM 0.12\x00"
    body = header + b"\x00" + struct.pack("<H", len(dialect)) + dialect
    try:
        with socket.create_connection((host, 445), timeout=2) as s:
            s.sendall(struct.pack("!I", len(body)) + body)
            reply = s.recv(1024)
    except OSError:
        return False
    return (
        len(reply) >= 39
        and reply[4:8] == b"\xffSMB"
        and reply[36] > 0
        and reply[37:39] != b"\xff\xff"
    )


def check_redis(host):
    try:
        with socket.create_connection((host, 6379), timeout=2) as s:
            s.sendall(b"PING\r\n")
            return s.recv(64).startswith(b"+PONG")
    except OSError:
        return False


def check_web(host, port, deep):
    issues = []
    secure = port in TLS_PORTS
    scheme = "https" if secure else "http"
    try:
        # verify=False: the certificate is checked separately by check_tls
        with requests.get(
            f"{scheme}://{host}:{port}/",
            timeout=2,
            allow_redirects=False,
            stream=True,
            verify=False,
        ) as r:
            auth = r.headers.get("WWW-Authenticate", "").lower()
            body = next(r.iter_content(20000), b"").lower()
            headers = r.headers
            if not secure and auth.startswith("basic"):
                issues.append(
                    issue(
                        "High",
                        f"Port {port}: password is sent without encryption.",
                        "Use HTTPS for the login.",
                    )
                )
            elif not secure and r.status_code == 200 and b'type="password"' in body:
                issues.append(
                    issue(
                        "High",
                        f"Port {port}: login page without HTTPS.",
                        "Use HTTPS for the login.",
                    )
                )
            if not deep or r.status_code != 200:
                return issues
            missing = []
            if "X-Content-Type-Options" not in headers:
                missing.append("X-Content-Type-Options")
            if (
                "X-Frame-Options" not in headers
                and "frame-ancestors" not in headers.get("Content-Security-Policy", "")
            ):
                missing.append("frame protection")
            if secure and "Strict-Transport-Security" not in headers:
                missing.append("HSTS")
            if missing:
                issues.append(
                    issue(
                        "Low",
                        f"Port {port}: missing security headers ({', '.join(missing)}).",
                        "Update the firmware or add the headers.",
                    )
                )
            if re.search(r"\d+\.\d+", headers.get("Server", "")):
                issues.append(
                    issue(
                        "Low",
                        f"Port {port}: web server reveals its version.",
                        "Hide the version in the server settings.",
                    )
                )
    except (requests.RequestException, OSError):
        pass
    return issues


def check_vulns(host, ports, deep=False):
    """Read-only checks: no password guessing and no exploitation."""
    issues = []
    if 21 in ports:
        try:
            with ftplib.FTP() as f:
                f.connect(host, 21, timeout=2)
                f.login()  # anonymous login only
                issues.append(
                    issue(
                        "High",
                        "FTP allows anonymous login without a password.",
                        "Disable anonymous access.",
                    )
                )
        except ftplib.all_errors:
            pass
    for p in HTTP_PORTS:
        if p in ports:
            issues += check_web(host, p, deep)
    for p in TLS_PORTS:
        if p in ports:
            issues += check_tls(host, p)
    if 23 in ports:
        issues.append(
            issue("High", "Telnet is on: typed data can be intercepted.", "Disable it.")
        )
    if 5555 in ports:
        issues.append(
            issue(
                "High",
                "ADB port is open: it may allow control of the device.",
                "Turn off wireless debugging.",
            )
        )
    if deep and 445 in ports and check_smb1(host):
        issues.append(issue("High", "SMBv1 is enabled.", "Disable SMBv1."))
    if deep and 6379 in ports and check_redis(host):
        issues.append(
            issue("High", "Redis answers without a password.", "Set a password.")
        )
    return issues


def scan_host(host, stop=None):
    states = {}
    for p in PORTS:
        if stop and stop.is_set():
            break
        states[p] = grab_banner(host, p)
    opened = {p: b for p, (st, b) in states.items() if st == "open"}
    alive = any(st != "none" for st, _ in states.values())
    stopped = stop and stop.is_set()
    return {
        "host": host,
        "alive": alive,
        "ports": opened,
        "issues": [] if stopped else check_vulns(host, opened),
    }


def deep_scan(host, stop, progress):
    """Scan many more ports of one device and run extra checks."""

    def probe(port):
        return ("none", "") if stop.is_set() else grab_banner(host, port, deep=True)

    opened = {}
    with ThreadPoolExecutor(max_workers=50) as pool:
        jobs = {pool.submit(probe, p): p for p in DEEP_PORTS}
        for i, job in enumerate(as_completed(jobs), 1):
            state, banner = job.result()
            if state == "open":
                opened[jobs[job]] = banner
            progress(i, len(jobs))
    issues = [] if stop.is_set() else check_vulns(host, opened, deep=True)
    return opened, issues


def device_type(host, ports, names=()):
    text = " ".join(names).lower()
    for words, kind in (
        (("googlecast", "androidtv", " tv"), "TV / Cast"),
        (("ipp", "printer"), "Printer"),
        (("airplay", "companion-link"), "Apple device"),
        (("router", "gateway"), "Router"),
    ):
        if any(w in text for w in words):
            return kind
    if 5555 in ports:
        return "Android device (ADB open)"
    if 62078 in ports:
        return "iPhone / iPad"
    if 9100 in ports:
        return "Printer"
    if 554 in ports:
        return "Camera"
    if 445 in ports or 3389 in ports:
        return "Computer"
    if host.endswith(".1") and (53 in ports or 80 in ports):
        return "Router"
    return "Unknown device"


def dns_name(data, i):
    """Read a name from a DNS reply, including compressed names."""
    labels, end = [], None
    for _ in range(50):
        n = data[i]
        if n >= 192:
            end = end or i + 2
            i = ((n & 63) << 8) | data[i + 1]
        elif n:
            labels.append(data[i + 1 : i + 1 + n].decode(errors="ignore"))
            i += n + 1
        else:
            return labels, end or i + 1
    raise ValueError


def mdns_names(data):
    names = []
    q, a, b, c = struct.unpack("!4H", data[4:12])
    i = 12
    for _ in range(q):
        i = dns_name(data, i)[1] + 4
    for _ in range(a + b + c):
        i = dns_name(data, i)[1]
        kind, _cls, _ttl, size = struct.unpack("!HHIH", data[i : i + 10])
        i += 10
        if kind == 12:  # PTR
            labels = dns_name(data, i)[0]
            if len(labels) > 3:
                names.append(f"{labels[0]} ({labels[1].strip('_')})")
        i += size
    return names


def upnp_name(reply, ip):
    m = re.search(r"(?im)^location:\s*(http://([\d.]+)\S*)", reply)
    if m and m[2] == ip:  # only open the device's own link
        try:
            xml = requests.get(m[1], timeout=2, allow_redirects=False).text
            f = re.search(r"<friendlyName>([^<]{1,60})<", xml)
            if f:
                return f[1]
        except requests.RequestException:
            pass
    m = re.search(r"(?im)^server:\s*(.{1,60})", reply)
    return m[1].strip() if m else ""


def discover():
    """Names that devices announce themselves through mDNS and SSDP."""
    found, upnp = {}, {}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.5)
            for svc in (
                "_googlecast",
                "_airplay",
                "_ipp",
                "_printer",
                "_smb",
                "_companion-link",
                "_androidtvremote2",
                "_spotify-connect",
            ):
                msg = struct.pack("!6H", 0, 0, 1, 0, 0, 0)
                for part in (svc, "_tcp", "local"):
                    msg += bytes([len(part)]) + part.encode()
                s.sendto(msg + struct.pack("!BHH", 0, 12, 0x8001), ("224.0.0.251", 5353))
            s.sendto(
                b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                b'MAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n',
                ("239.255.255.250", 1900),
            )
            end = time.time() + 4
            while time.time() < end:
                try:
                    data, (ip, port) = s.recvfrom(4096)
                    ipaddress.ip_address(ip)
                    if port == 5353:
                        found.setdefault(ip, set()).update(mdns_names(data))
                    else:
                        upnp.setdefault(ip, data.decode(errors="ignore"))
                except (OSError, ValueError, IndexError, struct.error):
                    pass
    except OSError:
        pass
    for ip, reply in upnp.items():
        if "InternetGatewayDevice" in reply:
            found.setdefault(ip, set()).add("router UPnP")
        name = upnp_name(reply, ip)
        if name:
            found.setdefault(ip, set()).add(name)
    return found


def score(hosts):
    """Average of the per-device scores, so many devices do not sink it."""
    if not hosts:
        return 100
    totals = []
    for h in hosts:
        lost = sum(PORT_COST[ALL_PORTS[p][1]] for p in h["ports"] if p in ALL_PORTS)
        lost += sum(ISSUE_COST[i["level"]] for i in h["issues"])
        totals.append(max(0, 100 - lost))
    return round(sum(totals) / len(totals))


def extract_service_version(banner):
    cleaned = re.sub(r"(?i)^(server:|banner:)\s*", "", banner.strip())
    m = re.search(
        r"([A-Za-z][A-Za-z0-9._-]{1,30})[/_ -]?v?(\d+\.\d+(?:\.\d+)?)", cleaned
    )
    if not m:
        return None
    product, version = m.group(1).strip("_-"), m.group(2)
    if product.lower() in ("http", "tls", "ssl"):
        return None
    return product, version


def find_cves(banners, stop):
    """Look up banners in the NVD database, with a local cache."""
    cache = load_store().get("cve_cache", {})
    results, fresh, lookups = {}, {}, 0
    for banner in sorted(set(banners)):
        parsed = extract_service_version(banner)
        if not parsed:
            continue
        key = f"{parsed[0].lower()} {parsed[1]}"
        cached = fresh.get(key) or cache.get(key)
        if cached and time.time() - cached.get("ts", 0) < CVE_CACHE_TTL:
            results[banner] = cached.get("ids", [])
            continue
        if lookups >= CVE_LOOKUPS_PER_SCAN or stop.is_set():
            continue
        lookups += 1
        try:
            r = requests.get(
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"keywordSearch": key, "resultsPerPage": 3},
                timeout=8,
            )
            r.raise_for_status()
            ids = [v["cve"]["id"] for v in r.json().get("vulnerabilities", [])]
            fresh[key] = {"ts": time.time(), "ids": ids}
            results[banner] = ids
        except (requests.RequestException, ValueError, KeyError):
            results[banner] = cached.get("ids", []) if cached else []
    if fresh:
        update_store(lambda d: d.setdefault("cve_cache", {}).update(fresh))
    return results


# ---------- ADB ----------


def adb_signer():
    if not os.path.exists(ADB_KEY):
        keygen(ADB_KEY)
    with open(ADB_KEY) as f:
        priv = f.read()
    with open(ADB_KEY + ".pub") as f:
        pub = f.read()
    return PythonRSASigner(pub, priv)


def adb_open(host):
    """Return (device, needed_no_authorization)."""
    if not HAS_ADB:
        raise RuntimeError("Install adb-shell: pip install adb-shell")
    device = AdbDeviceTcp(host, 5555, default_transport_timeout_s=ADB_TIMEOUT)
    try:
        device.connect(auth_timeout_s=ADB_TIMEOUT)  # first try without any key
        return device, True
    except DeviceAuthError:
        device.close()
    device = AdbDeviceTcp(host, 5555, default_transport_timeout_s=ADB_TIMEOUT)
    # the owner has auth_timeout_s to tap "Allow" on the device's screen
    device.connect(rsa_keys=[adb_signer()], auth_timeout_s=30)
    return device, False


def adb_info(host):
    """Read basic identification properties. Nothing is installed or changed."""
    device, open_to_all = adb_open(host)
    try:
        props = {}
        for key, prop in (
            ("model", "ro.product.model"),
            ("brand", "ro.product.brand"),
            ("android", "ro.build.version.release"),
            ("patch", "ro.build.version.security_patch"),
        ):
            try:
                props[key] = device.shell(f"getprop {prop}").strip()
            except Exception:
                props[key] = ""
        props["unauthorized_ok"] = open_to_all
        return props
    finally:
        device.close()


def adb_disable_wireless(host):
    """Switch adbd back to USB mode, then check that port 5555 really closed."""
    device, _ = adb_open(host)
    try:
        # same request that "adb usb" sends; works without root
        device._service(b"usb", b"", decode=False)
    except Exception:
        pass  # the connection drops while adbd restarts
    finally:
        device.close()
    time.sleep(3)
    return grab_banner(host, 5555)[0] != "open"


# ---------- Network ----------


def my_ip():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return ""


def my_network():
    mine = my_ip()
    if not mine:
        return None
    addr = ipaddress.ip_address(mine)
    if not addr.is_private or addr.is_loopback:
        return None
    return ipaddress.ip_network(f"{mine}/24", strict=False)


def record_scan(net, hosts):
    """Save the scan. Return (new devices, changes since the previous scan)."""

    def change(data):
        key = str(net)
        now_ports = {h["host"]: sorted(h["ports"]) for h in hosts}
        known = set(data.get(key, []))
        data[key] = sorted(known | set(now_ports))
        new = set(now_ports) - known if known else set()
        history = data.setdefault("history", {}).setdefault(key, [])
        changes = {}
        if history:
            before = history[-1]["hosts"]
            for ip, ports in now_ports.items():
                if ip in before:
                    opened = sorted(set(ports) - set(before[ip]))
                    closed = sorted(set(before[ip]) - set(ports))
                    text = []
                    if opened:
                        text.append("opened " + ", ".join(map(str, opened)))
                    if closed:
                        text.append("closed " + ", ".join(map(str, closed)))
                    if text:
                        changes[ip] = "; ".join(text)
        stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
        history.append({"time": stamp, "network": key, "hosts": now_ports})
        del history[:-HISTORY_LIMIT]
        return new, changes

    return update_store(change)


def shodan(ip, key):
    r = requests.get(
        f"https://api.shodan.io/shodan/host/{ip}", params={"key": key}, timeout=10
    )
    if r.status_code == 404:
        return {}
    if r.status_code == 401:
        raise ValueError("Invalid Shodan key.")
    if r.status_code == 429:
        raise ValueError("Shodan request limit reached.")
    r.raise_for_status()
    return {
        i["port"]: f"{i.get('product', '')} {i.get('version', '')}".strip()
        for i in r.json().get("data", [])
    }


# ---------- Interface ----------


def box_shape():
    return ft.RoundedRectangleBorder(radius=6, side=ft.BorderSide(2, BORDER))


def panel(controls):
    return ft.Container(
        padding=14,
        bgcolor=PANEL,
        border=ft.Border.all(2, BORDER),
        border_radius=6,
        content=ft.Column(controls, spacing=6),
    )


def button_style():
    return ft.ButtonStyle(
        bgcolor="#D6D6D6",
        color=BLACK,
        shape=ft.RoundedRectangleBorder(radius=4),
    )


def button(text, on_click, icon=None, height=None):
    return ft.FilledButton(
        text, icon=icon, on_click=on_click, height=height, style=button_style()
    )


def field(label, **extra):
    return ft.TextField(
        label=label,
        border_radius=4,
        border_color=TRACK,
        focused_border_color=ORANGE,
        **extra,
    )


def dialog(title, content, actions):
    return ft.AlertDialog(
        modal=True,
        bgcolor=PANEL,
        shape=box_shape(),
        title=ft.Row(
            [
                ft.Icon(ft.Icons.ARROW_DROP_DOWN_CIRCLE, color=BORDER, size=32),
                ft.Text(title, size=22, expand=True),
            ]
        ),
        content=content,
        actions=actions,
    )


def main(page: ft.Page):
    page.title = "Network Guard"
    page.scroll = ft.ScrollMode.AUTO
    page.theme_mode = ft.ThemeMode.DARK
    page.theme = page.dark_theme = ft.Theme(color_scheme_seed=ORANGE)
    page.bgcolor = BLACK
    page.horizontal_alignment = ft.CrossAxisAlignment.CENTER
    page.appbar = ft.AppBar(
        title=ft.Text("Network Guard", size=18, color=MUTED, weight=ft.FontWeight.BOLD),
        bgcolor=TITLE_BAR,
        toolbar_height=44,
    )

    ip_field = field("IP address (leave empty to scan your network)")
    key_field = field(
        "Shodan key (public addresses only)", password=True, can_reveal_password=True
    )
    status = ft.Text("")
    out = ft.Column(spacing=10, horizontal_alignment=ft.CrossAxisAlignment.STRETCH)

    stop = threading.Event()
    state = {"hosts": [], "names": {}, "fresh": set(), "changes": {},
             "cves": {}, "quick": True, "summary": "", "macs": {}, "vendors": {}}

    # Loading dialog
    message = ft.Text("", size=17)
    progress_bar = ft.ProgressBar(
        value=0, color=ORANGE, bgcolor=TRACK, bar_height=20, border_radius=4
    )
    percent = ft.Text("", weight=ft.FontWeight.BOLD, color=MUTED)
    counter = ft.Text("", color=MUTED)

    def stop_click(e):
        stop.set()
        message.value = "Stopping, please wait..."
        stop_button.disabled = True
        page.update()

    stop_button = button("Stop", stop_click)
    loading = dialog(
        "Loading...",
        ft.Column(
            [
                ft.Divider(color=TRACK),
                message,
                progress_bar,
                ft.Row([percent, counter], spacing=12),
            ],
            tight=True,
            width=320,
        ),
        [stop_button],
    )

    def set_message(text, busy=False):
        if not stop.is_set():
            message.value = text
        if busy:  # unknown duration
            progress_bar.value, percent.value, counter.value = None, "", ""
        page.update()

    def set_progress(done, total):
        step = max(1, total // 50)
        if done % step and done != total:
            return
        progress_bar.value = done / total
        percent.value = f"{done * 100 // total}%"
        counter.value = f"{done}/{total}"
        page.update()

    def run_job(text, job, *args):
        """Show the loading dialog and run a job in the background."""
        stop.clear()
        stop_button.disabled = False
        message.value = text
        progress_bar.value, percent.value, counter.value = None, "", ""
        start_button.disabled = True
        page.show_dialog(loading)

        def wrapper():
            error, follow_up = None, None
            try:
                follow_up = job(*args)
            except ValueError as err:
                error = str(err) or "Invalid address or reply."
            except requests.RequestException:
                error = "Could not connect to the server."
            except RuntimeError as err:
                error = str(err)
            except Exception as err:  # never leave the dialog stuck
                error = f"Unexpected error: {type(err).__name__}"
            finally:
                if error:
                    status.value = error
                start_button.disabled = False
                page.pop_dialog()
                page.update()
            if follow_up:  # open it only after the loading dialog is closed
                follow_up()

        page.run_thread(wrapper)

    # Results
    def device_key(ip):
        """Names follow the MAC address; the IP is used only without one."""
        return state["macs"].get(ip, ip)

    def device_info(ip):
        devices = load_store().get("devices", {})
        if device_key(ip) in devices:
            return devices[device_key(ip)]
        # names saved by the old version: keep the name, not the trust
        old = devices.get(ip, {})
        return {"name": old.get("name", "")} if device_key(ip) != ip else old

    def label(h):
        info = device_info(h["host"])
        kind = device_type(h["host"], h["ports"], state["names"].get(h["host"], ()))
        vendor = state["vendors"].get(state["macs"].get(h["host"], ""), "")
        if kind == "Unknown device" and vendor:
            kind = f"{vendor} device"
        return info.get("name") or kind

    def rename(ip):
        info = device_info(ip)
        name = field("Device name", value=info.get("name", ""))
        trusted = ft.Checkbox(label="Trusted device", value=info.get("trusted", False))

        def save(e):
            entry = {"name": (name.value or "").strip()[:40], "trusted": bool(trusted.value)}
            update_store(lambda d: d.setdefault("devices", {}).update({device_key(ip): entry}))
            page.pop_dialog()
            render()

        page.show_dialog(
            dialog(
                ip,
                ft.Column([name, trusted], tight=True, width=320),
                [button("Cancel", lambda e: page.pop_dialog()), button("Save", save)],
            )
        )

    def show_adb_info(host, props):
        rows = [
            ft.Text(f"Model: {props['brand']} {props['model']}".strip()),
            ft.Text(f"Android: {props['android']}"),
            ft.Text(f"Security patch: {props['patch'] or 'unknown'}"),
        ]
        if props["unauthorized_ok"]:
            rows.append(
                ft.Text(
                    "⚠️ Danger: this device accepted the connection without "
                    "asking for authorization. Anyone on the network can do "
                    "the same.",
                    color=ft.Colors.RED,
                )
            )

        def disable(e):
            page.pop_dialog()
            run_job(f"Turning off wireless ADB on {host}...", adb_disable_job, host)

        page.show_dialog(
            dialog(
                "ADB device info",
                ft.Column(rows, tight=True, width=320),
                [
                    button("Close", lambda e: page.pop_dialog()),
                    button("Disable Wireless ADB", disable, icon=ft.Icons.BLOCK),
                ],
            )
        )

    def adb_connect_job(host):
        props = adb_info(host)
        status.value = f"Connected to {host} over ADB."
        return lambda: show_adb_info(host, props)

    def adb_disable_job(host):
        if adb_disable_wireless(host):
            status.value = f"Port 5555 on {host} is now closed."
        else:
            status.value = (
                f"ADB is STILL open on {host}. Turn off debugging in the "
                "device's Developer options."
            )

    def device_card(h):
        host, ports = h["host"], h["ports"]
        info = device_info(host)
        names = state["names"].get(host, ())
        mac = state["macs"].get(host, "")
        rows = [ft.Text(f"{label(h)}  •  {host}", size=17, weight=ft.FontWeight.BOLD)]
        if host == my_ip():
            rows.append(ft.Text("★ This device (running Network Guard)", color=ORANGE))
        elif host.endswith(".1"):
            rows.append(ft.Text("★ Probably your router", color=ORANGE))
        if mac:
            vendor = state["vendors"].get(mac) or "unknown maker"
            if is_random_mac(mac):
                vendor = "random (private) address"
            rows.append(ft.Text(f"MAC: {mac}  •  {vendor}", size=13, selectable=True))
        if names:
            rows.append(ft.Text("Announced: " + ", ".join(sorted(names)[:3]), size=13))
        if info.get("trusted"):
            rows.append(ft.Text("✔ Trusted", color=ft.Colors.GREEN))
        elif host in state["fresh"]:
            rows.append(ft.Text("⚠️ New device on your network", color=ft.Colors.AMBER))
        if host in state["changes"]:
            rows.append(
                ft.Text("Since last scan: " + state["changes"][host], color=ORANGE)
            )
        if h.get("deep"):
            rows.append(ft.Text("Deep scan done", color=ORANGE, size=13))
        for i in h["issues"]:
            rows.append(
                ft.Text(f"🛑 {i['level']}: {i['text']}", color=LEVELS[i["level"]])
            )
            rows.append(ft.Text("Fix: " + i["fix"], size=12, color=MUTED))
        for p, banner in sorted(ports.items()):
            name, level, fix = ALL_PORTS.get(
                p, ("Service", "Medium", "Make sure you need it.")
            )
            rows.append(ft.Text(f"● {p} {name}: open", color=ft.Colors.GREEN))
            if banner:
                rows.append(ft.Text(banner, size=12, italic=True))
            rows.append(ft.Text(f"{level} risk: {fix}", color=LEVELS[level], size=13))
            if state["cves"].get(banner):
                rows.append(
                    ft.Text(
                        "Possibly related (verify): " + ", ".join(state["cves"][banner]),
                        size=12,
                        selectable=True,
                    )
                )
        if state["quick"]:
            closed = [str(p) for p in PORTS if p not in ports]
            rows.append(
                ft.Text("Not open: " + ", ".join(closed), size=11, color=MUTED)
            )
        actions = [button("Rename", lambda e: rename(host))]
        if ipaddress.ip_address(host).is_private:
            actions.insert(
                0,
                button(
                    "Deep Scan",
                    lambda e: run_job(
                        f"Deep scanning {host}, please wait...", deep_job, host
                    ),
                    icon=ft.Icons.MANAGE_SEARCH,
                ),
            )
        if 5555 in ports:
            actions.append(
                button(
                    "ADB Connect",
                    lambda e: run_job(
                        f"Connecting to {host} over ADB...\n"
                        "Accept the prompt on the device's own screen.",
                        adb_connect_job,
                        host,
                    ),
                    icon=ft.Icons.ANDROID,
                )
            )
        rows.append(ft.Row(actions, wrap=True))
        return panel(rows)

    def render():
        hosts = state["hosts"]
        cards = []
        if hosts:
            total = score(hosts)
            color = ft.Colors.GREEN if total >= 80 else ft.Colors.ORANGE
            cards.append(
                panel([ft.Text(f"Approximate score: {total}/100", size=22, color=color)])
            )
        cards += [device_card(h) for h in hosts]
        out.controls = cards
        status.value = state["summary"]
        page.update()

    def show(hosts, quick, names=None, fresh=None, changes=None, summary="", macs=None):
        names = names or {}
        macs = macs or {}
        for h in hosts:
            h.setdefault("issues", [])
            if "router UPnP" in names.get(h["host"], ()):
                h["issues"].append(
                    issue("Medium", "UPnP is enabled on the router.", "Disable UPnP.")
                )
        set_message("Identifying devices...", busy=True)
        vendors = find_vendors(sorted(set(macs.values())), stop)
        set_message("Looking up known vulnerabilities...", busy=True)
        state.update(
            hosts=hosts,
            quick=quick,
            names=names,
            macs=macs,
            vendors=vendors,
            fresh=fresh or set(),
            changes=changes or {},
            cves=find_cves([b for h in hosts for b in h["ports"].values() if b], stop),
            summary=summary or f"Scan finished: {len(hosts)} device(s)",
        )
        if quick and macs == {} and hosts:
            state["summary"] += " (MAC addresses are not available on this system)"
        render()

    # Jobs
    def network_job():
        net = my_network()
        if not net:
            state.update(hosts=[], summary="Connect to your home Wi-Fi and turn off VPN.")
            render()
            return
        hosts = []
        with ThreadPoolExecutor(max_workers=65) as pool:
            names_job = pool.submit(discover)
            jobs = [pool.submit(scan_host, str(h), stop) for h in net.hosts()]
            for i, job in enumerate(as_completed(jobs), 1):
                result = job.result()
                if result["alive"]:
                    hosts.append(result)
                set_progress(i, len(jobs))
        names = names_job.result()
        macs = {ip: m for ip, m in read_arp().items() if ipaddress.ip_address(ip) in net}
        seen = {h["host"] for h in hosts}
        # devices that ignore the port scan but announce a name or appear in ARP
        for ip in set(names) | set(macs):
            if ip not in seen and ipaddress.ip_address(ip) in net:
                hosts.append({"host": ip, "alive": True, "ports": {}, "issues": []})
        if not any(h["host"] == my_ip() for h in hosts):
            hosts.append({"host": my_ip(), "alive": True, "ports": {}, "issues": []})
        hosts.sort(key=lambda h: ipaddress.ip_address(h["host"]))
        if stop.is_set():  # partial results are not saved to history
            show(hosts, True, names, summary="Scan stopped: partial results.", macs=macs)
        else:
            fresh, changes = record_scan(net, hosts)
            show(hosts, True, names, fresh, changes, macs=macs)

    def single_job(ip):
        result = scan_host(ip, stop)
        summary = "Scan stopped: partial results." if stop.is_set() else ""
        table = read_arp()
        show(
            [result] if result["alive"] else [],
            True,
            summary=summary,
            macs={ip: table[ip]} if ip in table else {},
        )

    def shodan_job(ip, key):
        data = shodan(ip, key)
        show(
            [{"host": ip, "ports": data}],
            False,
            summary="Stored Shodan data, not a live scan.",
        )

    def deep_job(host):
        opened, issues = deep_scan(host, stop, set_progress)
        if stop.is_set():
            status.value = "Deep scan stopped. Previous results were kept."
            return
        set_message("Looking up known vulnerabilities...", busy=True)
        for h in state["hosts"]:
            if h["host"] == host:
                h.update(ports=opened, issues=issues, deep=True)
                if "router UPnP" in state["names"].get(host, ()):
                    h["issues"].append(
                        issue("Medium", "UPnP is enabled on the router.", "Disable UPnP.")
                    )
        state["cves"].update(find_cves([b for b in opened.values() if b], stop))
        state["summary"] = f"Deep scan finished: {len(opened)} open port(s) on {host}"
        render()

    def start(e):
        text = (ip_field.value or "").strip()
        key = (key_field.value or "").strip()
        job, args, error = network_job, (), ""
        if text:
            try:
                ip = ipaddress.ip_address(text)
            except ValueError:
                error = "Invalid IP address."
            else:
                if ip.version != 4 or ip.is_loopback or ip.is_link_local \
                        or ip.is_multicast or ip.is_unspecified:
                    error = "This address is not supported."
                elif ip.is_private:
                    job, args = single_job, (str(ip),)
                elif ip.is_global and key:
                    job, args = shodan_job, (str(ip), key)
                else:
                    error = "A public address needs a Shodan key."
        if error:
            status.value = error
            page.update()
            return
        state.update(hosts=[], summary="")
        status.value, out.controls = "", []
        run_job("Scanning the network, please wait...", job, *args)

    # Report and history
    def report_text():
        lines = [
            f"Network Guard report - {datetime.datetime.now():%Y-%m-%d %H:%M}",
            f"Score: {score(state['hosts'])}/100",
            state["summary"],
        ]
        for h in state["hosts"]:
            ports = ", ".join(map(str, sorted(h["ports"]))) or "none"
            mac = state["macs"].get(h["host"], "unknown")
            lines.append(
                f"\n{h['host']} | {label(h)} | MAC: {mac} | open ports: {ports}"
            )
            for i in h["issues"]:
                lines.append(f"  ! {i['level']}: {i['text']} Fix: {i['fix']}")
            for banner in h["ports"].values():
                if state["cves"].get(banner):
                    ids = ", ".join(state["cves"][banner])
                    lines.append(f"  ? {banner}: possibly related {ids}")
        return "\n".join(lines)

    async def export_report(e):
        if not state["hosts"]:
            status.value = "Run a scan first."
            page.update()
            return
        content = report_text().encode("utf-8")
        try:
            path = await ft.FilePicker().save_file(
                file_name=f"network_report_{datetime.date.today()}.txt",
                src_bytes=content,
            )
            if path and not page.web and page.platform.is_desktop():
                with open(path, "wb") as f:
                    f.write(content)
            status.value = "Report saved." if path or page.web else "Export cancelled."
        except Exception as err:
            status.value = f"Could not save the report: {type(err).__name__}"
        page.update()

    def show_history(e):
        history = load_store().get("history", {})
        scans = sorted(
            (s for items in history.values() for s in items),
            key=lambda s: s["time"],
            reverse=True,
        )[:HISTORY_LIMIT]
        rows = []
        for s in scans:
            rows.append(
                ft.Text(
                    f"{s['time']}  •  {s['network']}  •  {len(s['hosts'])} device(s)",
                    weight=ft.FontWeight.BOLD,
                )
            )
            for ip, ports in s["hosts"].items():
                if ports:
                    rows.append(ft.Text(f"{ip}: {', '.join(map(str, ports))}", size=12))
        page.show_dialog(
            dialog(
                "History",
                ft.Column(
                    rows or [ft.Text("No saved scans yet.")],
                    scroll=ft.ScrollMode.AUTO,
                    width=320,
                    height=360,
                ),
                [button("Close", lambda e: page.pop_dialog())],
            )
        )

    start_button = button("START", start, icon=ft.Icons.RADAR, height=52)
    page.add(
        ft.SafeArea(
            content=ft.Container(
                width=560,  # same narrow layout on a computer and on a phone
                content=ft.Column(
                    [
                        ip_field,
                        key_field,
                        start_button,
                        ft.Row(
                            [
                                button("Export Report", export_report, icon=ft.Icons.SAVE),
                                button("History", show_history, icon=ft.Icons.HISTORY),
                            ],
                            wrap=True,
                        ),
                        ft.Text(
                            "Scan only devices you own or have permission to test.",
                            size=12,
                            color=MUTED,
                        ),
                        status,
                        out,
                    ],
                    horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
                    spacing=12,
                ),
            )
        )
    )


if __name__ == "__main__":
    # Opens in the browser on a computer and on Termux alike.
    # host=127.0.0.1: only this device can open the interface.
    ft.run(main, view=ft.AppView.WEB_BROWSER, host="127.0.0.1", port=8550)
