import datetime
import ftplib
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import flet as ft
import requests

# المنفذ: (الاسم، الخطورة، الإصلاح)
PORTS = {
    21: ("FTP", "عالية", "عطّله واستعمل SFTP."),
    22: ("SSH", "متوسطة", "استعمل المفاتيح وعطّل دخول root."),
    23: ("Telnet", "عالية", "أغلقه فوراً."),
    53: ("DNS", "منخفضة", "لا تفتحه للإنترنت."),
    80: ("HTTP", "متوسطة", "استعمل HTTPS."),
    443: ("HTTPS", "منخفضة", "حدّث الجهاز وشهاداته."),
    445: ("SMB", "عالية", "لا تكشفه للإنترنت وعطّل SMBv1."),
    554: ("RTSP", "متوسطة", "ضع كلمة مرور قوية للكاميرا."),
    3306: ("MySQL", "عالية", "احصره على localhost."),
    3389: ("RDP", "عالية", "ضعه خلف VPN."),
    8080: ("HTTP-Alt", "متوسطة", "فعّل مصادقة قوية."),
    9100: ("Printer", "متوسطة", "قيّد الوصول للطابعة."),
    139: ("NetBIOS", "متوسطة", "عطّل مشاركة الملفات إن لم تحتجها."),
    515: ("LPD", "متوسطة", "قيّد الوصول للطابعة."),
    631: ("IPP", "منخفضة", "حدّث برنامج الطابعة."),
    1883: ("MQTT", "عالية", "فعّل كلمة مرور للأجهزة الذكية."),
    5000: ("UPnP/Web", "متوسطة", "تأكد من وجود مصادقة."),
    5555: ("ADB", "عالية", "عطّل التصحيح اللاسلكي فوراً."),
    5900: ("VNC", "عالية", "ضع كلمة مرور قوية أو أغلقه."),
    8009: ("Cast", "منخفضة", "أبق الجهاز محدّثاً."),
    8443: ("HTTPS-Alt", "منخفضة", "فعّل مصادقة قوية."),
    62078: ("iPhone-sync", "منخفضة", "أبق iOS محدّثاً."),
}
LEVELS = {
    "عالية": ft.Colors.RED,
    "متوسطة": ft.Colors.ORANGE,
    "منخفضة": ft.Colors.GREEN,
}
STORE = os.path.join(os.getenv("FLET_APP_STORAGE_DATA", "."), "known.json")
CVE_CACHE_TTL = 7 * 24 * 3600  # 7 أيام بالكاش


def load_store():
    try:
        with open(STORE, encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_store(data):
    try:
        with open(STORE, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
    except OSError:
        pass


def grab_banner(host, port):
    """يعيد (الحالة، تعريف الخدمة). الحالة: open أو closed أو none"""
    try:
        s = socket.create_connection((host, port), timeout=0.4)
    except ConnectionRefusedError:
        return "closed", ""
    except OSError:
        return "none", ""
    text = ""
    try:
        s.settimeout(1.2)
        if port in (443, 8443):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # للتعرف فقط، لا نرسل أي سر
            s = ctx.wrap_socket(s, server_hostname=host)
        if port in (80, 443, 8080, 8443):
            s.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
        if port in (21, 22, 80, 443, 8080, 8443):
            text = s.recv(512).decode(errors="ignore")
    except OSError:
        pass
    finally:
        s.close()
    if port in (80, 443, 8080, 8443):
        m = re.search(r"(?im)^server:\s*(.+)$", text)
        text = m.group(1) if m else ""
    text = re.sub(r"^SSH-[\d.]+-", "", text.strip())
    return "open", text.split("\n")[0][:60]


def check_tls(host, port=443):
    """فحص آمن لقراءة إعدادات TLS وشهادة الخادم دون أي استغلال"""
    issues = []
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=1.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                version = tls_sock.version() or ""
                if version in ("TLSv1", "TLSv1.1", "SSLv2", "SSLv3"):
                    issues.append(f"المنفذ {port}: يستخدم إصدار TLS قديم ({version}).")
                cert = tls_sock.getpeercert(binary_form=True)
                if cert:
                    # قراءة سريعة لتاريخ الانتهاء عبر مكتبة قياسية إن أمكن أو تنبيه عام
                    _ = cert
    except OSError:
        pass

    # محاولة ثانية للتحقق من صلاحية الشهادة فعلياً إذا كانت عامة أو موقعة
    vctx = ssl.create_default_context()
    vctx.check_hostname = False
    try:
        with socket.create_connection((host, port), timeout=1.5) as sock:
            with vctx.wrap_socket(sock, server_hostname=host) as vsock:
                cert = vsock.getpeercert()
                not_after = cert.get("notAfter") if cert else None
                if not_after:
                    try:
                        exp = datetime.datetime.strptime(
                            not_after, "%b %d %H:%M:%S %Y %Z"
                        ).replace(tzinfo=datetime.timezone.utc)
                        now = datetime.datetime.now(datetime.timezone.utc)
                        if exp < now:
                            issues.append(f"المنفذ {port}: شهادة TLS منتهية الصلاحية.")
                        elif (exp - now).days <= 14:
                            issues.append(
                                f"المنفذ {port}: شهادة TLS ستنتهي خلال {(exp - now).days} أيام."
                            )
                    except ValueError:
                        pass
    except ssl.SSLCertVerificationError:
        issues.append(f"المنفذ {port}: شهادة TLS غير موثوقة أو ذاتية التوقيع.")
    except OSError:
        pass
    return issues


def device_type(host, ports, names=()):
    text = " ".join(names).lower()
    for words, kind in (
        (("googlecast", "androidtv", " tv"), "تلفزيون / Cast"),
        (("ipp", "printer"), "طابعة"),
        (("airplay", "companion-link"), "جهاز Apple"),
        (("router", "gateway"), "راوتر"),
    ):
        if any(w in text for w in words):
            return kind
    if 5555 in ports:
        return "جهاز أندرويد (ADB مفتوح)"
    if 62078 in ports:
        return "iPhone / iPad"
    if 9100 in ports:
        return "طابعة"
    if 554 in ports:
        return "كاميرا"
    if 445 in ports or 3389 in ports:
        return "حاسوب"
    if host.endswith(".1") and (53 in ports or 80 in ports):
        return "راوتر"
    return "جهاز غير محدد"


def dns_name(data, i):
    """قراءة اسم من رد DNS مع دعم الضغط"""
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
    if m and m[2] == ip:  # لا نفتح إلا رابط الجهاز نفسه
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
    """أسماء تعلنها الأجهزة بنفسها عبر mDNS و SSDP"""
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
                s.sendto(
                    msg + struct.pack("!BHH", 0, 12, 0x8001),
                    ("224.0.0.251", 5353),
                )
            s.sendto(
                b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                b'MAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n',
                ("239.255.255.250", 1900),
            )
            stop = time.time() + 4
            while time.time() < stop:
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
    cost = {"عالية": 20, "متوسطة": 7, "منخفضة": 1}
    lost = sum(cost[PORTS[p][1]] for h in hosts for p in h["ports"] if p in PORTS)
    return max(0, 100 - lost)


def check_vulns(host, ports):
    """فحوص آمنة للقراءة فقط: لا تخمين ولا استغلال"""
    issues = []
    if 21 in ports:
        try:
            with ftplib.FTP() as f:
                f.connect(host, 21, timeout=2)
                f.login()  # دخول مجهول فقط
                issues.append("FTP يسمح بالدخول المجهول دون كلمة مرور.")
        except ftplib.all_errors:
            pass
    for p in (80, 8080):
        if p not in ports:
            continue
        try:
            r = requests.get(
                f"http://{host}:{p}/",
                timeout=2,
                allow_redirects=False,
                stream=True,
            )
            auth = r.headers.get("WWW-Authenticate", "").lower()
            if auth.startswith("basic"):
                issues.append(f"المنفذ {p}: كلمة المرور تُرسل دون تشفير.")
            elif r.status_code == 200 and b'type="password"' in next(
                r.iter_content(20000), b""
            ).lower():
                issues.append(f"المنفذ {p}: صفحة دخول دون HTTPS.")
            r.close()
        except requests.RequestException:
            pass
    if 443 in ports:
        issues.extend(check_tls(host, 443))
    if 8443 in ports:
        issues.extend(check_tls(host, 8443))
    if 23 in ports:
        issues.append("Telnet مفعّل: كل ما يُكتب يمكن التنصت عليه.")
    if 5555 in ports:
        issues.append("منفذ ADB مفتوح: قد يسمح بالتحكم في الجهاز.")
    return issues


def scan_host(host):
    states = {p: grab_banner(host, p) for p in PORTS}
    opened = {p: b for p, (st, b) in states.items() if st == "open"}
    alive = any(st != "none" for st, _ in states.values())
    return {
        "host": host,
        "alive": alive,
        "ports": opened,
        "issues": check_vulns(host, opened),
    }


def extract_service_version(banner):
    cleaned = re.sub(r"(?i)^(server:|banner:)\s*", "", banner.strip())
    m = re.search(
        r"([A-Za-z][A-Za-z0-9._-]{1,30})[/_ -]?v?(\d+\.\d+(?:\.\d+)?)",
        cleaned,
    )
    if not m:
        return None
    product = m.group(1).strip("_-")
    version = m.group(2)
    if product.lower() in ("http", "tls", "ssl"):
        return None
    return product, version


def find_cves(banner, cache):
    """بحث في قاعدة NVD مع كاش محلي لتقليل الطلبات"""
    parsed = extract_service_version(banner)
    if not parsed:
        return []
    product, version = parsed
    key = f"{product.lower()} {version}"
    now = time.time()
    cached = cache.get(key)
    if cached and (now - cached.get("ts", 0)) < CVE_CACHE_TTL:
        return cached.get("ids", [])
    try:
        r = requests.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"keywordSearch": key, "resultsPerPage": 3},
            timeout=8,
        )
        r.raise_for_status()
        ids = [v["cve"]["id"] for v in r.json().get("vulnerabilities", [])]
        cache[key] = {"ts": now, "ids": ids}
        return ids
    except (requests.RequestException, ValueError, KeyError):
        return cached.get("ids", []) if cached else []


def my_network():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            mine = s.getsockname()[0]
    except OSError:
        return None
    addr = ipaddress.ip_address(mine)
    if not addr.is_private or addr.is_loopback:
        return None
    return ipaddress.ip_network(f"{mine}/24", strict=False)


def new_devices(net, hosts):
    """يحفظ الأجهزة ويعيد التي لم تظهر من قبل"""
    data = load_store()
    old = set(data.get(str(net), []))
    data[str(net)] = sorted(old | set(hosts))
    save_store(data)
    return set(hosts) - old if old else set()


def shodan(ip, key):
    r = requests.get(
        f"https://api.shodan.io/shodan/host/{ip}",
        params={"key": key},
        timeout=10,
    )
    if r.status_code == 404:
        return {}
    if r.status_code == 401:
        raise ValueError("مفتاح Shodan غير صحيح.")
    if r.status_code == 429:
        raise ValueError("تم تجاوز حد طلبات Shodan.")
    r.raise_for_status()
    return {
        i["port"]: f"{i.get('product', '')} {i.get('version', '')}".strip()
        for i in r.json().get("data", [])
    }


def dot(color):
    return ft.Icon(ft.Icons.CIRCLE, color=color, size=12)


def card(controls):
    return ft.Card(
        content=ft.Container(padding=16, content=ft.Column(controls, spacing=6))
    )


def device_card(host, ports, is_new, show_closed, cves, names):
    rows = [
        ft.Text(
            f"{device_type(host, ports, names)}  •  {host}",
            size=17,
            weight=ft.FontWeight.BOLD,
        )
    ]
    if names:
        rows.append(ft.Text("الاسم: " + "، ".join(sorted(names)[:3]), size=13))
    if is_new:
        rows.append(ft.Text("⚠️ جهاز جديد على شبكتك", color=ft.Colors.AMBER))
    for p, banner in sorted(ports.items()):
        name, level, fix = PORTS.get(p, ("خدمة", "متوسطة", "تأكد أنها ضرورية."))
        rows.append(
            ft.Row([dot(ft.Colors.GREEN), ft.Text(f"{p} {name} — مفتوح")])
        )
        if banner:
            rows.append(ft.Text(banner, size=12, italic=True))
        rows.append(
            ft.Text(f"خطورة {level}: {fix}", color=LEVELS[level], size=13)
        )
        if cves.get(banner):
            rows.append(
                ft.Text(
                    "قد تتعلق بها (تحقق): " + ", ".join(cves[banner]),
                    size=12,
                    selectable=True,
                )
            )
    if show_closed:
        closed = [
            ft.Row([dot(ft.Colors.RED), ft.Text(str(p), size=12)], tight=True, spacing=4)
            for p in PORTS
            if p not in ports
        ]
        rows += [ft.Text("منافذ غير مفتوحة:", size=12), ft.Row(closed, wrap=True)]
    return card(rows)


def main(page: ft.Page):
    page.title = "حارس الشبكة"
    page.rtl = True
    page.scroll = ft.ScrollMode.AUTO
    page.theme_mode = ft.ThemeMode.DARK
    page.theme = page.dark_theme = ft.Theme(color_scheme_seed=ft.Colors.CYAN)
    page.appbar = ft.AppBar(title=ft.Text("حارس الشبكة"), center_title=True)

    ip_field = ft.TextField(
        label="عنوان IP (اتركه فارغاً لفحص شبكتك)", border_radius=16
    )
    key_field = ft.TextField(
        label="مفتاح Shodan (للعناوين العامة)",
        password=True,
        can_reveal_password=True,
        border_radius=16,
    )
    bar = ft.ProgressBar(value=0, visible=False)
    status = ft.Text("")
    out = ft.Column()

    report = []
    token_field = ft.TextField(
        label="Token البوت (اختياري)", password=True, border_radius=16
    )
    chat_field = ft.TextField(label="Chat ID", border_radius=16)

    def send_report():
        try:
            r = requests.post(
                f"https://api.telegram.org/bot{token_field.value.strip()}/sendMessage",
                data={
                    "chat_id": chat_field.value.strip(),
                    "text": "\n".join(report)[:4000],
                },
                timeout=10,
            )
            status.value = (
                "تم الإرسال" if r.ok else "رفض تليغرام: تحقق من البيانات"
            )
        except requests.RequestException:
            status.value = "تعذر الإرسال"
        page.update()

    def send_click(e):
        if not (report and token_field.value and chat_field.value):
            status.value = "افحص أولاً، ثم أدخل Token و Chat ID."
            page.update()
        else:
            page.run_thread(send_report)

    def show(hosts, fresh, show_closed, names=None):
        names = names or {}
        store = load_store()
        cve_cache = store.setdefault("cve_cache", {})
        cves = {}
        unique_banners = [
            b for h in hosts for b in h["ports"].values() if b and b not in cves
        ]
        # نفحص حتى 10 خدمات فريدة (النتائج المخبأة لا تستهلك حد NVD)
        fetched = 0
        for banner in unique_banners:
            parsed = extract_service_version(banner)
            cache_key = f"{parsed[0].lower()} {parsed[1]}" if parsed else None
            is_cached = bool(
                cache_key
                and cache_key in cve_cache
                and (time.time() - cve_cache[cache_key].get("ts", 0)) < CVE_CACHE_TTL
            )
            if not is_cached and fetched >= 10:
                cves[banner] = []
                continue
            if not is_cached:
                status.value = "البحث عن ثغرات معروفة..."
                page.update()
                fetched += 1
            cves[banner] = find_cves(banner, cve_cache)
        if fetched:
            save_store(store)

        out.controls = [
            device_card(
                h["host"],
                h["ports"],
                h["host"] in fresh,
                show_closed,
                cves,
                names.get(h["host"], ()),
            )
            for h in hosts
        ]
        for h, box in zip(hosts, out.controls):
            issues = list(h.get("issues", []))
            if "router UPnP" in names.get(h["host"], ()):
                issues.append("UPnP مفعّل في الراوتر: يُنصح بتعطيله.")
            h["issues"] = issues
            box.content.content.controls[1:1] = [
                ft.Text("🛑 " + i, color=ft.Colors.RED) for i in issues
            ]
        total = max(
            0, score(hosts) - 10 * sum(len(h["issues"]) for h in hosts)
        )
        report[:] = [f"حارس الشبكة - التقييم {total}/100"]
        for h in hosts:
            ports = ", ".join(map(str, sorted(h["ports"]))) or "لا شيء"
            kind = device_type(h["host"], h["ports"], names.get(h["host"], ()))
            report.append(f"{h['host']} | {kind} | المنافذ: {ports}")
            report.extend("  ! " + i for i in h["issues"])
        out.controls.insert(
            0,
            card(
                [
                    ft.Text(
                        f"تقييم تقريبي: {total}/100",
                        size=22,
                        color=ft.Colors.GREEN if total >= 80 else ft.Colors.ORANGE,
                    )
                ]
            ),
        )
        status.value = f"انتهى الفحص: {len(hosts)} جهاز"

    def work(text, key):
        try:
            if not text:
                net = my_network()
                if not net:
                    status.value = "اتصل بشبكة Wi-Fi المنزلية وأوقف VPN."
                    return
                hosts = []
                with ThreadPoolExecutor(max_workers=65) as pool:
                    names_job = pool.submit(discover)
                    jobs = [pool.submit(scan_host, str(h)) for h in net.hosts()]
                    total_jobs = len(jobs)
                    for i, job in enumerate(as_completed(jobs), 1):
                        r = job.result()
                        if r["alive"]:
                            hosts.append(r)
                        if i % 10 == 0:
                            bar.value = i / total_jobs
                            page.update()
                names = names_job.result()
                seen = {h["host"] for h in hosts}
                for ip in names:
                    try:
                        addr = ipaddress.ip_address(ip)
                    except ValueError:
                        continue
                    if ip not in seen and addr in net:
                        hosts.append({"host": ip, "alive": True, "ports": {}})
                hosts.sort(key=lambda h: ipaddress.ip_address(h["host"]))
                show(
                    hosts,
                    new_devices(net, [h["host"] for h in hosts]),
                    True,
                    names,
                )
                return
            ip = ipaddress.ip_address(text)
            if (
                ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_unspecified
            ):
                status.value = "هذا العنوان غير مدعوم."
            elif ip.is_private:
                r = scan_host(str(ip))
                show([r] if r["alive"] else [], set(), True)
            elif ip.is_global and key:
                data = shodan(ip, key)
                show([{"host": str(ip), "ports": data}], set(), False)
                status.value = "بيانات مسجلة من Shodan، وليست فحصاً لحظياً"
            else:
                status.value = "العنوان العام يحتاج مفتاح Shodan."
        except ValueError as err:
            status.value = str(err) or "عنوان أو رد غير صحيح."
        except requests.RequestException:
            status.value = "تعذر الاتصال بـ Shodan."
        finally:
            start_button.disabled = False
            bar.visible = False
            page.update()

    def start(e):
        report.clear()
        start_button.disabled = True
        bar.visible, bar.value = True, None
        status.value, out.controls = "جارٍ الفحص...", []
        page.update()
        page.run_thread(
            work,
            (ip_field.value or "").strip(),
            (key_field.value or "").strip(),
        )

    start_button = ft.FilledButton(
        "START", icon=ft.Icons.RADAR, on_click=start, height=56
    )
    page.add(
        ft.SafeArea(
            content=ft.Column(
                [
                    ip_field,
                    key_field,
                    start_button,
                    bar,
                    status,
                    out,
                    token_field,
                    chat_field,
                    ft.OutlinedButton(
                        "إرسال التقرير إلى تليغرام",
                        icon=ft.Icons.SEND,
                        on_click=send_click,
                    ),
                ],
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
                spacing=12,
            )
        )
    )


ft.run(main)
