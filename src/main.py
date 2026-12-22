import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor

import flet as ft
import requests

PORTS = {
    21: "FTP غير مشفر، استبدله بـ SFTP.",
    22: "SSH: عطّل دخول root واستخدم المفاتيح.",
    23: "Telnet غير مشفر، أغلقه فوراً.",
    53: "DNS: لا تتركه مفتوحاً للخارج.",
    80: "HTTP غير مشفر، فضّل HTTPS.",
    443: "HTTPS: حدّث الشهادات وأوقف TLS القديم.",
    445: "SMB: لا تكشفه للإنترنت.",
    3306: "MySQL: احصره على localhost.",
    3389: "RDP: ضعه خلف VPN.",
    8080: "منفذ ويب بديل: تأكد من وجود مصادقة قوية.",
}


def explain(port):
    return PORTS.get(port, "تأكد أن هذه الخدمة ضرورية ومحدّثة.")


def analyze(text, key):
    try:
        ip = ipaddress.ip_address(text.strip())
    except ValueError:
        return ["صيغة عنوان IP غير صحيحة."]
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return ["هذا النوع من العناوين غير مدعوم."]

    if ip.is_private:
        found = []
        for port in PORTS:
            try:
                with socket.create_connection((str(ip), port), timeout=0.4):
                    found.append(f"المنفذ {port}\n{explain(port)}")
            except OSError:
                pass
        return found or ["لم تظهر منافذ مفتوحة من القائمة المفحوصة."]

    if not ip.is_global:
        return ["هذا النوع من العناوين غير مدعوم."]
    if not key:
        return ["أدخل مفتاح Shodan لفحص العناوين العامة."]
    try:
        r = requests.get(f"https://api.shodan.io/shodan/host/{ip}",
                         params={"key": key}, timeout=10)
        if r.status_code == 404:
            return ["لا توجد بيانات لهذا العنوان في Shodan."]
        r.raise_for_status()
        items = r.json().get("data", [])
    except (requests.RequestException, ValueError):
        return ["تعذر الاستعلام من Shodan، تحقق من المفتاح والاتصال."]

    results = []
    for item in items:
        port = item.get("port")
        line = f"المنفذ {port} - {item.get('product', 'غير معروف')}\n{explain(port)}"
        cves = list(item.get("vulns") or [])
        if cves:
            line += "\nالثغرات: " + ", ".join(cves)
        results.append(line)
    return results or ["لا توجد منافذ مفهرسة."]


def open_ports(host):
    found = []
    for port in PORTS:
        try:
            with socket.create_connection((host, port), timeout=0.4):
                found.append(port)
        except OSError:
            pass
    return host, found


def scan_network():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))  # لا يرسل أي بيانات
            mine = s.getsockname()[0]
    except OSError:
        return ["تعذر معرفة عنوانك، اتصل بشبكة Wi-Fi."]

    # شبكات المنازل فقط، حتى لا نفحص شبكة مشغل الهاتف
    if ipaddress.ip_address(mine) not in ipaddress.ip_network("192.168.0.0/16"):
        return ["اتصل بشبكة Wi-Fi المنزلية وأوقف VPN."]

    net = ipaddress.ip_network(f"{mine}/24", strict=False)
    with ThreadPoolExecutor(max_workers=50) as pool:
        scanned = list(pool.map(open_ports, map(str, net.hosts())))

    results = []
    for host, ports in scanned:
        if ports:
            name = host + (" (هاتفك)" if host == mine else "")
            details = "\n".join(f"{p}: {explain(p)}" for p in ports)
            results.append(f"{name}\n{details}")
    return results or ["لم يظهر أي جهاز بمنافذ مفتوحة."]


def main(page: ft.Page):
    page.title = "محلل المنافذ"
    page.rtl = True
    page.scroll = ft.ScrollMode.AUTO

    ip = ft.TextField(label="عنوان IP", hint_text="192.168.0.1")
    key = ft.TextField(label="مفتاح Shodan (اختياري)", password=True,
                       can_reveal_password=True)
    out = ft.Column()

    def work(whole_network):
        try:
            if whole_network:
                lines = scan_network()
            else:
                lines = analyze(ip.value or "", (key.value or "").strip())
            out.controls = [
                ft.Card(content=ft.Container(padding=12, content=ft.Text(t)))
                for t in lines
            ]
        finally:
            button.disabled = network_button.disabled = False
            page.update()

    def start(whole_network):
        button.disabled = network_button.disabled = True
        out.controls = [ft.ProgressRing()]
        page.update()
        page.run_thread(work, whole_network)

    button = ft.Button("تحليل", on_click=lambda e: start(False))
    network_button = ft.Button("فحص شبكتي", on_click=lambda e: start(True))
    page.add(ft.SafeArea(content=ft.Column([ip, key, button, network_button, out])))


ft.run(main)
