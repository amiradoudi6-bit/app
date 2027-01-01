"""Usage: python upgrade_network_guard.py network_guard.py
Writes network_guard_v2.py. The original file is not changed."""

import sys

EDITS = [
    # 1. version parsing
    (r'''{1,30})[/_ -]?v?''', r'''{1,30}?)[/_ -]?v?'''),
    # 2. printer detection
    ('(("ipp", "printer"), "Printer")', '(("(ipp)", "printer"), "Printer")'),
    # 3. keep a copy of a damaged store
    ('''    except (OSError, ValueError):
        return {}


def update_store''',
     '''    except OSError:
        return {}
    except ValueError:
        try:
            os.replace(STORE, STORE + ".bad")
        except OSError:
            pass
        return {}


def update_store'''),
    # 4. refresh the card after turning ADB off
    ('''        if adb_disable_wireless(host):
            status.value = f"Port 5555 on {host} is now closed."''',
     '''        if adb_disable_wireless(host):
            for h in state["hosts"]:
                if h["host"] == host:
                    h["ports"].pop(5555, None)
                    h["issues"] = [i for i in h["issues"]
                                   if not i["text"].startswith("ADB")]
            state["summary"] = f"Port 5555 on {host} is now closed."
            render()'''),
    # 5. deep scan covers all ports
    ("DEEP_PORTS = sorted(set(range(1, 1025)) | set(ALL_PORTS))",
     "DEEP_PORTS = range(1, 65536)"),
    ("ThreadPoolExecutor(max_workers=50)", "ThreadPoolExecutor(max_workers=200)"),
    # 6. private networks up to /20
    ("ThreadPoolExecutor(max_workers=65)", "ThreadPoolExecutor(max_workers=200)"),
    ("def network_job():", "def network_job(net=None):"),
    ("net = my_network()", "net = net or my_network()"),
    ('if not any(h["host"] == my_ip() for h in hosts):',
     'if (my_ip() and ipaddress.ip_address(my_ip()) in net\n'
     '                and not any(h["host"] == my_ip() for h in hosts)):'),
    ('field("IP address (leave empty to scan your network)")',
     'field("IP or network like 192.168.0.0/22 (empty: your network)")'),
    ('''        job, args, error = network_job, (), ""
        if text:''',
     '''        job, args, error = network_job, (), ""
        if "/" in text:
            try:
                net = ipaddress.ip_network(text, strict=False)
            except ValueError:
                net = None
            if (net and net.version == 4 and net.is_private and net.prefixlen >= 20
                    and not (net.is_loopback or net.is_link_local)):
                args = (net,)
            else:
                error = "Use a private network, /20 or smaller."
        elif text:'''),
    # 7. NVD API key
    ("CVE_LOOKUPS_PER_SCAN = 5",
     'NVD_KEY = os.getenv("NVD_API_KEY", "").strip()\n'
     "CVE_LOOKUPS_PER_SCAN = 50 if NVD_KEY else 5"),
    ("lookups += 1",
     "lookups += 1\n"
     "        if NVD_KEY and lookups > 1:\n"
     "            stop.wait(0.7)  # stay under the NVD rate limit"),
    ('params={"keywordSearch": key, "resultsPerPage": 3},',
     'params={"keywordSearch": key, "resultsPerPage": 3},\n'
     '                headers={"apiKey": NVD_KEY} if NVD_KEY else {},'),
    # 8. longer history, more vendors
    ("HISTORY_LIMIT = 10", "HISTORY_LIMIT = 100"),
    ("len(fresh) >= 20", "len(fresh) >= 200"),
]


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1], encoding="utf-8") as f:
        code = f.read()
    failed = []
    for number, (old, new) in enumerate(EDITS, 1):
        if code.count(old) != 1:
            failed.append(number)
        else:
            code = code.replace(old, new)
    if failed:
        sys.exit(f"Nothing written. Edits not matched: {failed}")
    compile(code, "network_guard_v2.py", "exec")  # syntax check
    with open("network_guard_v2.py", "w", encoding="utf-8") as f:
        f.write(code)
    print("Done: network_guard_v2.py")


if __name__ == "__main__":
    main()
