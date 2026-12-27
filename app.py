#!/usr/bin/env python3
"""Личная статистика сервера и VPN: сборщик + JSON + страница. Только stdlib."""
import hmac, ipaddress, json, os, re, secrets, socket, sqlite3, ssl, subprocess, sys, threading, time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).parent
DATA = Path(os.environ.get("VPNSTATS_DATA", "/var/lib/vpnstats"))
DB = DATA / "stats.db"
CURSOR = DATA / "journal.cursor"
NAMES = DATA / "names.json"  # необязательно: {"198.51.100.7": "Мой ноут"}
KEY = DATA / "access.key"  # секретный ключ входа; ссылка ?k=<ключ> ставит cookie на год
NFT = "vpnstats_acct"  # таблица nftables: per-IP счётчики байт в наборе clients
KEEP_DAYS = 30
ONLINE_SEC = 300
PUBLIC_IP = os.environ.get("VPNSTATS_PUBLIC_IP", "")
SPEED_BYTES = 25_000_000

VPNS = [
    {"id": "xray@xhttp", "name": "VLESS XHTTP", "proto": "VLESS + REALITY", "port": "8443/tcp", "tcp": 8443},
    {"id": "xray@xhttp-sni", "name": "VLESS SNI", "proto": "VLESS + REALITY", "port": "2053/tcp", "tcp": 2053},
    {"id": "hysteria", "name": "Hysteria", "proto": "Hysteria2", "port": "443/udp"},
    {"id": "hysteria-obfs", "name": "Hysteria obfs", "proto": "Hysteria2 Salamander", "port": "8445/udp"},
    {"id": "awg-quick@awg0", "name": "AmneziaWG", "proto": "AmneziaWG", "port": "28741/udp"},
    {"id": "telemt", "name": "Telegram WEB", "proto": "telemt", "port": "через nginx"},
]
SERVICES = ["nginx", "AdGuardHome", "warp-masque", "warpm-watchdog", "wg-quick@warp"]
EGRESS = {"Прямой": "eth0", "WARP MASQUE": "warpm", "WARP WireGuard": "warp"}
JOURNAL_UNITS = ["xray@xhttp", "xray@xhttp-sni", "hysteria", "hysteria-obfs"]

XRAY_RE = re.compile(r"from (?:tcp:|udp:)?(\[[^\]]+\]|[0-9.]+):\d+ accepted (?:tcp|udp):(\[[^\]]+\]|[^: ]+):(\d+)")
HY_ADDR_RE = re.compile(r'"addr": "(\[[^\]]+\]|[0-9.]+):\d+"')
HY_REQ_RE = re.compile(r'"reqAddr": "(\[[^\]]+\]|[^:"]+):(\d+)"')
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
IP_RE = re.compile(r"^[0-9.]+$|:")
TWO_PART_TLD = {"co.uk", "com.ru", "com.au", "co.jp", "com.tr", "com.br", "co.kr", "org.uk", "net.ru"}


# shortcut: только крупные сети; неизвестный IP остаётся как есть, для точности нужна база ASN
ORG_NETS = [(ipaddress.ip_network(n), o) for n, o in (
    ("17.0.0.0/8", "Apple"), ("2620:149::/32", "Apple"), ("2a01:b740::/32", "Apple"),
    ("151.101.0.0/16", "Fastly"), ("2a04:4e42::/32", "Fastly"), ("199.232.0.0/16", "Fastly"),
    ("23.0.0.0/12", "Akamai"), ("88.221.0.0/16", "Akamai"), ("2a02:26f0::/32", "Akamai"), ("2600:1400::/24", "Akamai"),
    ("91.108.0.0/16", "Telegram"), ("149.154.160.0/20", "Telegram"), ("2001:67c:4e8::/48", "Telegram"),
    ("142.250.0.0/15", "Google"), ("172.217.0.0/16", "Google"), ("216.58.192.0/19", "Google"), ("74.125.0.0/16", "Google"), ("2a00:1450::/32", "Google"),
    ("31.13.24.0/21", "Meta"), ("157.240.0.0/16", "Meta"), ("2a03:2880::/32", "Meta"),
    ("104.16.0.0/12", "Cloudflare"), ("172.64.0.0/13", "Cloudflare"), ("2606:4700::/32", "Cloudflare"),
    ("13.32.0.0/15", "Amazon"), ("52.84.0.0/15", "Amazon"),
)]


def ip_org(host):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    return next((f"{o} (по IP)" for n, o in ORG_NETS if ip.version == n.version and ip in n), None)


def parse_line(unit, msg):
    """Строка журнала -> (client_ip, host, port) | ("conn", ip, delta) | None."""
    msg = ANSI_RE.sub("", msg)
    if unit.startswith("xray"):
        m = XRAY_RE.search(msg)
        return (m[1].strip("[]"), m[2].strip("[]"), int(m[3])) if m else None
    addr = HY_ADDR_RE.search(msg)
    if not addr:
        return None
    ip = addr[1].strip("[]")
    if "client disconnected" in msg:
        return ("conn", ip, -1)
    if "client connected" in msg:
        return ("conn", ip, 1)
    req = HY_REQ_RE.search(msg)
    return (ip, req[1].strip("[]"), int(req[2])) if req else None


def base_domain(host):
    # shortcut: короткий список составных зон вместо Public Suffix List, редкие зоны склеятся
    if IP_RE.search(host):
        return host
    parts = host.lower().rstrip(".").split(".")
    n = 3 if ".".join(parts[-2:]) in TWO_PART_TLD else 2
    return ".".join(parts[-n:])


def run(*cmd, timeout=10):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout.strip()
    except (subprocess.TimeoutExpired, OSError):
        return ""


def db():
    con = sqlite3.connect(DB, timeout=10)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    DATA.mkdir(parents=True, exist_ok=True)
    with db() as c:
        c.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS hits(day TEXT, ip TEXT, vpn TEXT, host TEXT, n INT, last INT, PRIMARY KEY(day,ip,vpn,host));
        CREATE TABLE IF NOT EXISTS clients(ip TEXT, vpn TEXT, first INT, last INT, n INT, reconnects INT DEFAULT 0, PRIMARY KEY(ip,vpn));
        CREATE TABLE IF NOT EXISTS recent(ts INT, ip TEXT, vpn TEXT, host TEXT);
        CREATE TABLE IF NOT EXISTS net(ts INT PRIMARY KEY, rx REAL, tx REAL);
        CREATE TABLE IF NOT EXISTS probes(ts INT, name TEXT, ms REAL);
        CREATE TABLE IF NOT EXISTS speed(ts INT, name TEXT, mbps REAL);
        CREATE TABLE IF NOT EXISTS ptr(ip TEXT PRIMARY KEY, name TEXT);
        CREATE TABLE IF NOT EXISTS cbytes(ts INT, ip TEXT, b INT);
        CREATE INDEX IF NOT EXISTS probes_ts ON probes(ts);
        CREATE INDEX IF NOT EXISTS recent_ts ON recent(ts);
        CREATE INDEX IF NOT EXISTS cbytes_ts ON cbytes(ts);
        """)


def collect_journal():
    args = ["journalctl", "-o", "json", "--no-pager", f"--cursor-file={CURSOR}"]
    for u in JOURNAL_UNITS:
        args += ["-u", u]
    if not CURSOR.exists():
        args += ["--since", "24 hours ago"]
    out = run(*args, timeout=60)
    with db() as c:
        for line in out.splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            msg = e.get("MESSAGE", "")
            if isinstance(msg, list):  # journald отдаёт байтами строки с ANSI
                msg = bytes(msg).decode("utf-8", "replace")
            unit = e.get("_SYSTEMD_UNIT", "").removesuffix(".service")
            parsed = parse_line(unit, msg)
            if not parsed:
                continue
            ts = int(e["__REALTIME_TIMESTAMP"]) // 1_000_000
            if parsed[0] == "conn":
                c.execute("""INSERT INTO clients VALUES(?,?,?,?,0,?) ON CONFLICT(ip,vpn) DO UPDATE SET
                             last=max(last,excluded.last), reconnects=reconnects+excluded.reconnects""",
                          (parsed[1], unit, ts, ts, int(parsed[2] < 0)))
                continue
            ip, host, port = parsed
            if host == PUBLIC_IP or host in ("127.0.0.1", "localhost"):
                continue  # SSH и служебное через сам сервер, это не сайт
            host = base_domain(host)
            day = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")
            c.execute("""INSERT INTO hits VALUES(?,?,?,?,1,?) ON CONFLICT(day,ip,vpn,host) DO UPDATE SET
                         n=n+1, last=max(last,excluded.last)""", (day, ip, unit, host, ts))
            c.execute("""INSERT INTO clients VALUES(?,?,?,?,1,0) ON CONFLICT(ip,vpn) DO UPDATE SET
                         last=max(last,excluded.last), n=n+1""", (ip, unit, ts, ts))
            c.execute("INSERT INTO recent VALUES(?,?,?,?)", (ts, ip, unit, host))


def resolve_ptr(limit=25):
    """IP без SNI в логах превращаем в имя через обратный DNS, медленно и с кэшем."""
    with db() as c:
        ips = [r[0] for r in c.execute("""SELECT host FROM hits WHERE host NOT LIKE '%.%.%.%' OR host GLOB '[0-9]*.[0-9]*.[0-9]*.[0-9]*'
                                          GROUP BY host ORDER BY sum(n) DESC""")
               if IP_RE.search(r[0])]
        done = {r[0] for r in c.execute("SELECT ip FROM ptr")}
        for ip in [i for i in ips if i not in done][:limit]:
            line = run("getent", "hosts", ip, timeout=2)
            name = line.split()[1] if len(line.split()) > 1 else ""
            c.execute("INSERT OR REPLACE INTO ptr VALUES(?,?)", (ip, base_domain(name) if name else ""))


def nft_json(*args):
    try:
        return json.loads(run("nft", "-j", *args))["nftables"]
    except ValueError:
        return []


def acct_counters():
    """{ip: байт} из per-element счётчиков nftables."""
    for obj in nft_json("list", "set", "inet", NFT, "clients"):
        s = obj.get("set")
        if s:
            return {e["elem"]["val"]: e["elem"].get("counter", {}).get("bytes", 0) for e in s.get("elem", [])}
    return {}


def acct_setup():
    if run("nft", "list", "table", "inet", NFT):
        return
    run("nft", "add", "table", "inet", NFT)
    run("nft", "add", "set", "inet", NFT, "clients", "{", "type", "ipv4_addr;", "flags", "dynamic;", "counter;", "}")
    for chain, hook in (("in", "input"), ("out", "output"), ("fwd", "forward")):
        run("nft", "add", "chain", "inet", NFT, chain, "{", "type", "filter", "hook", hook, "priority", "-150;", "policy", "accept;", "}")
    run("nft", "add", "rule", "inet", NFT, "in", "ip", "saddr", "@clients")
    run("nft", "add", "rule", "inet", NFT, "out", "ip", "daddr", "@clients")
    run("nft", "add", "rule", "inet", NFT, "fwd", "ip", "saddr", "@clients")
    run("nft", "add", "rule", "inet", NFT, "fwd", "ip", "daddr", "@clients")


COUNTERS = {}


def counter_deltas(prev, cur):
    """Прирост байт по IP; новый IP даёт 0 (только база), сброс счётчика даёт текущее значение."""
    return {ip: (v - prev[ip] if v >= prev[ip] else v) if ip in prev else 0 for ip, v in cur.items()}


def sample_traffic():
    global COUNTERS
    acct_setup()
    now = int(time.time())
    with db() as c:
        # shortcut: IPv6-клиентов не учитываем, набор ipv4_addr
        ips = [r[0] for r in c.execute("SELECT DISTINCT ip FROM clients WHERE last>? AND ip NOT LIKE '%:%'",
                                        (now - KEEP_DAYS * 86400,))]
    cur = acct_counters()
    for ip in ips:
        if ip not in cur:
            run("nft", "add", "element", "inet", NFT, "clients", "{", ip, "}")
            cur[ip] = 0
    delta = counter_deltas(COUNTERS, cur)
    COUNTERS = cur
    rows = [(now, ip, b) for ip, b in delta.items() if b > 0]
    if rows:
        with db() as c:
            c.executemany("INSERT INTO cbytes VALUES(?,?,?)", rows)


def traffic_series(ip):
    now = int(time.time())
    since = now - KEEP_DAYS * 86400
    with db() as c:
        rows = c.execute("SELECT ts, b FROM cbytes WHERE ip=? AND ts>?", (ip, since)).fetchall()
        by_day = dict(c.execute("SELECT strftime('%Y-%m-%d', ts, 'unixepoch'), sum(b) FROM cbytes WHERE ip=? AND ts>? GROUP BY 1",
                                (ip, since)).fetchall())
    hours = [0] * 24
    for ts, b in rows:
        h = (now - ts) // 3600
        if h < 24:
            hours[23 - h] += b
    days = []
    for i in range(KEEP_DAYS - 1, -1, -1):
        d = datetime.fromtimestamp(now - i * 86400, timezone.utc).strftime("%Y-%m-%d")
        days.append({"d": d, "b": by_day.get(d, 0)})
    return {"hours": hours, "days": days, "total": sum(by_day.values())}


def net_bytes():
    for line in Path("/proc/net/dev").read_text().splitlines():
        if line.strip().startswith("eth0:"):
            f = line.split(":")[1].split()
            return int(f[0]), int(f[8])
    return 0, 0


LAST_NET = [time.time(), *net_bytes()]
LAST_CPU = [0, 0]


def sample_net():
    now = time.time()
    rx, tx = net_bytes()
    dt = max(now - LAST_NET[0], 1)
    rate = ((rx - LAST_NET[1]) * 8 / dt / 1e6, (tx - LAST_NET[2]) * 8 / dt / 1e6)
    LAST_NET[:] = [now, rx, tx]
    with db() as c:
        c.execute("INSERT OR REPLACE INTO net VALUES(?,?,?)", (int(now), round(rate[0], 2), round(rate[1], 2)))


def probe_egress():
    now = int(time.time())
    with db() as c:
        for name, iface in EGRESS.items():
            out = run("curl", "-so", "/dev/null", "-m", "6", "--interface", iface, "-w", "%{http_code} %{time_total}",
                      "https://1.1.1.1/cdn-cgi/trace", timeout=8)
            code, _, t = out.partition(" ")
            c.execute("INSERT INTO probes VALUES(?,?,?)", (now, name, float(t) * 1000 if code == "200" else None))


def speedtest():
    now = int(time.time())
    with db() as c:
        for name, iface in (("Прямой", "eth0"), ("WARP MASQUE", "warpm")):
            out = run("curl", "-so", "/dev/null", "-m", "12", "--interface", iface, "-w", "%{speed_download}",
                      f"https://speed.cloudflare.com/__down?bytes={SPEED_BYTES}", timeout=15)
            c.execute("INSERT INTO speed VALUES(?,?,?)", (now, name, round(float(out or 0) * 8 / 1e6, 1)))


def cleanup():
    day = datetime.fromtimestamp(time.time() - KEEP_DAYS * 86400, timezone.utc).strftime("%Y-%m-%d")
    week = int(time.time()) - 7 * 86400
    with db() as c:
        c.execute("DELETE FROM hits WHERE day<?", (day,))
        c.execute("DELETE FROM clients WHERE last<?", (int(time.time()) - KEEP_DAYS * 86400,))
        c.execute("DELETE FROM recent WHERE rowid NOT IN (SELECT rowid FROM recent ORDER BY ts DESC LIMIT 20000)")
        for t in ("net", "probes", "speed"):
            c.execute(f"DELETE FROM {t} WHERE ts<?", (week,))
        c.execute("DELETE FROM cbytes WHERE ts<?", (int(time.time()) - KEEP_DAYS * 86400,))
        active = {r[0] for r in c.execute("SELECT DISTINCT ip FROM clients")}
    if active:
        for ip in acct_counters():
            if ip not in active:
                run("nft", "delete", "element", "inet", NFT, "clients", "{", ip, "}")


def every(sec, fn):
    def loop():
        while True:
            try:
                fn()
            except Exception as e:  # сбой одного замера не должен гасить остальные
                print(f"{fn.__name__}: {e!r}", file=sys.stderr, flush=True)
            time.sleep(sec)
    threading.Thread(target=loop, daemon=True).start()


def cert_days():
    out = {}
    for p in Path("/etc/letsencrypt/live").glob("*/fullchain.pem"):
        end = run("openssl", "x509", "-enddate", "-noout", "-in", str(p)).split("=")[-1]
        if end:
            out[p.parent.name] = int((ssl.cert_time_to_seconds(end) - time.time()) // 86400)
    return out


def cpu_percent():
    v = list(map(int, Path("/proc/stat").read_text().split("\n")[0].split()[1:8]))
    total, idle = sum(v), v[3] + v[4]
    dt, di = total - LAST_CPU[0], idle - LAST_CPU[1]
    LAST_CPU[:] = [total, idle]
    return round(100 * (1 - di / dt), 1) if dt else 0


def system():
    mem = {l.split(":")[0]: int(l.split()[1]) for l in Path("/proc/meminfo").read_text().splitlines()}
    st = os.statvfs("/")
    swap = mem["SwapTotal"] - mem["SwapFree"]
    return {
        "cpu": cpu_percent(), "load": os.getloadavg()[0],
        "mem_used": mem["MemTotal"] - mem["MemAvailable"], "mem_total": mem["MemTotal"],
        "swap_used": swap, "swap_total": mem["SwapTotal"],
        "disk_free": st.f_bavail * st.f_frsize, "disk_total": st.f_blocks * st.f_frsize,
        "uptime": float(Path("/proc/uptime").read_text().split()[0]),
    }


def unit_state(unit):
    out = run("systemctl", "show", unit, "-p", "ActiveState,ActiveEnterTimestamp,NRestarts")
    d = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
    return d.get("ActiveState", "unknown"), d.get("ActiveEnterTimestamp", "")


def tcp_open(port):
    try:
        with socket.create_connection((PUBLIC_IP, port), 2):
            return True
    except OSError:
        return False


def awg_peers():
    rows = []
    for line in run("awg", "show", "awg0", "dump").splitlines()[1:]:
        f = line.split("\t")
        rows.append({"key": f[0][:6], "endpoint": f[2], "ip": f[3], "handshake": int(f[4]), "rx": int(f[5]), "tx": int(f[6])})
    return rows


def vnstat_days():
    try:
        ifs = json.loads(run("vnstat", "--json", "d", "30"))["interfaces"]
        days = next(i for i in ifs if i["name"] == "eth0")["traffic"]["day"]
        return [{"d": f"{x['date']['year']}-{x['date']['month']:02}-{x['date']['day']:02}", "rx": x["rx"], "tx": x["tx"]} for x in days]
    except (ValueError, StopIteration, KeyError):
        return []


def names_map():
    return json.loads(NAMES.read_text()) if NAMES.exists() else {}


def set_name(ip, name):
    ipaddress.ip_address(ip)  # ValueError на мусор
    name = name.strip()[:40]
    names = names_map()
    if name:
        names[ip] = name
    else:
        names.pop(ip, None)
    tmp = NAMES.with_suffix(".tmp")
    tmp.write_text(json.dumps(names, ensure_ascii=False))
    tmp.replace(NAMES)
    return {"ip": ip, "name": name}


def labeler(c):
    ptr = {r[0]: r[1] for r in c.execute("SELECT ip,name FROM ptr WHERE name!=''")}
    return lambda h: ptr.get(h) or ip_org(h) or h


def merge_sites(rows, label):
    """Разные IP одной компании склеиваем в одну строку."""
    merged = {}
    for r in rows:
        name = label(r["host"])
        m = merged.setdefault(name, {"host": name, "n": 0, "last": 0})
        m["n"] += r["n"]
        m["last"] = max(m["last"], r["last"])
    return sorted(merged.values(), key=lambda x: -x["n"])


def client_info(ip):
    now = int(time.time())
    with db() as c:
        label = labeler(c)
        vpns = [dict(r) for r in c.execute("SELECT vpn, n, first, last, reconnects FROM clients WHERE ip=? ORDER BY last DESC", (ip,))]
        if not vpns:
            return {"ip": ip, "missing": True}
        days = [dict(r) for r in c.execute("SELECT day, sum(n) n FROM hits WHERE ip=? GROUP BY day ORDER BY day", (ip,))]
        sites = merge_sites(c.execute("SELECT host, sum(n) n, max(last) last FROM hits WHERE ip=? GROUP BY host", (ip,)), label)
    last = max(v["last"] for v in vpns)
    return {"ip": ip, "name": names_map().get(ip, ""), "now": now, "online": last > now - ONLINE_SEC, "last": last,
            "first": min(v["first"] for v in vpns), "n": sum(v["n"] for v in vpns),
            "reconnects": sum(v["reconnects"] for v in vpns), "vpns": vpns, "days": days,
            "site_count": len(sites), "sites": sites[:100], "traffic": traffic_series(ip)}


def vpn_info(vpn):
    now = int(time.time())
    meta = next((v for v in VPNS if v["id"] == vpn), None)
    if not meta:
        return {"id": vpn, "missing": True}
    names = names_map()
    with db() as c:
        label = labeler(c)
        clients = [{**dict(r), "name": names.get(r["ip"], ""), "online": r["last"] > now - ONLINE_SEC}
                   for r in c.execute("SELECT ip, n, first, last, reconnects FROM clients WHERE vpn=? ORDER BY last DESC", (vpn,))]
        days = [dict(r) for r in c.execute("SELECT day, sum(n) n FROM hits WHERE vpn=? GROUP BY day ORDER BY day", (vpn,))]
        sites = merge_sites(c.execute("SELECT host, sum(n) n, max(last) last FROM hits WHERE vpn=? GROUP BY host", (vpn,)), label)
    return {**{k: meta[k] for k in ("id", "name", "proto", "port")}, "now": now, "active": unit_state(vpn)[0],
            "clients": clients, "days": days, "sites": sites[:30], "site_count": len(sites),
            "peers": awg_peers() if vpn.startswith("awg") else None}


def live(after=0, ip=None, vpn=None, limit=60):
    where, args = ["rowid>?"], [after]
    if ip:
        where.append("ip=?"), args.append(ip)
    if vpn:
        where.append("vpn=?"), args.append(vpn)
    with db() as c:
        label = labeler(c)
        rows = c.execute(f"SELECT rowid id, ts, ip, vpn, host FROM recent WHERE {' AND '.join(where)} ORDER BY rowid DESC LIMIT ?",
                         (*args, limit)).fetchall()
        top = c.execute("SELECT max(rowid) FROM recent").fetchone()[0] or 0
    return {"after": top, "rows": [{**dict(r), "host": label(r["host"]), "vpn_name": next((v["name"] for v in VPNS if v["id"] == r["vpn"]), r["vpn"])} for r in rows]}


def state():
    now = int(time.time())
    names = names_map()
    peers = awg_peers()
    with db() as c:
        label = labeler(c)

        by_vpn = {r["vpn"]: dict(r) for r in c.execute("""SELECT vpn, count(*) clients, sum(n) n, max(last) last,
            sum(reconnects) reconnects, sum(last>?) online FROM clients GROUP BY vpn""", (now - ONLINE_SEC,))}
        vpns = []
        for v in VPNS:
            active, since = unit_state(v["id"])
            s = by_vpn.get(v["id"], {})
            port_ok = tcp_open(v["tcp"]) if "tcp" in v else None
            online = s.get("online", 0)
            if v["id"].startswith("awg"):
                online = sum(p["handshake"] > now - 180 for p in peers)
            elif v["id"] == "telemt":
                online = None  # telemt не отдаёт клиентов
            vpns.append({**{k: v[k] for k in ("id", "name", "proto", "port")}, "active": active, "since": since,
                         "ok": active == "active" and port_ok is not False, "port_ok": port_ok,
                         "online": online, "clients": s.get("clients", 0), "last": s.get("last"),
                         "reconnects": s.get("reconnects", 0)})

        clients = {}
        for r in c.execute("SELECT * FROM clients ORDER BY last DESC"):
            cl = clients.setdefault(r["ip"], {"ip": r["ip"], "name": names.get(r["ip"], ""), "vpns": [], "last": 0,
                                              "first": r["first"], "n": 0, "reconnects": 0, "top": []})
            cl["vpns"].append(r["vpn"])
            cl["last"] = max(cl["last"], r["last"])
            cl["first"] = min(cl["first"], r["first"])
            cl["n"] += r["n"]
            cl["reconnects"] += r["reconnects"]
        for cl in clients.values():
            cl["online"] = cl["last"] > now - ONLINE_SEC

        top = {}
        for r in c.execute("SELECT host, sum(n) n, count(DISTINCT ip) ips FROM hits WHERE day>=date('now','-7 day') GROUP BY host"):
            t = top.setdefault(label(r["host"]), {"host": label(r["host"]), "n": 0, "ips": 0})
            t["n"] += r["n"]
            t["ips"] = max(t["ips"], r["ips"])

        recent = [{"ts": r["ts"], "ip": r["ip"], "vpn": r["vpn"], "host": label(r["host"])}
                  for r in c.execute("SELECT * FROM recent ORDER BY ts DESC LIMIT 60")]
        net = [list(r) for r in c.execute("SELECT ts,rx,tx FROM net WHERE ts>? ORDER BY ts", (now - 86400,))]
        egress = {}
        for name in EGRESS:
            rows = c.execute("SELECT ms FROM probes WHERE name=? AND ts>? ORDER BY ts DESC", (name, now - 3600)).fetchall()
            ok = [r[0] for r in rows if r[0] is not None]
            egress[name] = {"last": rows[0][0] if rows else None, "avg": round(sum(ok) / len(ok)) if ok else None,
                            "fails": len(rows) - len(ok), "total": len(rows)}
        speed = {}
        for r in c.execute("SELECT name, mbps, ts FROM speed WHERE ts>? ORDER BY ts", (now - 86400,)):
            speed.setdefault(r["name"], []).append([r["ts"], r["mbps"]])

    return {
        "now": now, "vpns": vpns, "clients": list(clients.values()), "top": sorted(top.values(), key=lambda x: -x["n"])[:15],
        "recent": recent, "net": net, "egress": egress, "speed": speed, "awg": peers, "system": system(),
        "days": vnstat_days(), "certs": cert_days(), "warp_active": "warpm" if "31000" in run("ip", "rule") else "warp",
        "services": [{"id": s, "active": unit_state(s)[0]} for s in SERVICES],
        "bans": sum(int(m) for m in re.findall(r"Currently banned:\s+(\d+)", run("fail2ban-client", "status", "sshd") + run("fail2ban-client", "status", "hermes-login"))),
    }


def access_key():
    try:
        return KEY.read_text().strip()
    except FileNotFoundError:
        k = secrets.token_urlsafe(24)
        KEY.write_text(k + "\n")
        KEY.chmod(0o600)
        return k


class Handler(BaseHTTPRequestHandler):
    def cookie_ok(self):
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, val = part.strip().partition("=")
            if name == "vpnstats" and hmac.compare_digest(val.encode(), access_key().encode()):
                return True
        return False

    def deny(self):
        body = ('<!doctype html><meta charset="utf-8"><title>stats</title>'
                '<style>body{font:16px system-ui;margin:15vh auto;max-width:320px}'
                'input,button{font:inherit;padding:8px;width:100%;box-sizing:border-box;margin-top:8px}</style>'
                '<form><p>Ключ доступа:</p><input name="k" autofocus><button>Войти</button></form>').encode()
        self.send_response(401)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if hmac.compare_digest(q.get("k", "").encode(), access_key().encode()):
            self.send_response(303)
            self.send_header("Set-Cookie", f"vpnstats={access_key()}; Max-Age=31536000; Path=/; HttpOnly; Secure; SameSite=Lax")
            self.send_header("Location", "/")
            self.end_headers()
            return
        if not self.cookie_ok():
            return self.deny()
        api = {"/api/state": state, "/api/client": lambda: client_info(q.get("ip", "")),
               "/api/vpn": lambda: vpn_info(q.get("id", "")),
               "/api/live": lambda: live(int(q.get("after", 0) or 0), q.get("ip"), q.get("vpn"))}
        if url.path in api:
            body, ctype = json.dumps(api[url.path](), ensure_ascii=False).encode(), "application/json"
        elif url.path == "/":
            body, ctype = (HERE / "index.html").read_bytes(), "text/html; charset=utf-8"
        else:
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if not self.cookie_ok():
            return self.deny()
        # application/json не отправить с чужого сайта без preflight, это защита от CSRF
        if self.path != "/api/name" or self.headers.get("Content-Type") != "application/json":
            return self.send_error(403)
        size = int(self.headers.get("Content-Length", 0))
        if size > 1024:
            return self.send_error(413)
        try:
            d = json.loads(self.rfile.read(size))
            body = json.dumps(set_name(d["ip"], str(d.get("name", ""))), ensure_ascii=False).encode()
        except (ValueError, KeyError, TypeError):
            return self.send_error(400)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def selftest():
    x = "2026/10/30 10:41:08.8 from 198.51.100.7:61840 accepted tcp:gateway.icloud.com:443 [vless-xhttp-sni >> direct] email: backup"
    assert parse_line("xray@xhttp-sni", x) == ("198.51.100.7", "gateway.icloud.com", 443)
    y = "2026/10/30 10:02:20.6 from 203.0.113.9:60093 accepted udp:[2a04:4e42:200::774]:443 [a >> direct] email: backup"
    assert parse_line("xray@xhttp", y) == ("203.0.113.9", "2a04:4e42:200::774", 443)
    h = '2026-10-30T10:41:42Z\t\x1b[33mWARN\x1b[0m\tTCP error\t{"addr": "198.51.100.7:62156", "id": "user", "reqAddr": "api.anthropic.com:443", "error": "x"}'
    assert parse_line("hysteria", h) == ("198.51.100.7", "api.anthropic.com", 443)
    d = '2026-10-30T10:41:42Z\tINFO\tclient disconnected\t{"addr": "1.2.3.4:5", "id": "user"}'
    assert parse_line("hysteria", d) == ("conn", "1.2.3.4", -1)
    assert parse_line("hysteria", "мусор") is None
    assert base_domain("gateway.icloud.com") == "icloud.com" and base_domain("a.bbc.co.uk") == "bbc.co.uk"
    assert base_domain("17.248.131.169") == "17.248.131.169" and base_domain("2a04::1") == "2a04::1"
    assert ip_org("17.253.83.149") == "Apple (по IP)" and ip_org("2a04:4e42::774") == "Fastly (по IP)"
    assert ip_org("8.8.4.4") is None and ip_org("icloud.com") is None
    global DB, NAMES
    NAMES = Path("/tmp/vpnstats-selftest-names.json")
    NAMES.unlink(missing_ok=True)
    assert set_name("1.1.1.1", " Я ")["name"] == "Я" and names_map() == {"1.1.1.1": "Я"}
    set_name("1.1.1.1", "")
    assert names_map() == {}
    try:
        set_name("../x", "a")
        assert False
    except ValueError:
        pass
    NAMES.unlink()
    DB = Path("/tmp/vpnstats-selftest.db")
    DB.unlink(missing_ok=True)
    init_db()
    with db() as c:
        c.execute("INSERT INTO hits VALUES('2026-10-30','1.1.1.1','hysteria','17.1.1.1',2,100)")
        c.execute("INSERT INTO hits VALUES('2026-10-30','1.1.1.1','hysteria','17.1.1.2',3,200)")
        c.execute("INSERT INTO clients VALUES('1.1.1.1','hysteria',50,200,5,1)")
        c.execute("INSERT INTO recent VALUES(200,'1.1.1.1','hysteria','17.1.1.2')")
        c.execute("INSERT INTO recent VALUES(201,'2.2.2.2','xray@xhttp','a.ru')")
    info = client_info("1.1.1.1")
    assert info["site_count"] == 1 and info["sites"][0] == {"host": "Apple (по IP)", "n": 5, "last": 200}
    assert counter_deltas({}, {"a": 5}) == {"a": 0}
    assert counter_deltas({"a": 100}, {"a": 150, "b": 7}) == {"a": 50, "b": 0}
    assert counter_deltas({"a": 150}, {"a": 10}) == {"a": 10}
    assert client_info("9.9.9.9")["missing"] and vpn_info("nope")["missing"]
    assert [r["ip"] for r in live(ip="1.1.1.1")["rows"]] == ["1.1.1.1"]
    assert live(after=live()["after"])["rows"] == []
    DB.unlink()
    print("ok")


if __name__ == "__main__":
    if "--test" in sys.argv:
        selftest()
        sys.exit()
    init_db()
    every(3, collect_journal)  # лента в реальном времени
    every(60, sample_traffic)
    every(30, sample_net)
    every(120, resolve_ptr)
    every(60, probe_egress)
    every(3600, speedtest)
    every(3600, cleanup)
    ThreadingHTTPServer(("127.0.0.1", 8020), Handler).serve_forever()
