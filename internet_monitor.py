# -*- coding: utf-8 -*-
"""בודק איכות אינטרנט: רץ ברקע, מודד כל הזמן ומציג ממוצעים בדפדפן.

עובד עם Python בלבד, בלי התקנות נוספות.
  --launch  מפעיל ברקע, רושם הפעלה אוטומטית עם Windows ופותח את הדף
  --run     הבוט עצמו (רץ בלי חלון)
  --stop    עוצר ומבטל את ההפעלה האוטומטית
"""
import base64
import http.client
import io
import json
import os
import re
import shutil
import socket
import sqlite3
import statistics
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request
import webbrowser
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP = "internet-monitor"
REPO = "e0556709255r-debug/internet-monitor"
HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
WIN = sys.platform == "win32"
NO_WINDOW = 0x08000000 if WIN else 0
PORTS = range(8777, 8787)
KEEP_DAYS = 400
PAUSE_HOURS = 4      # השהיית בדיקות המהירות מתבטלת לבד, כדי שלא יישכח


def read_version(folder):
    try:
        with open(os.path.join(folder, "version.json"), encoding="utf-8") as f:
            return int(json.load(f)["version"])
    except (OSError, ValueError, KeyError):
        return 0


VERSION = read_version(HERE)

DEFAULTS = {
    "probe_seconds": 2,          # כל כמה שניות נשלחת בדיקה קטנה
    "speed_test_minutes": 180,   # כל כמה דקות נמדדת מהירות. 0 = בלי בדיקות מהירות
    "apps_every_minutes": 5,     # כל כמה דקות מתעדכנת רשימת האפליקציות. 0 = כבוי
    "targets": ["1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"],
    "speed_server": "https://speed.cloudflare.com",
    "speed_backup": "https://proof.ovh.net/files/100Mb.dat",
    "download_mb": 25,
    "upload_mb": 10,
    "exchanges": {               # שרתי מסחר. את שרתי ה-MT5 הבוט מזהה לבד
        "Binance Futures": "https://fapi.binance.com/fapi/v1/ping",
        "Bybit": "https://api.bybit.com/v5/market/time",
    },
}


def log(msg):
    try:
        path = os.path.join(DATA, "log.txt")
        if os.path.exists(path) and os.path.getsize(path) > 1000000:
            os.replace(path, path + ".old")
        with open(path, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    except OSError:
        pass


def load_settings():
    path = os.path.join(HERE, "settings.json")
    cfg = dict(DEFAULTS)
    try:
        with open(path, encoding="utf-8-sig") as f:
            cfg.update(json.load(f))
    except FileNotFoundError:
        pass                     # הקובץ לא חובה. כותבים בו רק ערכים שרוצים לשנות
    except ValueError as e:
        log("settings.json לא תקין, משתמש בברירות המחדל: %s" % e)
    return cfg


# ---------- ציון ----------

def quality(latency, jitter, loss):
    """ציון 0-100 לפי הקירוב המקובל של מודל E (התקן שמודד איכות שיחות ברשת)."""
    if latency is None:
        return 0.0
    eff = latency + 2 * (jitter or 0) + 10
    r = 94.2 - eff / 40 if eff < 160 else 94.2 - (eff - 120) / 10
    r -= 2.5 * loss
    return round(max(0.0, min(100.0, r / 94.2 * 100)), 1)


# ---------- מסד נתונים ----------

class Store:
    def __init__(self, path):
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=30)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS minutes(ts INTEGER PRIMARY KEY, latency REAL,
                jitter REAL, loss REAL, score REAL, router REAL, probes INTEGER);
            CREATE TABLE IF NOT EXISTS speed(ts INTEGER PRIMARY KEY, down REAL, up REAL);
            CREATE TABLE IF NOT EXISTS outages(id INTEGER PRIMARY KEY, start REAL,
                end REAL, cause TEXT, open INTEGER);
            CREATE TABLE IF NOT EXISTS app_use(t0 REAL, t1 REAL, app TEXT, down REAL, up REAL);
            CREATE INDEX IF NOT EXISTS app_use_t1 ON app_use(t1);
            CREATE TABLE IF NOT EXISTS servers(ts INTEGER, name TEXT, latency REAL,
                failed INTEGER, probes INTEGER, PRIMARY KEY(ts, name));
        """)
        self.upgrade()
        self.run("UPDATE net_outages SET open=0")

    def upgrade(self):
        """טבלאות עם שם רשת. הישנות נשארות, כדי שגרסה קודמת תוכל לעבוד אם צריך לחזור אליה."""
        if self.all("SELECT 1 FROM sqlite_master WHERE name='net_minutes'"):
            return
        with self.lock, self.db:
            for sql in (
                "CREATE TABLE net_speed(ts INTEGER, net TEXT, main INTEGER, down REAL, up REAL, PRIMARY KEY(ts,net))",
                "CREATE TABLE net_outages(id INTEGER PRIMARY KEY, start REAL, end REAL, cause TEXT, "
                "open INTEGER, net TEXT, main INTEGER)",
                "CREATE TABLE net_servers(ts INTEGER, name TEXT, net TEXT, main INTEGER, latency REAL, "
                "failed INTEGER, probes INTEGER, PRIMARY KEY(ts,name,net))",
                "INSERT INTO net_speed SELECT ts,'',1,down,up FROM speed",
                "INSERT INTO net_outages SELECT id,start,end,cause,0,'',1 FROM outages",
                "INSERT INTO net_servers SELECT ts,name,'',1,latency,failed,probes FROM servers",
                "CREATE TABLE net_minutes(ts INTEGER, net TEXT, main INTEGER, latency REAL, jitter REAL, "
                "loss REAL, score REAL, router REAL, probes INTEGER, PRIMARY KEY(ts,net))",
                "INSERT INTO net_minutes SELECT ts,'',1,latency,jitter,loss,score,router,probes FROM minutes",
            ):
                self.db.execute(sql)

    def run(self, sql, args=()):
        with self.lock, self.db:
            return self.db.execute(sql, args).lastrowid

    def all(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()


# ---------- הראוטר ----------

def parse_routes(out):
    """פלט route print -> [(עדיפות, ראוטר, הכתובת של המחשב באותו חיבור)]"""
    rows = re.findall(rb"(?m)^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+"
                      rb"(\d+\.\d+\.\d+\.\d+)\s+(\d+)", out)
    best = {}
    for gw, ip, metric in rows:
        item = (int(metric), gw.decode(), ip.decode())
        if item[2] not in best or item < best[item[2]]:
            best[item[2]] = item
    return sorted(best.values())


def command(*args):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                          timeout=10, creationflags=NO_WINDOW).stdout


def list_routes():
    if WIN:
        return parse_routes(command("route", "print", "-4", "0.0.0.0"))
    ip = main_ip()
    with open("/proc/net/route") as f:
        for line in f.readlines()[1:]:
            p = line.split()
            if p[1] == "00000000" and ip:
                return [(0, socket.inet_ntoa(bytes.fromhex(p[2])[::-1]), ip)]
    return []


def main_ip():
    """הכתובת של החיבור ש-Windows בוחר עכשיו ליציאה לאינטרנט. לא נשלח כלום."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
        try:
            c.connect(("1.1.1.1", 53))
            return c.getsockname()[0]
        except OSError:
            return None


def router_mac(gw, ip):
    """מזהה את הראוטר עצמו: בהרבה בתים הכתובות זהות גם כשהרשת שונה."""
    if not WIN:
        return None
    m = re.search(rb"(?:[0-9a-f]{2}-){5}[0-9a-f]{2}", command("arp", "-a", gw, "-N", ip), re.I)
    return m.group(0).lower() if m else None


KINDS = {"wifi": "Wi-Fi", "cable": "כבל"}


def read_networks():
    """{כתובת המחשב: {name, kind, metered}} לכל רשת מחוברת"""
    raw = run_ps("networks.ps1", timeout=60)
    if raw.get("error"):
        log("זיהוי שמות הרשתות: " + raw["error"])
    out, metered = {}, set(raw.get("metered") or [])
    for n in raw.get("nets") or []:
        if not n["name"] or n["name"].endswith(("...", "\u2026")):    # Windows עוד מזהה את הרשת
            continue
        for ip in n["ips"]:
            out[ip] = {"name": n["name"], "kind": n["kind"], "metered": n["name"] in metered}
    return out


def run_ps(script, *args, timeout=300):
    """מריץ סקריפט PowerShell שמחזיר שורת Base64 אחת עם JSON."""
    if not WIN:
        raise OSError("רק ב-Windows")
    ps = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                      "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    out = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                          "-File", os.path.join(HERE, script)] + list(args),
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, timeout=timeout, creationflags=NO_WINDOW)
    lines = out.stdout.split()
    if not lines:
        raise OSError("PowerShell: " + out.stderr.decode("utf-8", "replace")[:500])
    return json.loads(base64.b64decode(lines[-1]).decode("utf-8"))


def parse_ping(out):
    m = re.search(rb"[=<]\s*(\d+)\s*\D{0,8}TTL=", out)
    return float(m.group(1)) if m else None


def ping(ip, src=None):
    if not WIN:
        return None
    try:
        return parse_ping(command("ping", "-n", "1", "-w", "1000", *(["-S", src] if src else []), ip))
    except Exception:
        return None


# ---------- מהירות ----------

def _connect(url, src=None):
    u = urllib.parse.urlsplit(url)
    cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    return cls(u.netloc, timeout=20, source_address=(src, 0) if src else None), u


HEADERS = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) InternetMonitor/1.0"}


def _download(url, path, src=None, parts=1):
    """מוריד בכמה חיבורים יחד. ב-30% הראשונים הקו עוד מאיץ, ולכן לא מחשבים אותם."""
    marks, lock, errors = [], threading.Lock(), []
    total = [0]

    def worker():
        conn, _ = _connect(url, src)
        try:
            conn.request("GET", path, headers=HEADERS)
            r = conn.getresponse()
            if r.status != 200:
                raise OSError("HTTP %s" % r.status)
            with lock:
                marks.append((time.perf_counter(), total[0]))
            while True:
                chunk = r.read(65536)
                if not chunk:
                    break
                with lock:
                    total[0] += len(chunk)
                    marks.append((time.perf_counter(), total[0]))
        except Exception as e:
            errors.append(e)
        finally:
            conn.close()

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(parts)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(90)
    if errors or any(t.is_alive() for t in threads) or not total[0]:
        raise errors[0] if errors else OSError("ההורדה לא הסתיימה")
    whole = marks[-1][0] - marks[0][0]
    start = next(m for m in marks if m[1] >= total[0] * 0.3)
    return total[0] - start[1], max(marks[-1][0] - start[0], 1e-6), whole


def _upload(conn, size):
    body = os.urandom(65536) * (size // 65536)
    t0 = time.perf_counter()
    conn.request("POST", "/__up", body=body,
                 headers=dict(HEADERS, **{"Content-Type": "application/octet-stream"}))
    r = conn.getresponse()
    r.read()
    if r.status != 200:
        raise OSError("HTTP %s" % r.status)
    return len(body), max(time.perf_counter() - t0, 1e-6)


def mbps(n, sec):
    return round(n * 8 / sec / 1e6, 1)


def speed_test(cfg, src=None):
    """מתחיל בקובץ קטן; רק אם הקו מהיר עובר לגדול, כדי לא לחנוק קו איטי."""
    down = up = None
    try:
        url = cfg["speed_server"]
        n, t, whole = _download(url, "/__down?bytes=2000000", src)
        if whole < 1.5:
            n, t, whole = _download(url, "/__down?bytes=%d" % (cfg["download_mb"] * 250000), src, parts=4)
        down = mbps(n, t)
        conn, _ = _connect(url, src)
        try:
            n, t = _upload(conn, 1000000)
            if t < 1.5:
                n, t = _upload(conn, cfg["upload_mb"] * 1000000)
            up = mbps(n, t)
        finally:
            conn.close()
    except Exception as e:
        log("בדיקת מהירות נכשלה: %r" % e)
    if down is None and cfg.get("speed_backup"):
        try:
            n, t, _ = _download(cfg["speed_backup"], urllib.parse.urlsplit(cfg["speed_backup"]).path, src)
            down = mbps(n, t)
        except Exception as e:
            log("גם שרת המהירות החלופי נכשל: %r" % e)
    return down, up


# ---------- אפליקציות ----------

SYSTEM = "Windows עצמו (עדכונים ושירותי מערכת)"
FRIENDLY = {
    "chrome": "Google Chrome", "msedge": "Microsoft Edge", "msedgewebview2": "Edge WebView (חלונות בתוך תוכנות)",
    "firefox": "Firefox", "brave": "Brave", "opera": "Opera",
    "terminal64": "MetaTrader 5", "metatester64": "MetaTrader 5 (בדיקות)", "terminal": "MetaTrader 4",
    "tradingview": "TradingView", "claude": "Claude", "telegram": "Telegram", "whatsapp": "WhatsApp",
    "whatsappdesktop": "WhatsApp", "telegramdesktop": "Telegram",
    "python": "Python (הבוטים שלך, כולל הבודק הזה)", "pythonw": "Python (הבוטים שלך, כולל הבודק הזה)",
    "node": "Node.js (בוטים וכלי פיתוח)", "electron": "Electron (אפליקציות שבנית)",
    "qemu-system-x86_64": "אמולטור אנדרואיד", "emulator": "אמולטור אנדרואיד",
    "onedrive": "OneDrive", "googledrivefs": "Google Drive", "dropbox": "Dropbox",
    "steam": "Steam", "steamwebhelper": "Steam", "discord": "Discord", "spotify": "Spotify",
    "code": "VS Code", "ollama": "Ollama", "tor": "Tor Browser",
    "svchost": "שירותי Windows", "system": SYSTEM, "tailscaled": "Tailscale", "tailscale-ipn": "Tailscale", "msmpeng": "Windows Defender",
    "dosvc": "עדכוני Windows", "wuauserv": "עדכוני Windows", "bits": "הורדות רקע של Windows",
    "explorer": "סייר הקבצים", "windowsstore": "Microsoft Store",
}


def app_name(app_id, given=""):
    """הופך מזהה של Windows (נתיב, חבילה או שירות) לשם קריא."""
    raw = (app_id or "").strip()
    if not raw and not (given or "").strip():
        return SYSTEM                          # כך Windows מסמן את הפעילות של עצמו
    exe = re.search(r"([^\\/]+)\.exe\b", raw, re.I)
    pkg = re.match(r"([\w.\-]+)_[a-z0-9]{13}\b", raw, re.I)
    if exe:
        key = exe.group(1)
    elif pkg:
        parts = pkg.group(1).split(".")
        key = parts[-1]
        if key.lower() in ("desktop", "app", "client", "windows") and len(parts) > 1:
            key = parts[-2]                    # למשל TradingView.Desktop
    else:
        key = re.split(r"[\\/]", raw.rstrip("\\/"))[-1]
    known = FRIENDLY.get(key.lower())
    if known:
        return known
    given = (given or "").strip()
    if given and not re.search(r"[\\/]|^@|^ms-resource", given):
        return re.sub(r"\.exe$", "", given, flags=re.I)
    return key or "לא מזוהה"


def summarize_apps(raw):
    """מאחד מזהים של אותה אפליקציה ומחשב ממוצע לכל טווח."""
    out = {}
    for name, fallback, unit in (("hour", 60, "לדקה"), ("day", 24, "לשעה"),
                                 ("week", 7, "ליום"), ("month", 30, "ליום")):
        r = raw["ranges"].get(name)
        if not r:
            continue
        apps = {k: v for k, v in by_name(r["apps"]).items() if sum(v) > 0}
        # מחלקים רק בשעות או בימים שבהם באמת הייתה תעבורה, לא בזמן שהמחשב היה כבוי
        n = min(r.get("active") or fallback, fallback)
        rows = [{"name": k, "down": d, "up": u, "total": d + u, "avg": (d + u) / n}
                for k, (d, u) in apps.items()]
        rows.sort(key=lambda x: -x["total"])
        out[name] = {"rows": rows, "unit": unit, "periods": n}
    return out


def read_apps(since=None):
    return run_ps("app_usage.ps1", *(["-Since", str(int(since))] if since else []))


def by_name(apps):
    """מזהים של Windows -> {שם: [הורדה, העלאה]}"""
    out = {}
    for a in apps or []:
        row = out.setdefault(app_name(a["id"], a["name"]), [0, 0])
        row[0] += a["down"]
        row[1] += a["up"]
    return out


# ---------- שרתי מסחר ----------

def mt5_name(title, path):
    """שם השרת מכותרת החלון ("מספר חשבון - שם שרת - ..."), בלי מספר החשבון."""
    m = re.match(r"\s*\d{4,}\s*(?:-|:)\s*(.+?)(?:\s-\s|:\s|$)", title or "")
    if m and not m.group(1).startswith("["):
        return "MT5: " + m.group(1).strip()
    folder = re.split(r"[\\/]", path or "")
    return "MT5: " + (folder[-2] if len(folder) > 1 else "לא מזוהה")


def metaquotes_ips():
    """כתובות של אתר MQL5, שגם אליו MT5 מתחבר. הן לא הברוקר."""
    ips = set()
    for host in ("www.mql5.com", "api.mql5.com", "charts.mql5.com", "msg1.mql5.com",
                 "content.mql5.com", "updates.metaquotes.net", "www.metaquotes.net"):
        try:
            ips.update(i[4][0] for i in socket.getaddrinfo(host, 443))
        except OSError:
            pass
    return ips


def pick_mt5(terminals, skip, known):
    """{שם: (כתובת, פורט)} לכל MT5 פתוח. אם הוא מנותק עכשיו, נשארים עם השרת האחרון הידוע."""
    names = [(mt5_name(t.get("title"), t.get("path")), t.get("conns") or []) for t in terminals or []]
    used = {}
    for name, conns in names:
        for c in set(c.rsplit(":", 1)[0] for c in conns):
            used.setdefault(c, set()).add(name)
    out = {}
    for name, conns in names:
        good = []
        for c in conns:
            ip, port = c.rsplit(":", 1)
            if ip in skip or ip.startswith("127.") or ip == "::1" or len(used[ip]) > 1:
                continue
            good.append((ip, int(port)))
        good.sort(key=lambda x: x[1] in (80, 443))     # פורט מסחר ייעודי קודם
        if known.get(name) in good or (not good and name in known):
            out[name] = known[name]
        elif good:
            out.setdefault(name, good[0])
    return out


class HttpPing:
    """זמן הלוך ושוב אמיתי לשרת הבורסה, על חיבור שכבר פתוח."""

    def __init__(self, url, src=None):
        self.url, self.src, self.conn = url, src, None

    def once(self):
        u = urllib.parse.urlsplit(self.url)
        t0 = time.perf_counter()
        self.conn.request("GET", u.path, headers=HEADERS)
        r = self.conn.getresponse()
        r.read()
        if r.status != 200:
            raise OSError("HTTP %s" % r.status)
        return (time.perf_counter() - t0) * 1000

    def probe(self):
        try:
            if self.conn:
                try:
                    return self.once()
                except Exception:          # השרת סגר חיבור ישן. זו לא תקלה
                    self.conn.close()
            self.conn = _connect(self.url, self.src)[0]
            self.conn.timeout = 5
            self.once()
            return self.once()
        except Exception:
            if self.conn:
                self.conn.close()
            self.conn = None
            return None


def tcp_probe(target, timeout, src=None):
    t0 = time.perf_counter()
    try:
        socket.create_connection(target, timeout, (src, 0) if src else None).close()
    except OSError:
        return None
    return (time.perf_counter() - t0) * 1000


# ---------- המדידה הרציפה ----------

class Link:
    """מדידה רציפה של רשת אחת. לכל רשת שמחוברת עכשיו יש אחד כזה."""

    def __init__(self, mon, name, ip=None, gateway=None, kind="other", metered=False, grace=20):
        self.mon, self.store, self.cfg = mon, mon.store, mon.cfg
        self.name, self.ip, self.gateway, self.kind, self.metered = name, ip, gateway, kind, metered
        self.label = name                       # לאיזו רשת לרשום ניתוקים
        self.started = time.time()
        self.stopped = threading.Event()
        self.targets = [(h, int(p)) for h, p in (t.rsplit(":", 1) for t in self.cfg["targets"])]
        self.primary = 0
        self.online = None
        self.last_latency = None
        self.router_seen = False
        self.router = []
        self.fails = 0
        self.first_fail = 0
        self.outage_id = None
        self.grace_until = time.time() + grace
        self.web = None
        self.reset_minute()

    @property
    def main(self):
        return self.mon.main is self

    @property
    def src(self):
        """בחיבור הראשי Windows בוחר לבד את הדרך. בחיבור נוסף מכוונים אליו במפורש."""
        return None if self.main else self.ip

    def reset_minute(self):
        self.minute = int(time.time() // 60) * 60
        self.sent = self.lost = self.as_main = 0
        self.lat, self.diffs, self.prev = [], [], None

    def probe(self, target):
        return tcp_probe(target, 0.95, self.src)

    def flush(self):
        if self.sent >= 5:
            avg = sum(self.lat) / len(self.lat) if self.lat else None
            jit = sum(self.diffs) / len(self.diffs) if self.diffs else None
            loss = 100.0 * self.lost / self.sent
            rt, self.router = self.router, []
            self.store.run("INSERT OR REPLACE INTO net_minutes VALUES(?,?,?,?,?,?,?,?,?)",
                           (self.minute, self.name, int(self.as_main * 2 >= self.sent), avg, jit, loss, quality(avg, jit, loss),
                            sum(rt) / len(rt) if rt else None, self.sent))
        self.reset_minute()

    def cause(self):
        if not self.gateway:
            return "המחשב מנותק מהרשת"
        if ping(self.gateway, self.ip) is not None:
            return "ספק האינטרנט"
        return "הראוטר או ה-Wi-Fi" if self.router_seen else "לא ידוע"

    def close_outage(self):
        if self.outage_id:
            self.store.run("UPDATE net_outages SET open=0 WHERE id=?", (self.outage_id,))
        self.outage_id, self.fails = None, 0

    def step(self):
        now = time.time()
        ms = self.probe(self.targets[self.primary])
        if ms is None and now < self.grace_until:
            return
        if int(now // 60) * 60 != self.minute:
            self.flush()
        self.sent += 1
        self.as_main += self.main
        if ms is not None:
            self.grace_until = 0
            self.lat.append(ms)
            if self.prev is not None:
                self.diffs.append(abs(ms - self.prev))
            self.prev, self.last_latency, self.online = ms, ms, True
            if self.outage_id:
                self.store.run("UPDATE net_outages SET end=? WHERE id=?", (now, self.outage_id))
            self.close_outage()
            return
        self.lost += 1
        self.prev = None
        if not self.fails:
            self.first_fail = now
        self.fails += 1
        if self.fails == 2:
            self.mon.net_changed.set()         # אולי עברנו רשת. לבדוק מיד
        if self.fails >= 3:                    # אולי רק השרת הזה נפל ולא האינטרנט
            for i, t in enumerate(self.targets):
                if i != self.primary and self.probe(t) is not None:
                    self.primary = i
                    n = min(self.fails, self.lost)
                    self.lost -= n
                    self.sent -= n
                    if self.outage_id:
                        self.store.run("UPDATE net_outages SET end=? WHERE id=?",
                                       (time.time(), self.outage_id))
                    self.close_outage()
                    return
            self.online, self.last_latency = False, None
            if self.outage_id:
                self.store.run("UPDATE net_outages SET end=? WHERE id=?", (time.time(), self.outage_id))
            elif time.time() - self.first_fail >= 8:
                self.outage_id = self.store.run(
                    "INSERT INTO net_outages(start,end,cause,open,net,main) VALUES(?,?,?,1,?,?)",
                    (self.first_fail, time.time(), self.cause(), self.label, int(self.main)))

    def probe_loop(self):
        last = time.time()
        while not self.stopped.is_set():
            now = time.time()
            if now - last > 30 and not self.mon.speed_running:   # המחשב היה במצב שינה
                self.close_outage()
                self.reset_minute()
                self.grace_until = now + 45
            last = now
            if not self.mon.speed_running:     # בזמן בדיקת מהירות הקו עמוס בכוונה
                self.step()
            self.stopped.wait(max(0.1, self.cfg["probe_seconds"] - (time.time() - now)))
        if not self.outage_id:                 # כישלונות מרגע הניתוק מהרשת הם לא אשמת הרשת
            n = min(self.fails, self.lost)
            self.lost -= n
            self.sent -= n
            self.as_main = min(self.as_main, self.sent)
        self.flush()
        self.close_outage()

    def router_loop(self):
        while self.gateway and not self.stopped.wait(10):
            if not self.mon.speed_running:
                ms = ping(self.gateway, self.ip)
                if ms is not None:
                    self.router_seen = True
                    self.router.append(ms)

    def start(self):
        for fn in (self.probe_loop, self.router_loop):
            threading.Thread(target=self.mon.guard, args=(fn,), daemon=True).start()
        return self


class Monitor:
    def __init__(self, cfg, store):
        self.cfg, self.store = cfg, store
        self.links = []
        self.main = None
        self.net_changed = threading.Event()
        self.speed_running = False
        self.paused_until = self.load_pause()
        self.apps = {"state": "loading", "ranges": {}, "profile": None, "at": None}
        self.base = self.base_apps = self.last_read = self.base_net = None
        self.mt5 = {}
        self.update = {"version": None, "notes": ""}

    @property
    def online(self):
        return self.main.online if self.main else None

    @staticmethod
    def load_pause():
        try:
            with open(os.path.join(DATA, "pause.json")) as f:
                return float(json.load(f)["until"])
        except (OSError, ValueError, KeyError, TypeError):
            return 0

    def set_pause(self, on):
        self.paused_until = time.time() + PAUSE_HOURS * 3600 if on else 0
        with open(os.path.join(DATA, "pause.json"), "w") as f:
            json.dump({"until": self.paused_until}, f)
        return self.paused_until

    def networks_loop(self):
        """עוקב אחרי הרשתות המחוברות: מוסיף חדשות, מסיר מנותקות ומסמן מי הראשית."""
        seen, names, resolved, first, waited = None, {}, 0, True, {}
        while True:
            self.net_changed.clear()
            routes = list_routes()
            if WIN and not first and routes and seen:
                old = {k[0]: k[2] for k in seen}
                keys = {(ip, gw, router_mac(gw, ip) or old.get(ip)) for _, gw, ip in routes}
            else:
                keys = {(ip, gw, router_mac(gw, ip)) for _, gw, ip in routes}
            missing = any(ip not in names for _, _, ip in routes)
            if keys != seen or missing or time.time() - resolved > 900:
                try:
                    names = read_networks()
                except Exception as e:
                    if resolved == 0:
                        log("זיהוי שמות הרשתות נכשל: %s" % e)
                    names = {ip: n for ip, n in names.items() if keys == seen}
                resolved = time.time()
            seen = keys
            want, used = {}, set()
            for _, gw, ip in routes:
                net = names.get(ip)
                if not net:                    # נותנים ל-Windows עד דקה לזהות את השם
                    waited.setdefault((ip, gw), time.time())
                    if time.time() - waited[(ip, gw)] < 60 and any(k.ip == ip for k in self.links):
                        net = next({"name": k.name, "kind": k.kind, "metered": k.metered}
                                   for k in self.links if k.ip == ip)
                    elif time.time() - waited[(ip, gw)] < 60 and WIN:
                        continue
                    else:
                        net = {"name": "רשת " + gw, "kind": "other", "metered": False}
                else:
                    waited.pop((ip, gw), None)
                name = net["name"]
                if name in used:
                    name += " (%s)" % KINDS.get(net["kind"], ip)
                used.add(name)
                want[ip] = dict(net, name=name, gw=gw)
            self.sync_links(want, routes, 60 if first else 20)
            first = False
            self.net_changed.wait(3 if len(want) < len(routes) else 10)

    def sync_links(self, want, routes, grace):
        keep = []
        for k in self.links:
            w = want.get(k.ip)
            if w and w["name"] == k.name and w["gw"] == k.gateway:
                k.metered = w["metered"]
                keep.append(k)
            elif k.ip or want:
                k.stopped.set()
            else:
                keep.append(k)                 # עדיין בלי רשת
        have = {k.ip for k in keep}
        new = [Link(self, w["name"], ip, w["gw"], w["kind"], w["metered"], grace)
               for ip, w in want.items() if ip not in have]
        links = keep + new
        if not links:                          # אין שום רשת: ממשיכים לבדוק ורושמים ניתוק
            k = Link(self, "", grace=grace if not self.main else 0)
            k.label = self.main.name if self.main else ""
            links = new = [k]
        ip = main_ip()
        order = {r[2]: r[0] for r in routes}
        self.main = next((k for k in links if k.ip == ip), None) or min(links, key=lambda k: order.get(k.ip, 1e9))
        self.links = links
        for k in new:
            k.start()

    def speed_loop(self):
        every = self.cfg["speed_test_minutes"] * 60
        if every <= 0:
            return
        retry = {}
        while True:
            time.sleep(5)
            for k in list(self.links):
                last = self.store.all("SELECT max(ts) FROM net_speed WHERE net=?", (k.name,))[0][0] or 0
                now = time.time()
                if (now < last + every or now < self.paused_until or now < retry.get(k.name, 0) or not k.online
                        or k.metered or load_plan()["nets"].get(k.name, {}).get("no_speed") or k.stopped.is_set() or now - k.started < 8):
                    continue
                self.speed_running = True
                was_main = k.main
                try:
                    down, up = speed_test(self.cfg, k.src)
                finally:
                    self.speed_running = False
                if down is None:
                    retry[k.name] = time.time() + 600
                elif not k.stopped.is_set() and k.main == was_main:    # לא רושמים אם הרשת הוחלפה באמצע
                    self.store.run("INSERT OR REPLACE INTO net_speed VALUES(?,?,?,?,?)",
                                   (int(time.time()), k.name, int(was_main), down, up))

    def apps_loop(self):
        every = self.cfg["apps_every_minutes"] * 60
        if every <= 0:
            self.apps = dict(self.apps, state="off")
            return
        while True:
            try:
                if not self.base or time.time() - self.base > 86400:
                    self.base, self.base_apps = int(self.last_read or time.time()), {}
                raw = read_apps(self.base)
                if raw.get("mt5"):
                    self.mt5 = pick_mt5(raw["mt5"], metaquotes_ips(), self.mt5)
                else:
                    self.mt5 = {}
                if raw.get("error"):
                    raise OSError(raw["error"])
                if raw.get("profile") != self.base_net:     # Windows סופר כל רשת לחוד. מתחילים ספירה חדשה
                    self.base_net, self.base = raw.get("profile"), None
                    self.last_read = raw["now"]
                else:
                    self.record_apps(by_name(raw.get("since")), raw["now"])
                self.apps = {"state": "ok", "ranges": summarize_apps(raw),
                             "profile": raw.get("profile"), "at": time.time()}
                wait = every
            except Exception as e:          # מציגים את הנתונים הקודמים אם יש, ומנסים שוב
                log("קריאת האפליקציות נכשלה: %s" % e)
                if self.apps["state"] != "ok":
                    self.apps = dict(self.apps, state="error")
                wait = min(every, 120)
            time.sleep(wait)

    def record_apps(self, totals, now):
        """שומר כמה כל אפליקציה השתמשה מאז הקריאה הקודמת."""
        t0 = self.last_read
        if t0 and now > t0:
            for name, (d, u) in totals.items():
                old = self.base_apps.get(name, [0, 0])
                d, u = max(0, d - old[0]), max(0, u - old[1])
                if d + u > 20000:
                    self.store.run("INSERT INTO app_use VALUES(?,?,?,?,?)", (t0, now, name, d, u))
            # שורה קבועה לכל קריאה, כדי לדעת גם מתי נמדד ולא היה שימוש
            self.store.run("INSERT INTO app_use VALUES(?,?,'',0,0)", (t0, now))
        self.base_apps, self.last_read = totals, now

    def servers_loop(self):
        bucket, got = int(time.time() // 300) * 300, {}
        while True:
            time.sleep(30)
            now = int(time.time() // 300) * 300
            if now != bucket:
                for (name, net, main), vals in got.items():
                    ok = [v for v in vals if v is not None]
                    self.store.run("INSERT OR REPLACE INTO net_servers VALUES(?,?,?,?,?,?,?)",
                                   (bucket, name, net, main, sum(ok) / len(ok) if ok else None,
                                    len(vals) - len(ok), len(vals)))
                bucket, got = now, {}
            for k in list(self.links):
                if self.speed_running or not k.online:      # כשאין אינטרנט זו לא אשמת השרת
                    continue
                main, src = k.main, k.src
                if not k.web or k.web[0] != src:
                    k.web = (src, {n: HttpPing(u, src) for n, u in self.cfg["exchanges"].items()})
                seen = {n: p.probe() for n, p in k.web[1].items()}
                seen.update({n: tcp_probe(t, 3, src) for n, t in list(self.mt5.items())})
                if k.online and not k.fails and not self.speed_running and not k.stopped.is_set() and k.main == main:
                    for n, ms in seen.items():
                        got.setdefault((n, k.name, int(main)), []).append(ms)

    def update_loop(self):
        time.sleep(20)
        while True:
            self.check_update()
            time.sleep(6 * 3600)

    def check_update(self):
        try:
            info = json.loads(fetch("https://raw.githubusercontent.com/%s/main/version.json" % REPO))
            new = int(info["version"])
            self.update = {"version": new if new > VERSION else None, "notes": str(info.get("notes", ""))[:300]}
            return True
        except Exception as e:
            log("בדיקת עדכון נכשלה: %r" % e)
            return False

    def cleanup_loop(self):
        while True:
            old = time.time() - KEEP_DAYS * 86400
            self.store.run("DELETE FROM net_minutes WHERE ts<?", (old,))
            self.store.run("DELETE FROM net_speed WHERE ts<?", (old,))
            self.store.run("DELETE FROM net_outages WHERE start<?", (old,))
            self.store.run("DELETE FROM net_servers WHERE ts<?", (old,))
            self.store.run("DELETE FROM app_use WHERE t1<?", (time.time() - 40 * 86400,))
            time.sleep(86400)

    def start(self):
        for fn in (self.networks_loop, self.speed_loop,
                   self.apps_loop, self.servers_loop, self.update_loop, self.cleanup_loop):
            threading.Thread(target=self.guard, args=(fn,), daemon=True).start()

    @staticmethod
    def guard(fn):
        while True:
            try:
                fn()
                return
            except Exception:
                log("תקלה, ממשיך לעבוד:\n" + traceback.format_exc())
                time.sleep(5)


# ---------- מה קרה כשהאיכות ירדה ----------

WEAK = 85          # מתחת ל"טוב"
LOADED = 0.4       # המחשב הזה השתמש בלפחות 40% מהמהירות שנמדדת בדרך כלל


def pick(net):
    """איזה מדידות להציג: רשת מסוימת, או מה שהמחשב באמת השתמש בו בכל רגע."""
    return ("net=?", (net,)) if net is not None else ("main=1", ())


def weak_periods(q, since, until, limit=30, net=None):
    """תקופות של 2 דקות ומעלה עם ציון חלש, ומה הסיבה הסבירה לכל אחת."""
    w, wa = pick(net)
    outs = q("SELECT start,end FROM net_outages WHERE end>=? AND " + w, (since,) + wa)
    groups = []
    for ts, score, router, main in q("SELECT ts,score,router,main FROM net_minutes WHERE ts>=? AND ts<? AND score<? "
                                     "AND " + w + " ORDER BY ts", (since, until, WEAK) + wa):
        if any(a - 60 < ts + 60 and ts < b + 60 for a, b in outs):
            continue                                    # ניתוק מלא מופיע ברשימה משלו
        if groups and ts - groups[-1][-1][0] <= 180:
            groups[-1].append((ts, score, router, main))
        else:
            groups.append([(ts, score, router, main)])
    groups = [g for g in groups if len(g) >= 2][-limit:]
    if not groups:
        return []
    tests = q("SELECT down,up FROM net_speed WHERE ts>=? AND " + w, (since - 7 * 86400,) + wa)
    speed = [statistics.median([r[i] for r in tests if r[i]] or [0]) for i in (0, 1)]
    base_router = q("SELECT avg(router) FROM net_minutes WHERE ts>=? AND score>=? AND " + w, (since, WEAK) + wa)[0][0]
    # אם Windows מעדכן את הספירה רק פעם בשעה, משווים שעה שלמה ולא דקות
    day = q("SELECT t1,sum(down+up) FROM app_use WHERE t1>=? GROUP BY t1", (until - 2 * 86400,))
    lumpy = len(day) >= 12 and sum(1 for d in day if not d[1]) > len(day) * 0.6
    usual = {n: b / s for n, b, s in q(
        "SELECT app,sum(down+up),(SELECT sum(t1-t0) FROM app_use WHERE app='' AND t1>=?) "
        "FROM app_use WHERE t1>=? AND app<>'' GROUP BY app", (since - 7 * 86400,) * 2) if s and s > 43200}
    out = []
    for g in reversed(groups):
        a, b = g[0][0], g[-1][0] + 60
        pad = 3600 if lumpy else 0
        rows = q("SELECT app,sum(down),sum(up) FROM app_use WHERE t1>? AND t0<? AND t1-t0<1500 "
                 "GROUP BY app", (a - pad, b + pad))
        span = q("SELECT sum(t1-t0) FROM app_use WHERE app='' AND t1>? AND t0<? AND t1-t0<1500",
                 (a - pad, b + pad))[0][0]
        if not all(x[3] for x in g):                    # ספירת האפליקציות היא רק של החיבור הראשי
            rows, span = [], None
        apps = sorted(((n, d, u) for n, d, u in rows if n), key=lambda r: -(r[1] + r[2]))
        rt = [x[2] for x in g if x[2] is not None]
        rt = sum(rt) / len(rt) if rt else None
        load = 0
        if span:
            rates = [sum(r[i] for r in apps) * 8 / span / 1e6 for i in (1, 2)]
            load = max([r / s for r, s in zip(rates, speed) if s] or [0])
        if load >= LOADED:
            why = "busy"
        elif rt is not None and rt >= 15 and rt >= 3 * (base_router or 1):
            why = "router"
        else:
            why = "outside" if span else "nodata"
        out.append({"start": a, "end": b, "score": round(sum(x[1] for x in g) / len(g)),
                    "why": why, "load": round(load * 100), "hourly": lumpy,
                    "apps": [{"name": n, "bytes": d + u,
                              "times": round((d + u) / span / usual[n], 1) if usual.get(n) else None}
                             for n, d, u in apps[:3]]})
    return out


def server_stats(mon, since, net=None):
    w, wa = pick(net)
    rows = mon.store.all("SELECT name,sum(latency*(probes-failed))/nullif(sum(CASE WHEN latency IS NULL "
                         "THEN 0 ELSE probes-failed END),0),max(latency),sum(failed),sum(probes) "
                         "FROM net_servers WHERE ts>=? AND " + w + " GROUP BY name ORDER BY name", (since,) + wa)
    return [{"name": n, "latency": lat, "worst": worst, "failed": f, "probes": p}
            for n, lat, worst, f, p in rows]


def compare_networks(mon, since):
    """שורה לכל רשת, מהטובה לחלשה."""
    q = mon.store.all
    speed = {n: (d, u) for n, d, u in q("SELECT net,avg(down),avg(up) FROM net_speed WHERE ts>=? GROUP BY net", (since,))}
    outs = {n: (c, t) for n, c, t in q("SELECT net,count(*),sum(end-max(start,?)) FROM net_outages WHERE end>=? "
                                       "GROUP BY net", (since, since))}
    live = {k.name: k for k in list(mon.links)}
    rows = {n: (sc, lat, c) for n, sc, lat, c in q("SELECT net,avg(score),avg(latency),count(*) FROM net_minutes "
                                                   "WHERE ts>=? AND net<>'' GROUP BY net", (since,))}
    for n in live:
        if n:
            rows.setdefault(n, (None, None, 0))
    plans = load_plan()["nets"]
    out = []
    for n, (sc, lat, c) in rows.items():
        k = live.get(n)
        out.append({"name": n, "score": sc, "latency": lat, "minutes": c, "down": speed.get(n, (None,))[0],
                    "up": speed.get(n, (None, None))[1], "outages": outs.get(n, (0, 0))[0],
                    "outage_seconds": outs.get(n, (0, 0))[1], "kind": KINDS.get(k.kind, "") if k else "",
                    "state": "main" if k and k.main else "on" if k else "off", "metered": bool(k and k.metered), "no_speed": bool(plans.get(n, {}).get("no_speed")),
                    "provider": plans.get(n, {}).get("provider", "")})
    return sorted(out, key=lambda x: -(x["score"] if x["score"] is not None else -1))


# ---------- דוח חודשי ----------

def load_plan():
    """{"nets": {שם הרשת: {provider, down, up}}}. המפתח הריק הוא של כל השימוש במחשב."""
    try:
        with open(os.path.join(DATA, "plan.json"), encoding="utf-8") as f:
            raw = json.load(f)
        return raw if "nets" in raw else {"nets": {"": raw}}
    except (OSError, ValueError):
        return {"nets": {}}


def save_plan(raw):
    def speed(v):
        v = float(v) if v not in (None, "") else None
        return v if v and 0 < v < 100000 else None
    plans = load_plan()
    plan = plans["nets"].setdefault(str(raw.get("net") or "")[:100], {"provider": "", "down": None, "up": None})
    if "provider" in raw:
        plan.update(provider=str(raw["provider"] or "")[:60], down=speed(raw.get("down")), up=speed(raw.get("up")))
    if "no_speed" in raw:
        plan["no_speed"] = bool(raw["no_speed"])
    with open(os.path.join(DATA, "plan.json"), "w", encoding="utf-8") as f:
        json.dump(plans, f, ensure_ascii=False)
    return plan


def report(mon, month, net=None):
    m = re.match(r"(\d{4})-(\d{2})$", month or "") or re.match(r"(\d{4})-(\d{2})$", time.strftime("%Y-%m"))
    y, mo = int(m.group(1)), min(12, max(1, int(m.group(2))))
    a = time.mktime((y, mo, 1, 0, 0, 0, 0, 0, -1))
    b = time.mktime((y + mo // 12, mo % 12 + 1, 1, 0, 0, 0, 0, 0, -1))
    q = mon.store.all
    plan = load_plan()["nets"].get(net or "", {"provider": "", "down": None, "up": None})
    w, wa = pick(net)
    sp = q("SELECT ts,down,up FROM net_speed WHERE ts>=? AND ts<? AND " + w + " ORDER BY ts", (a, b) + wa)

    def summary(i, paid):
        v = sorted(r[i] for r in sp if r[i] is not None)
        if not v:
            return None
        return {"avg": sum(v) / len(v), "median": v[len(v) // 2], "min": v[0], "max": v[-1], "tests": len(v),
                "under_half": sum(1 for x in v if paid and x < paid / 2) if paid else None}
    days, parts = {}, {}
    for ts, d, u in sp:
        if d is None:
            continue
        t = time.localtime(ts)
        days.setdefault(t.tm_mday, []).append(d)
        parts.setdefault(t.tm_hour // 6, []).append(d)
    mn = q("SELECT count(*),avg(score),avg(latency),avg(loss),count(DISTINCT date(ts,'unixepoch','localtime')) "
           "FROM net_minutes WHERE ts>=? AND ts<? AND " + w, (a, b) + wa)[0]
    outs = q("SELECT start,end,cause FROM net_outages WHERE start>=? AND start<? AND " + w + " ORDER BY start", (a, b) + wa)
    months = [r[0] for r in q("SELECT DISTINCT strftime('%Y-%m',ts,'unixepoch','localtime') FROM net_minutes "
                              "ORDER BY 1 DESC")]
    return {"month": "%04d-%02d" % (y, mo), "months": months, "plan": plan, "net": net,
            "nets": [r[0] for r in q("SELECT DISTINCT net FROM net_minutes WHERE net<>'' ORDER BY 1")],
            "down": summary(1, plan["down"]), "up": summary(2, plan["up"]),
            "days_in_month": round((b - a) / 86400),
            "daily": [[d, sum(v) / len(v)] for d, v in sorted(days.items())],
            "parts": [[p, sum(v) / len(v), len(v)] for p, v in sorted(parts.items())],
            "minutes": mn[0], "score": mn[1], "latency": mn[2], "loss": mn[3], "days": mn[4],
            "outages": [list(o) for o in outs]}


# ---------- עדכון מ-GitHub ----------

def fetch(url, limit=5000000):
    req = urllib.request.Request(url, headers={"User-Agent": "internet-monitor", "Cache-Control": "no-cache"})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise OSError("קובץ גדול מהצפוי")
    return data


BACKUP = os.path.join(DATA, "previous_version")


def is_code(name):
    """רק קבצים מהתיקייה הראשית. נתונים והגדרות של המשתמש לא נוגעים בהם."""
    return bool(name) and "/" not in name and "\\" not in name and not name.startswith(".") \
        and name != "settings.json" and name.lower().endswith((".py", ".ps1", ".html", ".bat", ".json", ".md"))


def install_update(blob):
    """בודק שהגרסה החדשה תקינה, שומר את הישנה בצד ורק אז מחליף."""
    files = {}
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        for info in z.infolist():
            name = info.filename.split("/", 1)[-1]
            if is_code(name) and info.file_size < 2000000:
                files[name] = z.read(info)
    new = int(json.loads(files["version.json"])["version"])
    if new <= VERSION:
        raise ValueError("אין גרסה חדשה יותר")
    for need in ("internet_monitor.py", "dashboard.html", "report.html", "app_usage.ps1", "networks.ps1"):
        if not files.get(need):
            raise ValueError("חסר קובץ בעדכון: " + need)
    compile(files["internet_monitor.py"], "internet_monitor.py", "exec")
    shutil.rmtree(BACKUP, ignore_errors=True)
    os.makedirs(BACKUP)
    for name in os.listdir(HERE):
        if is_code(name):
            shutil.copy2(os.path.join(HERE, name), BACKUP)
    try:
        for name, body in files.items():
            tmp = os.path.join(HERE, name + ".new")
            with open(tmp, "wb") as f:
                f.write(body)
            os.replace(tmp, os.path.join(HERE, name))
    except OSError:
        restore_backup()
        raise
    return new


def restore_backup():
    for name in os.listdir(BACKUP):
        shutil.copy2(os.path.join(BACKUP, name), HERE)


def update_now():
    new = install_update(fetch("https://codeload.github.com/%s/zip/refs/heads/main" % REPO))
    log("עודכן לגרסה %d, מפעיל מחדש" % new)
    subprocess.Popen([background_python(), os.path.join(HERE, "internet_monitor.py"), "--updated"], cwd=HERE,
                     creationflags=NO_WINDOW, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, close_fds=True)
    return new


# ---------- הדף ----------

RANGES = {"hour": (3600, 60), "day": (86400, 600), "week": (7 * 86400, 3600),
          "month": (30 * 86400, 4 * 3600)}


def stats(mon, name, net=None):
    span, step = RANGES.get(name, RANGES["day"])
    now = time.time()
    since = now - span
    q = mon.store.all
    r1 = lambda v, d=1: None if v is None else round(v, d)
    w, wa = pick(net)
    show = next((k for k in list(mon.links) if k.name == net), None) if net is not None else mon.main
    a = q("SELECT avg(score),avg(latency),avg(jitter),avg(loss),avg(router),count(*) "
          "FROM net_minutes WHERE ts>=? AND " + w, (since,) + wa)[0]
    rows = q("SELECT ts/?*?,avg(score),avg(latency),avg(jitter),avg(loss) FROM net_minutes "
             "WHERE ts>=? AND " + w + " GROUP BY 1 ORDER BY 1", (step, step, since) + wa)
    sp = q("SELECT ts,down,up FROM net_speed WHERE ts>=? AND " + w + " ORDER BY ts", (since,) + wa)
    sa = q("SELECT avg(down),avg(up) FROM net_speed WHERE ts>=? AND " + w, (since,) + wa)[0]
    outs = q("SELECT start,end,cause,open FROM net_outages WHERE end>=? AND " + w + " ORDER BY start DESC", (since,) + wa)
    return {
        "from": since, "to": now, "step": step,
        "live": {"online": show.online if show else None, "latency": r1(show.last_latency) if show else None,
                 "testing": mon.speed_running, "connected": bool(show), "name": show.name if show else net},
        "net": net, "nets": compare_networks(mon, since),
        "avg": {"score": r1(a[0]), "latency": r1(a[1]), "jitter": r1(a[2]), "loss": r1(a[3], 2),
                "router": r1(a[4]), "minutes": a[5], "down": r1(sa[0]), "up": r1(sa[1])},
        "points": [[r[0], r1(r[1]), r1(r[2]), r1(r[3]), r1(r[4], 2)] for r in rows],
        "speed": sp,
        "version": VERSION, "update": mon.update,
        "servers": server_stats(mon, since, net), "weak": weak_periods(q, since, now, net=net),
        "apps": {"state": mon.apps["state"], "profile": mon.apps["profile"], "at": mon.apps["at"],
                 "data": mon.apps["ranges"].get(name)},
        "paused_until": mon.paused_until if mon.paused_until > now else 0,
        "speed_every": mon.cfg["speed_test_minutes"],
        "outages": [list(o) for o in outs[:50]],
        "outage_count": len(outs),
        "outage_seconds": round(sum(o[1] - max(o[0], since) for o in outs)),
    }


class Server(ThreadingHTTPServer):
    allow_reuse_address = not WIN   # ב-Windows זה היה מאפשר לשני עותקים לתפוס אותה כתובת
    daemon_threads = True


def make_handler(mon):
    class Handler(BaseHTTPRequestHandler):
        def send(self, body, ctype="application/json; charset=utf-8", code=200):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def local(self):
            ok = (self.headers.get("Host") or "").split(":")[0] in ("127.0.0.1", "localhost")
            if not ok:
                self.send(b"{}", code=403)
            return ok

        def page(self, name):
            with open(os.path.join(HERE, name), "rb") as f:
                self.send(f.read(), "text/html; charset=utf-8")

        def do_GET(self):
            if not self.local():
                return
            u = urllib.parse.urlsplit(self.path)
            if u.path == "/":
                self.page("dashboard.html")
            elif u.path == "/report":
                self.page("report.html")
            elif u.path == "/api/report":
                a = urllib.parse.parse_qs(u.query)
                self.send(json.dumps(report(mon, a.get("month", [""])[0], a.get("net", [None])[0])).encode())
            elif u.path == "/api/ping":
                self.send(json.dumps({"app": APP, "version": VERSION, "dir": HERE}).encode())
            elif u.path == "/api/stats":
                a = urllib.parse.parse_qs(u.query)
                self.send(json.dumps(stats(mon, a.get("range", ["day"])[0], a.get("net", [None])[0])).encode())
            else:
                self.send(b"{}", code=404)

        def do_POST(self):
            if not self.local():
                return
            # הכותרת המיוחדת מונעת מאתרים אחרים בדפדפן להפעיל את הפעולות האלה
            if self.headers.get("X-Monitor") != "1":
                self.send(b"{}", code=404)
                return
            body = self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 10000))
            try:
                if self.path == "/api/stop":
                    self.send(b"{}")
                    threading.Thread(target=self.server.shutdown).start()
                elif self.path == "/api/plan":
                    self.send(json.dumps(save_plan(json.loads(body))).encode())
                elif self.path == "/api/pause":
                    self.send(json.dumps({"until": mon.set_pause(bool(json.loads(body)["on"]))}).encode())
                elif self.path == "/api/check":
                    ok = mon.check_update()
                    self.send(json.dumps({"ok": ok, "update": mon.update}).encode())
                elif self.path == "/api/update":
                    self.send(json.dumps({"version": update_now()}).encode())
                else:
                    self.send(b"{}", code=404)
            except Exception as e:
                log("פעולה מהדף נכשלה (%s): %r" % (self.path, e))
                self.send(json.dumps({"error": str(e)}).encode(), code=500)

        def log_message(self, *a):
            pass
    return Handler


# ---------- הפעלה ועצירה ----------

LOCAL = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def ping_port(port):
    try:
        with LOCAL.open("http://127.0.0.1:%d/api/ping" % port, timeout=2) as r:
            info = json.load(r)
        return info if info.get("app") == APP else None
    except Exception:
        return None


def is_open(port):
    with socket.socket() as c:
        c.settimeout(0.3)
        return c.connect_ex(("127.0.0.1", port)) == 0


def running():
    """כל העותקים של הבוט שפועלים עכשיו, מכל תיקייה: [(כתובת, פרטים)]"""
    found = ((p, ping_port(p)) for p in PORTS if is_open(p))
    return [(p, i) for p, i in found if i]


def is_current(info):
    return info.get("version") == VERSION and \
        os.path.normcase(info.get("dir", "")) == os.path.normcase(HERE)


def running_port():
    for port in PORTS:
        info = ping_port(port) if is_open(port) else None
        if info and is_current(info):
            return port
    return None


def stop_port(port):
    req = urllib.request.Request("http://127.0.0.1:%d/api/stop" % port, data=b"",
                                 headers={"X-Monitor": "1"})
    try:
        LOCAL.open(req, timeout=5).read()
    except OSError:
        pass
    for _ in range(20):
        if not is_open(port):
            break
        time.sleep(0.25)


def previous_dir():
    """התיקייה של הגרסה הקודמת, לפי הרישום של ההפעלה האוטומטית."""
    if not WIN:
        return None
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Run") as key:
            m = re.match(r'"[^"]*" "([^"]+)"', winreg.QueryValueEx(key, "InternetMonitor")[0])
            return os.path.dirname(m.group(1)) if m else None
    except OSError:
        return None


def replace_old():
    """שדרוג: עוצר גרסה קודמת ומעביר את המדידות שלה אם היא בתיקייה אחרת."""
    for port, info in running():
        if not is_current(info):
            stop_port(port)
    old = previous_dir()
    if old and os.path.normcase(old) != os.path.normcase(HERE) \
            and not os.path.exists(os.path.join(DATA, "history.db")):
        time.sleep(1)
        for name in ("history.db", "history.db-wal", "plan.json"):
            src = os.path.join(old, "data", name)
            if os.path.exists(src):
                shutil.copy2(src, DATA)


def background_python():
    exe = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    return exe if WIN and os.path.exists(exe) else sys.executable


def autostart(on):
    if not WIN:
        return
    import winreg
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER,
                          r"Software\Microsoft\Windows\CurrentVersion\Run") as key:
        if on:
            winreg.SetValueEx(key, "InternetMonitor", 0, winreg.REG_SZ,
                              '"%s" "%s" --run' % (background_python(), os.path.abspath(__file__)))
        else:
            try:
                winreg.DeleteValue(key, "InternetMonitor")
            except FileNotFoundError:
                pass


def run():
    if running_port():
        return
    cfg = load_settings()
    mon = Monitor(cfg, Store(os.path.join(DATA, "history.db")))
    for port in PORTS:
        try:
            server = Server(("127.0.0.1", port), make_handler(mon))
            break
        except OSError:
            continue
    else:
        log("לא נמצאה כתובת פנויה לדף")
        return
    log("הבוט התחיל לעבוד (כתובת %d)" % port)
    mon.start()
    server.serve_forever()
    log("הבוט נעצר")


INSTALL_DIR = os.path.join(os.path.expanduser("~"), "InternetMonitor")


def install():
    """מעתיק את הבוט לתיקייה קבועה של המשתמש, כדי שיעבוד מכל מקום שממנו הופעל.
    מחזיר את הקובץ המותקן, או None אם כבר רצים משם."""
    if os.path.normcase(HERE) == os.path.normcase(INSTALL_DIR):
        return None
    if read_version(INSTALL_DIR) <= VERSION:       # לא מחליפים גרסה חדשה בישנה
        os.makedirs(INSTALL_DIR, exist_ok=True)
        names = [n for n in os.listdir(HERE) if is_code(n)]
        names.sort(key=lambda n: n == "version.json")
        for name in names:
            with open(os.path.join(HERE, name), "rb") as f:
                body = f.read()
            tmp = os.path.join(INSTALL_DIR, name + ".new")
            with open(tmp, "wb") as f:
                f.write(body)
            os.replace(tmp, os.path.join(INSTALL_DIR, name))
    return os.path.join(INSTALL_DIR, "internet_monitor.py")


def start_background():
    subprocess.Popen([background_python(), os.path.join(HERE, "internet_monitor.py"), "--run"], cwd=HERE,
                     creationflags=NO_WINDOW, stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
    for _ in range(40):
        time.sleep(0.5)
        port = running_port()
        if port:
            return port
    return None


def launch(show=True):
    try:
        replace_old()
    except OSError as e:
        log("העברת הנתונים מהגרסה הקודמת נכשלה: %r" % e)
    port = running_port() or start_background()
    if not port:
        print("הבוט לא הצליח לעלות. שלח לקלוד את הקובץ " + os.path.join(DATA, "log.txt"))
        return 1
    try:
        autostart(True)
    except OSError as e:
        log("רישום ההפעלה האוטומטית נכשל: %r" % e)
        print("הבוט עובד, אבל ההפעלה האוטומטית עם Windows לא נרשמה.")
    print("הבוט עובד ברקע.")
    if show:
        webbrowser.open("http://127.0.0.1:%d/" % port)
    return 0


def after_update():
    """רץ מהגרסה החדשה. אם היא לא עולה, חוזרים לקודמת."""
    time.sleep(1)
    if launch(show=False) == 0:
        return 0
    log("הגרסה החדשה לא עלתה, חוזר לקודמת")
    restore_backup()
    return subprocess.call([background_python(), os.path.join(HERE, "internet_monitor.py"), "--launch"],
                           cwd=HERE, creationflags=NO_WINDOW)


def stop():
    autostart(False)
    for port, _ in running():
        stop_port(port)
    print("הבוט נעצר ולא יעלה עם Windows. המדידות נשמרו.")
    return 0


def main():
    for s in (sys.stdout, sys.stderr):
        if s is not None and hasattr(s, "reconfigure"):
            s.reconfigure(encoding="utf-8", errors="replace")
    if "--stop" in sys.argv:
        return stop()
    if "--launch" in sys.argv:
        try:
            target = install()
        except OSError as e:
            print("ההתקנה לא הצליחה. צלם את החלון הזה ושלח לקלוד.\n%s" % e)
            return 1
        if target:
            return subprocess.call([sys.executable, target, "--launch"])
        print("מפעיל את הבוט, זה לוקח כמה שניות...", flush=True)
    os.makedirs(DATA, exist_ok=True)
    if "--launch" in sys.argv:
        return launch()
    if "--updated" in sys.argv:
        return after_update()
    try:
        run()
    except Exception:
        log("הבוט נפל:\n" + traceback.format_exc())
        raise
    return 0


if __name__ == "__main__":
    sys.exit(main())
