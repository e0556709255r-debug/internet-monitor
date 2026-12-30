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
        self.run("UPDATE outages SET open=0")

    def run(self, sql, args=()):
        with self.lock, self.db:
            return self.db.execute(sql, args).lastrowid

    def all(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()


# ---------- הראוטר ----------

def default_gateway():
    try:
        if WIN:
            out = subprocess.run(["route", "print", "-4", "0.0.0.0"], stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, timeout=10,
                                 creationflags=NO_WINDOW).stdout
            rows = re.findall(rb"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+\S+\s+(\d+)", out)
            return min(rows, key=lambda r: int(r[1]))[0].decode() if rows else None
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if p[1] == "00000000":
                    return socket.inet_ntoa(bytes.fromhex(p[2])[::-1])
    except Exception as e:
        log("איתור הראוטר נכשל: %r" % e)
    return None


def parse_ping(out):
    m = re.search(rb"[=<]\s*(\d+)\s*\D{0,8}TTL=", out)
    return float(m.group(1)) if m else None


def ping(ip):
    if not WIN:
        return None
    try:
        return parse_ping(subprocess.run(["ping", "-n", "1", "-w", "1000", ip],
                                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                         timeout=5, creationflags=NO_WINDOW).stdout)
    except Exception:
        return None


# ---------- מהירות ----------

def _connect(url):
    u = urllib.parse.urlsplit(url)
    cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    return cls(u.netloc, timeout=20), u


HEADERS = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) InternetMonitor/1.0"}


def _download(url, path, size=None, parts=1):
    """מוריד בכמה חיבורים יחד. ב-30% הראשונים הקו עוד מאיץ, ולכן לא מחשבים אותם."""
    marks, lock, errors = [], threading.Lock(), []
    total = [0]

    def worker():
        conn, _ = _connect(url)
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


def speed_test(cfg):
    """מתחיל בקובץ קטן; רק אם הקו מהיר עובר לגדול, כדי לא לחנוק קו איטי."""
    down = up = None
    try:
        url = cfg["speed_server"]
        n, t, whole = _download(url, "/__down?bytes=2000000")
        if whole < 1.5:
            n, t, whole = _download(url, "/__down?bytes=%d" % (cfg["download_mb"] * 250000), parts=4)
        down = mbps(n, t)
        conn, _ = _connect(url)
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
            n, t, _ = _download(cfg["speed_backup"], urllib.parse.urlsplit(cfg["speed_backup"]).path)
            down = mbps(n, t)
        except Exception as e:
            log("גם שרת המהירות החלופי נכשל: %r" % e)
    return down, up


# ---------- אפליקציות ----------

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
    "svchost": "שירותי Windows", "system": "Windows", "msmpeng": "Windows Defender",
    "dosvc": "עדכוני Windows", "wuauserv": "עדכוני Windows", "bits": "הורדות רקע של Windows",
    "explorer": "סייר הקבצים", "windowsstore": "Microsoft Store",
}


def app_name(app_id, given=""):
    """הופך מזהה של Windows (נתיב, חבילה או שירות) לשם קריא."""
    raw = (app_id or "").strip()
    exe = re.search(r"([^\\/]+)\.exe\b", raw, re.I)
    pkg = re.match(r"([\w.\-]+)_[a-z0-9]{13}\b", raw, re.I)
    if exe:
        key = exe.group(1)
    elif pkg:
        key = pkg.group(1).split(".")[-1]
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
    if not WIN:
        raise OSError("רק ב-Windows")
    ps = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                      "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    out = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                          "-File", os.path.join(HERE, "app_usage.ps1")]
                         + (["-Since", str(int(since))] if since else []),
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, timeout=300, creationflags=NO_WINDOW)
    lines = out.stdout.split()
    if not lines:
        raise OSError("PowerShell: " + out.stderr.decode("utf-8", "replace")[:500])
    raw = json.loads(base64.b64decode(lines[-1]).decode("utf-8"))
    return raw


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

    def __init__(self, url):
        self.url, self.conn = url, None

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
            self.conn = _connect(self.url)[0]
            self.conn.timeout = 5
            self.once()
            return self.once()
        except Exception:
            if self.conn:
                self.conn.close()
            self.conn = None
            return None


def tcp_probe(target, timeout):
    t0 = time.perf_counter()
    try:
        socket.create_connection(target, timeout=timeout).close()
    except OSError:
        return None
    return (time.perf_counter() - t0) * 1000


# ---------- המדידה הרציפה ----------

class Monitor:
    def __init__(self, cfg, store):
        self.cfg, self.store = cfg, store
        self.targets = [(h, int(p)) for h, p in (t.rsplit(":", 1) for t in cfg["targets"])]
        self.primary = 0
        self.online = None
        self.last_latency = None
        self.speed_running = False
        self.paused_until = self.load_pause()
        self.apps = {"state": "loading", "ranges": {}, "profile": None, "at": None}
        self.base = self.base_apps = self.last_read = None
        self.mt5 = {}
        self.update = {"version": None, "notes": ""}
        self.gateway = None
        self.router_seen = False
        self.router = []
        self.fails = 0
        self.first_fail = 0
        self.outage_id = None
        self.grace_until = time.time() + 60   # הרשת עוד עולה אחרי הדלקת המחשב
        self.reset_minute()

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

    def reset_minute(self):
        self.minute = int(time.time() // 60) * 60
        self.sent = self.lost = 0
        self.lat, self.diffs, self.prev = [], [], None

    def probe(self, target):
        return tcp_probe(target, 0.95)

    def flush(self):
        if self.sent >= 5:
            avg = sum(self.lat) / len(self.lat) if self.lat else None
            jit = sum(self.diffs) / len(self.diffs) if self.diffs else None
            loss = 100.0 * self.lost / self.sent
            rt, self.router = self.router, []
            self.store.run("INSERT OR REPLACE INTO minutes VALUES(?,?,?,?,?,?,?)",
                           (self.minute, avg, jit, loss, quality(avg, jit, loss),
                            sum(rt) / len(rt) if rt else None, self.sent))
        self.reset_minute()

    def cause(self):
        gw = default_gateway()
        if not gw and WIN:
            return "המחשב מנותק מהרשת"
        if gw and ping(gw) is not None:
            return "ספק האינטרנט"
        return "הראוטר או ה-Wi-Fi" if self.router_seen else "לא ידוע"

    def close_outage(self):
        if self.outage_id:
            self.store.run("UPDATE outages SET open=0 WHERE id=?", (self.outage_id,))
        self.outage_id, self.fails = None, 0

    def step(self):
        now = time.time()
        ms = self.probe(self.targets[self.primary])
        if ms is None and now < self.grace_until:
            return
        if int(now // 60) * 60 != self.minute:
            self.flush()
        self.sent += 1
        if ms is not None:
            self.grace_until = 0
            self.lat.append(ms)
            if self.prev is not None:
                self.diffs.append(abs(ms - self.prev))
            self.prev, self.last_latency, self.online = ms, ms, True
            if self.outage_id:
                self.store.run("UPDATE outages SET end=? WHERE id=?", (now, self.outage_id))
            self.close_outage()
            return
        self.lost += 1
        self.prev = None
        if not self.fails:
            self.first_fail = now
        self.fails += 1
        if self.fails >= 3:                    # אולי רק השרת הזה נפל ולא האינטרנט
            for i, t in enumerate(self.targets):
                if i != self.primary and self.probe(t) is not None:
                    self.primary = i
                    n = min(self.fails, self.lost)
                    self.lost -= n
                    self.sent -= n
                    if self.outage_id:
                        self.store.run("UPDATE outages SET end=? WHERE id=?",
                                       (time.time(), self.outage_id))
                    self.close_outage()
                    return
            self.online, self.last_latency = False, None
            if self.outage_id:
                self.store.run("UPDATE outages SET end=? WHERE id=?", (time.time(), self.outage_id))
            elif time.time() - self.first_fail >= 8:
                self.outage_id = self.store.run(
                    "INSERT INTO outages(start,end,cause,open) VALUES(?,?,?,1)",
                    (self.first_fail, time.time(), self.cause()))

    def probe_loop(self):
        last = time.time()
        while True:
            now = time.time()
            if now - last > 30 and not self.speed_running:   # המחשב היה במצב שינה
                self.close_outage()
                self.reset_minute()
                self.grace_until = now + 45
            last = now
            if not self.speed_running:         # בזמן בדיקת מהירות הקו עמוס בכוונה
                self.step()
            time.sleep(max(0.1, self.cfg["probe_seconds"] - (time.time() - now)))

    def router_loop(self):
        n = 0
        while True:
            if n % 30 == 0 or not self.gateway:
                self.gateway = default_gateway()
            n += 1
            if self.gateway and not self.speed_running:
                ms = ping(self.gateway)
                if ms is not None:
                    self.router_seen = True
                    self.router.append(ms)
            time.sleep(10)

    def speed_loop(self):
        every = self.cfg["speed_test_minutes"] * 60
        if every <= 0:
            return
        time.sleep(8)
        while True:
            last = self.store.all("SELECT max(ts) FROM speed")[0][0] or 0
            wait = last + every - time.time()
            if wait > 0:
                time.sleep(min(wait, 30))
                continue
            if not self.online or time.time() < self.paused_until:
                time.sleep(5)
                continue
            self.speed_running = True
            try:
                down, up = speed_test(self.cfg)
            finally:
                self.speed_running = False
            if down is not None:
                self.store.run("INSERT OR REPLACE INTO speed VALUES(?,?,?)",
                               (int(time.time()), down, up))
            else:
                time.sleep(600)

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
        web = {n: HttpPing(u) for n, u in self.cfg["exchanges"].items()}
        bucket, got = int(time.time() // 300) * 300, {}
        while True:
            time.sleep(30)
            now = int(time.time() // 300) * 300
            if now != bucket:
                for name, vals in got.items():
                    ok = [v for v in vals if v is not None]
                    self.store.run("INSERT OR REPLACE INTO servers VALUES(?,?,?,?,?)",
                                   (bucket, name, sum(ok) / len(ok) if ok else None,
                                    len(vals) - len(ok), len(vals)))
                bucket, got = now, {}
            if self.speed_running or not self.online:   # כשאין אינטרנט זו לא אשמת השרת
                continue
            seen = {n: p.probe() for n, p in web.items()}
            seen.update({n: tcp_probe(t, 3) for n, t in list(self.mt5.items())})
            if self.online and not self.fails and not self.speed_running:
                for n, ms in seen.items():
                    got.setdefault(n, []).append(ms)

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
            self.store.run("DELETE FROM minutes WHERE ts<?", (old,))
            self.store.run("DELETE FROM speed WHERE ts<?", (old,))
            self.store.run("DELETE FROM outages WHERE start<?", (old,))
            self.store.run("DELETE FROM servers WHERE ts<?", (old,))
            self.store.run("DELETE FROM app_use WHERE t1<?", (time.time() - 40 * 86400,))
            time.sleep(86400)

    def start(self):
        for fn in (self.probe_loop, self.router_loop, self.speed_loop,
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


def weak_periods(q, since, until, limit=30):
    """תקופות של 2 דקות ומעלה עם ציון חלש, ומה הסיבה הסבירה לכל אחת."""
    outs = q("SELECT start,end FROM outages WHERE end>=?", (since,))
    groups = []
    for ts, score, router in q("SELECT ts,score,router FROM minutes WHERE ts>=? AND ts<? AND score<? "
                               "ORDER BY ts", (since, until, WEAK)):
        if any(a - 60 < ts + 60 and ts < b + 60 for a, b in outs):
            continue                                    # ניתוק מלא מופיע ברשימה משלו
        if groups and ts - groups[-1][-1][0] <= 180:
            groups[-1].append((ts, score, router))
        else:
            groups.append([(ts, score, router)])
    groups = [g for g in groups if len(g) >= 2][-limit:]
    if not groups:
        return []
    tests = q("SELECT down,up FROM speed WHERE ts>=?", (since - 7 * 86400,))
    speed = [statistics.median([r[i] for r in tests if r[i]] or [0]) for i in (0, 1)]
    base_router = q("SELECT avg(router) FROM minutes WHERE ts>=? AND score>=?", (since, WEAK))[0][0]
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
        apps = sorted(((n, d, u) for n, d, u in rows if n), key=lambda r: -(r[1] + r[2]))
        rt = [r for _, _, r in g if r is not None]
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


def server_stats(mon, since):
    rows = mon.store.all("SELECT name,sum(latency*(probes-failed))/nullif(sum(CASE WHEN latency IS NULL "
                         "THEN 0 ELSE probes-failed END),0),max(latency),sum(failed),sum(probes) "
                         "FROM servers WHERE ts>=? GROUP BY name ORDER BY name", (since,))
    return [{"name": n, "latency": lat, "worst": worst, "failed": f, "probes": p}
            for n, lat, worst, f, p in rows]


# ---------- דוח חודשי ----------

def load_plan():
    try:
        with open(os.path.join(DATA, "plan.json"), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {"provider": "", "down": None, "up": None}


def save_plan(raw):
    def speed(v):
        v = float(v) if v not in (None, "") else None
        return v if v and 0 < v < 100000 else None
    plan = {"provider": str(raw.get("provider") or "")[:60], "down": speed(raw.get("down")),
            "up": speed(raw.get("up"))}
    with open(os.path.join(DATA, "plan.json"), "w", encoding="utf-8") as f:
        json.dump(plan, f, ensure_ascii=False)
    return plan


def report(mon, month):
    m = re.match(r"(\d{4})-(\d{2})$", month or "") or re.match(r"(\d{4})-(\d{2})$", time.strftime("%Y-%m"))
    y, mo = int(m.group(1)), min(12, max(1, int(m.group(2))))
    a = time.mktime((y, mo, 1, 0, 0, 0, 0, 0, -1))
    b = time.mktime((y + mo // 12, mo % 12 + 1, 1, 0, 0, 0, 0, 0, -1))
    q, plan = mon.store.all, load_plan()
    sp = q("SELECT ts,down,up FROM speed WHERE ts>=? AND ts<? ORDER BY ts", (a, b))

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
           "FROM minutes WHERE ts>=? AND ts<?", (a, b))[0]
    outs = q("SELECT start,end,cause FROM outages WHERE start>=? AND start<? ORDER BY start", (a, b))
    months = [r[0] for r in q("SELECT DISTINCT strftime('%Y-%m',ts,'unixepoch','localtime') FROM minutes "
                              "ORDER BY 1 DESC")]
    return {"month": "%04d-%02d" % (y, mo), "months": months, "plan": plan,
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
    for need in ("internet_monitor.py", "dashboard.html", "report.html", "app_usage.ps1"):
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


def stats(mon, name):
    span, step = RANGES.get(name, RANGES["day"])
    now = time.time()
    since = now - span
    q = mon.store.all
    r1 = lambda v, d=1: None if v is None else round(v, d)
    a = q("SELECT avg(score),avg(latency),avg(jitter),avg(loss),avg(router),count(*) "
          "FROM minutes WHERE ts>=?", (since,))[0]
    rows = q("SELECT ts/?*?,avg(score),avg(latency),avg(jitter),avg(loss) FROM minutes "
             "WHERE ts>=? GROUP BY 1 ORDER BY 1", (step, step, since))
    sp = q("SELECT ts,down,up FROM speed WHERE ts>=? ORDER BY ts", (since,))
    sa = q("SELECT avg(down),avg(up) FROM speed WHERE ts>=?", (since,))[0]
    outs = q("SELECT start,end,cause,open FROM outages WHERE end>=? ORDER BY start DESC", (since,))
    return {
        "from": since, "to": now, "step": step,
        "live": {"online": mon.online, "latency": r1(mon.last_latency), "testing": mon.speed_running},
        "avg": {"score": r1(a[0]), "latency": r1(a[1]), "jitter": r1(a[2]), "loss": r1(a[3], 2),
                "router": r1(a[4]), "minutes": a[5], "down": r1(sa[0]), "up": r1(sa[1])},
        "points": [[r[0], r1(r[1]), r1(r[2]), r1(r[3]), r1(r[4], 2)] for r in rows],
        "speed": sp,
        "version": VERSION, "update": mon.update,
        "servers": server_stats(mon, since), "weak": weak_periods(q, since, now),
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
                month = urllib.parse.parse_qs(u.query).get("month", [""])[0]
                self.send(json.dumps(report(mon, month)).encode())
            elif u.path == "/api/ping":
                self.send(json.dumps({"app": APP, "version": VERSION, "dir": HERE}).encode())
            elif u.path == "/api/stats":
                name = urllib.parse.parse_qs(u.query).get("range", ["day"])[0]
                self.send(json.dumps(stats(mon, name)).encode())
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
