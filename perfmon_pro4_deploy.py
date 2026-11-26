#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Web Performance Monitor Pro 4.0 — ملف واحد متكامل
التشغيل:  python perfmon_pro_v4.py   |   python perfmon_pro_v4.py --password MyPass
لا يحتاج أي مكتبات خارجية (reportlab اختيارية لتقرير PDF).
"""

__version__ = "4.0"

# ======================================================================
# [config]
# ======================================================================
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.environ.get("PERFMON_DB", os.path.join(BASE_DIR, "perfmon.db"))

RETENTION_DAYS = 30
LOG_RETENTION_DAYS = 90
MAX_LOAD_CONCURRENCY = 200
MAX_LOAD_REQUESTS = 5000
MAX_LOAD_DURATION_SEC = 120
CAPACITY_ERROR_LIMIT = 5.0
CAPACITY_P95_LIMIT_MS = 2000
TREND_THRESHOLD = 10.0
SLOW_MS_DEFAULT = 1000
CHECK_TYPES = ("http", "keyword", "ssl", "tcp")


# ======================================================================
# [stats]
# ======================================================================
import math


def percentile(sorted_vals, p):
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * p / 100.0
    f = int(math.floor(k))
    c = min(f + 1, len(sorted_vals) - 1)
    return sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)


def latency_stats(lat):
    if not lat:
        return {"avg": 0.0, "min": 0.0, "max": 0.0, "p50": 0.0, "p95": 0.0, "p99": 0.0}
    s = sorted(lat)
    return {
        "avg": sum(s) / len(s),
        "min": s[0],
        "max": s[-1],
        "p50": percentile(s, 50),
        "p95": percentile(s, 95),
        "p99": percentile(s, 99),
    }


def summarize(rows):
    total = len(rows)
    ok_rows = [r for r in rows if r["success"]]
    st = latency_stats([r["response_ms"] for r in ok_rows if r["response_ms"] is not None])
    st["total"] = total
    st["ok"] = len(ok_rows)
    st["success_rate"] = (len(ok_rows) / total * 100.0) if total else 0.0
    st["error_rate"] = (100.0 - st["success_rate"]) if total else 0.0
    return st


def fmt_duration(seconds):
    seconds = max(0, int(round(seconds)))
    if seconds < 60:
        return "%d ثانية" % seconds
    if seconds < 3600:
        return "%d دقيقة" % (seconds // 60)
    h, m = seconds // 3600, (seconds % 3600) // 60
    if h < 24:
        return "%d ساعة و %d دقيقة" % (h, m)
    d, h = h // 24, h % 24
    return "%d يوم و %d ساعة" % (d, h)


# ======================================================================
# [db]
# ======================================================================
import sqlite3
import threading

SCHEMA = """
CREATE TABLE IF NOT EXISTS targets(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT 'GET',
    interval_sec INTEGER NOT NULL DEFAULT 30,
    timeout_sec INTEGER NOT NULL DEFAULT 10,
    expected_status INTEGER,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS checks(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL,
    ts REAL NOT NULL,
    status_code INTEGER,
    response_ms REAL,
    success INTEGER NOT NULL,
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_checks_target_ts ON checks(target_id, ts);
CREATE INDEX IF NOT EXISTS idx_checks_ts ON checks(ts);
CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL,
    ts REAL NOT NULL,
    type TEXT NOT NULL,
    message TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS settings(
    key TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS load_tests(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,
    params TEXT,
    result TEXT
);
CREATE TABLE IF NOT EXISTS repeat_sessions(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL,
    started_at REAL NOT NULL,
    ended_at REAL,
    requested INTEGER NOT NULL,
    completed INTEGER NOT NULL DEFAULT 0,
    interval_sec INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'running',
    summary TEXT
);
CREATE INDEX IF NOT EXISTS idx_repeat_target ON repeat_sessions(target_id, started_at);
CREATE TABLE IF NOT EXISTS incidents(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL,
    started_at REAL NOT NULL,
    ended_at REAL,
    reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_incidents_target ON incidents(target_id, started_at);
"""

MIGRATIONS = [
    ("targets", "check_type", "TEXT NOT NULL DEFAULT 'http'"),
    ("targets", "keyword", "TEXT"),
    ("targets", "fail_threshold", "INTEGER NOT NULL DEFAULT 2"),
    ("targets", "ssl_warn_days", "INTEGER NOT NULL DEFAULT 14"),
    ("targets", "slow_threshold_ms", "INTEGER"),
    ("targets", "state", "TEXT"),
    ("targets", "fail_streak", "INTEGER NOT NULL DEFAULT 0"),
    ("checks", "ssl_days", "REAL"),
    ("checks", "ssl_issuer", "TEXT"),
    ("checks", "repeat_session_id", "INTEGER"),
    ("checks", "dns_ms", "REAL"),
    ("checks", "tcp_ms", "REAL"),
    ("checks", "tls_ms", "REAL"),
    ("checks", "ttfb_ms", "REAL"),
    ("checks", "transfer_ms", "REAL"),
    ("checks", "body_bytes", "INTEGER"),
    ("checks", "cache_status", "TEXT"),
]


class Database:
    def __init__(self, path):
        self.path = path
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            try:
                self.conn.execute("PRAGMA journal_mode=WAL")
            except sqlite3.DatabaseError:
                pass
            self.conn.executescript(SCHEMA)
            self._migrate()
            self.conn.commit()

    def _migrate(self):
        for table, column, definition in MIGRATIONS:
            cols = [r["name"] for r in self.conn.execute("PRAGMA table_info(%s)" % table)]
            if column not in cols:
                self.conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, column, definition))

    def execute(self, sql, params=()):
        with self.lock:
            cur = self.conn.execute(sql, params)
            self.conn.commit()
            return cur.lastrowid

    def query(self, sql, params=()):
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def close(self):
        with self.lock:
            self.conn.close()


# ======================================================================
# [settings]
# ======================================================================
def get_setting(db, key, default=None):
    rows = db.query("SELECT value FROM settings WHERE key=?", (key,))
    return rows[0]["value"] if rows else default


def set_setting(db, key, value):
    db.execute("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)", (key, str(value)))


def get_bool(db, key, default=False):
    v = get_setting(db, key, None)
    if v is None:
        return default
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def get_slow_ms(db):
    try:
        return max(50, int(get_setting(db, "slow_ms", SLOW_MS_DEFAULT)))
    except (TypeError, ValueError):
        return SLOW_MS_DEFAULT


def target_slow_ms(t, default_slow):
    val = t.get("slow_threshold_ms")
    if val is not None and int(val) >= 50:
        return int(val)
    return default_slow


# ======================================================================
# [checks]
# ======================================================================
import http.client
import ipaddress
import socket
import ssl
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

USER_AGENT = "PerfMonitorPro/4.0"


def is_success(status, expected):
    if status is None:
        return False
    if expected:
        return status == expected
    return 200 <= status < 400


def is_private_host(host):
    if not host:
        return False
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, OSError):
        return False
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0].split("%")[0])
        except ValueError:
            continue
        if not ip.is_global:
            return True
    return False


def _extract_cache_info(headers):
    if not headers:
        return None
    parts = []
    for h in ("X-Cache", "CF-Cache-Status", "X-Cache-Status", "Age", "Cache-Control"):
        val = headers.get(h)
        if val:
            parts.append("%s: %s" % (h, val[:60]))
    return " | ".join(parts) if parts else None


def _detailed_http_fetch(url, method, timeout, read_limit=65536, identity=False, max_redirects=3):
    """
    يقيس مراحل الاتصال الحقيقية خطوة بخطوة:
    DNS -> TCP Connect -> TLS Handshake -> TTFB -> Transfer
    """
    current_url = url
    total_dns = 0.0
    total_tcp = 0.0
    total_tls = 0.0
    total_ttfb = 0.0
    total_transfer = 0.0
    total_bytes = 0
    overall_start = time.perf_counter()

    for _ in range(max_redirects + 1):
        p = urlparse(current_url)
        scheme = (p.scheme or "http").lower()
        host = p.hostname
        if not host:
            return {
                "status": None, "ms": 0.0, "err": "عنوان URL غير صالح", "body": b"",
                "dns_ms": None, "tcp_ms": None, "tls_ms": None, "ttfb_ms": None,
                "transfer_ms": None, "body_bytes": 0, "cache_status": None,
            }
        port = p.port or (443 if scheme == "https" else 80)
        path = p.path or "/"
        if p.query:
            path += "?" + p.query

        sock = None
        conn = None
        try:
            # 1. DNS Resolution
            t0 = time.perf_counter()
            addr_infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            dns_ms = (time.perf_counter() - t0) * 1000.0
            total_dns += dns_ms

            # 2. TCP Connect
            t1 = time.perf_counter()
            last_sock_err = None
            for family, socktype, proto, _, sockaddr in addr_infos:
                s = socket.socket(family, socktype, proto)
                s.settimeout(timeout)
                try:
                    s.connect(sockaddr)
                    sock = s
                    break
                except OSError as exc:
                    last_sock_err = exc
                    s.close()
            if sock is None:
                raise last_sock_err or OSError("فشل اتصال TCP")
            tcp_ms = (time.perf_counter() - t1) * 1000.0
            total_tcp += tcp_ms

            # 3. TLS Handshake (HTTPS)
            tls_ms = 0.0
            if scheme == "https":
                t2 = time.perf_counter()
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(sock, server_hostname=host)
                tls_ms = (time.perf_counter() - t2) * 1000.0
                total_tls += tls_ms

            # 4. HTTP Request + TTFB
            conn = http.client.HTTPSConnection(host, port, timeout=timeout) if scheme == "https" else http.client.HTTPConnection(host, port, timeout=timeout)
            conn.sock = sock
            req_headers = {
                "Host": host if (port in (80, 443)) else "%s:%d" % (host, port),
                "User-Agent": USER_AGENT,
                "Accept": "*/*",
                "Accept-Encoding": "identity" if identity else "gzip, deflate",
                "Connection": "close",
            }
            t3 = time.perf_counter()
            conn.request(method, path, headers=req_headers)
            resp = conn.getresponse()
            ttfb_ms = (time.perf_counter() - t3) * 1000.0
            total_ttfb += ttfb_ms

            # 5. Transfer Body
            t4 = time.perf_counter()
            body = b""
            if method != "HEAD":
                chunks = []
                read_so_far = 0
                while True:
                    chunk = resp.read(16384)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if read_so_far < read_limit:
                        take = min(len(chunk), read_limit - read_so_far)
                        chunks.append(chunk[:take])
                        read_so_far += take
                body = b"".join(chunks)
            transfer_ms = (time.perf_counter() - t4) * 1000.0
            total_transfer += transfer_ms

            status = resp.status
            cache_status = _extract_cache_info(resp.headers)
            location = resp.getheader("Location")
            conn.close()
            conn = None
            sock = None

            if status in (301, 302, 303, 307, 308) and location:
                if location.startswith("/"):
                    current_url = "%s://%s%s" % (scheme, req_headers["Host"], location)
                elif location.startswith("http://") or location.startswith("https://"):
                    current_url = location
                else:
                    break
                continue

            total_ms = (time.perf_counter() - overall_start) * 1000.0
            return {
                "status": status,
                "ms": total_ms,
                "err": None,
                "body": body,
                "dns_ms": round(total_dns, 2),
                "tcp_ms": round(total_tcp, 2),
                "tls_ms": round(total_tls, 2) if scheme == "https" else 0.0,
                "ttfb_ms": round(total_ttfb, 2),
                "transfer_ms": round(total_transfer, 2),
                "body_bytes": total_bytes,
                "cache_status": cache_status,
            }
        except socket.timeout:
            total_ms = (time.perf_counter() - overall_start) * 1000.0
            return {
                "status": None, "ms": total_ms, "err": "انتهت مهلة الاتصال (Timeout)", "body": b"",
                "dns_ms": round(total_dns, 2) if total_dns else None,
                "tcp_ms": round(total_tcp, 2) if total_tcp else None,
                "tls_ms": round(total_tls, 2) if total_tls else None,
                "ttfb_ms": None, "transfer_ms": None, "body_bytes": total_bytes, "cache_status": None,
            }
        except Exception as e:
            total_ms = (time.perf_counter() - overall_start) * 1000.0
            return {
                "status": None, "ms": total_ms, "err": "%s: %s" % (type(e).__name__, e), "body": b"",
                "dns_ms": round(total_dns, 2) if total_dns else None,
                "tcp_ms": round(total_tcp, 2) if total_tcp else None,
                "tls_ms": round(total_tls, 2) if total_tls else None,
                "ttfb_ms": None, "transfer_ms": None, "body_bytes": total_bytes, "cache_status": None,
            }
        finally:
            try:
                if conn:
                    conn.close()
                elif sock:
                    sock.close()
            except Exception:
                pass

    total_ms = (time.perf_counter() - overall_start) * 1000.0
    return {
        "status": None, "ms": total_ms, "err": "تجاوز الحد الأقصى لإعادة التوجيه (Redirects)", "body": b"",
        "dns_ms": round(total_dns, 2), "tcp_ms": round(total_tcp, 2), "tls_ms": round(total_tls, 2),
        "ttfb_ms": round(total_ttfb, 2), "transfer_ms": round(total_transfer, 2),
        "body_bytes": total_bytes, "cache_status": None,
    }


def http_request(url, method, timeout):
    """يرجع (status, ms, err) - يستخدم في اختبار الحمل السريع."""
    res = _detailed_http_fetch(url, method, timeout, read_limit=8192, identity=False, max_redirects=2)
    return res["status"], res["ms"], res["err"]


def _check_tcp(host, port, timeout):
    t0 = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        dns_ms = (time.perf_counter() - t0) * 1000.0
        t1 = time.perf_counter()
        with socket.create_connection((host, port), timeout=timeout):
            pass
        tcp_ms = (time.perf_counter() - t1) * 1000.0
        total_ms = (time.perf_counter() - t0) * 1000.0
        return True, total_ms, dns_ms, tcp_ms, None
    except Exception as e:
        total_ms = (time.perf_counter() - t0) * 1000.0
        return False, total_ms, None, None, "%s: %s" % (type(e).__name__, e)


def _check_ssl(host, port, timeout):
    t0 = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        dns_ms = (time.perf_counter() - t0) * 1000.0
        ctx = ssl.create_default_context()
        t1 = time.perf_counter()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            tcp_ms = (time.perf_counter() - t1) * 1000.0
            t2 = time.perf_counter()
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                tls_ms = (time.perf_counter() - t2) * 1000.0
                cert = tls.getpeercert()
        total_ms = (time.perf_counter() - t0) * 1000.0
        expires = ssl.cert_time_to_seconds(cert["notAfter"])
        issuer_parts = []
        for item in cert.get("issuer", ()):
            for k, v in item:
                if k in ("organizationName", "commonName"):
                    issuer_parts.append(v)
        issuer = " - ".join(issuer_parts) if issuer_parts else None
        return (expires - time.time()) / 86400.0, issuer, total_ms, dns_ms, tcp_ms, tls_ms, None
    except Exception as e:
        total_ms = (time.perf_counter() - t0) * 1000.0
        return None, None, total_ms, None, None, None, "%s: %s" % (type(e).__name__, e)


def check_target(t, block_private=False):
    ctype = t.get("check_type") or "http"
    p = urlparse(t["url"])
    host = p.hostname
    res = {
        "status": None, "ms": 0.0, "err": None, "ok": False,
        "ssl_days": None, "ssl_issuer": None,
        "dns_ms": None, "tcp_ms": None, "tls_ms": None,
        "ttfb_ms": None, "transfer_ms": None, "body_bytes": None, "cache_status": None,
    }

    if block_private and is_private_host(host):
        res["err"] = "العنوان داخلي أو محلي ومحظور حسب إعدادات الأمان"
        return res

    if ctype == "tcp":
        ok, ms, dns_ms, tcp_ms, err = _check_tcp(host, p.port, t["timeout_sec"])
        res.update(ok=ok, ms=ms, dns_ms=dns_ms, tcp_ms=tcp_ms, err=err)
        return res

    if ctype == "ssl":
        days, issuer, ms, dns_ms, tcp_ms, tls_ms, err = _check_ssl(host, p.port or 443, t["timeout_sec"])
        res.update(ms=ms, ssl_days=days, ssl_issuer=issuer, dns_ms=dns_ms, tcp_ms=tcp_ms, tls_ms=tls_ms)
        if err:
            res["err"] = err
        elif days <= 0:
            res["err"] = "انتهت صلاحية شهادة SSL منذ %d يوم" % int(-days)
        elif days < (t.get("ssl_warn_days") or 14):
            res["err"] = "شهادة SSL تنتهي بعد %d يوم" % int(days)
        else:
            res["ok"] = True
        return res

    if ctype == "keyword":
        fetched = _detailed_http_fetch(t["url"], "GET", t["timeout_sec"], read_limit=1000000, identity=True)
        res.update(
            status=fetched["status"], ms=fetched["ms"], err=fetched["err"],
            dns_ms=fetched["dns_ms"], tcp_ms=fetched["tcp_ms"], tls_ms=fetched["tls_ms"],
            ttfb_ms=fetched["ttfb_ms"], transfer_ms=fetched["transfer_ms"],
            body_bytes=fetched["body_bytes"], cache_status=fetched["cache_status"],
        )
        ok = is_success(fetched["status"], t.get("expected_status"))
        if ok:
            kw = t.get("keyword") or ""
            if kw.lower() in fetched["body"].decode("utf-8", "ignore").lower():
                res["ok"] = True
            else:
                res["err"] = 'الكلمة "%s" غير موجودة في الصفحة' % kw
        elif not fetched["err"]:
            res["err"] = "HTTP %s (المتوقع %s)" % (fetched["status"], t.get("expected_status"))
        return res

    fetched = _detailed_http_fetch(t["url"], t.get("method") or "GET", t["timeout_sec"], read_limit=65536)
    ok = is_success(fetched["status"], t.get("expected_status"))
    err = fetched["err"]
    if not ok and not err:
        err = "HTTP %s (المتوقع %s)" % (fetched["status"], t.get("expected_status"))
    res.update(
        status=fetched["status"], ms=fetched["ms"], err=err, ok=ok,
        dns_ms=fetched["dns_ms"], tcp_ms=fetched["tcp_ms"], tls_ms=fetched["tls_ms"],
        ttfb_ms=fetched["ttfb_ms"], transfer_ms=fetched["transfer_ms"],
        body_bytes=fetched["body_bytes"], cache_status=fetched["cache_status"],
    )
    return res


# ======================================================================
# [notifications disabled]
# ======================================================================
class Notifier:
    def __init__(self, db):
        self.db = db

    def notify(self, text, payload=None):
        return None

    def shutdown(self):
        return None


# ======================================================================
# [targets]
# ======================================================================
def _int(value, default, lo, hi, label):
    if value is None or str(value).strip() == "":
        return default
    try:
        n = int(float(str(value).strip()))
    except ValueError:
        raise ValueError("قيمة غير صالحة للحقل: %s" % label)
    return max(lo, min(n, hi))


def validate_target(d, block_private=False):
    ctype = str(d.get("check_type") or "http").lower()
    if ctype not in CHECK_TYPES:
        raise ValueError("نوع الفحص غير مدعوم")
    raw = str(d.get("url", "")).strip()
    if not raw:
        raise ValueError("الرابط مطلوب")

    if ctype == "tcp":
        try:
            p = urlparse("tcp://" + raw.replace("tcp://", "", 1))
            host, port = p.hostname, p.port
        except ValueError:
            raise ValueError("صيغة العنوان غير صالحة، استخدم host:port")
        if not host or not port:
            raise ValueError("اكتب العنوان مع المنفذ بصيغة host:port")
        url = "tcp://%s:%d" % ("[%s]" % host if ":" in host else host, port)
    elif ctype == "ssl":
        if "://" not in raw:
            raw = "https://" + raw
        try:
            p = urlparse(raw)
            host = p.hostname
            p.port
        except ValueError:
            raise ValueError("الرابط غير صالح")
        if p.scheme != "https" or not host:
            raise ValueError("فحص SSL يتطلب رابط https أو اسم دومين")
        url = raw
    else:
        try:
            p = urlparse(raw)
            host = p.hostname
            p.port
        except ValueError:
            raise ValueError("الرابط غير صالح")
        if p.scheme not in ("http", "https") or not p.netloc or not host:
            raise ValueError("الرابط غير صالح (يجب أن يبدأ بـ http:// أو https://)")
        url = raw

    if block_private and is_private_host(host):
        raise ValueError("العناوين الداخلية والمحلية محظورة حسب إعدادات الأمان")

    method = str(d.get("method") or "GET").upper()
    if method not in ("GET", "HEAD"):
        raise ValueError("الطريقة المسموحة GET أو HEAD فقط")
    if ctype != "http":
        method = "GET"

    keyword = str(d.get("keyword") or "").strip()
    if ctype == "keyword":
        if not keyword:
            raise ValueError("اكتب الكلمة المطلوب البحث عنها داخل الصفحة")
        keyword = keyword[:200]
    else:
        keyword = None

    exp = None
    if ctype in ("http", "keyword") and str(d.get("expected_status") or "").strip():
        exp = _int(d.get("expected_status"), None, 100, 599, "كود الاستجابة المتوقع")

    slow_custom = None
    if str(d.get("slow_threshold_ms") or "").strip():
        slow_custom = _int(d.get("slow_threshold_ms"), None, 50, 60000, "حد البطء المخصص")

    return {
        "name": (str(d.get("name", "")).strip() or host)[:80],
        "url": url,
        "method": method,
        "check_type": ctype,
        "keyword": keyword,
        "interval_sec": _int(d.get("interval_sec"), 30, 5, 3600, "الفصل الزمني"),
        "timeout_sec": _int(d.get("timeout_sec"), 10, 1, 60, "المهلة"),
        "expected_status": exp,
        "fail_threshold": _int(d.get("fail_threshold"), 2, 1, 20, "عدد الفحوصات الفاشلة"),
        "ssl_warn_days": _int(d.get("ssl_warn_days"), 14, 1, 90, "أيام تنبيه SSL"),
        "slow_threshold_ms": slow_custom,
    }


def create_target(db, v):
    return db.execute(
        "INSERT INTO targets(name,url,method,interval_sec,timeout_sec,expected_status,created_at,"
        "check_type,keyword,fail_threshold,ssl_warn_days,slow_threshold_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            v["name"], v["url"], v["method"], v["interval_sec"], v["timeout_sec"], v["expected_status"],
            time.time(), v["check_type"], v["keyword"], v["fail_threshold"], v["ssl_warn_days"],
            v["slow_threshold_ms"],
        ),
    )


def update_target(db, tid, v):
    db.execute(
        "UPDATE targets SET name=?,url=?,method=?,interval_sec=?,timeout_sec=?,expected_status=?,"
        "check_type=?,keyword=?,fail_threshold=?,ssl_warn_days=?,slow_threshold_ms=? WHERE id=?",
        (
            v["name"], v["url"], v["method"], v["interval_sec"], v["timeout_sec"], v["expected_status"],
            v["check_type"], v["keyword"], v["fail_threshold"], v["ssl_warn_days"],
            v["slow_threshold_ms"], tid,
        ),
    )
    reset_state(db, tid)


def reset_state(db, tid):
    db.execute("UPDATE incidents SET ended_at=? WHERE target_id=? AND ended_at IS NULL", (time.time(), tid))
    db.execute("UPDATE targets SET state=NULL, fail_streak=0 WHERE id=?", (tid,))


def set_enabled(db, tid, enabled):
    db.execute("UPDATE targets SET enabled=? WHERE id=?", (1 if enabled else 0, tid))
    if not enabled:
        reset_state(db, tid)


def delete_target(db, tid):
    for tbl in ("checks", "events", "load_tests", "incidents", "repeat_sessions"):
        db.execute("DELETE FROM %s WHERE target_id=?" % tbl, (tid,))
    db.execute("DELETE FROM targets WHERE id=?", (tid,))


# ======================================================================
# [loadtest]
# ======================================================================
import json
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED


def run_load_test(target, concurrency, total, progress=None, duration_sec=0):
    """
    ينفذ طلبات HTTP حقيقية:
    - إما بعدد طلبات محدد (total)
    - أو لمدة زمنية حقيقية محددة (duration_sec > 0)
    """
    url, method = target["url"], target["method"]
    timeout, expected = target["timeout_sec"], target["expected_status"]
    lat_all, lat_ok, codes, errs, ok, done = [], [], {}, {}, 0, 0
    concurrency = max(1, min(int(concurrency), MAX_LOAD_CONCURRENCY))
    duration_sec = max(0, min(int(duration_sec or 0), MAX_LOAD_DURATION_SEC))
    total = max(1, min(int(total), MAX_LOAD_REQUESTS))

    t0 = time.perf_counter()
    deadline = (t0 + duration_sec) if duration_sec > 0 else None

    with ThreadPoolExecutor(max_workers=concurrency) as ex:
        pending = set()
        submitted = 0
        window = min(total if not deadline else concurrency * 2, max(concurrency, concurrency * 2))

        while submitted < window and (not deadline or time.perf_counter() < deadline):
            pending.add(ex.submit(http_request, url, method, timeout))
            submitted += 1

        while pending:
            finished, pending = wait(pending, return_when=FIRST_COMPLETED)
            for future in finished:
                try:
                    status, ms, err = future.result()
                except Exception as exc:
                    status, ms, err = None, 0.0, "%s: %s" % (type(exc).__name__, exc)
                done += 1
                lat_all.append(ms)
                key = str(status) if status is not None else "no-response"
                codes[key] = codes.get(key, 0) + 1
                if is_success(status, expected):
                    ok += 1
                    lat_ok.append(ms)
                else:
                    e = err or ("HTTP %s" % status if status is not None else "لم يصل رد من الخادم")
                    errs[e] = errs.get(e, 0) + 1

                if progress:
                    if deadline:
                        elapsed = min(duration_sec, time.perf_counter() - t0)
                        progress(done, None, elapsed, duration_sec)
                    else:
                        progress(done, total, time.perf_counter() - t0, 0)

                can_submit = (time.perf_counter() < deadline) if deadline else (submitted < total)
                if can_submit:
                    pending.add(ex.submit(http_request, url, method, timeout))
                    submitted += 1

    dur = time.perf_counter() - t0
    res = latency_stats(lat_all)
    successful_stats = latency_stats(lat_ok)
    res.update({
        "mode": "duration" if duration_sec > 0 else "requests",
        "target_duration_s": duration_sec,
        "total": done if duration_sec > 0 else total,
        "completed": done,
        "concurrency": concurrency,
        "duration_s": dur,
        "rps": done / dur if dur > 0 else 0.0,
        "success_rate": ok / done * 100.0 if done else 0.0,
        "error_rate": (done - ok) / done * 100.0 if done else 0.0,
        "successful_avg_ms": successful_stats["avg"],
        "successful_p95_ms": successful_stats["p95"],
        "status_codes": codes,
        "errors": dict(sorted(errs.items(), key=lambda kv: -kv[1])[:6]),
        "measurement": "real_http_requests",
    })
    return res


def run_capacity_test(target, start_concurrency, total_requests, job):
    start = max(1, start_concurrency)
    levels, curr = [], start
    while curr <= MAX_LOAD_CONCURRENCY:
        levels.append(curr)
        if curr == MAX_LOAD_CONCURRENCY:
            break
        curr = min(MAX_LOAD_CONCURRENCY, curr + max(10, int(curr * 0.25)))
    if not levels:
        levels = [start]

    steps, max_ok, reason = [], 0, "تحملت الخدمة جميع المستويات المختبرة بنجاح"
    for lvl in levels:
        n = max(lvl, total_requests)
        job["progress"] = "اختبار مستوى %d مستخدم متزامن (%d طلب)..." % (lvl, n)

        def cb(done, tot, elapsed, dur_s):
            job["progress"] = "المستوى %d مستخدم: %d / %d طلب" % (lvl, done, tot or n)

        r = run_load_test(target, lvl, n, cb, duration_sec=0)
        passed = r["error_rate"] <= CAPACITY_ERROR_LIMIT and r["p95"] <= CAPACITY_P95_LIMIT_MS
        steps.append({
            "concurrency": lvl, "requests": n, "rps": r["rps"], "avg": r["avg"],
            "p95": r["p95"], "error_rate": r["error_rate"], "passed": passed,
        })
        if passed:
            max_ok = lvl
        else:
            reason = "توقف الاختبار عند %d مستخدم: %s" % (
                lvl,
                "نسبة الأخطاء تجاوزت الحد (%.0f%%)" % CAPACITY_ERROR_LIMIT
                if r["error_rate"] > CAPACITY_ERROR_LIMIT
                else "زمن الاستجابة P95 تجاوز الحد (%d ms)" % CAPACITY_P95_LIMIT_MS,
            )
            break
    return {
        "steps": steps,
        "max_ok_concurrency": max_ok,
        "reason": reason,
        "limits": {"error_rate": CAPACITY_ERROR_LIMIT, "p95_ms": CAPACITY_P95_LIMIT_MS},
    }


class JobManager:
    def __init__(self, db):
        self.db = db
        self.lock = threading.Lock()
        self.current = None

    def start(self, target, kind, concurrency, total, duration_sec=0):
        if (target.get("check_type") or "http") not in ("http", "keyword"):
            raise ValueError("اختبار الحمل متاح لخدمات HTTP فقط")
        with self.lock:
            if self.current and self.current["status"] == "running":
                raise RuntimeError("يوجد اختبار حمل قيد التنفيذ حالياً، يرجى الانتظار")
            job = {
                "id": int(time.time() * 1000),
                "target_id": target["id"],
                "target_name": target["name"],
                "kind": kind,
                "status": "running",
                "progress": "جاري التجهيز...",
                "result": None,
                "error": None,
            }
            self.current = job
        threading.Thread(
            target=self._run,
            args=(job, target, kind, concurrency, total, duration_sec),
            daemon=True,
        ).start()
        return job

    def _run(self, job, target, kind, concurrency, total, duration_sec):
        try:
            if kind == "capacity":
                res = run_capacity_test(target, concurrency, total, job)
            else:
                def cb(done, tot, elapsed, dur_s):
                    if dur_s > 0:
                        job["progress"] = "تم إرسال %d طلب حقيقي (%.1f / %d ثانية)" % (done, elapsed, dur_s)
                    else:
                        job["progress"] = "تم تنفيذ %d من %d طلب" % (done, tot)

                res = run_load_test(target, concurrency, total, cb, duration_sec=duration_sec)
            self.db.execute(
                "INSERT INTO load_tests(target_id,ts,kind,params,result) VALUES(?,?,?,?,?)",
                (
                    target["id"],
                    time.time(),
                    kind,
                    json.dumps({"concurrency": concurrency, "total": total, "duration_sec": duration_sec}),
                    json.dumps(res),
                ),
            )
            job["result"] = res
            job["status"] = "done"
        except Exception as e:
            job["error"] = str(e)
            job["status"] = "error"


# ======================================================================
# [monitor]
# ======================================================================
from datetime import datetime

DOWN_STATES = ("down", "http_error")


def _now_text():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class Monitor(threading.Thread):
    def __init__(self, db, notifier):
        super().__init__(daemon=True)
        self.db = db
        self.notifier = notifier
        self.stop_event = threading.Event()
        self.last_run = {}
        self.running = set()
        self.running_lock = threading.Lock()
        self.last_purge = 0

    def log_event(self, tid, etype, msg):
        self.db.execute("INSERT INTO events(target_id,ts,type,message) VALUES(?,?,?,?)", (tid, time.time(), etype, msg))

    def check(self, t):
        fresh = self.db.query("SELECT state, fail_streak, enabled, slow_threshold_ms FROM targets WHERE id=?", (t["id"],))
        if not fresh or not fresh[0]["enabled"]:
            return None
        prev, streak = fresh[0]["state"], fresh[0]["fail_streak"] or 0
        t_row = dict(t)
        t_row["slow_threshold_ms"] = fresh[0]["slow_threshold_ms"]

        res = check_target(t_row, block_private=get_bool(self.db, "block_private", False))
        ok, status, ms, err = res["ok"], res["status"], res["ms"], res["err"]
        self.db.execute(
            "INSERT INTO checks(target_id,ts,status_code,response_ms,success,error,ssl_days,ssl_issuer,"
            "dns_ms,tcp_ms,tls_ms,ttfb_ms,transfer_ms,body_bytes,cache_status) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                t["id"], time.time(), status, ms, 1 if ok else 0, err,
                res["ssl_days"], res["ssl_issuer"],
                res["dns_ms"], res["tcp_ms"], res["tls_ms"],
                res["ttfb_ms"], res["transfer_ms"], res["body_bytes"], res["cache_status"],
            ),
        )

        threshold = max(1, int(t.get("fail_threshold") or 2))
        slow_ms = target_slow_ms(t_row, get_slow_ms(self.db))
        ctype = t.get("check_type") or "http"

        if ok:
            streak = 0
            if ctype != "ssl" and (ms > slow_ms or (prev == "slow" and ms >= slow_ms * 0.8)):
                new = "slow"
            else:
                new = "up"
        else:
            streak += 1
            if streak >= threshold:
                new = "http_error" if (status is not None and status >= 400) else "down"
            else:
                new = prev

        self.db.execute("UPDATE targets SET state=?, fail_streak=? WHERE id=?", (new, streak, t["id"]))
        if new != prev:
            self._on_transition(t, prev, new, err, status, ms)
        return new

    def _on_transition(self, t, prev, new, err, status, ms):
        tid, name = t["id"], t["name"]
        was_down, is_down = prev in DOWN_STATES, new in DOWN_STATES
        if is_down and not was_down:
            reason = err or ("HTTP %s" % status)
            self.db.execute("INSERT INTO incidents(target_id,started_at,reason) VALUES(?,?,?)", (tid, time.time(), reason))
            self.log_event(tid, "DOWN", "الخدمة متوقفة أو لا تستجيب: %s" % reason)
        elif was_down and not is_down:
            opened = self.db.query(
                "SELECT id, started_at FROM incidents WHERE target_id=? AND ended_at IS NULL "
                "ORDER BY started_at DESC LIMIT 1",
                (tid,),
            )
            dur = 0
            if opened:
                dur = time.time() - opened[0]["started_at"]
                self.db.execute("UPDATE incidents SET ended_at=? WHERE id=?", (time.time(), opened[0]["id"]))
            self.log_event(tid, "UP", "عادت الخدمة للعمل (%.0f ms) بعد توقف %s" % (ms, fmt_duration(dur)))
        elif new == "slow":
            self.log_event(tid, "SLOW", "بطء استجابة الخدمة (%.0f ms)" % ms)
        elif new == "up":
            self.log_event(tid, "UP", "الخدمة تعمل بشكل طبيعي (%.0f ms)" % ms)
        elif is_down and was_down:
            self.log_event(tid, "DOWN", "تغير نوع الفشل: %s" % (err or ("HTTP %s" % status)))

    def purge(self):
        now = time.time()
        self.db.execute("DELETE FROM checks WHERE ts<?", (now - RETENTION_DAYS * 86400,))
        old = now - LOG_RETENTION_DAYS * 86400
        self.db.execute("DELETE FROM events WHERE ts<?", (old,))
        self.db.execute("DELETE FROM load_tests WHERE ts<?", (old,))
        self.db.execute("DELETE FROM incidents WHERE ended_at IS NOT NULL AND ended_at<?", (old,))

    def run(self):
        pool = ThreadPoolExecutor(max_workers=32)
        while not self.stop_event.is_set():
            try:
                now = time.time()
                for t in self.db.query("SELECT * FROM targets WHERE enabled=1"):
                    if now - self.last_run.get(t["id"], 0) >= t["interval_sec"]:
                        with self.running_lock:
                            if t["id"] in self.running:
                                continue
                            self.running.add(t["id"])
                        self.last_run[t["id"]] = now
                        pool.submit(self._safe_check, t)
                if now - self.last_purge > 3600:
                    self.last_purge = now
                    self.purge()
            except Exception as e:
                print("خطأ في محرك المراقبة:", e)
            self.stop_event.wait(1)
        pool.shutdown(wait=False)

    def _safe_check(self, t):
        try:
            self.check(t)
        except Exception as e:
            print("خطأ أثناء فحص الخدمة:", e)
        finally:
            with self.running_lock:
                self.running.discard(t["id"])


# ======================================================================
# [reports]
# ======================================================================
import io


def build_summary(db, t, slow_ms=SLOW_MS_DEFAULT):
    now = time.time()
    hour = 3600
    eff_slow = target_slow_ms(t, slow_ms)
    q = "SELECT response_ms,success FROM checks WHERE target_id=? AND ts>=? AND ts<?"
    cur = db.query(q, (t["id"], now - hour, now + 1))
    prev = db.query(q, (t["id"], now - 2 * hour, now - hour))
    day = db.query(q, (t["id"], now - 86400, now + 1))
    last = db.query("SELECT * FROM checks WHERE target_id=? ORDER BY ts DESC LIMIT 1", (t["id"],))
    s_cur, s_prev, s_day = summarize(cur), summarize(prev), summarize(day)

    trend, change = "unknown", None
    if s_cur["ok"] >= 3 and s_prev["ok"] >= 3 and s_prev["avg"] > 0:
        change = (s_cur["avg"] - s_prev["avg"]) / s_prev["avg"] * 100.0
        if change > TREND_THRESHOLD:
            trend = "degrading"
        elif change < -TREND_THRESHOLD:
            trend = "improving"
        else:
            trend = "stable"
        if s_cur["success_rate"] - s_prev["success_rate"] < -5:
            trend = "degrading"

    ctype = t.get("check_type") or "http"
    status = "unknown"
    l0 = last[0] if last else None
    if not t.get("enabled", 1):
        status = "paused"
    elif l0:
        if not l0["success"] and l0["status_code"] is not None and l0["status_code"] >= 400:
            status = "http_error"
        elif not l0["success"]:
            status = "down"
        elif ctype != "ssl" and (l0["response_ms"] or 0) > eff_slow:
            status = "slow"
        else:
            status = "up"

    ssl_row = (
        db.query(
            "SELECT ssl_days, ssl_issuer FROM checks WHERE target_id=? AND ssl_days IS NOT NULL ORDER BY ts DESC LIMIT 1",
            (t["id"],),
        )
        if ctype == "ssl"
        else []
    )
    return {
        "id": t["id"],
        "name": t["name"],
        "url": t["url"],
        "method": t["method"],
        "check_type": ctype,
        "keyword": t.get("keyword"),
        "timeout_sec": t["timeout_sec"],
        "expected_status": t.get("expected_status"),
        "fail_threshold": t.get("fail_threshold", 2),
        "ssl_warn_days": t.get("ssl_warn_days", 14),
        "slow_threshold_ms": t.get("slow_threshold_ms"),
        "effective_slow_ms": eff_slow,
        "enabled": bool(t.get("enabled", 1)),
        "interval_sec": t["interval_sec"],
        "status": status,
        "ssl_days": ssl_row[0]["ssl_days"] if ssl_row else None,
        "ssl_issuer": ssl_row[0]["ssl_issuer"] if ssl_row else None,
        "last_ms": l0["response_ms"] if l0 else None,
        "last_status_code": l0["status_code"] if l0 else None,
        "last_error": l0["error"] if l0 else None,
        "last_ts": l0["ts"] if l0 else None,
        "last_breakdown": {
            "dns_ms": l0["dns_ms"] if l0 else None,
            "tcp_ms": l0["tcp_ms"] if l0 else None,
            "tls_ms": l0["tls_ms"] if l0 else None,
            "ttfb_ms": l0["ttfb_ms"] if l0 else None,
            "transfer_ms": l0["transfer_ms"] if l0 else None,
            "body_bytes": l0["body_bytes"] if l0 else None,
            "cache_status": l0["cache_status"] if l0 else None,
        },
        "uptime_24h": s_day["success_rate"] if s_day["total"] else None,
        "hour": s_cur,
        "trend": trend,
        "trend_change": change,
    }


def build_history(db, tid, minutes, max_points=600):
    since = time.time() - minutes * 60
    rows = db.query(
        "SELECT ts,response_ms,success,dns_ms,tcp_ms,tls_ms,ttfb_ms,transfer_ms FROM checks "
        "WHERE target_id=? AND ts>=? ORDER BY ts",
        (tid, since),
    )
    if len(rows) <= max_points:
        return [
            {
                "t": r["ts"],
                "v": r["response_ms"],
                "ok": bool(r["success"]),
                "ttfb": r["ttfb_ms"],
            }
            for r in rows
        ]
    size = int(math.ceil(len(rows) / float(max_points)))
    out = []
    for i in range(0, len(rows), size):
        ch = rows[i : i + size]
        out.append({
            "t": ch[0]["ts"],
            "v": sum(c["response_ms"] or 0 for c in ch) / len(ch),
            "ok": all(c["success"] for c in ch),
        })
    return out


def build_overview(db, minutes, target_id=None, buckets=48):
    now = time.time()

    def kpi(t_from, t_to):
        rows = db.query(
            "SELECT target_id, COUNT(*) n, SUM(success) ok, "
            "AVG(CASE WHEN success=1 THEN response_ms END) avg "
            "FROM checks WHERE ts>=? AND ts<? GROUP BY target_id",
            (t_from, t_to),
        )
        n = sum(r["n"] for r in rows)
        if not n:
            return None
        ok = sum(r["ok"] or 0 for r in rows)
        per = [(r["ok"] or 0) / r["n"] * 100.0 for r in rows]
        wn = sum(r["ok"] or 0 for r in rows if r["avg"] is not None)
        wsum = sum((r["avg"] or 0) * (r["ok"] or 0) for r in rows if r["avg"] is not None)
        return {
            "availability": sum(per) / len(per),
            "success_rate": ok / n * 100.0,
            "error_rate": 100.0 - ok / n * 100.0,
            "avg_ms": (wsum / wn) if wn else None,
            "checks": n,
        }

    span = minutes * 60.0
    size = span / buckets
    start = now - span
    sql = (
        "SELECT CAST((ts-?)/? AS INTEGER) b, AVG(CASE WHEN success=1 THEN response_ms END) v, "
        "AVG(CASE WHEN success=1 THEN ttfb_ms END) ttfb, "
        "COUNT(*) n, SUM(1-success) f FROM checks WHERE ts>=?"
    )
    params = [start, size, start]
    if target_id:
        sql += " AND target_id=?"
        params.append(target_id)
    sql += " GROUP BY b ORDER BY b"
    series = [
        {"t": start + (r["b"] + 0.5) * size, "v": r["v"], "ttfb": r["ttfb"], "n": r["n"], "f": r["f"] or 0}
        for r in db.query(sql, params)
        if 0 <= r["b"] <= buckets
    ]
    return {
        "kpi_cur": kpi(now - 86400, now + 1),
        "kpi_prev": kpi(now - 172800, now - 86400),
        "series": series,
        "minutes": minutes,
    }


def build_report(db, days):
    since = time.time() - days * 86400
    out = []
    for t in db.query("SELECT * FROM targets ORDER BY id"):
        rows = db.query("SELECT response_ms,success,ttfb_ms FROM checks WHERE target_id=? AND ts>=?", (t["id"], since))
        st = summarize(rows)
        ttfbs = [r["ttfb_ms"] for r in rows if r["success"] and r["ttfb_ms"] is not None]
        avg_ttfb = (sum(ttfbs) / len(ttfbs)) if ttfbs else 0.0
        outages = db.query("SELECT COUNT(*) c FROM incidents WHERE target_id=? AND started_at>=?", (t["id"], since))[0]["c"]
        out.append({
            "id": t["id"],
            "name": t["name"],
            "url": t["url"],
            "checks": st["total"],
            "uptime": st["success_rate"],
            "avg": st["avg"],
            "avg_ttfb": avg_ttfb,
            "p95": st["p95"],
            "p99": st["p99"],
            "max": st["max"],
            "outages": outages,
        })
    return out


def build_incidents(db, limit=50):
    return db.query(
        "SELECT i.id,i.target_id,i.started_at,i.ended_at,i.reason,t.name FROM incidents i "
        "LEFT JOIN targets t ON t.id=i.target_id ORDER BY i.started_at DESC LIMIT ?",
        (limit,),
    )


def diagnose_target(summary):
    status = summary.get("status", "unknown")
    hour = summary.get("hour") or {}
    error_rate = float(hour.get("error_rate") or 0)
    avg = float(hour.get("avg") or 0)
    p95 = float(hour.get("p95") or 0)
    ctype = summary.get("check_type", "http")
    bd = summary.get("last_breakdown") or {}
    findings = []

    if status == "paused":
        findings.append({
            "level": "good",
            "title": "المراقبة موقوفة مؤقتاً لهذه الخدمة",
            "cause": "تم إيقاف الفحص يدوياً.",
            "actions": ["أعد تفعيل المراقبة عند الانتهاء."],
        })
    if status == "down":
        if ctype == "ssl":
            findings.append({
                "level": "critical",
                "title": "مشكلة في شهادة SSL",
                "cause": "الشهادة منتهية أو على وشك الانتهاء أو غير موثوقة.",
                "actions": ["جدد الشهادة وتأكد من سلسلة الشهادات الوسيطة."],
            })
        elif ctype == "keyword":
            findings.append({
                "level": "critical",
                "title": "الصفحة لا تحتوي الكلمة المطلوبة أو لا تستجيب",
                "cause": "قد يكون المحتوى تغيّر أو ظهرت صفحة خطأ.",
                "actions": ["افتح الصفحة يدوياً وتحقق من محتواها وسجلات التطبيق."],
            })
        elif ctype == "tcp":
            findings.append({
                "level": "critical",
                "title": "المنفذ لا يقبل الاتصال",
                "cause": "الخدمة متوقفة أو الجدار الناري يحجب المنفذ.",
                "actions": ["تأكد أن الخدمة تعمل وتستمع على المنفذ المطلوب."],
            })
        else:
            findings.append({
                "level": "critical",
                "title": "الخدمة لا تستجيب مطلقاً (Down)",
                "cause": "فشل الاتصال بالشبكة أو انتهاء المهلة الزمنية.",
                "actions": ["تحقق من DNS والاتصال الشبكي وعمل الخادم."],
            })
    if status == "http_error":
        findings.append({
            "level": "critical",
            "title": "الخادم يعيد رمز خطأ HTTP (%s)" % (summary.get("last_status_code") or "Error"),
            "cause": "الخادم متصل لكن التطبيق يعيد رمز خطأ.",
            "actions": ["راجع سجلات التطبيق (Application Logs) وقواعد البيانات."],
        })
    if status == "slow" or p95 > summary.get("effective_slow_ms", 1000):
        bottleneck = "وقت معالجة الخادم (TTFB)" if (bd.get("ttfb_ms") or 0) > (bd.get("tcp_ms") or 0) * 2 else "الشبكة أو نقل البيانات"
        findings.append({
            "level": "warning",
            "title": "ارتفاع زمن الاستجابة — نقطة البطء الأبرز: %s" % bottleneck,
            "cause": "متوسط الاستجابة %.0f ms و P95 يصل إلى %.0f ms." % (avg, p95),
            "actions": ["افحص استعلامات قاعدة البيانات والتخزين المؤقت (Caching) وموارد السيرفر."],
        })
    if error_rate >= 5 and status not in ("down", "http_error"):
        findings.append({
            "level": "warning",
            "title": "ارتفاع معدل الفشل خلال الساعة الأخيرة (%.1f%%)" % error_rate,
            "cause": "جزء من الطلبات يفشل بشكل متقطع.",
            "actions": ["راجع الحدود القصوى للطلبات (Rate Limits) واستقرار الشبكة."],
        })
    days = summary.get("ssl_days")
    if ctype == "ssl" and days is not None and 0 < days < 30 and status != "down":
        findings.append({
            "level": "warning",
            "title": "شهادة SSL تقترب من الانتهاء (%d يوم)" % int(days),
            "cause": "الجهة المصدرة: %s" % (summary.get("ssl_issuer") or "غير محدد"),
            "actions": ["جدد الشهادة قبل انتهائها."],
        })
    if not findings:
        findings.append({
            "level": "good",
            "title": "الخدمة مستقرة وتعمل بكفاءة",
            "cause": "جميع القياسات الفعلية ضمن الحدود الطبيعية.",
            "actions": ["الاستمرار في المراقبة الدورية."],
        })
    return {
        "status": status,
        "error_rate": error_rate,
        "avg_ms": avg,
        "p95_ms": p95,
        "last_error": summary.get("last_error"),
        "findings": findings,
        "note": "تحليل مبني على القياسات الحقيقية المسجلة في قاعدة البيانات.",
    }


def arabic_pdf_text(value):
    value = str(value)
    try:
        import arabic_reshaper
        from bidi.algorithm import get_display
        return get_display(arabic_reshaper.reshape(value))
    except Exception:
        return value


def _esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def build_pdf_report(db, days):
    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_CENTER, TA_RIGHT
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError as exc:
        raise RuntimeError("مكتبة ReportLab غير مثبتة. نفذ: pip install reportlab") from exc

    windir = os.environ.get("WINDIR", "C:/Windows")
    font_candidates = [
        os.path.join(windir, "Fonts", "arial.ttf"),
        os.path.join(windir, "Fonts", "tahoma.ttf"),
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
    ]
    pdf_font = "Helvetica"
    for font_path in font_candidates:
        if os.path.isfile(font_path):
            try:
                pdfmetrics.registerFont(TTFont("PerfMonitorUnicode", font_path))
                pdf_font = "PerfMonitorUnicode"
                break
            except Exception:
                continue

    rows = build_report(db, days)
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), rightMargin=24, leftMargin=24, topMargin=24, bottomMargin=24)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("ArabicTitle", parent=styles["Title"], alignment=TA_CENTER, fontName=pdf_font, fontSize=17, leading=22)
    normal = ParagraphStyle("ArabicBody", parent=styles["BodyText"], alignment=TA_RIGHT, fontName=pdf_font, fontSize=9, leading=13)
    story = [
        Paragraph(arabic_pdf_text("تقرير مراقبة أداء وموثوقية خدمات الويب (قياسات فعلية)"), title_style),
        Spacer(1, 6),
        Paragraph(arabic_pdf_text("الفترة: آخر %s يوم | تاريخ الإنشاء: %s" % (days, datetime.now().strftime("%Y-%m-%d %H:%M:%S"))), normal),
        Spacer(1, 12),
    ]
    data = [["Service / URL", "Checks", "Uptime %", "Avg ms", "TTFB ms", "P95 ms", "P99 ms", "Max ms", "Outages"]]
    for r in rows:
        data.append([
            Paragraph("%s<br/><font size='7'>%s</font>" % (_esc(arabic_pdf_text(r["name"])), _esc(r["url"])), normal),
            r["checks"],
            "%.2f" % r["uptime"] if r["checks"] else "-",
            "%.1f" % r["avg"],
            "%.1f" % r["avg_ttfb"],
            "%.1f" % r["p95"],
            "%.1f" % r["p99"],
            "%.1f" % r["max"],
            r["outages"],
        ])
    table = Table(data, repeatRows=1, colWidths=[210, 46, 65, 62, 62, 58, 58, 58, 52])
    table.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (-1, -1), pdf_font),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ALIGN", (1, 0), (-1, -1), "CENTER"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(table)
    doc.build(story)
    return buf.getvalue()


# ======================================================================
# [server]
# ======================================================================
import base64
import csv
import hmac
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs


class App:
    db = None
    jobs = None
    monitor = None
    notifier = None
    repeat_job = None
    repeat_lock = threading.RLock()
    password = None


def _prom_label(s):
    return str(s).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def _run_repeat_checks(target, session_id, count, interval_sec):
    values, successes, failures = [], 0, 0
    started = time.time()
    try:
        for index in range(count):
            result = check_target(target, block_private=get_bool(App.db, "block_private", False))
            ts = time.time()
            App.db.execute(
                "INSERT INTO checks(target_id,ts,status_code,response_ms,success,error,ssl_days,ssl_issuer,"
                "repeat_session_id,dns_ms,tcp_ms,tls_ms,ttfb_ms,transfer_ms,body_bytes,cache_status) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    target["id"], ts, result["status"], result["ms"], 1 if result["ok"] else 0,
                    result["err"], result["ssl_days"], result["ssl_issuer"], session_id,
                    result["dns_ms"], result["tcp_ms"], result["tls_ms"],
                    result["ttfb_ms"], result["transfer_ms"], result["body_bytes"], result["cache_status"],
                ),
            )
            values.append(float(result["ms"]))
            if result["ok"]:
                successes += 1
            else:
                failures += 1
            with App.repeat_lock:
                App.repeat_job.update({
                    "completed": index + 1,
                    "progress": "%d / %d" % (index + 1, count),
                    "last_ms": round(float(result["ms"]), 2),
                    "last_status": result["status"],
                    "last_error": result["err"],
                })
            if index + 1 < count:
                time.sleep(interval_sec)
        avg = sum(values) / len(values) if values else 0.0
        variance = sum((v - avg) ** 2 for v in values) / len(values) if values else 0.0
        stddev = variance ** 0.5
        first_last_change = ((values[-1] - values[0]) / values[0] * 100.0) if len(values) > 1 and values[0] else None
        summary = {
            "count": len(values),
            "successes": successes,
            "failures": failures,
            "success_rate": successes / len(values) * 100.0 if values else 0.0,
            "avg_ms": avg,
            "min_ms": min(values) if values else 0.0,
            "max_ms": max(values) if values else 0.0,
            "stddev_ms": stddev,
            "first_ms": values[0] if values else 0.0,
            "last_ms": values[-1] if values else 0.0,
            "change_percent": first_last_change,
            "measurement": "real_http_checks",
        }
        App.db.execute(
            "UPDATE repeat_sessions SET ended_at=?,completed=?,status='done',summary=? WHERE id=?",
            (time.time(), len(values), json.dumps(summary, ensure_ascii=False), session_id),
        )
        with App.repeat_lock:
            App.repeat_job.update({
                "status": "done",
                "completed": len(values),
                "summary": summary,
                "duration_sec": round(time.time() - started, 2),
            })
    except Exception as exc:
        App.db.execute(
            "UPDATE repeat_sessions SET ended_at=?,status='error',completed=?,summary=? WHERE id=?",
            (time.time(), len(values), json.dumps({"error": str(exc)}, ensure_ascii=False), session_id),
        )
        with App.repeat_lock:
            App.repeat_job.update({"status": "error", "error": str(exc), "completed": len(values)})


class Handler(BaseHTTPRequestHandler):
    server_version = "PerfMonitorPro/" + __version__

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8", headers=None):
        if not isinstance(body, bytes):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _auth_ok(self):
        if not App.password:
            return True
        header = self.headers.get("Authorization", "")
        if header.startswith("Basic "):
            try:
                user, _, pw = base64.b64decode(header[6:]).decode("utf-8").partition(":")
                if hmac.compare_digest(pw.encode(), App.password.encode()) and user == "admin":
                    return True
            except Exception:
                pass
        self._send(401, {"error": "مطلوب تسجيل الدخول"}, headers={"WWW-Authenticate": 'Basic realm="PerfMonitor", charset="UTF-8"'})
        return False

    def _origin_ok(self):
        origin = self.headers.get("Origin")
        if not origin:
            return True
        return urlparse(origin).netloc == self.headers.get("Host", "")

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 100000:
            raise ValueError("حجم الطلب كبير جداً")
        raw = self.rfile.read(n) if n else b"{}"
        try:
            data = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            raise ValueError("صيغة الطلب غير صالحة")
        if not isinstance(data, dict):
            raise ValueError("صيغة الطلب غير صالحة")
        return data

    def _target(self, tid):
        rows = App.db.query("SELECT * FROM targets WHERE id=?", (int(tid),))
        if not rows:
            raise ValueError("الخدمة غير موجودة")
        return rows[0]

    def _guard(self, fn):
        try:
            fn()
        except Exception as e:
            self._send(400, {"error": str(e)})

    def do_GET(self):
        self._guard(self._get)

    def _get(self):
        u = urlparse(self.path)
        if u.path == "/api/health":
            return self._send(200, {"status": "ok", "version": __version__})
        if not self._auth_ok():
            return
        qs = {k: v[0] for k, v in parse_qs(u.query).items()}
        db = App.db
        if u.path in ("/", "/index.html"):
            return self._send(200, DASHBOARD_HTML.encode("utf-8"), "text/html; charset=utf-8")
        if u.path == "/api/summary":
            slow = get_slow_ms(db)
            return self._send(200, {
                "slow_ms": slow,
                "targets": [build_summary(db, t, slow) for t in db.query("SELECT * FROM targets ORDER BY id")],
            })
        if u.path == "/api/overview":
            minutes = max(5, min(int(qs.get("minutes", 1440)), 43200))
            tid = int(qs["target_id"]) if qs.get("target_id") else None
            return self._send(200, build_overview(db, minutes, tid))
        if u.path == "/api/report":
            return self._send(200, build_report(db, max(1, min(int(qs.get("days", 1)), 30))))
        if u.path == "/api/diagnostics":
            slow = get_slow_ms(db)
            items = [
                {"id": t["id"], "name": t["name"], "diagnosis": diagnose_target(build_summary(db, t, slow))}
                for t in db.query("SELECT * FROM targets ORDER BY id")
            ]
            return self._send(200, items)
        if u.path == "/api/report.pdf":
            pdf = build_pdf_report(db, max(1, min(int(qs.get("days", 1)), 30)))
            return self._send(200, pdf, "application/pdf", {"Content-Disposition": 'attachment; filename="perfmon-report.pdf"'})
        if u.path == "/api/settings":
            return self._send(200, {
                "slow_ms": get_slow_ms(db),
                "retention_days": RETENTION_DAYS,
                "log_retention_days": LOG_RETENTION_DAYS,
                "version": __version__,
                "block_private": get_bool(db, "block_private"),
                "auth_enabled": bool(App.password),
            })
        if u.path == "/api/incidents":
            return self._send(200, build_incidents(db, max(1, min(int(qs.get("limit", 50)), 500))))
        if u.path == "/api/history":
            minutes = max(1, min(int(qs.get("minutes", 60)), 60 * 24 * 30))
            return self._send(200, build_history(db, int(qs["target_id"]), minutes))
        if u.path == "/api/events":
            limit = max(1, min(int(qs.get("limit", 50)), 500))
            return self._send(200, db.query(
                "SELECT e.ts,e.type,e.message,t.name FROM events e "
                "LEFT JOIN targets t ON t.id=e.target_id ORDER BY e.ts DESC LIMIT ?",
                (limit,),
            ))
        if u.path == "/api/loadtests":
            rows = db.query("SELECT * FROM load_tests WHERE target_id=? ORDER BY ts DESC LIMIT 8", (int(qs["target_id"]),))
            for r in rows:
                r["params"] = json.loads(r["params"] or "{}")
                r["result"] = json.loads(r["result"] or "{}")
            return self._send(200, rows)
        if u.path == "/api/repeat/status":
            with App.repeat_lock:
                job = dict(App.repeat_job or {"status": "idle"})
            return self._send(200, job)
        if u.path == "/api/repeat/history":
            tid = int(qs.get("target_id", "0"))
            rows = db.query("SELECT * FROM repeat_sessions WHERE target_id=? ORDER BY started_at DESC LIMIT 10", (tid,))
            for row in rows:
                row["summary"] = json.loads(row["summary"] or "{}")
                row["measurements"] = db.query(
                    "SELECT ts,status_code,response_ms,dns_ms,tcp_ms,tls_ms,ttfb_ms,transfer_ms,success,error "
                    "FROM checks WHERE repeat_session_id=? ORDER BY ts",
                    (row["id"],),
                )
            return self._send(200, rows)
        if u.path == "/api/job":
            return self._send(200, App.jobs.current or {"status": "idle"})
        if u.path == "/api/metrics":
            return self._send(200, self._metrics().encode("utf-8"), "text/plain; version=0.0.4; charset=utf-8")
        if u.path == "/api/export.csv":
            tid = int(qs["target_id"])
            minutes = max(1, min(int(qs.get("minutes", 1440)), 60 * 24 * 30))
            rows = db.query("SELECT * FROM checks WHERE target_id=? AND ts>=? ORDER BY ts", (tid, time.time() - minutes * 60))
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["time", "status_code", "total_ms", "dns_ms", "tcp_ms", "tls_ms", "ttfb_ms", "transfer_ms", "bytes", "success", "error"])
            for r in rows:
                w.writerow([
                    datetime.fromtimestamp(r["ts"]).isoformat(sep=" ", timespec="seconds"),
                    r["status_code"],
                    round(r["response_ms"] or 0, 2),
                    r["dns_ms"] if r["dns_ms"] is not None else "",
                    r["tcp_ms"] if r["tcp_ms"] is not None else "",
                    r["tls_ms"] if r["tls_ms"] is not None else "",
                    r["ttfb_ms"] if r["ttfb_ms"] is not None else "",
                    r["transfer_ms"] if r["transfer_ms"] is not None else "",
                    r["body_bytes"] if r["body_bytes"] is not None else "",
                    r["success"],
                    r["error"] or "",
                ])
            return self._send(
                200,
                ("\ufeff" + buf.getvalue()).encode("utf-8"),
                "text/csv; charset=utf-8",
                {"Content-Disposition": "attachment; filename=target_%d.csv" % tid},
            )
        self._send(404, {"error": "غير موجود"})

    def _metrics(self):
        db = App.db
        slow = get_slow_ms(db)
        lines = [
            "# TYPE perfmon_up gauge",
            "# TYPE perfmon_response_ms gauge",
            "# TYPE perfmon_ttfb_ms gauge",
            "# TYPE perfmon_uptime_24h_percent gauge",
        ]
        for t in db.query("SELECT * FROM targets ORDER BY id"):
            s = build_summary(db, t, slow)
            lab = 'target="%s",type="%s"' % (_prom_label(t["name"]), s["check_type"])
            lines.append("perfmon_up{%s} %d" % (lab, 1 if s["status"] in ("up", "slow") else 0))
            if s["last_ms"] is not None:
                lines.append("perfmon_response_ms{%s} %.1f" % (lab, s["last_ms"]))
            ttfb = (s.get("last_breakdown") or {}).get("ttfb_ms")
            if ttfb is not None:
                lines.append("perfmon_ttfb_ms{%s} %.1f" % (lab, ttfb))
            if s["uptime_24h"] is not None:
                lines.append("perfmon_uptime_24h_percent{%s} %.3f" % (lab, s["uptime_24h"]))
        return "\n".join(lines) + "\n"

    def do_POST(self):
        self._guard(self._post)

    def do_PUT(self):
        self._guard(self._put)

    def do_DELETE(self):
        self._guard(self._delete)

    def _pre_write(self):
        if not self._auth_ok():
            return False
        if not self._origin_ok():
            self._send(403, {"error": "طلب مرفوض (Origin غير مطابق)"})
            return False
        return True

    def _post(self):
        if not self._pre_write():
            return
        parts = urlparse(self.path).path.strip("/").split("/")
        d = self._body()
        db = App.db
        if parts == ["api", "targets"]:
            v = validate_target(d, get_bool(db, "block_private"))
            tid = create_target(db, v)
            t_row = self._target(tid)
            threading.Thread(target=App.monitor._safe_check, args=(t_row,), daemon=True).start()
            return self._send(200, {"id": tid})
        if len(parts) == 4 and parts[:2] == ["api", "targets"] and parts[3] == "check":
            t = self._target(parts[2])
            App.monitor.check(t)
            return self._send(200, {"ok": True})
        if len(parts) == 4 and parts[:2] == ["api", "targets"] and parts[3] == "toggle":
            t = self._target(parts[2])
            enable = not t["enabled"]
            set_enabled(db, t["id"], enable)
            return self._send(200, {"enabled": enable})
        if parts == ["api", "settings"]:
            if d.get("slow_ms") not in (None, ""):
                set_setting(db, "slow_ms", max(50, min(int(d["slow_ms"]), 60000)))
            if "block_private" in d:
                set_setting(db, "block_private", "1" if d["block_private"] else "0")
            return self._send(200, {"ok": True})
        if parts == ["api", "repeat-check"]:
            t = self._target(d["target_id"])
            count = max(2, min(int(d.get("count") or 5), 20))
            interval = max(2, min(int(d.get("interval_sec") or 5), 60))
            with App.repeat_lock:
                if App.repeat_job and App.repeat_job.get("status") == "running":
                    raise ValueError("يوجد فحص متكرر قيد التنفيذ حالياً")
                session_id = db.execute(
                    "INSERT INTO repeat_sessions(target_id,started_at,requested,interval_sec,status) VALUES(?,?,?,?,?)",
                    (t["id"], time.time(), count, interval, "running"),
                )
                App.repeat_job = {
                    "status": "running",
                    "session_id": session_id,
                    "target_id": t["id"],
                    "target_name": t["name"],
                    "requested": count,
                    "completed": 0,
                    "progress": "0 / %d" % count,
                }
            threading.Thread(target=_run_repeat_checks, args=(t, session_id, count, interval), daemon=True).start()
            return self._send(200, {"session_id": session_id})
        if parts == ["api", "loadtest"]:
            t = self._target(d["target_id"])
            kind = "capacity" if d.get("kind") == "capacity" else "load"
            conc = max(1, min(int(d.get("concurrency") or 10), MAX_LOAD_CONCURRENCY))
            total = max(1, min(int(d.get("total") or 200), MAX_LOAD_REQUESTS))
            dur_sec = max(0, min(int(d.get("duration_sec") or 0), MAX_LOAD_DURATION_SEC))
            if not d.get("confirmed"):
                raise ValueError("يجب تأكيد ملكيتك أو تصريحك لاختبار هذه الخدمة")
            job = App.jobs.start(t, kind, conc, total, duration_sec=dur_sec)
            return self._send(200, {"job_id": job["id"]})
        self._send(404, {"error": "غير موجود"})

    def _put(self):
        if not self._pre_write():
            return
        parts = urlparse(self.path).path.strip("/").split("/")
        if len(parts) == 3 and parts[:2] == ["api", "targets"]:
            t = self._target(parts[2])
            v = validate_target(self._body(), get_bool(App.db, "block_private"))
            update_target(App.db, t["id"], v)
            return self._send(200, {"ok": True})
        self._send(404, {"error": "غير موجود"})

    def _delete(self):
        if not self._pre_write():
            return
        parts = urlparse(self.path).path.strip("/").split("/")
        if len(parts) == 3 and parts[:2] == ["api", "targets"]:
            delete_target(App.db, int(parts[2]))
            return self._send(200, {"ok": True})
        self._send(404, {"error": "غير موجود"})


# ======================================================================
# [app]
# ======================================================================
import argparse
import sys
import webbrowser
from http.server import ThreadingHTTPServer


def main(argv=None):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    ap = argparse.ArgumentParser(description="Web Performance & Reliability Monitor Platform 4.0")
    ap.add_argument("--host", default=os.environ.get("PERFMON_HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", os.environ.get("PERFMON_PORT", "8080"))))
    ap.add_argument("--db", default=DEFAULT_DB, help="مسار قاعدة البيانات SQLite")
    ap.add_argument("--password", default=os.environ.get("PERFMON_PASSWORD"), help="كلمة مرور لوحة التحكم (المستخدم: admin)")
    ap.add_argument("--add", action="append", default=[], metavar="URL", help="إضافة رابط عند البدء")
    ap.add_argument("--no-seed", action="store_true", help="عدم إضافة خدمات تجريبية")
    ap.add_argument("--no-browser", action="store_true", help="عدم فتح المتصفح تلقائياً")
    args = ap.parse_args(argv)

    if args.host not in ("127.0.0.1", "localhost", "::1") and not args.password:
        print("خطأ أمني: عند فتح اللوحة على الشبكة يجب ضبط PERFMON_PASSWORD أو --password.")
        return 2

    App.db = Database(args.db)
    App.notifier = Notifier(App.db)
    App.jobs = JobManager(App.db)
    App.password = args.password

    for url in args.add:
        try:
            create_target(App.db, validate_target({"url": url}))
        except Exception as e:
            print("تجاهل الرابط %s: %s" % (url, e))

    if not args.no_seed and not App.db.query("SELECT id FROM targets LIMIT 1"):
        for name, url in (("Example Domain", "https://example.com"), ("Google", "https://www.google.com")):
            create_target(App.db, validate_target({"name": name, "url": url}))

    App.monitor = Monitor(App.db, App.notifier)
    App.monitor.start()

    server, port = None, args.port
    for port in range(args.port, args.port + 20):
        try:
            server = ThreadingHTTPServer((args.host, port), Handler)
            break
        except OSError:
            continue
    if server is None:
        print("خطأ: لم يتم العثور على منفذ فارغ.")
        App.monitor.stop_event.set()
        return 1

    url = "http://%s:%d" % (args.host, port)
    print("=" * 60)
    print(" Web Performance Monitor Pro 4.0")
    print(" الرابط: %s" % url)
    print(" قاعدة البيانات: %s" % args.db)
    print(" المصادقة: %s" % ("مفعلة (admin)" if args.password else "غير مفعلة"))
    print(" للإيقاف: Ctrl + C")
    print("=" * 60)

    if not args.no_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nجاري إيقاف الخادم...")
    finally:
        App.monitor.stop_event.set()
        App.notifier.shutdown()
        server.server_close()
    return 0


DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="ar" dir="rtl" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PerfMonitor Pro — مراقبة الأداء والموثوقية</title>
<style>
:root{
  --bg:#f6f8fb;
  --surface:#ffffff;
  --surface-alt:#f1f5f9;
  --border:#e2e8f0;
  --text:#0f172a;
  --muted:#64748b;
  --primary:#0d9488;
  --primary-soft:rgba(13,148,136,.10);
  --primary-hover:#0f766e;
  --good:#10b981;
  --good-soft:rgba(16,185,129,.12);
  --warn:#f59e0b;
  --warn-soft:rgba(245,158,11,.13);
  --bad:#ef4444;
  --bad-soft:rgba(239,68,68,.12);
  --grid:#e2e8f0;
  --shadow:0 1px 3px rgba(15,23,42,.05), 0 6px 20px rgba(15,23,42,.04);
  --radius:16px;
}
[data-theme=dark]{
  --bg:#0b1120;
  --surface:#111827;
  --surface-alt:#1e293b;
  --border:#1f2937;
  --text:#f1f5f9;
  --muted:#94a3b8;
  --primary:#14b8a6;
  --primary-soft:rgba(20,184,166,.14);
  --primary-hover:#2dd4bf;
  --good:#34d399;
  --good-soft:rgba(52,211,153,.14);
  --warn:#fbbf24;
  --warn-soft:rgba(251,191,36,.14);
  --bad:#f87171;
  --bad-soft:rgba(248,113,113,.14);
  --grid:#1e293b;
  --shadow:0 4px 24px rgba(0,0,0,.32);
}
*{box-sizing:border-box}
body{
  margin:0;
  font-family:"Segoe UI",Tahoma,system-ui,-apple-system,sans-serif;
  font-size:14px;
  background:var(--bg);
  color:var(--text);
  line-height:1.55;
}
button,input,select{font:inherit;color:inherit}
a{color:inherit;text-decoration:none}

/* Top Navigation Bar */
.navbar{
  position:sticky;top:0;z-index:30;
  background:var(--surface);
  border-bottom:1px solid var(--border);
  padding:0 24px;
  height:66px;
  display:flex;align-items:center;gap:18px;
}
.brand{
  display:flex;align-items:center;gap:10px;font-weight:700;font-size:16px;
}
.brand-badge{
  width:36px;height:36px;border-radius:11px;
  background:var(--primary-soft);color:var(--primary);
  display:grid;place-items:center;
}
.brand span small{display:block;font-weight:400;font-size:11px;color:var(--muted)}
.nav-pills{
  display:flex;align-items:center;gap:6px;
  overflow-x:auto;padding:4px 0;margin-inline-start:12px;
}
.nav-pills button{
  border:0;background:transparent;color:var(--muted);
  padding:8px 14px;border-radius:10px;cursor:pointer;
  font-weight:600;font-size:13px;white-space:nowrap;
  display:flex;align-items:center;gap:7px;transition:.15s;
}
.nav-pills button:hover{background:var(--surface-alt);color:var(--text)}
.nav-pills button.on{background:var(--primary);color:#fff}
.spacer{flex:1}
.top-actions{display:flex;align-items:center;gap:8px}
.icon-btn{
  width:38px;height:38px;border-radius:10px;
  border:1px solid var(--border);background:var(--surface);
  display:grid;place-items:center;cursor:pointer;position:relative;color:var(--muted);
}
.icon-btn:hover{color:var(--text);background:var(--surface-alt)}
.badge-dot{
  position:absolute;top:-4px;left:-4px;
  background:var(--bad);color:#fff;font-size:10px;font-weight:700;
  min-width:17px;height:17px;border-radius:99px;padding:0 4px;
  display:none;place-items:center;
}
.live-pill{
  display:flex;align-items:center;gap:7px;
  padding:6px 12px;border-radius:99px;
  background:var(--surface-alt);border:1px solid var(--border);
  font-size:12px;color:var(--muted);white-space:nowrap;
}
.pulse{width:8px;height:8px;border-radius:50%;background:var(--good)}
.pulse.bad{background:var(--bad)}
.pulse.warn{background:var(--warn)}

/* Main Container */
.container{max-width:1360px;margin:0 auto;padding:26px 22px 60px}
.section{display:none}.section.on{display:block}
.page-head{
  display:flex;justify-content:space-between;align-items:center;
  gap:16px;flex-wrap:wrap;margin-bottom:22px;
}
.page-head h1{margin:0;font-size:23px;font-weight:700}
.page-head p{margin:3px 0 0;color:var(--muted);font-size:13px}
.actions-row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}

/* Buttons & Inputs */
.btn{
  border:0;border-radius:11px;padding:10px 18px;
  background:var(--primary);color:#fff;font-weight:600;font-size:13px;
  cursor:pointer;display:inline-flex;align-items:center;gap:8px;transition:.15s;
}
.btn:hover{background:var(--primary-hover)}
.btn:disabled{opacity:.6;cursor:not-allowed}
.btn.ghost{
  background:var(--surface);color:var(--text);border:1px solid var(--border);
}
.btn.ghost:hover{background:var(--surface-alt)}
.btn.sm{padding:6px 12px;font-size:12px;border-radius:8px}
.btn.danger{background:var(--bad-soft);color:var(--bad);border:1px solid rgba(239,68,68,.25)}

/* Cards & Grids */
.card{
  background:var(--surface);
  border:1px solid var(--border);
  border-radius:var(--radius);
  padding:20px;
  box-shadow:var(--shadow);
  margin-bottom:20px;
}
.card-title{
  display:flex;justify-content:space-between;align-items:center;
  gap:12px;flex-wrap:wrap;margin-bottom:16px;
}
.card-title h3{margin:0;font-size:16px;font-weight:700}
.card-title small{color:var(--muted);font-size:12px}

.kpi-grid{
  display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:20px;
}
.kpi-card{
  background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius);padding:18px 20px;box-shadow:var(--shadow);
}
.kpi-top{display:flex;justify-content:space-between;align-items:center;color:var(--muted);font-size:13px}
.kpi-val{font-size:28px;font-weight:800;margin:10px 0 4px;direction:ltr;text-align:right;font-variant-numeric:tabular-nums}
.kpi-sub{font-size:12px;color:var(--muted);display:flex;align-items:center;gap:6px}
.good{color:var(--good)}.bad{color:var(--bad)}.warn{color:var(--warn)}

.split-2{display:grid;grid-template-columns:2fr 1fr;gap:20px}
.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px}
label{display:block;font-size:12.5px;font-weight:600;color:var(--muted)}
input,select{
  width:100%;margin-top:6px;padding:10px 12px;
  border-radius:10px;border:1px solid var(--border);
  background:var(--surface-alt);color:var(--text);outline:none;
}
input:focus,select:focus{border-color:var(--primary);background:var(--surface)}
.chk-row{display:flex;align-items:center;gap:8px;color:var(--text);font-weight:500;cursor:pointer;margin:12px 0}
.chk-row input{width:auto;margin:0}

/* Service Cards / Table */
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;min-width:860px}
th{
  text-align:right;font-size:12px;font-weight:600;color:var(--muted);
  padding:11px 10px;border-bottom:1px solid var(--border);white-space:nowrap;
}
td{
  padding:13px 10px;border-bottom:1px solid var(--border);
  font-size:13.5px;white-space:nowrap;
}
tbody tr{cursor:pointer;transition:.1s}
tbody tr:hover{background:var(--surface-alt)}
tbody tr.selected{background:var(--primary-soft)}
.num{direction:ltr;text-align:right;font-variant-numeric:tabular-nums}
.svc-name b{display:block;font-size:14px}
.svc-name span{display:block;font-size:12px;color:var(--muted);direction:ltr;text-align:right}

.pill{
  display:inline-flex;align-items:center;gap:6px;
  padding:4px 11px;border-radius:99px;font-size:12px;font-weight:700;
}
.pill.up{background:var(--good-soft);color:var(--good)}
.pill.slow{background:var(--warn-soft);color:var(--warn)}
.pill.down,.pill.http_error{background:var(--bad-soft);color:var(--bad)}
.pill.paused,.pill.unknown{background:var(--surface-alt);color:var(--muted)}

/* Breakdown Bar (DNS/TCP/TLS/TTFB/Transfer) */
.breakdown{
  display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));
  gap:10px;margin-top:12px;
}
.b-item{
  background:var(--surface-alt);border:1px solid var(--border);
  border-radius:12px;padding:11px 13px;
}
.b-item small{display:block;color:var(--muted);font-size:11.5px}
.b-item b{display:block;font-size:16px;margin-top:3px;direction:ltr;text-align:right}

/* Tabs */
.tabs{
  display:inline-flex;background:var(--surface-alt);
  border:1px solid var(--border);border-radius:10px;padding:3px;gap:3px;
}
.tabs button{
  border:0;background:transparent;color:var(--muted);
  padding:5px 12px;border-radius:8px;font-size:12px;font-weight:600;cursor:pointer;
}
.tabs button.on{background:var(--surface);color:var(--text);box-shadow:0 1px 3px rgba(0,0,0,.08)}

canvas{width:100%;height:260px;display:block}

/* Events */
.event-row{
  display:flex;align-items:flex-start;gap:12px;
  padding:11px 0;border-bottom:1px solid var(--border);
}
.event-row:last-child{border-bottom:0}
.dot{width:9px;height:9px;border-radius:50%;margin-top:6px;flex:none;background:var(--muted)}
.dot.UP{background:var(--good)}.dot.DOWN{background:var(--bad)}.dot.SLOW{background:var(--warn)}

/* Modal */
.modal-backdrop{
  position:fixed;inset:0;background:rgba(15,23,42,.55);
  display:none;place-items:center;z-index:60;padding:16px;
}
.modal-backdrop.open{display:grid}
.modal{
  background:var(--surface);border:1px solid var(--border);
  border-radius:18px;max-width:620px;width:100%;padding:22px;
  box-shadow:0 20px 50px rgba(0,0,0,.25);max-height:90vh;overflow-y:auto;
}

.progress-bar{height:6px;background:var(--surface-alt);border-radius:99px;overflow:hidden;margin:10px 0}
.progress-bar i{display:block;height:100%;width:35%;background:var(--primary);animation:slide 1.1s infinite ease-in-out}
@keyframes slide{0%{margin-inline-start:-35%}100%{margin-inline-start:100%}}

details{border:1px solid var(--border);border-radius:12px;padding:12px 14px;margin-top:10px;background:var(--surface)}
summary{cursor:pointer;font-weight:600}

#tip{
  position:fixed;display:none;pointer-events:none;z-index:80;
  background:var(--surface);border:1px solid var(--border);
  border-radius:10px;padding:8px 12px;font-size:12px;box-shadow:var(--shadow);
}
#toast{
  position:fixed;bottom:22px;left:50%;transform:translateX(-50%);
  background:var(--text);color:var(--surface);
  padding:10px 18px;border-radius:12px;font-size:13px;font-weight:600;
  display:none;z-index:90;box-shadow:var(--shadow);
}

@media(max-width:1024px){
  .kpi-grid{grid-template-columns:repeat(2,1fr)}
  .split-2{grid-template-columns:1fr}
}
@media(max-width:680px){
  .kpi-grid{grid-template-columns:1fr}
  .navbar{padding:0 12px}
  .brand span small{display:none}
}
</style>
</head>
<body>

<header class="navbar">
  <div class="brand">
    <div class="brand-badge" id="ic-brand"></div>
    <span>PerfMonitor Pro <small>مراقبة حقيقية للأداء والموثوقية</small></span>
  </div>
  <nav class="nav-pills" id="nav"></nav>
  <div class="spacer"></div>
  <div class="top-actions">
    <div class="live-pill"><span class="pulse" id="sys-dot"></span><span id="sys-txt">متصل</span></div>
    <button class="icon-btn" onclick="go('events')" title="التنبيهات"><span id="ic-bell"></span><span class="badge-dot" id="bell-cnt">0</span></button>
    <button class="icon-btn" onclick="toggleTheme()" id="ic-theme" title="تبديل المظهر"></button>
    <button class="icon-btn" onclick="refresh()" id="ic-ref" title="تحديث الآن"></button>
  </div>
</header>

<main class="container">

  <!-- 1. لوحة المراقبة الرئيسية -->
  <section class="section on" id="sec-home">
    <div class="page-head">
      <div>
        <h1>لوحة المراقبة الحية</h1>
        <p>قياسات فعلية لزمن الاستجابة، مراحل الاتصال الشبكي، ونسب التوفر · آخر تحديث: <span id="last-upd">-</span></p>
      </div>
      <div class="actions-row">
        <button class="btn" onclick="openAddModal()">+ إضافة خدمة جديدة</button>
      </div>
    </div>

    <div class="kpi-grid" id="kpis"></div>

    <div class="split-2">
      <div class="card">
        <div class="card-title">
          <div>
            <h3>منحنى زمن الاستجابة الفعلي (ms) <small id="chart-sub"></small></h3>
          </div>
          <div class="tabs" id="range-tabs"></div>
        </div>
        <canvas id="main-chart"></canvas>
      </div>

      <div class="card">
        <div class="card-title">
          <h3>أحدث الأحداث</h3>
          <a href="#events" onclick="go('events');return false;" style="color:var(--primary);font-size:12px;font-weight:600">عرض الكل</a>
        </div>
        <div id="mini-events"></div>
      </div>
    </div>

    <div class="card">
      <div class="card-title">
        <div>
          <h3>الخدمات المراقبة</h3>
          <small>اضغط على أي خدمة لعرض تفصيل DNS / TCP / TLS / TTFB والمنحنى الخاص بها</small>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>الخدمة</th>
              <th>النوع</th>
              <th>الحالة</th>
              <th>آخر زمن</th>
              <th>TTFB</th>
              <th>متوسط (1س)</th>
              <th>P95 (1س)</th>
              <th>التوفر (24س)</th>
              <th>إجراءات</th>
            </tr>
          </thead>
          <tbody id="services-tbody"></tbody>
        </table>
      </div>
    </div>

    <div class="card" id="inspector-card" style="display:none">
      <div class="card-title">
        <div>
          <h3 id="insp-title">تفاصيل القياس الشبكي</h3>
          <small id="insp-sub">تفكيك مراحل الاتصال الحقيقية لآخر فحص</small>
        </div>
        <div class="actions-row">
          <button class="btn ghost sm" id="insp-now-btn">فحص فوري الآن</button>
          <button class="btn ghost sm" onclick="clearSelection()">إغلاق التفاصيل</button>
        </div>
      </div>
      <div id="insp-body"></div>
    </div>
  </section>

  <!-- 2. اختبار الحمل والسعة -->
  <section class="section" id="sec-load">
    <div class="page-head">
      <div>
        <h1>اختبار الحمل والسعة الحقيقي</h1>
        <p>إرسال طلبات HTTP متزامنة حقيقية لقياس القدرة الاستيعابية (RPS) وزمن الاستجابة تحت الضغط</p>
      </div>
    </div>

    <div class="card">
      <div class="form-grid">
        <label>الخدمة المستهدفة
          <select id="lt_target" onchange="loadTests()"></select>
        </label>
        <label>نوع الاختبار
          <select id="lt_kind" onchange="toggleLoadMode()">
            <option value="load">اختبار حمل بعدد طلبات محدد</option>
            <option value="load_duration">اختبار حمل لمدة زمنية محددة (ثواني)</option>
            <option value="capacity">اختبار سعة تصاعدي (Ramp-up)</option>
          </select>
        </label>
        <label>المستخدمون المتزامنون (1 - 200)
          <input id="lt_conc" type="number" value="20" min="1" max="200">
        </label>
        <label id="lt_total_wrap">إجمالي الطلبات (1 - 5000)
          <input id="lt_total" type="number" value="100" min="1" max="5000">
        </label>
        <label id="lt_dur_wrap" style="display:none">مدة الاختبار بالثواني (5 - 120)
          <input id="lt_dur" type="number" value="15" min="5" max="120">
        </label>
      </div>
      <label class="chk-row">
        <input type="checkbox" id="lt_ok"> أؤكد امتلاكي للخدمة أو حصولي على تصريح رسمي باختبارها
      </label>
      <button class="btn" id="lt_btn" onclick="startTest()">بدء اختبار الحمل</button>
      <div id="lt_status" style="margin-top:14px"></div>
    </div>

    <div class="card">
      <div class="card-title"><h3>سجل اختبارات الحمل السابقة</h3></div>
      <div id="lt_history"></div>
    </div>
  </section>

  <!-- 3. الفحص المتكرر -->
  <section class="section" id="sec-repeat">
    <div class="page-head">
      <div>
        <h1>الفحص العادي المتكرر</h1>
        <p>تنفيذ سلسلة فحوصات متباعدة زمنياً لقياس استقرار الاستجابة والانحراف المعياري بدقة</p>
      </div>
    </div>

    <div class="card">
      <div class="form-grid">
        <label>الخدمة المستهدفة<select id="rp_target" onchange="loadRepeatHistory()"></select></label>
        <label>عدد الفحوصات (2 - 20)<input id="rp_count" type="number" value="5" min="2" max="20"></label>
        <label>الفاصل الزمني بالثواني (2 - 60)<input id="rp_interval" type="number" value="4" min="2" max="60"></label>
      </div>
      <div style="margin-top:14px">
        <button class="btn" id="rp_btn" onclick="startRepeat()">بدء الفحص المتكرر</button>
      </div>
      <div id="rp_status" style="margin-top:14px"></div>
    </div>

    <div class="card">
      <div class="card-title"><h3>نتيجة آخر جلسة فحص متكرر</h3></div>
      <div id="rp_latest"><small style="color:var(--muted)">لم يتم تنفيذ فحص في هذه الجلسة بعد.</small></div>
    </div>

    <div class="card">
      <div class="card-title"><h3>الجلسات السابقة المحفوظة</h3></div>
      <div id="rp_history"></div>
    </div>
  </section>

  <!-- 4. الأحداث والحوادث -->
  <section class="section" id="sec-events">
    <div class="page-head">
      <div>
        <h1>سجل الحوادث والأحداث</h1>
        <p>تتبع فترات التوقف الفعلية، حالات البطء، واستعادة الخدمة</p>
      </div>
    </div>

    <div class="card">
      <div class="card-title"><h3>الحوادث المسجلة (Outages)</h3></div>
      <div id="incidents-list"></div>
    </div>

    <div class="card">
      <div class="card-title">
        <h3>سجل الأحداث التفصيلي</h3>
        <div class="tabs" id="ev-tabs"></div>
      </div>
      <div id="all-events"></div>
    </div>
  </section>

  <!-- 5. التقارير والتشخيص -->
  <section class="section" id="sec-reports">
    <div class="page-head">
      <div>
        <h1>التقارير والتشخيص الفني</h1>
        <p>ملخص الأداء الفعلي، تحليل نقاط الاختناق، وتصدير التقارير</p>
      </div>
      <div class="actions-row">
        <select id="rep_days" onchange="loadReports()" style="width:auto;margin:0">
          <option value="1">آخر 24 ساعة</option>
          <option value="7">آخر 7 أيام</option>
          <option value="30">آخر 30 يوم</option>
        </select>
        <button class="btn ghost" onclick="downloadPdf()">تحميل PDF</button>
        <button class="btn ghost" onclick="window.print()">طباعة</button>
      </div>
    </div>

    <div class="card">
      <div class="card-title"><h3>التشخيص التلقائي والتوصيات</h3></div>
      <div id="diag-list"></div>
    </div>

    <div class="card">
      <div class="card-title"><h3>جدول ملخص الأداء</h3></div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>الخدمة</th>
              <th>الفحوصات</th>
              <th>التوفر %</th>
              <th>المتوسط (ms)</th>
              <th>متوسط TTFB</th>
              <th>P95 (ms)</th>
              <th>P99 (ms)</th>
              <th>الأقصى (ms)</th>
              <th>الحوادث</th>
            </tr>
          </thead>
          <tbody id="rep-tbody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- 6. الإعدادات -->
  <section class="section" id="sec-settings">
    <div class="page-head">
      <div>
        <h1>إعدادات النظام</h1>
        <p>ضبط حدود التنبيه العامة، معدل التحديث، وخيارات الأمان</p>
      </div>
    </div>

    <div class="card" style="max-width:620px">
      <div class="form-grid">
        <label>حد الاستجابة البطيئة الافتراضي (ms)
          <input id="set_slow" type="number" min="50" max="60000">
        </label>
        <label>معدل تحديث الواجهة التلقائي
          <select id="set_ref" onchange="setRefreshRate(this.value)">
            <option value="3">كل 3 ثواني</option>
            <option value="5">كل 5 ثواني</option>
            <option value="10">كل 10 ثواني</option>
            <option value="30">كل 30 ثانية</option>
          </select>
        </label>
      </div>
      <label class="chk-row">
        <input type="checkbox" id="set_priv"> حظر فحص العناوين الداخلية والمحلية (حماية SSRF)
      </label>
      <button class="btn" onclick="saveSettings()">حفظ الإعدادات</button>
      <p id="set_meta" style="margin-top:14px;font-size:12.5px;color:var(--muted)"></p>
    </div>
  </section>

</main>

<!-- نافذة إضافة / تعديل خدمة -->
<div class="modal-backdrop" id="target-modal" onclick="if(event.target===this)closeModal()">
  <div class="modal">
    <div class="card-title">
      <h3 id="modal-title">إضافة خدمة للمراقبة</h3>
      <button class="btn ghost sm" onclick="closeModal()">✕</button>
    </div>
    <div class="form-grid">
      <label>اسم الخدمة<input id="f_name" placeholder="مثال: الموقع الرئيسي"></label>
      <label>نوع الفحص
        <select id="f_type" onchange="onTypeChange()">
          <option value="http">HTTP / HTTPS</option>
          <option value="keyword">كلمة داخل الصفحة</option>
          <option value="ssl">صلاحية شهادة SSL</option>
          <option value="tcp">منفذ TCP</option>
        </select>
      </label>
    </div>
    <div style="margin-top:12px">
      <label><span id="f_url_lbl">رابط الخدمة</span>
        <input id="f_url" dir="ltr" placeholder="https://example.com">
      </label>
    </div>
    <div class="form-grid" style="margin-top:12px">
      <label id="wrap_method">طريقة الطلب
        <select id="f_method"><option value="GET">GET</option><option value="HEAD">HEAD</option></select>
      </label>
      <label id="wrap_kw" style="display:none">الكلمة المطلوبة في الصفحة
        <input id="f_kw" placeholder="مثال: مرحباً">
      </label>
      <label id="wrap_ssl" style="display:none">التنبيه قبل انتهاء SSL (يوم)
        <input id="f_ssl" type="number" value="14" min="1" max="90">
      </label>
      <label>كل كم ثانية يتم الفحص
        <input id="f_int" type="number" value="30" min="5" max="3600">
      </label>
      <label>المهلة القصوى (ثانية)
        <input id="f_to" type="number" value="10" min="1" max="60">
      </label>
      <label id="wrap_exp">كود HTTP المتوقع (اختياري)
        <input id="f_exp" type="number" placeholder="200">
      </label>
      <label>حد البطء المخصص لهذه الخدمة (ms - اختياري)
        <input id="f_slow" type="number" placeholder="افتراضي النظام">
      </label>
      <label>عدد الفشل قبل إعلان التوقف
        <input id="f_thr" type="number" value="2" min="1" max="20">
      </label>
    </div>
    <div id="f_err" class="bad" style="font-size:12.5px;margin-top:10px"></div>
    <div class="actions-row" style="margin-top:16px;justify-content:flex-end">
      <button class="btn ghost" onclick="closeModal()">إلغاء</button>
      <button class="btn" onclick="submitTarget()">حفظ الخدمة</button>
    </div>
  </div>
</div>

<div id="tip"></div>
<div id="toast"></div>

<script>
const $=s=>document.querySelector(s),$$=s=>[...document.querySelectorAll(s)];
const esc=s=>String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmt=(n,d=0)=>(n==null||isNaN(n))?"-":Number(n).toFixed(d);
const pad=n=>String(n).padStart(2,"0");
const fmtDt=ts=>{const d=new Date(ts*1000);return d.getFullYear()+"-"+pad(d.getMonth()+1)+"-"+pad(d.getDate())+" "+pad(d.getHours())+":"+pad(d.getMinutes())+":"+pad(d.getSeconds());};
const fmtHm=ts=>{const d=new Date(ts*1000);return pad(d.getHours())+":"+pad(d.getMinutes());};
const fmtMd=ts=>{const d=new Date(ts*1000);return pad(d.getMonth()+1)+"-"+pad(d.getDate());};
const store={get:(k,d)=>{try{const v=localStorage.getItem(k);return v==null?d:v;}catch(e){return d;}},set:(k,v)=>{try{localStorage.setItem(k,v);}catch(e){}}};

const SVG={
  pulse:'<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>',
  bell:'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>',
  sun:'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/></svg>',
  moon:'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>',
  ref:'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>'
};

const NAV=[
  ["home","المراقبة"],
  ["load","اختبار الحمل"],
  ["repeat","الفحص المتكرر"],
  ["events","الأحداث والحوادث"],
  ["reports","التقارير والتشخيص"],
  ["settings","الإعدادات"]
];
const RANGES=[[60,"ساعة"],[1440,"24 ساعة"],[10080,"أسبوع"],[43200,"شهر"]];
const STAT_LABEL={up:"تعمل",slow:"بطيئة",down:"متوقفة",http_error:"خطأ HTTP",paused:"موقوفة",unknown:"بانتظار الفحص"};
const TYPE_LABEL={http:"HTTP",keyword:"كلمة",ssl:"SSL",tcp:"TCP"};

const state={
  targets:[],slow:1000,selectedId:null,range:1440,page:"home",
  events:[],ov:null,evFilter:"ALL",refreshSec:5,timer:null,editId:null,sig:""
};

async function api(url,opts){
  const r=await fetch(url,opts);
  const data=await r.json().catch(()=>({}));
  if(!r.ok)throw new Error(data.error||r.statusText);
  return data;
}
function toast(msg){
  const el=$("#toast");el.textContent=msg;el.style.display="block";
  clearTimeout(el._t);el._t=setTimeout(()=>el.style.display="none",3000);
}

function init(){
  $("#ic-brand").innerHTML=SVG.pulse;
  $("#ic-bell").innerHTML=SVG.bell;
  $("#ic-ref").innerHTML=SVG.ref;
  applyTheme(store.get("theme","light"));
  state.refreshSec=Number(store.get("refresh","5"))||5;
  const h=(location.hash||"#home").slice(1);
  go(NAV.find(x=>x[0]===h)?h:"home");
  refresh();
  setRefreshRate(state.refreshSec);
  pollJob();
}

function applyTheme(t){
  document.documentElement.dataset.theme=t;
  store.set("theme",t);
  $("#ic-theme").innerHTML=t==="dark"?SVG.sun:SVG.moon;
  drawMainChart();
}
function toggleTheme(){
  applyTheme(document.documentElement.dataset.theme==="dark"?"light":"dark");
}
function setRefreshRate(sec){
  state.refreshSec=Number(sec)||5;
  store.set("refresh",state.refreshSec);
  clearInterval(state.timer);
  state.timer=setInterval(refresh,state.refreshSec*1000);
}

function go(page){
  state.page=page;
  history.replaceState(null,"","#"+page);
  $("#nav").innerHTML=NAV.map(n=>'<button class="'+(n[0]===page?"on":"")+'" onclick="go(''+n[0]+'')">'+n[1]+'</button>').join("");
  $$(".section").forEach(s=>s.classList.toggle("on",s.id==="sec-"+page));
  if(page==="load")loadTests();
  if(page==="repeat")initRepeatPage();
  if(page==="events")loadIncidents();
  if(page==="reports")loadReports();
  if(page==="settings")loadSettings();
  renderAll();
}

async function refresh(){
  try{
    const q="/api/overview?minutes="+state.range+(state.selectedId?"&target_id="+state.selectedId:"");
    const [sum,ov,evs]=await Promise.all([api("/api/summary"),api(q),api("/api/events?limit=150")]);
    state.targets=sum.targets;
    state.slow=sum.slow_ms;
    state.ov=ov;
    state.events=evs;
    if(state.selectedId&&!state.targets.find(x=>x.id===state.selectedId))state.selectedId=null;
    $("#last-upd").textContent=fmtDt(Date.now()/1000);
    renderAll();
  }catch(e){
    $("#last-upd").textContent="تعذر التحديث: "+e.message;
  }
}

function renderAll(){
  renderKPIs();
  renderServicesTable();
  renderInspector();
  renderEvents();
  renderHeaderStatus();
  drawMainChart();
  syncSelects();
}

function renderHeaderStatus(){
  const down=state.targets.filter(t=>t.status==="down"||t.status==="http_error").length;
  const slow=state.targets.filter(t=>t.status==="slow").length;
  const dot=$("#sys-dot"),txt=$("#sys-txt");
  dot.className="pulse"+(down?" bad":slow?" warn":"");
  txt.textContent=down?(down+" متوقفة"):slow?(slow+" بطيئة"):(state.targets.length+" خدمات نشطة");

  const lim=Date.now()/1000-86400;
  const alerts=state.events.filter(e=>e.ts>lim&&(e.type==="DOWN"||e.type==="SLOW")).length;
  const b=$("#bell-cnt");
  b.textContent=alerts>99?"99+":alerts;
  b.style.display=alerts?"grid":"none";
}

function renderKPIs(){
  const cur=(state.ov&&state.ov.kpi_cur)||null;
  const prev=(state.ov&&state.ov.kpi_prev)||null;
  const cards=[
    {title:"التوفر العام (24س)",val:cur?fmt(cur.availability,2)+"%":"-",sub:cur?(cur.checks+" فحص فعلي"):"بانتظار البيانات",cls:"good"},
    {title:"متوسط الاستجابة (24س)",val:cur&&cur.avg_ms!=null?fmt(cur.avg_ms,0)+" ms":"-",sub:prev&&prev.avg_ms!=null?"الأمس: "+fmt(prev.avg_ms,0)+" ms":"قياس الشبكة الفعلي",cls:""},
    {title:"نسبة النجاح",val:cur?fmt(cur.success_rate,1)+"%":"-",sub:"نسبة الأخطاء: "+(cur?fmt(cur.error_rate,1)+"%":"-"),cls:cur&&cur.error_rate>5?"bad":"good"},
    {title:"الخدمات المراقبة",val:String(state.targets.length),sub:state.targets.filter(t=>t.status==="up").length+" تعمل بشكل سليم",cls:""}
  ];
  $("#kpis").innerHTML=cards.map(c=>
    '<div class="kpi-card"><div class="kpi-top"><span>'+c.title+'</span></div>'+
    '<div class="kpi-val '+c.cls+'">'+c.val+'</div>'+
    '<div class="kpi-sub">'+c.sub+'</div></div>'
  ).join("");
}

function renderServicesTable(){
  const tb=$("#services-tbody");
  if(!state.targets.length){
    tb.innerHTML='<tr><td colspan="9" style="text-align:center;color:var(--muted);padding:26px">لا توجد خدمات مضافة بعد. اضغط على "+ إضافة خدمة جديدة" للبدء.</td></tr>';
    return;
  }
  tb.innerHTML=state.targets.map(t=>{
    const h=t.hour||{};
    const bd=t.last_breakdown||{};
    const sel=t.id===state.selectedId?"selected":"";
    return '<tr class="'+sel+'" onclick="selectTarget('+t.id+')">'+
      '<td><div class="svc-name"><b>'+esc(t.name)+'</b><span>'+esc(t.url)+'</span></div></td>'+
      '<td>'+esc(TYPE_LABEL[t.check_type]||t.check_type)+'</td>'+
      '<td><span class="pill '+t.status+'">'+STAT_LABEL[t.status]+'</span></td>'+
      '<td class="num">'+(t.last_ms!=null?fmt(t.last_ms,1)+" ms":"-")+'</td>'+
      '<td class="num">'+(bd.ttfb_ms!=null?fmt(bd.ttfb_ms,1)+" ms":"-")+'</td>'+
      '<td class="num">'+(h.ok?fmt(h.avg,1)+" ms":"-")+'</td>'+
      '<td class="num">'+(h.ok?fmt(h.p95,1)+" ms":"-")+'</td>'+
      '<td class="num">'+(t.uptime_24h!=null?fmt(t.uptime_24h,2)+"%":"-")+'</td>'+
      '<td onclick="event.stopPropagation()">'+
        '<div class="actions-row">'+
          '<button class="btn ghost sm" onclick="checkNow('+t.id+')" title="فحص الآن">فحص</button>'+
          '<button class="btn ghost sm" onclick="openEditModal('+t.id+')">تعديل</button>'+
          '<button class="btn ghost sm" onclick="toggleTarget('+t.id+')">'+(t.enabled?"إيقاف":"تشغيل")+'</button>'+
          '<button class="btn ghost sm" onclick="exportCsv('+t.id+')">CSV</button>'+
          '<button class="btn danger sm" onclick="removeTarget('+t.id+')">حذف</button>'+
        '</div>'+
      '</td></tr>';
  }).join("");
}

function selectTarget(id){
  state.selectedId=(state.selectedId===id)?null:id;
  refresh();
}
function clearSelection(){
  state.selectedId=null;
  refresh();
}

function renderInspector(){
  const card=$("#inspector-card");
  const t=state.targets.find(x=>x.id===state.selectedId);
  if(!t){card.style.display="none";return;}
  card.style.display="block";
  $("#insp-title").textContent="تفاصيل القياس الشبكي: "+t.name;
  $("#insp-sub").textContent=t.url+" · آخر فحص: "+(t.last_ts?fmtDt(t.last_ts):"لا يوجد");
  $("#insp-now-btn").onclick=()=>checkNow(t.id);

  const bd=t.last_breakdown||{};
  const h=t.hour||{};
  const parts=[
    ["الزمن الكلي",t.last_ms!=null?fmt(t.last_ms,2)+" ms":"-"],
    ["تحليل DNS",bd.dns_ms!=null?fmt(bd.dns_ms,2)+" ms":"-"],
    ["اتصال TCP",bd.tcp_ms!=null?fmt(bd.tcp_ms,2)+" ms":"-"],
    ["مصافحة TLS/SSL",bd.tls_ms!=null?fmt(bd.tls_ms,2)+" ms":"-"],
    ["أول بايت (TTFB)",bd.ttfb_ms!=null?fmt(bd.ttfb_ms,2)+" ms":"-"],
    ["نقل البيانات",bd.transfer_ms!=null?fmt(bd.transfer_ms,2)+" ms":"-"],
    ["حجم الاستجابة",bd.body_bytes!=null?(bd.body_bytes+" B"):"-"],
    ["متوسط الساعة / P95",h.ok?(fmt(h.avg,0)+" / "+fmt(h.p95,0)+" ms"):"-"]
  ];
  if(t.ssl_days!=null)parts.push(["صلاحية SSL",fmt(t.ssl_days,0)+" يوم"+(t.ssl_issuer?" ("+t.ssl_issuer+")":"")]);

  $("#insp-body").innerHTML=
    '<div class="breakdown">'+parts.map(p=>'<div class="b-item"><small>'+p[0]+'</small><b>'+esc(p[1])+'</b></div>').join("")+'</div>'+
    (bd.cache_status?'<p style="margin:10px 0 0;font-size:12px;color:var(--muted)">ترويسات التخزين المؤقت (Cache Headers): <span dir="ltr">'+esc(bd.cache_status)+'</span></p>':"")+
    (t.last_error?'<p class="bad" style="margin:10px 0 0;font-size:13px">آخر خطأ مسجل: '+esc(t.last_error)+'</p>':"");
}

function drawMainChart(){
  $("#range-tabs").innerHTML=RANGES.map(r=>'<button class="'+(r[0]===state.range?"on":"")+'" onclick="setRange('+r[0]+')">'+r[1]+'</button>').join("");
  const t=state.targets.find(x=>x.id===state.selectedId);
  $("#chart-sub").textContent=t?("— "+t.name):" — جميع الخدمات";

  const cv=$("#main-chart");
  if(!cv||state.page!=="home")return;
  const dpr=window.devicePixelRatio||1,w=cv.clientWidth,h=cv.clientHeight;
  if(!w)return;
  cv.width=w*dpr;cv.height=h*dpr;
  const g=cv.getContext("2d");
  g.setTransform(dpr,0,0,dpr,0,0);
  g.clearRect(0,0,w,h);

  const css=getComputedStyle(document.body);
  const primary=css.getPropertyValue("--primary").trim();
  const muted=css.getPropertyValue("--muted").trim();
  const grid=css.getPropertyValue("--grid").trim();
  const bad=css.getPropertyValue("--bad").trim();

  const pts=(state.ov&&state.ov.series)||[];
  const vals=pts.filter(p=>p.v!=null);
  if(!vals.length){
    g.fillStyle=muted;g.textAlign="center";g.font="13px Segoe UI,Tahoma,sans-serif";
    g.fillText("لا توجد قياسات مسجلة لهذه الفترة حتى الآن",w/2,h/2);
    cv._geo=null;return;
  }

  const L=48,R=14,T=16,B=28;
  const t0=pts[0].t,t1=pts[pts.length-1].t;
  const rawMax=Math.max(...vals.map(p=>p.v))*1.12;
  const pow=Math.pow(10,Math.floor(Math.log10(rawMax||1))),norm=rawMax/pow;
  const max=(norm<=1?1:norm<=2?2:norm<=5?5:10)*pow;

  const X=t=>L+(t1===t0?.5:(t-t0)/(t1-t0))*(w-L-R);
  const Y=v=>T+(1-v/max)*(h-T-B);

  g.font="11px Segoe UI,Tahoma,sans-serif";
  g.textAlign="right";
  for(let i=0;i<=4;i++){
    const y=T+i*(h-T-B)/4;
    g.strokeStyle=grid;g.lineWidth=1;
    g.beginPath();g.moveTo(L,y);g.lineTo(w-R,y);g.stroke();
    g.fillStyle=muted;g.fillText(Math.round(max*(1-i/4)),L-8,y+4);
  }

  g.textAlign="center";g.fillStyle=muted;
  const ticks=Math.min(6,pts.length);
  for(let i=0;i<ticks;i++){
    const p=pts[Math.round(i*(pts.length-1)/Math.max(ticks-1,1))];
    g.fillText(state.range<=1440?fmtHm(p.t):fmtMd(p.t),X(p.t),h-8);
  }

  // رسم خط TTFB المتقطع إن توفر
  const ttfbVals=pts.filter(p=>p.ttfb!=null);
  if(ttfbVals.length>1){
    g.save();
    g.setLineDash([4,4]);
    g.strokeStyle=muted;g.lineWidth=1.5;
    g.beginPath();
    let started=false;
    pts.forEach(p=>{
      if(p.ttfb==null){started=false;return;}
      if(!started){g.moveTo(X(p.t),Y(p.ttfb));started=true;}
      else g.lineTo(X(p.t),Y(p.ttfb));
    });
    g.stroke();
    g.restore();
  }

  // رسم المنحنى الرئيسي
  const grad=g.createLinearGradient(0,T,0,h-B);
  grad.addColorStop(0,primary+"44");
  grad.addColorStop(1,primary+"00");

  let seg=[],segs=[];
  pts.forEach(p=>{if(p.v==null){if(seg.length)segs.push(seg);seg=[];}else seg.push(p);});
  if(seg.length)segs.push(seg);

  segs.forEach(s=>{
    g.beginPath();g.moveTo(X(s[0].t),h-B);
    s.forEach(p=>g.lineTo(X(p.t),Y(p.v)));
    g.lineTo(X(s[s.length-1].t),h-B);g.closePath();
    g.fillStyle=grad;g.fill();

    g.beginPath();
    s.forEach((p,i)=>i?g.lineTo(X(p.t),Y(p.v)):g.moveTo(X(p.t),Y(p.v)));
    g.strokeStyle=primary;g.lineWidth=2.3;g.lineJoin="round";g.stroke();
  });

  pts.forEach(p=>{
    if(p.f>0){
      g.fillStyle=bad;g.beginPath();g.arc(X(p.t),h-B-5,3.8,0,7);g.fill();
    }
  });

  cv._geo={pts,X};
  if(!cv._bound){
    cv._bound=true;
    const tip=$("#tip");
    cv.addEventListener("mousemove",e=>{
      const geo=cv._geo;if(!geo)return;
      const x=e.clientX-cv.getBoundingClientRect().left;
      let best=null,dist=1e9;
      geo.pts.forEach(p=>{const d=Math.abs(geo.X(p.t)-x);if(d<dist){dist=d;best=p;}});
      if(!best||dist>40){tip.style.display="none";return;}
      tip.innerHTML="<b>"+fmtDt(best.t)+"</b><br>"+
        "الزمن الكلي: "+(best.v!=null?fmt(best.v,1)+" ms":"فشل")+"<br>"+
        (best.ttfb!=null?"TTFB: "+fmt(best.ttfb,1)+" ms<br>":"")+
        "<small>"+best.n+" فحص · "+best.f+" خطأ</small>";
      tip.style.display="block";
      tip.style.left=Math.min(e.clientX+14,innerWidth-210)+"px";
      tip.style.top=(e.clientY-12)+"px";
    });
    cv.addEventListener("mouseleave",()=>tip.style.display="none");
  }
}
function setRange(r){state.range=r;refresh();}

function renderEvents(){
  const rowHtml=e=>'<div class="event-row"><span class="dot '+esc(e.type)+'"></span><div style="flex:1"><b>'+esc(e.name||"-")+'</b><div style="font-size:12.5px;color:var(--muted)">'+esc(e.message)+'</div></div><small style="color:var(--muted);direction:ltr">'+fmtDt(e.ts)+'</small></div>';
  $("#mini-events").innerHTML=state.events.slice(0,5).map(rowHtml).join("")||'<small style="color:var(--muted)">لا توجد أحداث مسجلة.</small>';

  if(state.page==="events"){
    const filters=[["ALL","الكل"],["DOWN","توقف"],["SLOW","بطء"],["UP","عودة للعمل"]];
    $("#ev-tabs").innerHTML=filters.map(f=>'<button class="'+(state.evFilter===f[0]?"on":"")+'" onclick="state.evFilter=''+f[0]+'';renderEvents()">'+f[1]+'</button>').join("");
    const list=state.events.filter(e=>state.evFilter==="ALL"||e.type===state.evFilter);
    $("#all-events").innerHTML=list.map(rowHtml).join("")||'<small style="color:var(--muted)">لا توجد أحداث مطابقة.</small>';
  }
}

/* Modal & Target CRUD */
function onTypeChange(){
  const t=$("#f_type").value;
  $("#wrap_kw").style.display=t==="keyword"?"block":"none";
  $("#wrap_ssl").style.display=t==="ssl"?"block":"none";
  $("#wrap_method").style.display=t==="http"?"block":"none";
  $("#wrap_exp").style.display=(t==="http"||t==="keyword")?"block":"none";
  $("#f_url_lbl").textContent=t==="tcp"?"العنوان والمنفذ (host:port)":t==="ssl"?"الدومين أو رابط HTTPS":"رابط الخدمة";
  $("#f_url").placeholder=t==="tcp"?"example.com:443":t==="ssl"?"example.com":"https://example.com";
}
function openAddModal(){
  state.editId=null;
  $("#modal-title").textContent="إضافة خدمة للمراقبة";
  ["f_name","f_url","f_kw","f_exp","f_slow"].forEach(id=>$("#"+id).value="");
  $("#f_type").value="http";$("#f_method").value="GET";
  $("#f_int").value=30;$("#f_to").value=10;$("#f_thr").value=2;$("#f_ssl").value=14;
  $("#f_err").textContent="";
  onTypeChange();
  $("#target-modal").classList.add("open");
}
function openEditModal(id){
  const t=state.targets.find(x=>x.id===id);if(!t)return;
  state.editId=id;
  $("#modal-title").textContent="تعديل الخدمة: "+t.name;
  $("#f_name").value=t.name;
  $("#f_type").value=t.check_type;
  $("#f_url").value=t.check_type==="tcp"?t.url.replace("tcp://",""):t.url;
  $("#f_method").value=t.method||"GET";
  $("#f_kw").value=t.keyword||"";
  $("#f_int").value=t.interval_sec;
  $("#f_to").value=t.timeout_sec;
  $("#f_exp").value=t.expected_status||"";
  $("#f_slow").value=t.slow_threshold_ms||"";
  $("#f_thr").value=t.fail_threshold;
  $("#f_ssl").value=t.ssl_warn_days;
  $("#f_err").textContent="";
  onTypeChange();
  $("#target-modal").classList.add("open");
}
function closeModal(){ $("#target-modal").classList.remove("open"); }

async function submitTarget(){
  $("#f_err").textContent="";
  const payload={
    name:$("#f_name").value,
    url:$("#f_url").value,
    check_type:$("#f_type").value,
    method:$("#f_method").value,
    keyword:$("#f_kw").value,
    interval_sec:$("#f_int").value,
    timeout_sec:$("#f_to").value,
    expected_status:$("#f_exp").value,
    slow_threshold_ms:$("#f_slow").value,
    fail_threshold:$("#f_thr").value,
    ssl_warn_days:$("#f_ssl").value
  };
  try{
    if(state.editId){
      await api("/api/targets/"+state.editId,{method:"PUT",body:JSON.stringify(payload)});
      toast("تم تحديث إعدادات الخدمة");
    }else{
      await api("/api/targets",{method:"POST",body:JSON.stringify(payload)});
      toast("تمت إضافة الخدمة وبدأ الفحص الأول");
    }
    closeModal();
    refresh();
  }catch(e){
    $("#f_err").textContent=e.message;
  }
}

async function checkNow(id){
  try{
    toast("جاري تنفيذ فحص شبكي فوري...");
    await api("/api/targets/"+id+"/check",{method:"POST",body:"{}"});
    refresh();
  }catch(e){toast(e.message);}
}
async function toggleTarget(id){
  try{
    const r=await api("/api/targets/"+id+"/toggle",{method:"POST",body:"{}"});
    toast(r.enabled?"تم تشغيل المراقبة":"تم إيقاف المراقبة مؤقتاً");
    refresh();
  }catch(e){toast(e.message);}
}
async function removeTarget(id){
  if(!confirm("حذف الخدمة نهائياً مع كافة سجلاتها؟"))return;
  try{
    await api("/api/targets/"+id,{method:"DELETE"});
    if(state.selectedId===id)state.selectedId=null;
    toast("تم حذف الخدمة");
    refresh();
  }catch(e){toast(e.message);}
}
function exportCsv(id){
  location.href="/api/export.csv?target_id="+id+"&minutes="+Math.max(state.range,1440);
}

/* Load Testing */
function syncSelects(){
  const sig=state.targets.map(t=>t.id+":"+t.name).join("|");
  if(sig===state.sig)return;
  state.sig=sig;
  const opts=state.targets.map(t=>'<option value="'+t.id+'">'+esc(t.name)+'</option>').join("");
  ["#lt_target","#rp_target"].forEach(sel=>{
    const el=$(sel);if(!el)return;
    const prev=el.value;
    el.innerHTML=opts;
    if(prev&&state.targets.find(t=>String(t.id)===String(prev)))el.value=prev;
  });
}
function toggleLoadMode(){
  const k=$("#lt_kind").value;
  $("#lt_dur_wrap").style.display=k==="load_duration"?"block":"none";
  $("#lt_total_wrap").style.display=k==="load_duration"?"none":"block";
}
function renderLoadResult(kind,r){
  if(kind==="capacity"){
    return '<p><b>أقصى تزامن مستقر: <span class="good">'+r.max_ok_concurrency+' مستخدم</span></b> — <small>'+esc(r.reason)+'</small></p>'+
      '<div class="table-wrap"><table style="min-width:520px"><thead><tr><th>التزامن</th><th>الطلبات</th><th>RPS</th><th>المتوسط</th><th>P95</th><th>الأخطاء</th><th>النتيجة</th></tr></thead><tbody>'+
      r.steps.map(s=>'<tr style="cursor:default"><td>'+s.concurrency+'</td><td>'+s.requests+'</td><td>'+fmt(s.rps,1)+'</td><td>'+fmt(s.avg,1)+' ms</td><td>'+fmt(s.p95,1)+' ms</td><td>'+fmt(s.error_rate,1)+'%</td><td class="'+(s.passed?"good":"bad")+'">'+(s.passed?"ناجح":"تجاوز الحد")+'</td></tr>').join("")+
      '</tbody></table></div>';
  }
  const items=[
    ["الطلبات المكتملة",r.completed],
    ["التزامن",r.concurrency],
    ["المدة الفعلية",fmt(r.duration_s,2)+" ث"],
    ["الإنتاجية (RPS)",fmt(r.rps,1)],
    ["نسبة النجاح",fmt(r.success_rate,1)+"%"],
    ["نسبة الأخطاء",fmt(r.error_rate,1)+"%"],
    ["المتوسط الكلي",fmt(r.avg,1)+" ms"],
    ["P50",fmt(r.p50,1)+" ms"],
    ["P95",fmt(r.p95,1)+" ms"],
    ["P99",fmt(r.p99,1)+" ms"],
    ["متوسط الناجحة فقط",fmt(r.successful_avg_ms,1)+" ms"],
    ["P95 للناجحة فقط",fmt(r.successful_p95_ms,1)+" ms"]
  ];
  const codes=Object.entries(r.status_codes||{}).map(x=>esc(x[0])+": "+x[1]).join(" | ");
  const errs=Object.entries(r.errors||{}).map(x=>esc(x[0])+" ("+x[1]+")").join(" | ");
  return '<div class="breakdown">'+items.map(i=>'<div class="b-item"><small>'+i[0]+'</small><b>'+i[1]+'</b></div>').join("")+'</div>'+
    '<p style="font-size:12px;color:var(--muted);margin:10px 0 0">رموز الاستجابة: '+(codes||"-")+(errs?' · <span class="bad">أخطاء: '+errs+'</span>':"")+'</p>';
}
async function loadTests(){
  const id=$("#lt_target").value;
  if(!id){$("#lt_history").innerHTML="";return;}
  const rows=await api("/api/loadtests?target_id="+id);
  $("#lt_history").innerHTML=rows.map(r=>'<details><summary>'+(r.kind==="capacity"?"اختبار سعة":"اختبار حمل")+' — '+fmtDt(r.ts)+'</summary>'+renderLoadResult(r.kind,r.result)+'</details>').join("")||'<small style="color:var(--muted)">لا توجد اختبارات سابقة لهذه الخدمة.</small>';
}
async function startTest(){
  const id=$("#lt_target").value;
  if(!id)return toast("اختر خدمة أولاً");
  if(!$("#lt_ok").checked)return $("#lt_status").innerHTML='<span class="bad">يرجى تأكيد التصريح بالاختبار أولاً.</span>';
  const rawKind=$("#lt_kind").value;
  const kind=rawKind==="capacity"?"capacity":"load";
  const conc=Number($("#lt_conc").value);
  const total=Number($("#lt_total").value);
  const dur=rawKind==="load_duration"?Number($("#lt_dur").value):0;

  const btn=$("#lt_btn");btn.disabled=true;
  try{
    await api("/api/loadtest",{method:"POST",body:JSON.stringify({target_id:id,kind,concurrency:conc,total,duration_sec:dur,confirmed:true})});
    $("#lt_status").innerHTML='<div class="progress-bar"><i></i></div>جاري تنفيذ طلبات حقيقية...';
    pollJob();
  }catch(e){
    btn.disabled=false;
    $("#lt_status").innerHTML='<span class="bad">'+esc(e.message)+'</span>';
  }
}
let jobTimer=null;
async function pollJob(){
  clearTimeout(jobTimer);
  try{
    const j=await api("/api/job");
    if(j.status==="running"){
      $("#lt_status").innerHTML='<div class="progress-bar"><i></i></div>'+esc(j.progress)+" — "+esc(j.target_name);
      jobTimer=setTimeout(pollJob,700);
    }else if(j.status==="done"){
      $("#lt_status").innerHTML='<b class="good">اكتمل الاختبار الفعلي — '+esc(j.target_name)+'</b>'+renderLoadResult(j.kind,j.result);
      $("#lt_btn").disabled=false;
      loadTests();refresh();
    }else if(j.status==="error"){
      $("#lt_status").innerHTML='<span class="bad">'+esc(j.error)+'</span>';
      $("#lt_btn").disabled=false;
    }
  }catch(e){jobTimer=setTimeout(pollJob,1500);}
}

/* Repeat Checks */
async function initRepeatPage(){
  syncSelects();
  await loadRepeatHistory();
  try{const j=await api("/api/repeat/status");if(j.status==="running")pollRepeat();}catch(e){}
}
function renderRepeatSummary(s){
  if(s.error)return '<span class="bad">'+esc(s.error)+'</span>';
  const ch=s.change_percent==null?"-":(s.change_percent>0?"+":"")+fmt(s.change_percent,1)+"%";
  const items=[
    ["عدد الفحوصات",s.count],["الناجحة",s.successes],["نسبة النجاح",fmt(s.success_rate,1)+"%"],
    ["المتوسط",fmt(s.avg_ms,1)+" ms"],["الأقل",fmt(s.min_ms,1)+" ms"],["الأعلى",fmt(s.max_ms,1)+" ms"],
    ["الانحراف المعياري",fmt(s.stddev_ms,2)+" ms"],["التغير (أول ← آخر)",ch]
  ];
  return '<div class="breakdown">'+items.map(i=>'<div class="b-item"><small>'+i[0]+'</small><b>'+i[1]+'</b></div>').join("")+'</div>';
}
async function loadRepeatHistory(){
  const id=$("#rp_target").value;if(!id)return;
  const rows=await api("/api/repeat/history?target_id="+id);
  $("#rp_history").innerHTML=rows.map(r=>
    '<details><summary>جلسة #'+r.id+' — '+fmtDt(r.started_at)+' ('+r.completed+'/'+r.requested+')</summary>'+
    renderRepeatSummary(r.summary||{})+
    '<div class="table-wrap" style="margin-top:10px"><table style="min-width:560px"><thead><tr><th>الوقت</th><th>HTTP</th><th>الزمن الكلي</th><th>DNS</th><th>TCP</th><th>TTFB</th><th>الحالة</th></tr></thead><tbody>'+
    (r.measurements||[]).map(m=>'<tr style="cursor:default"><td>'+fmtDt(m.ts)+'</td><td>'+(m.status_code||"-")+'</td><td>'+fmt(m.response_ms,1)+' ms</td><td>'+(m.dns_ms!=null?fmt(m.dns_ms,1):"-")+'</td><td>'+(m.tcp_ms!=null?fmt(m.tcp_ms,1):"-")+'</td><td>'+(m.ttfb_ms!=null?fmt(m.ttfb_ms,1):"-")+'</td><td class="'+(m.success?"good":"bad")+'">'+(m.success?"ناجح":esc(m.error||"فشل"))+'</td></tr>').join("")+
    '</tbody></table></div></details>'
  ).join("")||'<small style="color:var(--muted)">لا توجد جلسات محفوظة بعد.</small>';
}
async function startRepeat(){
  const id=$("#rp_target").value;if(!id)return toast("اختر خدمة أولاً");
  const count=Number($("#rp_count").value),interval=Number($("#rp_interval").value);
  $("#rp_btn").disabled=true;
  try{
    await api("/api/repeat-check",{method:"POST",body:JSON.stringify({target_id:Number(id),count,interval_sec:interval})});
    $("#rp_status").innerHTML='<div class="progress-bar"><i></i></div>جاري تنفيذ الفحوصات المتكررة...';
    pollRepeat();
  }catch(e){
    $("#rp_btn").disabled=false;
    $("#rp_status").innerHTML='<span class="bad">'+esc(e.message)+'</span>';
  }
}
let repTimer=null;
async function pollRepeat(){
  clearTimeout(repTimer);
  try{
    const j=await api("/api/repeat/status");
    if(j.status==="running"){
      $("#rp_status").innerHTML='<div class="progress-bar"><i></i></div>التقدم: '+esc(j.progress)+' — آخر قياس: '+fmt(j.last_ms||0,1)+' ms';
      repTimer=setTimeout(pollRepeat,800);
    }else if(j.status==="done"){
      $("#rp_status").innerHTML='<b class="good">اكتملت الجلسة وحُفظت القياسات الفعلية.</b>';
      $("#rp_latest").innerHTML=renderRepeatSummary(j.summary||{});
      $("#rp_btn").disabled=false;
      loadRepeatHistory();refresh();
    }else if(j.status==="error"){
      $("#rp_status").innerHTML='<span class="bad">'+esc(j.error)+'</span>';
      $("#rp_btn").disabled=false;
    }
  }catch(e){repTimer=setTimeout(pollRepeat,1500);}
}

/* Incidents & Reports & Settings */
async function loadIncidents(){
  const rows=await api("/api/incidents?limit=40");
  $("#incidents-list").innerHTML=rows.map(r=>
    '<div class="event-row"><span class="dot '+(r.ended_at?"UP":"DOWN")+'"></span><div style="flex:1"><b>'+esc(r.name||"-")+'</b><div style="font-size:12.5px;color:var(--muted)">'+esc(r.reason||"")+'</div></div><small style="color:var(--muted);direction:ltr">'+fmtDt(r.started_at)+(r.ended_at?" → "+fmtDt(r.ended_at):" (مستمر)")+'</small></div>'
  ).join("")||'<small style="color:var(--muted)">لا توجد حوادث مسجلة.</small>';
}
async function loadReports(){
  const days=$("#rep_days").value;
  const [rows,diags]=await Promise.all([api("/api/report?days="+days),api("/api/diagnostics")]);
  $("#diag-list").innerHTML=diags.map(item=>{
    const d=item.diagnosis,f0=d.findings[0];
    const cls=f0.level==="critical"?"bad":f0.level==="warning"?"warn":"good";
    return '<details open><summary>'+esc(item.name)+' — <span class="'+cls+'">'+esc(f0.title)+'</span></summary>'+
      d.findings.map(x=>'<p style="margin:8px 0 4px"><b>'+esc(x.title)+'</b><br><small style="color:var(--muted)">'+esc(x.cause)+'</small></p><ul style="margin:4px 0 8px">'+x.actions.map(a=>'<li>'+esc(a)+'</li>').join("")+'</ul>').join("")+
      '</details>';
  }).join("")||'<small style="color:var(--muted)">لا توجد خدمات.</small>';

  $("#rep-tbody").innerHTML=rows.map(r=>
    '<tr style="cursor:default"><td><div class="svc-name"><b>'+esc(r.name)+'</b><span>'+esc(r.url)+'</span></div></td>'+
    '<td class="num">'+r.checks+'</td>'+
    '<td class="num '+(r.uptime>=99?"good":r.uptime>=95?"warn":"bad")+'">'+(r.checks?fmt(r.uptime,2)+"%":"-")+'</td>'+
    '<td class="num">'+fmt(r.avg,1)+'</td>'+
    '<td class="num">'+fmt(r.avg_ttfb,1)+'</td>'+
    '<td class="num">'+fmt(r.p95,1)+'</td>'+
    '<td class="num">'+fmt(r.p99,1)+'</td>'+
    '<td class="num">'+fmt(r.max,1)+'</td>'+
    '<td class="num">'+r.outages+'</td></tr>'
  ).join("")||'<tr><td colspan="9" style="text-align:center;color:var(--muted)">لا توجد بيانات لهذه الفترة.</td></tr>';
}
async function downloadPdf(){
  try{
    const days=$("#rep_days").value;
    const r=await fetch("/api/report.pdf?days="+days);
    if(!r.ok){const d=await r.json().catch(()=>({}));throw new Error(d.error||"فشل إنشاء PDF");}
    const blob=await r.blob(),u=URL.createObjectURL(blob),a=document.createElement("a");
    a.href=u;a.download="perfmon-report-"+days+"d.pdf";document.body.appendChild(a);a.click();a.remove();
    URL.revokeObjectURL(u);toast("تم تحميل التقرير");
  }catch(e){toast(e.message);}
}
async function loadSettings(){
  const s=await api("/api/settings");
  $("#set_slow").value=s.slow_ms;
  $("#set_ref").value=String(state.refreshSec);
  $("#set_priv").checked=!!s.block_private;
  $("#set_meta").textContent="الإصدار "+s.version+" · الاحتفاظ بالفحوصات: "+s.retention_days+" يوم · الاحتفاظ بالأحداث: "+s.log_retention_days+" يوم · المصادقة: "+(s.auth_enabled?"مفعلة":"غير مفعلة");
}
async function saveSettings(){
  try{
    await api("/api/settings",{method:"POST",body:JSON.stringify({slow_ms:$("#set_slow").value,block_private:$("#set_priv").checked})});
    toast("تم حفظ الإعدادات");refresh();
  }catch(e){toast(e.message);}
}

window.addEventListener("resize",()=>{clearTimeout(window._rz);window._rz=setTimeout(drawMainChart,150);});
init();
</script>
</body>
</html>
"""


if __name__ == "__main__":
    sys.exit(main())
