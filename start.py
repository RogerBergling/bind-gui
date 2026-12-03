#!/usr/bin/env python3
"""BIND Workbench — hardened, zero-dependency static file server.

The application is a browser-only single-page app. This process never handles
configuration files and has no configuration write path: it serves files from
./public. The only non-static endpoints are the optional password-session
routes and the opt-in reachability checker described below. The checker receives
only the target hostnames/IPs the operator explicitly selects.

Optional password protection:
    BIND_WORKBENCH_PASSWORD=... python3 start.py
    BIND_WORKBENCH_UPLOAD_PASSWORD=... python3 start.py
    BIND_WORKBENCH_SCAN_PASSWORD=... python3 start.py   # scan-only password

Optional server-side reachability checks for scan-target exports:
    BIND_WORKBENCH_REACHABILITY=1 python3 start.py
    BIND_WORKBENCH_REACHABILITY_ALLOW_PRIVATE=1 python3 start.py # allow private/non-global
    BIND_WORKBENCH_REACHABILITY_ALLOW_LOCAL=1 python3 start.py   # allow loopback/link-local

When BIND_WORKBENCH_PASSWORD is set, the whole app is gated behind a login
page and an HttpOnly session cookie. BIND_WORKBENCH_UPLOAD_PASSWORD adds a
second server-verified prompt before configuration files are imported; if it
is empty it falls back to the app password. Both are checked server-side with
hmac.compare_digest and are never embedded in the frontend bundle.

    python3 start.py                  # pick a free port (8005-8025) and open a browser
    python3 start.py --no-browser     # serve only
    python3 start.py --port 8005      # preferred port
    python3 start.py --host 0.0.0.0   # expose on the LAN (review the security page first)
"""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import functools
import hmac
import http.server
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WEB_ROOT = ROOT / "public"
WEB_ROOT_REAL = WEB_ROOT.resolve()
PORT_RANGE = range(8005, 8026)


def load_env_file(path: Path) -> None:
    """Load simple KEY=VALUE lines from .env without overriding real env vars."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not key or not key.replace("_", "").isalnum() or key[0].isdigit():
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        os.environ.setdefault(key, value)


def warn_insecure_env_file(path: Path) -> None:
    """Warn when a password-bearing .env is readable by group or others."""
    try:
        mode = path.stat().st_mode
    except OSError:
        return
    if mode & 0o077:
        print(
            f"Warning: {path} is readable by group or others (mode {mode & 0o777:o}). "
            f"Run: chmod 600 {path}",
            file=sys.stderr,
        )


ENV_FILE = Path(os.environ.get("BIND_WORKBENCH_ENV_FILE", str(ROOT / ".env"))).expanduser()
load_env_file(ENV_FILE)

PASSWORD_ENV = "BIND_WORKBENCH_PASSWORD"
UPLOAD_PASSWORD_ENV = "BIND_WORKBENCH_UPLOAD_PASSWORD"
SESSION_HOURS_ENV = "BIND_WORKBENCH_SESSION_HOURS"
APP_THEME_ENV = "APP_THEME"
APP_THEME_VALUES = {"dark", "light", "system"}
APP_THEME_ALIASES = {"auto": "system", "white": "light"}


def _theme_default() -> str:
    value = os.environ.get(APP_THEME_ENV, "dark").strip().lower()
    value = APP_THEME_ALIASES.get(value, value)
    return value if value in APP_THEME_VALUES else "dark"


APP_THEME = _theme_default()
THEME_JS = f'window.__APP_THEME__ = "{APP_THEME}";\n'
AUTH_PASSWORD = os.environ.get(PASSWORD_ENV, "")
AUTH_ENABLED = bool(AUTH_PASSWORD)
UPLOAD_PASSWORD_OVERRIDE = os.environ.get(UPLOAD_PASSWORD_ENV, "")
UPLOAD_PASSWORD = UPLOAD_PASSWORD_OVERRIDE or AUTH_PASSWORD
UPLOAD_AUTH_ENABLED = bool(UPLOAD_PASSWORD)
SESSION_COOKIE = "bind_workbench_session"
try:
    _SESSION_HOURS = int(os.environ.get(SESSION_HOURS_ENV, "12") or "12")
except ValueError:
    _SESSION_HOURS = 12
SESSION_TTL_SECONDS = max(300, min(72 * 3600, _SESSION_HOURS * 3600))

REACHABILITY_ENV = "BIND_WORKBENCH_REACHABILITY"
REACHABILITY_ENABLED = os.environ.get(REACHABILITY_ENV, "").strip().lower() in {"1", "true", "yes", "on"}
REACHABILITY_ALLOW_LOCAL_ENV = "BIND_WORKBENCH_REACHABILITY_ALLOW_LOCAL"
REACHABILITY_ALLOW_LOCAL = os.environ.get(REACHABILITY_ALLOW_LOCAL_ENV, "").strip().lower() in {"1", "true", "yes", "on"}
REACHABILITY_ALLOW_PRIVATE_ENV = "BIND_WORKBENCH_REACHABILITY_ALLOW_PRIVATE"
REACHABILITY_ALLOW_PRIVATE = os.environ.get(REACHABILITY_ALLOW_PRIVATE_ENV, "").strip().lower() in {"1", "true", "yes", "on"}
REACHABILITY_MAX_TARGETS = 40
REACHABILITY_MAX_WORKERS = 12
REACHABILITY_TIMEOUT = 1.2
REACHABILITY_DEADLINE_SECONDS = 22.0
REACHABILITY_MAX_RESOLVED = 4
REACHABILITY_BODY_LIMIT = 64 * 1024
REACHABILITY_CHECKS = ("http", "https", "ftp", "ping")
REACHABILITY_PORTS = {"http": 80, "https": 443, "ftp": 21}
SCAN_PASSWORD_ENV = "BIND_WORKBENCH_SCAN_PASSWORD"
SCAN_PASSWORD = os.environ.get(SCAN_PASSWORD_ENV, "")
SCAN_AUTH_ENABLED = bool(SCAN_PASSWORD)
SCAN_COOKIE = "bind_workbench_scan"
SCAN_TTL_SECONDS = 3600
SCAN_SESSIONS: dict[str, float] = {}
SCAN_SESSIONS_LOCK = threading.Lock()
SCAN_FAILURES: dict[str, list[float]] = {}
PING_BINARY = shutil.which("ping")


def ping_command(target: str) -> list[str] | None:
    if not PING_BINARY:
        return None
    if os.name == "nt":
        command = [PING_BINARY, "-n", "1", "-w", "1000"]
    elif sys.platform == "darwin":
        command = [PING_BINARY, "-c", "1", "-W", "1000"]
    else:
        command = [PING_BINARY, "-c", "1", "-W", "1"]
    if ":" in target:
        command.append("-6")
    command.append(target)
    return command


def _detect_ping() -> bool:
    command = ping_command("127.0.0.1")
    if not command:
        return False
    try:
        completed = subprocess.run(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2.5,
            check=False,
        )
        return completed.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


PING_AVAILABLE = _detect_ping() if REACHABILITY_ENABLED else False
REACHABILITY_SLOT = threading.BoundedSemaphore(1)

LOGIN_PAGE = WEB_ROOT / "login.html"
LOGIN_ASSETS = {"/login", "/login.html", "/login.js", "/assets/css/app.css"}
LOGIN_BODY_LIMIT = 4096
LOGIN_FAILURE_LIMIT = 5
LOGIN_FAILURE_WINDOW = 60
FAILURE_IP_LIMIT = 4096
MAX_SESSIONS = 4096

SESSIONS: dict[str, float] = {}
SESSIONS_LOCK = threading.Lock()
LOGIN_FAILURES: dict[str, list[float]] = {}
UPLOAD_FAILURES: dict[str, list[float]] = {}
FAILURES_LOCK = threading.Lock()

NO_CACHE = "no-store, no-cache, must-revalidate, max-age=0"

# Keep these in sync with the headers documented on the in-app security page.
# DNS-over-HTTPS queries may target the built-in resolvers or a custom HTTPS
# endpoint the operator adds in the browser; HTTPS is the transport floor.
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self' https:; "
        "object-src 'none'; "
        "worker-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'; "
        "form-action 'none'"
    ),
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "X-Permitted-Cross-Domain-Policies": "none",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def _prune_sessions(now: float | None = None) -> None:
    current = time.time() if now is None else now
    with SESSIONS_LOCK:
        expired = [token for token, expiry in SESSIONS.items() if expiry <= current]
        for token in expired:
            SESSIONS.pop(token, None)


def _prune_scan_sessions(now: float | None = None) -> None:
    current = time.time() if now is None else now
    with SCAN_SESSIONS_LOCK:
        expired = [token for token, expiry in SCAN_SESSIONS.items() if expiry <= current]
        for token in expired:
            SCAN_SESSIONS.pop(token, None)


def _trim_failure_map(mapping: dict[str, list[float]], now: float) -> None:
    """Bound per-IP failure state so many source addresses cannot grow it forever."""
    if len(mapping) <= FAILURE_IP_LIMIT:
        return
    for key in list(mapping):
        if len(mapping) <= FAILURE_IP_LIMIT:
            break
        if not any(now - stamp < LOGIN_FAILURE_WINDOW for stamp in mapping.get(key, [])):
            mapping.pop(key, None)
    while len(mapping) > FAILURE_IP_LIMIT:
        mapping.pop(next(iter(mapping)), None)


HOSTNAME_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


def reachability_status(scan_authenticated: bool = False) -> dict:
    return {
        "enabled": REACHABILITY_ENABLED,
        "checks": ["http", "https", "ftp"],
        "ping": PING_AVAILABLE,
        "allowLocal": REACHABILITY_ALLOW_LOCAL,
        "allowPrivate": REACHABILITY_ALLOW_PRIVATE,
        "appAuth": AUTH_ENABLED,
        "scanRequired": SCAN_AUTH_ENABLED,
        "scanAuthenticated": scan_authenticated,
        "maxTargets": REACHABILITY_MAX_TARGETS,
        "timeoutSeconds": REACHABILITY_TIMEOUT,
        "deadlineSeconds": REACHABILITY_DEADLINE_SECONDS,
    }


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_blocked_address(value: str) -> bool:
    """Block SSRF-sensitive destinations unless the operator opts in."""
    if REACHABILITY_ALLOW_LOCAL:
        return False
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return True
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return True
    # Common cloud metadata endpoints that are not classified as link-local.
    if str(ip) in {"100.100.100.200", "fd00:ec2::254"}:
        return True
    return not REACHABILITY_ALLOW_PRIVATE and not ip.is_global


def normalize_hostname(value) -> str | None:
    raw = str(value or "").strip().rstrip(".").lower()
    if not raw or len(raw) > 253 or _is_ip_literal(raw):
        return None
    try:
        host = raw.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if len(host) > 253:
        return None
    labels = host.split(".")
    if not labels or any(not label or len(label) > 63 or not HOSTNAME_LABEL.match(label) for label in labels):
        return None
    return host


def normalize_ip(value) -> str | None:
    text = str(value or "").strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def normalize_target_entry(value) -> dict | None:
    if not isinstance(value, dict):
        return None
    kind = value.get("kind")
    if kind == "hostname":
        host = normalize_hostname(value.get("host"))
        return {"kind": "hostname", "host": host} if host else None
    if kind == "ip":
        ip = normalize_ip(value.get("ip"))
        return {"kind": "ip", "ip": ip} if ip else None
    if kind == "pair":
        host = normalize_hostname(value.get("host"))
        ip = normalize_ip(value.get("ip"))
        if host and ip:
            return {"kind": "pair", "host": host, "ip": ip}
    return None


def resolve_host(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError):
        return []
    resolved: list[str] = []
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        text = str(ip)
        if text not in resolved:
            resolved.append(text)
        if len(resolved) >= REACHABILITY_MAX_RESOLVED:
            break
    return resolved


def check_http_service(ip: str, port: int, hostname: str | None, use_tls: bool) -> bool:
    if hostname:
        host_header = hostname
    elif ":" in ip:
        host_header = f"[{ip}]"
    else:
        host_header = ip
    sock = None
    stream = None
    try:
        sock = socket.create_connection((ip, port), timeout=REACHABILITY_TIMEOUT)
        sock.settimeout(REACHABILITY_TIMEOUT)
        stream = sock
        if use_tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            server_name = hostname if hostname and not _is_ip_literal(hostname) else None
            stream = context.wrap_socket(sock, server_hostname=server_name)
            stream.settimeout(REACHABILITY_TIMEOUT)
        request = (
            f"HEAD / HTTP/1.0\r\n"
            f"Host: {host_header}\r\n"
            f"User-Agent: BIND-Workbench-Reachability\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii", "replace")
        stream.sendall(request)
        return stream.recv(1024).startswith(b"HTTP/")
    except (OSError, ssl.SSLError, ValueError):
        return False
    finally:
        if stream is not None and stream is not sock:
            with contextlib.suppress(OSError):
                stream.close()
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.close()


def check_ftp_service(ip: str, port: int = 21) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=REACHABILITY_TIMEOUT) as sock:
            sock.settimeout(REACHABILITY_TIMEOUT)
            return sock.recv(512).startswith(b"220")
    except OSError:
        return False


def check_ping(target: str) -> bool | None:
    if not PING_AVAILABLE:
        return None
    command = ping_command(target)
    if not command:
        return None
    try:
        completed = subprocess.run(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2.5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode == 0:
        return True
    if completed.returncode == 1:
        return False
    return None


def check_services(ip: str, checks: list[str], hostname: str | None = None) -> dict[str, bool]:
    services: dict[str, bool] = {}
    for check in checks:
        port = REACHABILITY_PORTS.get(check)
        if port is None:
            continue
        if check in ("http", "https"):
            services[check] = check_http_service(ip, port, hostname, check == "https")
        elif check == "ftp":
            services[check] = check_ftp_service(ip, port)
    return services


def check_target(entry: dict, checks: list[str], deadline: float) -> dict:
    kind = entry["kind"]
    result: dict = {"kind": kind}
    if kind == "hostname":
        result["host"] = entry["host"]
    elif kind == "ip":
        result["ip"] = entry["ip"]
    else:
        result["host"] = entry["host"]
        result["ip"] = entry["ip"]

    if time.monotonic() > deadline:
        result.update(services={}, ping=None, dnsOk=None, resolvedIps=[], skipped=True, alive=False)
        return result

    service_checks = [check for check in checks if check in REACHABILITY_PORTS]
    if kind == "ip":
        if is_blocked_address(entry["ip"]):
            result.update(services={}, ping=None, blocked=True, alive=False)
            return result
        services = check_services(entry["ip"], service_checks)
        ping = check_ping(entry["ip"]) if "ping" in checks else None
        result.update(services=services, ping=ping, alive=any(services.values()) or ping is True)
        return result

    host = entry["host"]
    resolved = resolve_host(host)
    result["dnsOk"] = bool(resolved)
    if not resolved:
        result.update(services={}, ping=None, resolvedIps=[], alive=False)
        return result
    allowed = [ip for ip in resolved if not is_blocked_address(ip)]
    result["resolvedIps"] = allowed
    if not allowed:
        result.update(services={}, ping=None, blocked=True, alive=False)
        return result

    if kind == "pair":
        if is_blocked_address(entry["ip"]):
            result.update(services={}, ping=None, blocked=True, alive=False)
            return result
        services = check_services(entry["ip"], service_checks, hostname=host)
        ping = check_ping(entry["ip"]) if "ping" in checks else None
        result.update(services=services, ping=ping)
        result["alive"] = bool(result["dnsOk"] and (any(services.values()) or ping is True))
        return result

    services = {check: False for check in service_checks}
    for ip in allowed:
        current = check_services(ip, service_checks, hostname=host)
        for name, value in current.items():
            if value:
                services[name] = True
    ping = False if "ping" in checks else None
    if "ping" in checks:
        for ip in allowed:
            answer = check_ping(ip)
            if answer is True:
                ping = True
                break
            if answer is None:
                ping = None
    result.update(services=services, ping=ping)
    result["alive"] = bool(any(services.values()) or ping is True)
    return result


def run_reachability(targets: list[dict], checks: list[str]) -> tuple[list[dict], bool]:
    deadline = time.monotonic() + REACHABILITY_DEADLINE_SECONDS
    with concurrent.futures.ThreadPoolExecutor(max_workers=REACHABILITY_MAX_WORKERS) as executor:
        results = list(executor.map(lambda entry: check_target(entry, checks, deadline), targets))
    return results, all(not result.get("skipped") for result in results)


class BoundedThreadingHTTPServer(http.server.ThreadingHTTPServer):
    """Threaded server with a hard worker cap and per-connection timeout.

    The stdlib server spawns an unbounded thread per connection. Without a
    cap, a pre-auth client can pin every thread with a partial request and
    make the password gate unreachable.
    """

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, *args, max_workers: int = 32, **kwargs):
        self._worker_slots = threading.BoundedSemaphore(max_workers)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._worker_slots.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Connection: close\r\nContent-Length: 0\r\n\r\n"
                )
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._worker_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._worker_slots.release()


class Handler(http.server.SimpleHTTPRequestHandler):
    # Bound how long a client may hold a worker while sending a request.
    timeout = 15
    """Static handler with strict routing, containment and optional auth."""

    server_version = "BindWorkbench"
    sys_version = ""

    def version_string(self) -> str:
        """Do not advertise the Python runtime or stdlib server version."""
        return self.server_version

    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".md": "text/markdown; charset=utf-8",
        ".js": "text/javascript; charset=utf-8",
        ".mjs": "text/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".html": "text/html; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".svg": "image/svg+xml",
        ".xml": "application/xml; charset=utf-8",
        ".txt": "text/plain; charset=utf-8",
        ".webmanifest": "application/manifest+json",
    }

    def end_headers(self) -> None:
        self.send_header("Cache-Control", NO_CACHE)
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        if self._is_https():
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        with contextlib.suppress(Exception):
            super().end_headers()

    def list_directory(self, path):  # noqa: N802 (stdlib naming)
        """Never expose directory indexes."""
        self.send_error(404, "Not found")
        return None

    @staticmethod
    def _safe_request_path(path: str) -> bool:
        """Reject control characters, including percent-encoded nulls."""
        try:
            decoded = urllib.parse.unquote(path, errors="replace")
        except (UnicodeError, ValueError):
            return False
        return not any(ord(char) < 0x20 or ord(char) == 0x7F for char in decoded)

    def _inside_web_root(self, path) -> bool:
        """True only when *path* resolves to the web root or a child of it."""
        try:
            resolved = Path(path).resolve()
        except (OSError, ValueError, UnicodeError):
            return False
        return resolved == WEB_ROOT_REAL or WEB_ROOT_REAL in resolved.parents

    def translate_path(self, path: str) -> str:  # noqa: N802 (stdlib naming)
        """Keep symlinks inside public/ instead of following them elsewhere."""
        if not self._safe_request_path(path):
            return str(WEB_ROOT_REAL / "__not_found__")
        try:
            translated = super().translate_path(path)
        except (OSError, ValueError, UnicodeError):
            return str(WEB_ROOT_REAL / "__not_found__")
        if not self._inside_web_root(translated):
            return str(WEB_ROOT_REAL / "__not_found__")
        return translated

    def send_head(self):
        """Re-check directory index files after symlink resolution."""
        path = self.translate_path(self.path)
        try:
            is_directory = Path(path).is_dir()
        except (OSError, ValueError, UnicodeError):
            is_directory = False
        if is_directory:
            for name in ("index.html", "index.htm"):
                index = Path(path) / name
                try:
                    exists = index.exists()
                except (OSError, ValueError, UnicodeError):
                    exists = False
                if exists and not self._inside_web_root(index):
                    self.send_error(404, "Not found")
                    return None
        return super().send_head()

    def _resolve_route(self) -> None:
        # Hash routing normally means every route is "/". Send extension-less
        # paths to the app shell so direct deep links still work.
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        if not self._safe_request_path(path):
            return
        if path not in ("/", ""):
            try:
                candidate = (WEB_ROOT / path.lstrip("/")).resolve()
            except (OSError, ValueError, UnicodeError):
                return
            inside = candidate == WEB_ROOT_REAL or WEB_ROOT_REAL in candidate.parents
            if inside and not candidate.exists() and not Path(path).suffix:
                self.path = "/"

    # ------------------------------------------------------------------
    # Authentication primitives
    # ------------------------------------------------------------------

    def _path(self) -> str:
        return self.path.split("?", 1)[0].split("#", 1)[0]

    def _cookies(self) -> dict[str, str]:
        result: dict[str, str] = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" not in part:
                continue
            name, value = part.split("=", 1)
            result[name.strip()] = value.strip()
        return result

    def _session_token(self) -> str:
        return self._cookies().get(SESSION_COOKIE, "")

    def _authenticated(self) -> bool:
        if not AUTH_ENABLED:
            return True
        token = self._session_token()
        if not token:
            return False
        now = time.time()
        _prune_sessions(now)
        with SESSIONS_LOCK:
            expiry = SESSIONS.get(token)
            if expiry is None or expiry <= now:
                SESSIONS.pop(token, None)
                return False
            return True

    def _is_https(self) -> bool:
        return (self.headers.get("X-Forwarded-Proto") or "").lower() == "https"

    def _send_json(self, status: int, payload: dict, extra_headers: list[tuple[str, str]] | None = None) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in extra_headers or []:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                self.wfile.write(body)

    def _serve_login(self) -> None:
        try:
            body = LOGIN_PAGE.read_bytes()
        except OSError:
            self.send_error(500, "Login page is missing")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                self.wfile.write(body)

    def _serve_theme(self) -> None:
        """Serve the first-visit theme without requiring authentication."""
        body = THEME_JS.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/javascript; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                self.wfile.write(body)

    def _redirect(self, location: str) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _auth_status(self) -> None:
        self._send_json(200, {"required": AUTH_ENABLED, "authenticated": self._authenticated()})

    def _client_ip(self) -> str:
        return str(self.client_address[0]) if self.client_address else "unknown"

    def _login_rate_limited(self) -> bool:
        ip = self._client_ip()
        now = time.time()
        with FAILURES_LOCK:
            failures = [stamp for stamp in LOGIN_FAILURES.get(ip, []) if now - stamp < LOGIN_FAILURE_WINDOW]
            if failures:
                LOGIN_FAILURES[ip] = failures
            else:
                LOGIN_FAILURES.pop(ip, None)
            return len(failures) >= LOGIN_FAILURE_LIMIT

    def _record_login_failure(self) -> None:
        ip = self._client_ip()
        now = time.time()
        with FAILURES_LOCK:
            failures = [stamp for stamp in LOGIN_FAILURES.get(ip, []) if now - stamp < LOGIN_FAILURE_WINDOW]
            failures.append(now)
            LOGIN_FAILURES[ip] = failures[-LOGIN_FAILURE_LIMIT:]
            _trim_failure_map(LOGIN_FAILURES, now)

    def _clear_login_failures(self) -> None:
        with FAILURES_LOCK:
            LOGIN_FAILURES.pop(self._client_ip(), None)

    def _upload_status(self) -> None:
        self._send_json(200, {
            "required": UPLOAD_AUTH_ENABLED,
            "separatePassword": bool(UPLOAD_PASSWORD_OVERRIDE),
            "sessionProtected": AUTH_ENABLED,
        })

    def _upload_rate_limited(self) -> bool:
        ip = self._client_ip()
        now = time.time()
        with FAILURES_LOCK:
            failures = [stamp for stamp in UPLOAD_FAILURES.get(ip, []) if now - stamp < LOGIN_FAILURE_WINDOW]
            if failures:
                UPLOAD_FAILURES[ip] = failures
            else:
                UPLOAD_FAILURES.pop(ip, None)
            return len(failures) >= LOGIN_FAILURE_LIMIT

    def _record_upload_failure(self) -> None:
        ip = self._client_ip()
        now = time.time()
        with FAILURES_LOCK:
            failures = [stamp for stamp in UPLOAD_FAILURES.get(ip, []) if now - stamp < LOGIN_FAILURE_WINDOW]
            failures.append(now)
            UPLOAD_FAILURES[ip] = failures[-LOGIN_FAILURE_LIMIT:]
            _trim_failure_map(UPLOAD_FAILURES, now)

    def _clear_upload_failures(self) -> None:
        with FAILURES_LOCK:
            UPLOAD_FAILURES.pop(self._client_ip(), None)

    def _origin_allowed(self, origin: str) -> bool:
        host = self.headers.get("Host", "")
        if not host:
            return False
        scheme = "https" if self._is_https() else "http"
        try:
            parsed = urllib.parse.urlsplit(origin)
        except ValueError:
            return False
        return parsed.scheme == scheme and parsed.netloc == host

    def _same_origin_request(self) -> bool:
        origin = self.headers.get("Origin")
        if origin and not self._origin_allowed(origin):
            return False
        return self.headers.get("Sec-Fetch-Site") in (None, "same-origin", "none")

    def _handle_reachability(self) -> None:
        if not REACHABILITY_ENABLED:
            self._send_json(404, {"ok": False, "error": "Reachability checks are disabled."})
            return
        if AUTH_ENABLED and not self._authenticated():
            self._send_json(401, {"ok": False, "error": "Authentication required."})
            return
        if not self._scan_authenticated():
            self._send_json(401, {"ok": False, "scanRequired": True, "error": "Scan password required."})
            return
        if self.headers.get("X-Bind-Reachability") != "1":
            self._send_json(403, {"ok": False, "error": "Missing reachability request header."})
            return
        if not self._same_origin_request():
            self._send_json(403, {"ok": False, "error": "Cross-origin reachability requests are not allowed."})
            return
        if not (self.headers.get("Content-Type") or "").lower().startswith("application/json"):
            self._send_json(415, {"ok": False, "error": "Send a JSON request body."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            length = 0
        if length <= 0 or length > REACHABILITY_BODY_LIMIT:
            self._send_json(400, {"ok": False, "error": "Invalid or oversized request body."})
            return
        if not REACHABILITY_SLOT.acquire(blocking=False):
            self._send_json(429, {"ok": False, "error": "A reachability check is already running. Try again shortly."})
            return
        try:
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeError, ValueError):
                data = None
            if not isinstance(data, dict):
                self._send_json(400, {"ok": False, "error": "The request body must be a JSON object."})
                return
            raw_checks = data.get("checks")
            if not isinstance(raw_checks, list):
                self._send_json(400, {"ok": False, "error": "The checks field must be a list."})
                return
            checks: list[str] = []
            for value in raw_checks:
                check = str(value).strip().lower()
                if check in REACHABILITY_CHECKS and check not in checks:
                    checks.append(check)
            if not checks:
                self._send_json(400, {"ok": False, "error": "Select at least one reachability check."})
                return
            if checks == ["ping"] and not PING_AVAILABLE:
                self._send_json(400, {"ok": False, "error": "ICMP ping is not available in this server."})
                return
            raw_targets = data.get("targets")
            if not isinstance(raw_targets, list) or not raw_targets or len(raw_targets) > REACHABILITY_MAX_TARGETS:
                self._send_json(400, {
                    "ok": False,
                    "error": f"Send between 1 and {REACHABILITY_MAX_TARGETS} targets.",
                })
                return
            targets: list[dict] = []
            for index, item in enumerate(raw_targets):
                normalized = normalize_target_entry(item)
                if normalized is None:
                    self._send_json(400, {"ok": False, "error": f"Target {index + 1} is not a valid hostname, IP or host/IP pair."})
                    return
                targets.append(normalized)
            results, complete = run_reachability(targets, checks)
            self._send_json(200, {
                "ok": True,
                "checkedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "checks": checks,
                "pingAvailable": PING_AVAILABLE,
                "complete": complete,
                "results": results,
            })
        except OSError:
            self._send_json(400, {"ok": False, "error": "Could not read the request body."})
        except Exception:
            self._send_json(500, {"ok": False, "error": "The reachability check failed."})
        finally:
            REACHABILITY_SLOT.release()

    def _scan_token(self) -> str:
        return self._cookies().get(SCAN_COOKIE, "")

    def _scan_authenticated(self) -> bool:
        if not SCAN_AUTH_ENABLED:
            return True
        token = self._scan_token()
        if not token:
            return False
        now = time.time()
        _prune_scan_sessions(now)
        with SCAN_SESSIONS_LOCK:
            expiry = SCAN_SESSIONS.get(token)
            if expiry is None or expiry <= now:
                SCAN_SESSIONS.pop(token, None)
                return False
            return True

    def _scan_cookie_header(self, token: str) -> str:
        parts = [
            f"{SCAN_COOKIE}={token}",
            "HttpOnly",
            "SameSite=Strict",
            "Path=/",
            f"Max-Age={SCAN_TTL_SECONDS}",
        ]
        if self._is_https():
            parts.append("Secure")
        return "; ".join(parts)

    def _clear_scan_cookie_header(self) -> str:
        parts = [f"{SCAN_COOKIE}=", "HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=0"]
        if self._is_https():
            parts.append("Secure")
        return "; ".join(parts)

    def _scan_rate_limited(self) -> bool:
        ip = self._client_ip()
        now = time.time()
        with FAILURES_LOCK:
            failures = [stamp for stamp in SCAN_FAILURES.get(ip, []) if now - stamp < LOGIN_FAILURE_WINDOW]
            if failures:
                SCAN_FAILURES[ip] = failures
            else:
                SCAN_FAILURES.pop(ip, None)
            return len(failures) >= LOGIN_FAILURE_LIMIT

    def _record_scan_failure(self) -> None:
        ip = self._client_ip()
        now = time.time()
        with FAILURES_LOCK:
            failures = [stamp for stamp in SCAN_FAILURES.get(ip, []) if now - stamp < LOGIN_FAILURE_WINDOW]
            failures.append(now)
            SCAN_FAILURES[ip] = failures[-LOGIN_FAILURE_LIMIT:]
            _trim_failure_map(SCAN_FAILURES, now)

    def _clear_scan_failures(self) -> None:
        with FAILURES_LOCK:
            SCAN_FAILURES.pop(self._client_ip(), None)

    def _handle_scan_auth(self) -> None:
        if not self._same_origin_request():
            self._send_json(403, {"ok": False, "error": "Cross-origin scan checks are not allowed."})
            return
        if AUTH_ENABLED and not self._authenticated():
            self._send_json(401, {"ok": False, "error": "Authentication required."})
            return
        if not SCAN_AUTH_ENABLED:
            self._send_json(200, {"ok": True})
            return
        if self._scan_rate_limited():
            self._send_json(429, {"ok": False, "error": "Too many scan password attempts. Wait a minute and try again."})
            return
        provided = self.headers.get("X-Bind-Scan-Password", "")
        if not provided or not hmac.compare_digest(provided.encode("utf-8"), SCAN_PASSWORD.encode("utf-8")):
            self._record_scan_failure()
            self._send_json(401, {"ok": False, "error": "Invalid scan password."})
            return
        token = secrets.token_urlsafe(32)
        now = time.time()
        _prune_scan_sessions(now)
        with SCAN_SESSIONS_LOCK:
            if len(SCAN_SESSIONS) >= MAX_SESSIONS:
                oldest = min(SCAN_SESSIONS, key=SCAN_SESSIONS.get)
                SCAN_SESSIONS.pop(oldest, None)
            SCAN_SESSIONS[token] = now + SCAN_TTL_SECONDS
        self._clear_scan_failures()
        self._send_json(
            200,
            {"ok": True, "expiresIn": SCAN_TTL_SECONDS},
            [("Set-Cookie", self._scan_cookie_header(token))],
        )

    def _handle_upload_auth(self) -> None:
        if not self._same_origin_request():
            self._send_json(403, {"ok": False, "error": "Cross-origin import checks are not allowed."})
            return
        if AUTH_ENABLED and not self._authenticated():
            self._send_json(401, {"ok": False, "error": "Authentication required."})
            return
        if not UPLOAD_AUTH_ENABLED:
            self._send_json(200, {"ok": True})
            return
        if self._upload_rate_limited():
            self._send_json(429, {"ok": False, "error": "Too many attempts. Wait a minute and try again."})
            return
        provided = self.headers.get("X-Bind-Upload-Password", "")
        if not provided or not hmac.compare_digest(provided.encode("utf-8"), UPLOAD_PASSWORD.encode("utf-8")):
            self._record_upload_failure()
            self._send_json(401, {"ok": False, "error": "Invalid import password."})
            return
        self._clear_upload_failures()
        self._send_json(200, {"ok": True})

    def _handle_login(self) -> None:
        if not self._same_origin_request():
            self._send_json(403, {"ok": False, "error": "Cross-origin login requests are not allowed."})
            return
        if not AUTH_ENABLED:
            self._send_json(200, {"ok": True})
            return
        if self._login_rate_limited():
            self._send_json(429, {"ok": False, "error": "Too many attempts. Wait a minute and try again."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            length = 0
        if length <= 0 or length > LOGIN_BODY_LIMIT:
            self._record_login_failure()
            self._send_json(400, {"ok": False, "error": "Invalid login request."})
            return
        provided = ""
        try:
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeError, ValueError):
                data = None
            if isinstance(data, dict):
                provided = str(data.get("password") or "")
            else:
                try:
                    parsed = urllib.parse.parse_qs(raw.decode("utf-8", "replace"), max_num_fields=16)
                    provided = str((parsed.get("password") or [""])[0])
                except (UnicodeError, ValueError):
                    provided = ""
        except OSError:
            provided = ""
        if not hmac.compare_digest(provided.encode("utf-8"), AUTH_PASSWORD.encode("utf-8")):
            self._record_login_failure()
            self._send_json(401, {"ok": False, "error": "Invalid password."})
            return
        token = secrets.token_urlsafe(32)
        now = time.time()
        _prune_sessions(now)
        with SESSIONS_LOCK:
            if len(SESSIONS) >= MAX_SESSIONS:
                oldest = min(SESSIONS, key=SESSIONS.get)
                SESSIONS.pop(oldest, None)
            SESSIONS[token] = now + SESSION_TTL_SECONDS
        self._clear_login_failures()
        self._send_json(200, {"ok": True}, [("Set-Cookie", self._cookie_header(token))])

    def _cookie_header(self, token: str) -> str:
        parts = [
            f"{SESSION_COOKIE}={token}",
            "HttpOnly",
            "SameSite=Strict",
            "Path=/",
            f"Max-Age={SESSION_TTL_SECONDS}",
        ]
        if self._is_https():
            parts.append("Secure")
        return "; ".join(parts)

    def _handle_logout(self) -> None:
        if not self._same_origin_request():
            self._send_json(403, {"ok": False, "error": "Cross-origin logout requests are not allowed."})
            return
        token = self._session_token()
        if token:
            with SESSIONS_LOCK:
                SESSIONS.pop(token, None)
        scan_token = self._scan_token()
        if scan_token:
            with SCAN_SESSIONS_LOCK:
                SCAN_SESSIONS.pop(scan_token, None)
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", "2")
        parts = [f"{SESSION_COOKIE}=", "HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=0"]
        if self._is_https():
            parts.append("Secure")
        self.send_header("Set-Cookie", "; ".join(parts))
        self.send_header("Set-Cookie", self._clear_scan_cookie_header())
        self.end_headers()
        if self.command != "HEAD":
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                self.wfile.write(b"{}")

    # ------------------------------------------------------------------
    # HTTP methods
    # ------------------------------------------------------------------

    def _gate(self) -> bool:
        """Return True when the request may continue to the static handler."""
        path = self._path()
        if path == "/theme.js":
            self._serve_theme()
            return False
        if path == "/api/auth-status":
            self._auth_status()
            return False
        if path == "/api/upload-status":
            self._upload_status()
            return False
        if path == "/api/reachability-status":
            if AUTH_ENABLED and not self._authenticated():
                self._send_json(401, {"ok": False, "error": "Authentication required."})
            else:
                self._send_json(200, reachability_status(self._scan_authenticated()))
            return False
        if path in ("/login", "/login.html"):
            if AUTH_ENABLED:
                self._serve_login()
            else:
                self._redirect("/")
            return False
        if path == "/login.js" or path == "/assets/css/app.css":
            return True
        if AUTH_ENABLED and not self._authenticated():
            if path.startswith("/api/"):
                self._send_json(401, {"ok": False, "error": "Authentication required."})
            elif path in ("/", "") or not Path(path).suffix:
                self._serve_login()
            else:
                self._send_json(401, {"ok": False, "error": "Authentication required."})
            return False
        return True

    def do_GET(self) -> None:  # noqa: N802 (stdlib naming)
        if not self._gate():
            return
        if self._path().startswith("/api/"):
            self._send_json(404, {"ok": False, "error": "Not found."})
            return
        self._resolve_route()
        super().do_GET()

    def do_HEAD(self) -> None:  # noqa: N802 (stdlib naming)
        if not self._gate():
            return
        if self._path().startswith("/api/"):
            self._send_json(404, {"ok": False, "error": "Not found."})
            return
        self._resolve_route()
        super().do_HEAD()

    def do_POST(self) -> None:  # noqa: N802 (stdlib naming)
        path = self._path()
        if path == "/api/login":
            self._handle_login()
            return
        if path == "/api/logout":
            self._handle_logout()
            return
        if path == "/api/upload-auth":
            self._handle_upload_auth()
            return
        if path == "/api/reachability":
            self._handle_reachability()
            return
        if path == "/api/scan-auth":
            self._handle_scan_auth()
            return
        self._send_json(404, {"ok": False, "error": "Not found."})

    def log_message(self, fmt: str, *args) -> None:
        message = fmt % args
        message = "".join(char if char.isprintable() else " " for char in message)
        if len(message) > 512:
            message = f"{message[:509]}..."
        sys.stderr.write("  %s\n" % message)


def port_available(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
        except OSError:
            return False
    return True


def choose_port(host: str, requested: int | None) -> int:
    if requested:
        if port_available(host, requested):
            return requested
        print(f"Port {requested} is busy; looking for a free port instead…")
    for port in PORT_RANGE:
        if port_available(host, port):
            return port
    raise SystemExit("No free port in 8005–8025. Pass --port with another number.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Serve the BIND Workbench.")
    parser.add_argument("--port", type=int, default=None, help="preferred port (default: first free 8005–8025)")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default: 127.0.0.1)")
    parser.add_argument("--no-browser", action="store_true", help="do not open a browser")
    args = parser.parse_args()

    warn_insecure_env_file(ENV_FILE)
    if not (WEB_ROOT / "index.html").exists() or not LOGIN_PAGE.exists():
        print(f"Could not find {WEB_ROOT / 'index.html'} or {LOGIN_PAGE}.", file=sys.stderr)
        return 1
    if AUTH_ENABLED and len(AUTH_PASSWORD) < 12:
        print("Warning: BIND_WORKBENCH_PASSWORD is shorter than 12 characters.", file=sys.stderr)
    if SCAN_AUTH_ENABLED and len(SCAN_PASSWORD) < 12:
        print("Warning: BIND_WORKBENCH_SCAN_PASSWORD is shorter than 12 characters.", file=sys.stderr)
    if REACHABILITY_ENABLED and not AUTH_ENABLED and not SCAN_AUTH_ENABLED:
        print(
            "Warning: reachability checks are enabled without BIND_WORKBENCH_PASSWORD or "
            "BIND_WORKBENCH_SCAN_PASSWORD. Anyone who can reach this app can make the server "
            "connect to scan targets. Set a scan password or use app authentication.",
            file=sys.stderr,
        )
    if REACHABILITY_ENABLED and REACHABILITY_ALLOW_PRIVATE:
        print(
            "Warning: reachability checks allow private/non-global targets. "
            "Only use this on a trusted, access-controlled deployment.",
            file=sys.stderr,
        )
    if REACHABILITY_ENABLED and REACHABILITY_ALLOW_LOCAL:
        print(
            "Warning: reachability checks allow loopback and link-local targets. "
            "Only use this on a trusted, access-controlled deployment.",
            file=sys.stderr,
        )

    port = choose_port(args.host, args.port)
    handler = functools.partial(Handler, directory=str(WEB_ROOT))
    try:
        server = BoundedThreadingHTTPServer((args.host, port), handler)
    except OSError as exc:
        print(f"Could not start the server: {exc}", file=sys.stderr)
        return 1

    shown_host = "localhost" if args.host in ("127.0.0.1", "0.0.0.0") else args.host
    url = f"http://{shown_host}:{port}/"

    print()
    print("  BIND Workbench")
    print("  --------------")
    print(f"  Serving : {WEB_ROOT}")
    print(f"  Open    : {url}")
    print(f"  Env file: {ENV_FILE if ENV_FILE.exists() else 'not present (optional)'}")
    print(f"  Auth    : {'password required (BIND_WORKBENCH_PASSWORD set)' if AUTH_ENABLED else 'disabled (local/default)'}")
    print(f"  Upload  : {'password required' if UPLOAD_AUTH_ENABLED else 'no import password'}")
    print(f"  Scan    : {'password required' if SCAN_AUTH_ENABLED else 'no scan password'}")
    print("  Privacy : configs stay in your browser; live DNS is opt-in")
    print("  Stop    : Ctrl+C")
    print()

    if not args.no_browser:
        timer = threading.Timer(0.7, lambda: webbrowser.open(url))
        timer.daemon = True
        timer.start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  Stopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
