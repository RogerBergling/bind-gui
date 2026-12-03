#!/usr/bin/env python3
"""Local-only tests for the optional server-side reachability checker."""

from __future__ import annotations

import http.server
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import start  # noqa: E402


class HttpHandler(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):  # noqa: N802 (stdlib naming)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()

    def log_message(self, *args):
        pass


class ReachabilityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original_ports = dict(start.REACHABILITY_PORTS)
        cls.original_timeout = start.REACHABILITY_TIMEOUT
        cls.original_allow_local = start.REACHABILITY_ALLOW_LOCAL
        cls.original_allow_private = start.REACHABILITY_ALLOW_PRIVATE
        start.REACHABILITY_ALLOW_LOCAL = True
        cls.temp = tempfile.TemporaryDirectory()
        cert = Path(cls.temp.name) / "cert.pem"
        key = Path(cls.temp.name) / "key.pem"
        cls.https_enabled = bool(shutil.which("openssl"))
        if cls.https_enabled:
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key), "-out", str(cert), "-subj", "/CN=localhost", "-days", "1",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

        cls.http_port = cls._free_port()
        cls.https_port = cls._free_port()
        cls.ftp_port = cls._free_port()
        start.REACHABILITY_PORTS = {"http": cls.http_port, "https": cls.https_port, "ftp": cls.ftp_port}
        start.REACHABILITY_TIMEOUT = 1.5

        cls.http_server = http.server.ThreadingHTTPServer(("127.0.0.1", cls.http_port), HttpHandler)
        threading.Thread(target=cls.http_server.serve_forever, daemon=True).start()

        cls.https_server = None
        if cls.https_enabled:
            cls.https_server = http.server.ThreadingHTTPServer(("127.0.0.1", cls.https_port), HttpHandler)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            cls.https_server.socket = context.wrap_socket(cls.https_server.socket, server_side=True)
            threading.Thread(target=cls.https_server.serve_forever, daemon=True).start()

        cls.ftp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cls.ftp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        cls.ftp_socket.bind(("127.0.0.1", cls.ftp_port))
        cls.ftp_socket.listen(5)
        threading.Thread(target=cls._serve_ftp, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.http_server.shutdown()
        cls.http_server.server_close()
        if cls.https_server is not None:
            cls.https_server.shutdown()
            cls.https_server.server_close()
        cls.ftp_socket.close()
        cls.temp.cleanup()
        start.REACHABILITY_PORTS = cls.original_ports
        start.REACHABILITY_TIMEOUT = cls.original_timeout
        start.REACHABILITY_ALLOW_LOCAL = cls.original_allow_local
        start.REACHABILITY_ALLOW_PRIVATE = cls.original_allow_private

    @staticmethod
    def _free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])

    @classmethod
    def _serve_ftp(cls):
        while True:
            try:
                conn, _ = cls.ftp_socket.accept()
            except OSError:
                return
            with conn:
                conn.sendall(b"220 test FTP ready\r\n")

    def test_normalizes_hosts_ips_and_pairs(self):
        self.assertEqual(start.normalize_hostname("Access.Jordbruksverket.se."), "access.jordbruksverket.se")
        self.assertEqual(start.normalize_hostname("münchen.example"), "xn--mnchen-3ya.example")
        self.assertIsNone(start.normalize_hostname("bad host!"))
        self.assertIsNone(start.normalize_hostname("192.0.2.1"))
        self.assertEqual(start.normalize_ip("192.0.2.1"), "192.0.2.1")
        self.assertEqual(start.normalize_ip("2001:0db8::1"), "2001:db8::1")
        self.assertEqual(
            start.normalize_target_entry({"kind": "pair", "host": "www.example.com", "ip": "192.0.2.1"}),
            {"kind": "pair", "host": "www.example.com", "ip": "192.0.2.1"},
        )
        self.assertIsNone(start.normalize_target_entry({"kind": "hostname", "host": "bad host!"}))

    def test_blocks_local_private_and_metadata_by_default(self):
        original_local = start.REACHABILITY_ALLOW_LOCAL
        original_private = start.REACHABILITY_ALLOW_PRIVATE
        start.REACHABILITY_ALLOW_LOCAL = False
        start.REACHABILITY_ALLOW_PRIVATE = False
        try:
            for value in (
                "127.0.0.1",
                "169.254.169.254",
                "::1",
                "100.100.100.200",
                "fd00:ec2::254",
                "10.0.0.10",
                "192.168.1.10",
                "192.0.2.10",
                "2001:db8::1",
            ):
                self.assertTrue(start.is_blocked_address(value), value)
            self.assertFalse(start.is_blocked_address("192.236.10.20"))
            results, complete = start.run_reachability([{"kind": "ip", "ip": "127.0.0.1"}], ["http"])
            self.assertTrue(complete)
            self.assertFalse(results[0]["alive"])
            self.assertTrue(results[0]["blocked"])

            start.REACHABILITY_ALLOW_PRIVATE = True
            self.assertFalse(start.is_blocked_address("10.0.0.10"))
            self.assertFalse(start.is_blocked_address("192.168.1.10"))
            self.assertTrue(start.is_blocked_address("127.0.0.1"))
            self.assertTrue(start.is_blocked_address("169.254.169.254"))
        finally:
            start.REACHABILITY_ALLOW_LOCAL = original_local
            start.REACHABILITY_ALLOW_PRIVATE = original_private

    def test_checks_http_https_and_ftp(self):
        checks = ["http", "ftp"]
        if self.https_enabled:
            checks.insert(1, "https")
        services = start.check_services("127.0.0.1", checks)
        self.assertTrue(services["http"])
        self.assertTrue(services["ftp"])
        if self.https_enabled:
            self.assertTrue(services["https"])

    def test_run_reachability_for_ip_hostname_and_pair(self):
        checks = ["http", "ftp"]
        if self.https_enabled:
            checks.insert(1, "https")
        results, complete = start.run_reachability(
            [
                {"kind": "ip", "ip": "127.0.0.1"},
                {"kind": "hostname", "host": "localhost"},
                {"kind": "pair", "host": "localhost", "ip": "127.0.0.1"},
            ],
            checks,
        )
        self.assertTrue(complete)
        self.assertTrue(all(result["alive"] for result in results))
        self.assertTrue(results[0]["services"]["http"])
        self.assertTrue(results[1]["dnsOk"])
        self.assertTrue(results[2]["alive"])


if __name__ == "__main__":
    unittest.main()
