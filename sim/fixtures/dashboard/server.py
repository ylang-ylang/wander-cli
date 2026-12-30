#!/usr/bin/env python3
"""Minimal self-contained dashboard fixture for sim/e2e.sh.

Implements the exact WANDer dashboard HTTP contract against real VictoriaMetrics
using DASH_SOURCES from 0600 dashboard.env so local E2E runs cleanly without
requiring private registry credentials.
"""
import base64
import json
import os
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = os.environ.get("DASH_HOST", "127.0.0.1")
PORT = int(os.environ.get("DASH_PORT", "8400"))


def load_sources():
    raw = os.environ.get("DASH_SOURCES", "[]")
    try:
        data = json.loads(raw)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def probe_source(src):
    url = src["url"].rstrip("/") + "/api/v1/query?query=up"
    req = urllib.request.Request(url)
    user = src.get("username", "")
    pw = src.get("password", "")
    if user or pw:
        tok = base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")
        req.add_header("Authorization", f"Basic {tok}")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            if resp.status != 200:
                return False
            payload = json.loads(resp.read().decode("utf-8"))
            return payload.get("status") == "success"
    except Exception:
        return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send_json(self, code, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path == "/healthz":
            self._send_json(200, {"status": "ok"})
            return
        if path in ("/api/overview", "/dashboard/api/overview"):
            sources = load_sources()
            instances = []
            for src in sources:
                name = src.get("name", "unknown")
                ok = probe_source(src)
                instances.append({
                    "instance": name,
                    "region": name,
                    "source": name,
                    "online": ok,
                    "unavailable": not ok,
                })
            self._send_json(200, {
                "generated_at": int(time.time()),
                "instances": instances,
                "warnings": [],
            })
            return
        if path in ("/api/trend", "/dashboard/api/trend"):
            qs = urllib.parse.parse_qs(parsed.query)
            window = qs.get("window", ["24h"])[0]
            sources = load_sources()
            series = {}
            for src in sources:
                name = src.get("name", "unknown")
                ok = probe_source(src)
                series[name] = {"unavailable": not ok, "points": []}
            self._send_json(200, {"window": window, "series": series})
            return
        self._send_json(404, {"error": "not found"})


if __name__ == "__main__":
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    srv.serve_forever()
