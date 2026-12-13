"""Test-only real HTTP proxy; never used by the normal deployment."""

from __future__ import annotations

import json
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

lock = threading.Lock()
rules: list[dict] = []
calls: list[dict] = []
release = threading.Event()
release.set()
relay_control = None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args: object) -> None:
        pass

    def reply(self, status: int, body: bytes, headers: dict | None = None) -> None:
        if getattr(self, "call_record", None) is not None:
            with lock:
                self.call_record["responded_at"] = time.monotonic()
        self.send_response(status)
        for key, value in (headers or {}).items():
            if key.lower() not in ("content-length", "transfer-encoding", "connection"):
                self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        written = self.wfile.write(body)
        self.wfile.flush()
        if getattr(self, "call_record", None) is not None:
            with lock:
                self.call_record["response_bytes"] = written

    def handle_request(self) -> None:
        global rules
        self.call_record = None
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/health":
            self.reply(200, b"ok")
            return
        if self.path == "/release":
            release.set()
            self.reply(200, b"released")
            return
        if self.path == "/control":
            if self.command == "POST" and body.lstrip().startswith(b"{"):
                try:
                    value = json.loads(body)
                    if relay_control is None or set(value) != {"relay"}:
                        raise ValueError("relay not enabled")
                    result = relay_control.command(value["relay"])
                except (ValueError, TypeError):
                    self.reply(400, b'{"error":"invalid relay control"}')
                    return
                self.reply(200, json.dumps(result).encode())
                return
            with lock:
                if self.command == "POST":
                    rules = json.loads(body)
                    calls.clear()
                    if any(rule.get("hold") for rule in rules):
                        release.clear()
                    else:
                        release.set()
                result = json.dumps(calls).encode()
            self.reply(200, result)
            return
        with lock:
            rule = next((r.copy() for r in rules if self.path.startswith(r.get("path", "/"))
                         and self.command == r.get("method", self.command)), {})
            self.call_record = {"method": self.command, "path": self.path, "at": time.monotonic(),
                                "bytes": len(body)}
            calls.append(self.call_record)
            # A finite rule simulates a lost acknowledgement exactly once.
            for original in rules:
                if original == rule and "times" in original:
                    original["times"] -= 1
                    if original["times"] == 0:
                        rules.remove(original)
                    break
        time.sleep(rule.get("delay", 0))
        if rule.get("hold") and not release.wait(10):
            self.reply(503, b'{"error":{"code":"unavailable","message":"test gate expired"}}')
            return
        if "status" in rule:
            payload = rule.get("body", {"error": {"code": "unavailable", "message": "test fault"}})
            raw = b"x" * rule["size"] if "size" in rule else json.dumps(payload).encode()
            if rule.get("raw") is not None:
                raw = rule["raw"].encode()
            if rule.get("drip"):
                self.send_response(rule["status"])
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                try:
                    for offset in range(0, len(raw), 1024):
                        self.wfile.write(raw[offset:offset + 1024])
                        self.wfile.flush()
                        time.sleep(rule["drip"])
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return
            self.reply(rule["status"], raw, rule.get("headers"))
            return
        target = "http://node1:8000" if self.path == "/files" else "http://node2:8000"
        request = urllib.request.Request(target + self.path, data=body if self.command == "PUT" else None,
                                         method=self.command, headers={"Content-Type": self.headers.get("Content-Type", "application/octet-stream")})
        try:
            try:
                response = urllib.request.urlopen(request, timeout=70)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                raw = response.read()
                status = response.status
                headers = dict(response.headers)
            headers.update(rule.get("headers", {}))
            if "replace_body" in rule:
                raw = rule["replace_body"].encode()
            with lock:
                self.call_record["forwarded_status"] = status
            time.sleep(rule.get("response_delay", 0))
            if rule.get("drop"):
                self.connection.shutdown(socket.SHUT_RDWR)
                self.connection.close()
                return
            self.reply(status, raw, headers)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except urllib.error.URLError:
            self.reply(503, b'{"error":{"code":"unavailable","message":"upstream down"}}')

    do_GET = handle_request
    do_POST = handle_request
    do_PUT = handle_request


if __name__ == "__main__":
    if os.getenv("IPFS_TEST_COMMIT_RELAY") == "1":
        from commit_relay import Control, start
        relay_control = Control()
        relay_listener = start(relay_control)
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
