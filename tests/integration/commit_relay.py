"""Bounded PostgreSQL v3 frame relay, only for isolated W3 acceptance tests.

No SQL parser, credential logging, driver patch or production integration.
TLS/GSS negotiation is rejected: this profile explicitly disables encryption,
but relays the real SCRAM exchange unchanged. Only safe facts leave memory.
"""

from __future__ import annotations

import select
import socket
import struct
import threading
import time

MAX_FRAME = 1024 * 1024
MAX_CHUNK = 65536
FRAME_TIMEOUT = 5.0
ARM_TIMEOUT = 30.0
MAX_CONNECTIONS = 16


class ProtocolError(Exception):
    """Fixed diagnostic only; never include wire data in exceptions."""


class Frames:
    """Incremental bounded decoder; startup has no type byte."""

    def __init__(self, *, startup: bool = False) -> None:
        self.startup = startup
        self.buffer = bytearray()
        self.partial_since: float | None = None

    def feed(self, chunk: bytes) -> list[bytes]:
        if len(chunk) > MAX_CHUNK:
            raise ProtocolError("chunk_limit")
        self.buffer.extend(chunk)
        frames = []
        while self.buffer:
            header = 4 if self.startup else 5
            if len(self.buffer) < header:
                break
            length = struct.unpack_from("!I", self.buffer, 0 if self.startup else 1)[0]
            minimum = 8 if self.startup else 4
            if not minimum <= length <= MAX_FRAME:
                raise ProtocolError("frame_length")
            total = length if self.startup else length + 1
            if len(self.buffer) < total:
                break
            frame = bytes(self.buffer[:total])
            del self.buffer[:total]
            if self.startup:
                if frame[4:8] != struct.pack("!I", 196608) or frame[-1:] != b"\0":
                    raise ProtocolError("unsupported_startup")
                self.startup = False
            frames.append(frame)
        if len(self.buffer) > MAX_FRAME:
            raise ProtocolError("buffer_limit")
        if not self.buffer:
            self.partial_since = None
        elif frames or self.partial_since is None:
            self.partial_since = time.monotonic()
        return frames

    def check_deadline(self) -> None:
        if self.partial_since is not None and time.monotonic() - self.partial_since > FRAME_TIMEOUT:
            raise ProtocolError("incomplete_frame_timeout")


class Control:
    """One arming token, atomically consumed by one exact COMMIT."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.armed: str | None = None
        self.armed_at = 0.0
        self.sequence = 0
        self.result: dict = {}

    def command(self, value: dict) -> dict:
        if set(value) - {"action", "mode"}:
            raise ValueError("invalid relay control")
        action = value.get("action")
        with self.lock:
            if action == "arm":
                if value.get("mode") not in ("before", "after") or self.armed or self.result.get("pending"):
                    raise ValueError("relay cannot arm")
                self.sequence += 1
                self.armed = value["mode"]
                self.armed_at = time.monotonic()
                self.result = {"sequence": self.sequence, "mode": self.armed, "pending": True}
            elif action == "disarm":
                self.armed = None
                if self.result.get("pending"):
                    self.result.update(pending=False, failure="disarmed")
            elif action != "status":
                raise ValueError("invalid relay action")
            return self._status()

    def _status(self) -> dict:
        if self.armed and time.monotonic() - self.armed_at > ARM_TIMEOUT:
            self.armed = None
            self.result.update(pending=False, failure="arm_timeout")
        return {"armed": self.armed is not None, **self.result}

    def claim(self) -> dict | None:
        with self.lock:
            self._status()
            if not self.armed:
                return None
            token = {"sequence": self.sequence, "mode": self.armed}
            self.armed = None
            return token

    def complete(self, token: dict, facts: dict) -> None:
        with self.lock:
            if token["sequence"] == self.sequence:
                self.result = {**token, **facts, "pending": False}


class Session:
    """Frame-level state machine; output bytes are always original frames."""

    def __init__(self, control: Control) -> None:
        self.control = control
        self.backend_pid = 0
        self.scram_started = False
        self.scram_final = False
        self.authenticated = False
        self.transaction_status = b""
        self.token: dict | None = None
        self.holding_since = 0.0
        self.facts: dict = {}
        self.finished = False

    def frontend(self, frame: bytes) -> bytes:
        if self.token:
            raise ProtocolError("frontend_during_commit")
        if frame != b"Q\0\0\0\x0bCOMMIT\0":
            return frame
        token = self.control.claim()
        if token is None:
            return frame
        self.token = token
        if not (self.backend_pid and self.authenticated and self.transaction_status == b"T"):
            raise ProtocolError("commit_context")
        self.facts = {
            "backend_pid": self.backend_pid, "scram": True, "query_commit": True,
            "commit_forwarded": token["mode"] == "after",
            "command_complete": False, "ready_idle": False,
            "held_frames": 0, "held_bytes": 0, "commit_response_bytes_forwarded": 0,
        }
        if token["mode"] == "before":
            self.finished = True
            return b""
        self.holding_since = time.monotonic()
        return frame

    def backend(self, frame: bytes) -> bytes:
        kind, payload = frame[:1], frame[5:]
        if self.token:
            if self.token["mode"] != "after":
                raise ProtocolError("backend_after_cut")
            self.facts["held_frames"] += 1
            self.facts["held_bytes"] += len(frame)
            if self.facts["held_bytes"] > MAX_FRAME:
                raise ProtocolError("held_limit")
            if kind == b"C" and payload == b"COMMIT\0" and not self.facts["command_complete"]:
                self.facts["command_complete"] = True
            elif kind == b"Z" and payload == b"I" and self.facts["command_complete"]:
                self.facts["ready_idle"] = True
                self.finished = True
            elif kind != b"N":  # notices may precede/between completion frames
                raise ProtocolError("unexpected_commit_response")
            return b""  # withhold ALL responses, not just CommandComplete
        if kind == b"R" and len(payload) >= 4:
            code = struct.unpack_from("!I", payload)[0]
            if code == 10 and b"SCRAM-SHA-256\0" in payload[4:]:
                self.scram_started = True
            elif code == 12:
                self.scram_final = self.scram_started
            elif code == 0:
                self.authenticated = self.scram_started and self.scram_final
        elif kind == b"K" and len(payload) == 8:
            # Never retain the second int32 (cancellation secret).
            self.backend_pid = struct.unpack_from("!I", payload)[0]
        elif kind == b"Z" and payload in (b"I", b"T", b"E"):
            self.transaction_status = payload
        return frame

    def check_deadline(self) -> None:
        if self.holding_since and time.monotonic() - self.holding_since > FRAME_TIMEOUT:
            raise ProtocolError("commit_ack_timeout")


def shutdown(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()


def relay_connection(client: socket.socket, control: Control) -> None:
    """Fixed upstream; no arbitrary target or credentials in the control API."""
    server: socket.socket | None = None
    session = Session(control)
    failure = "connection_closed"
    try:
        client.settimeout(FRAME_TIMEOUT)
        server = socket.create_connection(("postgres1", 5432), timeout=2)
        server.settimeout(FRAME_TIMEOUT)
        startup = Frames(startup=True)
        startup_deadline = time.monotonic() + FRAME_TIMEOUT
        # Startup must be sent before any backend messages; typed auth follows.
        while startup.startup:
            remaining = startup_deadline - time.monotonic()
            if remaining <= 0:
                raise ProtocolError("startup_timeout")
            client.settimeout(remaining)
            chunk = client.recv(MAX_CHUNK)
            if not chunk:
                return
            for frame in startup.feed(chunk):
                server.sendall(frame)
        client.settimeout(FRAME_TIMEOUT)
        frontend = startup
        backend = Frames()
        last_data = time.monotonic()
        while not session.finished:
            frontend.check_deadline()
            backend.check_deadline()
            session.check_deadline()
            if time.monotonic() - last_data > 120:
                raise ProtocolError("idle_timeout")
            readable, _, _ = select.select([client, server], [], [], 0.1)
            for source in readable:
                chunk = source.recv(MAX_CHUNK)
                if not chunk:
                    return
                last_data = time.monotonic()
                decoder = frontend if source is client else backend
                target = server if source is client else client
                transform = session.frontend if source is client else session.backend
                for frame in decoder.feed(chunk):
                    outgoing = transform(frame)
                    if outgoing:
                        target.sendall(outgoing)
                    if session.finished:
                        break
                if session.finished:
                    break
        failure = ""
    except ProtocolError as exc:
        failure = str(exc)  # fixed, wire-independent codes above only
    except (OSError, ValueError):
        failure = "transport_error"
    finally:
        shutdown(client)
        if server is not None:
            shutdown(server)
        if session.token:
            facts = {**session.facts, "injected": session.finished and not failure}
            if failure:
                facts["failure"] = failure
            control.complete(session.token, facts)


def start(control: Control) -> socket.socket:
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", 15432))
    listener.listen(MAX_CONNECTIONS)
    slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def accept() -> None:
        while True:
            client, _ = listener.accept()
            if not slots.acquire(blocking=False):
                shutdown(client)
                continue

            def serve(connection: socket.socket = client) -> None:
                try:
                    relay_connection(connection, control)
                finally:
                    slots.release()

            threading.Thread(target=serve, name="test-commit-session", daemon=True).start()

    threading.Thread(target=accept, name="test-commit-listener", daemon=True).start()
    return listener
