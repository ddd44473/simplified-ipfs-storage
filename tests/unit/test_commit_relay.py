"""Autonomous protocol safety proofs; never replace the real W3 SQL checks."""

import runpy
import struct
from pathlib import Path

import pytest

RELAY = runpy.run_path(str(Path(__file__).parents[1] / "integration" / "commit_relay.py"))
Frames = RELAY["Frames"]
Control = RELAY["Control"]
Session = RELAY["Session"]
ProtocolError = RELAY["ProtocolError"]


def frame(kind: bytes, body: bytes) -> bytes:
    return kind + struct.pack("!I", len(body) + 4) + body


STARTUP = struct.pack("!II", 20, 196608) + b"user\0alice\0\0"
COMMIT = frame(b"Q", b"COMMIT\0")
COMPLETE = frame(b"C", b"COMMIT\0")
IDLE = frame(b"Z", b"I")


def authenticated(control: object) -> object:
    session = Session(control)
    auth = [
        frame(b"R", struct.pack("!I", 10) + b"SCRAM-SHA-256\0\0"),
        frame(b"R", struct.pack("!I", 11) + b"do-not-log-auth-challenge"),
        frame(b"R", struct.pack("!I", 12) + b"do-not-log-auth-final"),
        frame(b"R", struct.pack("!I", 0)),
        frame(b"K", struct.pack("!II", 123, 123456789)),
        frame(b"Z", b"T"),
    ]
    for raw in auth:
        assert session.backend(raw) == raw
    return session


def test_fragmented_startup_and_coalesced_typed_frames() -> None:
    wire = STARTUP + frame(b"p", b"secret-do-not-log") + COMMIT
    expected = [STARTUP, frame(b"p", b"secret-do-not-log"), COMMIT]
    for split in range(len(wire) + 1):
        decoder = Frames(startup=True)
        assert decoder.feed(wire[:split]) + decoder.feed(wire[split:]) == expected
        assert not decoder.buffer and decoder.partial_since is None
    decoder = Frames(startup=True)
    actual = []
    for value in wire:
        actual.extend(decoder.feed(bytes([value])))
    assert actual == expected


@pytest.mark.parametrize("wire", [
    b"Q\0\0\0\0", b"Q\0\0\0\x03",
    b"Q" + struct.pack("!I", RELAY["MAX_FRAME"] + 1),
])
def test_invalid_frame_lengths_fail_closed(wire: bytes) -> None:
    with pytest.raises(ProtocolError, match="frame_length"):
        Frames().feed(wire)


def test_maximum_frame_and_chunk_limits() -> None:
    raw = frame(b"D", b"x" * (RELAY["MAX_FRAME"] - 4))
    decoder = Frames()
    result = []
    for offset in range(0, len(raw), RELAY["MAX_CHUNK"]):
        result.extend(decoder.feed(raw[offset:offset + RELAY["MAX_CHUNK"]]))
    assert result == [raw] and not decoder.buffer
    with pytest.raises(ProtocolError, match="chunk_limit"):
        Frames().feed(b"x" * (RELAY["MAX_CHUNK"] + 1))


@pytest.mark.parametrize("version", [80877103, 80877104, 80877102, 196609])
def test_encryption_cancel_and_unknown_startup_not_misread(version: int) -> None:
    with pytest.raises(ProtocolError, match="unsupported_startup"):
        Frames(startup=True).feed(struct.pack("!II", 8, version))


@pytest.mark.parametrize("body", [
    b"commit\0", b"COMMIT;\0", b" COMMIT\0", b"COMMIT\0extra",
    b"COMMIT; SELECT 1\0", b"COMMIT", b"ROLLBACK\0",
])
def test_only_exact_simple_query_commit_consumes_arm(body: bytes) -> None:
    control = Control()
    control.command({"action": "arm", "mode": "before"})
    session = authenticated(control)
    raw = frame(b"Q", body)
    assert session.frontend(raw) == raw
    assert control.command({"action": "status"})["armed"]
    assert not session.finished and session.token is None


def test_extended_or_unknown_messages_are_transparent_not_an_injection() -> None:
    control = Control()
    control.command({"action": "arm", "mode": "before"})
    session = authenticated(control)
    for raw in (frame(b"P", b"\0COMMIT\0\0\0"), frame(b"?", b"unknown-format")):
        assert session.frontend(raw) == raw
        assert session.backend(raw) == raw
    assert control.command({"action": "status"})["armed"]
    assert session.token is None


def test_before_commit_is_swallowed_once_and_only_safe_facts_survive() -> None:
    control = Control()
    armed = control.command({"action": "arm", "mode": "before"})
    session = authenticated(control)
    assert session.frontend(COMMIT) == b"" and session.finished
    assert session.facts["commit_forwarded"] is False
    assert session.facts["held_frames"] == 0
    assert control.claim() is None
    control.complete(session.token, {**session.facts, "injected": True})
    result = control.command({"action": "status"})
    assert result["sequence"] == armed["sequence"]
    assert not result["armed"] and not result["pending"] and result["injected"]
    assert result["backend_pid"] == 123 and result["scram"]
    assert not any(word in repr(result) for word in ("123456789", "do-not-log", "alice"))
    assert set(result) == {
        "sequence", "mode", "armed", "pending", "injected", "backend_pid", "scram",
        "query_commit", "commit_forwarded", "command_complete", "ready_idle",
        "held_frames", "held_bytes", "commit_response_bytes_forwarded",
    }


def test_after_holds_every_reply_until_exact_complete_and_idle() -> None:
    control = Control()
    control.command({"action": "arm", "mode": "after"})
    session = authenticated(control)
    assert session.frontend(COMMIT) == COMMIT
    decoder = Frames()
    raw = frame(b"N", b"notice-do-not-log") + COMPLETE + IDLE
    outputs = []
    for byte in raw:
        for item in decoder.feed(bytes([byte])):
            outputs.append(session.backend(item))
    assert outputs == [b"", b"", b""]
    assert session.finished and session.facts["command_complete"] and session.facts["ready_idle"]
    assert session.facts["held_frames"] == 3 and session.facts["held_bytes"] == len(raw)
    assert session.facts["commit_response_bytes_forwarded"] == 0


@pytest.mark.parametrize("reply", [
    frame(b"C", b"ROLLBACK\0"), frame(b"C", b"COMMIT;\0"), IDLE,
    frame(b"Z", b"T"), frame(b"E", b"error"), frame(b"?", b"unknown"),
])
def test_unknown_commit_reply_never_counts_as_success(reply: bytes) -> None:
    control = Control()
    control.command({"action": "arm", "mode": "after"})
    session = authenticated(control)
    session.frontend(COMMIT)
    with pytest.raises(ProtocolError, match="unexpected_commit_response"):
        session.backend(reply)
    assert not session.finished


def test_after_idle_requires_command_complete_first_and_bounded_hold() -> None:
    control = Control()
    control.command({"action": "arm", "mode": "after"})
    session = authenticated(control)
    session.frontend(COMMIT)
    session.backend(COMPLETE)
    with pytest.raises(ProtocolError):
        session.backend(frame(b"Z", b"T"))
    assert not session.finished
    session.facts["held_bytes"] = RELAY["MAX_FRAME"]
    with pytest.raises(ProtocolError, match="held_limit"):
        session.backend(frame(b"N", b"x"))


def test_arming_and_incomplete_ack_have_explicit_deadlines(monkeypatch) -> None:
    clock = [100.0]
    monkeypatch.setattr(RELAY["time"], "monotonic", lambda: clock[0])
    control = Control()
    control.command({"action": "arm", "mode": "after"})
    with pytest.raises(ValueError):
        control.command({"action": "arm", "mode": "before"})
    session = authenticated(control)
    session.frontend(COMMIT)
    decoder = Frames()
    decoder.feed(b"Q")
    clock[0] += RELAY["FRAME_TIMEOUT"] + 1
    with pytest.raises(ProtocolError, match="incomplete_frame_timeout"):
        decoder.check_deadline()
    with pytest.raises(ProtocolError, match="commit_ack_timeout"):
        session.check_deadline()
    control.complete(session.token, {"injected": False, "failure": "commit_ack_timeout"})
    control.command({"action": "arm", "mode": "before"})
    clock[0] += RELAY["ARM_TIMEOUT"] + 1
    result = control.command({"action": "status"})
    assert not result["armed"] and result["failure"] == "arm_timeout"
    assert control.claim() is None


@pytest.mark.parametrize("command", [
    {"action": "arm", "mode": "bad"}, {"action": "arm", "mode": "before", "host": "external"},
    {"action": "unknown"},
])
def test_invalid_controls_rejected(command: dict) -> None:
    with pytest.raises(ValueError):
        Control().command(command)


def test_commit_requires_backend_and_scram_and_active_transaction() -> None:
    control = Control()
    control.command({"action": "arm", "mode": "before"})
    session = Session(control)
    with pytest.raises(ProtocolError, match="commit_context"):
        session.frontend(COMMIT)
    assert not session.finished


@pytest.mark.parametrize("mode", ["before", "after"])
def test_transport_closes_both_sockets_and_never_leaks_commit_replies(monkeypatch, mode: str) -> None:
    class Socket:
        def __init__(self, chunks: list[bytes]) -> None:
            self.chunks = chunks
            self.sent = []
            self.closed = False
            self.shutdown_called = False

        def recv(self, size: int) -> bytes:
            assert size == RELAY["MAX_CHUNK"]
            return self.chunks.pop(0)

        def sendall(self, value: bytes) -> None:
            self.sent.append(value)

        def settimeout(self, value: float) -> None:
            assert value <= RELAY["FRAME_TIMEOUT"]

        def shutdown(self, how: int) -> None:
            self.shutdown_called = True

        def close(self) -> None:
            self.closed = True

    handshake = (
        frame(b"R", struct.pack("!I", 10) + b"SCRAM-SHA-256\0\0")
        + frame(b"R", struct.pack("!I", 12) + b"private-auth-result")
        + frame(b"R", struct.pack("!I", 0))
        + frame(b"K", struct.pack("!II", 123, 123456789))
        + frame(b"Z", b"T")
    )
    client = Socket([STARTUP, COMMIT[:3], COMMIT[3:]])
    server = Socket([handshake, COMPLETE + IDLE])
    scheduled = [server, client, client, server]
    def connect(target: tuple, *, timeout: float) -> object:
        assert target == ("postgres1", 5432) and timeout == 2
        return server
    monkeypatch.setattr(RELAY["socket"], "create_connection", connect)
    monkeypatch.setattr(RELAY["select"], "select", lambda *args: ([scheduled.pop(0)], [], []))
    control = Control()
    control.command({"action": "arm", "mode": mode})
    RELAY["relay_connection"](client, control)
    status = control.command({"action": "status"})
    assert status["injected"] and not status["pending"]
    assert client.shutdown_called and server.shutdown_called and client.closed and server.closed
    assert b"".join(client.sent) == handshake
    assert b"".join(server.sent) == STARTUP + (COMMIT if mode == "after" else b"")
    assert "private-auth-result" not in repr(status) and "123456789" not in repr(status)


def test_unarmed_commit_is_transparent() -> None:
    session = authenticated(Control())
    assert session.frontend(COMMIT) == COMMIT
    assert session.backend(COMPLETE) == COMPLETE
    assert session.backend(IDLE) == IDLE
    assert not session.finished and session.token is None


def test_connection_cap_rejects_excess_without_starting_another_worker(monkeypatch) -> None:
    class EndAccept(Exception):
        pass
    class Client:
        closed = False
        def shutdown(self, how: int) -> None:
            pass
        def close(self) -> None:
            self.closed = True
    clients = [Client() for _ in range(RELAY["MAX_CONNECTIONS"] + 1)]
    queued = clients.copy()
    class Listener:
        def setsockopt(self, *args) -> None:
            pass
        def bind(self, address: tuple) -> None:
            assert address == ("0.0.0.0", 15432)
        def listen(self, count: int) -> None:
            assert count == RELAY["MAX_CONNECTIONS"]
        def accept(self) -> tuple:
            if not queued:
                raise EndAccept
            return queued.pop(0), ("test-peer", 1)
    threads = []
    class Thread:
        def __init__(self, **kwargs) -> None:
            threads.append(kwargs)
        def start(self) -> None:
            pass
    listener = Listener()
    monkeypatch.setattr(RELAY["socket"], "socket", lambda: listener)
    monkeypatch.setattr(RELAY["threading"], "Thread", Thread)
    assert RELAY["start"](Control()) is listener
    with pytest.raises(EndAccept):
        threads[0]["target"]()
    assert len(threads) == 1 + RELAY["MAX_CONNECTIONS"]
    assert all(not c.closed for c in clients[:-1]) and clients[-1].closed
    assert all(t["daemon"] for t in threads)


def test_startup_has_an_absolute_deadline_even_with_trickled_bytes(monkeypatch) -> None:
    clock = [100.0]
    monkeypatch.setattr(RELAY["time"], "monotonic", lambda: clock[0])
    class Socket:
        closed = False
        def settimeout(self, value: float) -> None:
            pass
        def recv(self, size: int) -> bytes:
            clock[0] += RELAY["FRAME_TIMEOUT"] + 1
            return STARTUP[:2]
        def shutdown(self, how: int) -> None:
            pass
        def close(self) -> None:
            self.closed = True
    client, server = Socket(), Socket()
    monkeypatch.setattr(RELAY["socket"], "create_connection", lambda *args, **kwargs: server)
    control = Control()
    RELAY["relay_connection"](client, control)
    assert client.closed and server.closed
    assert control.command({"action": "status"}) == {"armed": False}
