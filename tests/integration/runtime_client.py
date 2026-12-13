"""Fast group 7 measurements, executed via compose exec inside a test node.

Uses only that node's existing application secret. SQL/HTTP stay in the
isolated test network; no admin secret, Docker socket or production endpoint.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import http.client
import json
import socket
import threading
import time
import uuid
from pathlib import Path

import psycopg

from ipfs_node.content import cid_for
from ipfs_node.settings import DatabaseSettings

AUDIT = Path("/tmp/ipfs-test-audit.json")
CONTROL = Path("/tmp/ipfs-test-control.json")


def audit():
    return json.loads(AUDIT.read_text())


def wait_for(predicate, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.01)
    raise AssertionError("runtime test condition deadline")


def control(action):
    identifier = uuid.uuid4().hex
    temporary = CONTROL.with_suffix(".working")
    temporary.write_text(json.dumps({"id": identifier, "action": action}))
    temporary.replace(CONTROL)
    wait_for(lambda: audit().get("command_done") == identifier)


def request(method, path, body=b""):
    conn = http.client.HTTPConnection("127.0.0.1", 8000, timeout=10)
    try:
        conn.request(method, path, body)
        response = conn.getresponse()
        return response.status, dict((k.lower(), v) for k, v in response.getheaders()), response.read()
    finally:
        conn.close()


def error(response, status):
    assert response[0] == status, (response[0], status)
    assert json.loads(response[2])["error"]["code"] == ("unavailable" if status == 503 else "internal_error")
    assert "retry-after" not in response[1]


def connect():
    settings = DatabaseSettings.from_env()
    return psycopg.connect(
        host=settings.host, port=settings.port, dbname=settings.dbname, user=settings.user,
        password=settings.password.reveal(), sslmode=settings.sslmode,
        autocommit=True, connect_timeout=2, application_name="ipfs-test-driver",
        options="-c statement_timeout=1000 -c lock_timeout=500 -c idle_in_transaction_session_timeout=5000",
    )


def stored(conn, cid):
    row = conn.execute("SELECT data FROM ipfs.blocks WHERE cid=%s", (cid,)).fetchone()
    return None if row is None else bytes(row[0])


def no_transactions(conn):
    assert conn.execute(
        "SELECT count(*) FROM pg_stat_activity WHERE application_name='ipfs-node' "
        "AND xact_start IS NOT NULL"
    ).fetchone()[0] == 0


def remove_trigger(conn):
    conn.execute("DROP TRIGGER IF EXISTS test_runtime_delay ON ipfs.blocks")
    conn.execute("DROP FUNCTION IF EXISTS ipfs.test_runtime_delay()")


def set_trigger(conn, body):
    remove_trigger(conn)
    conn.execute("CREATE FUNCTION ipfs.test_runtime_delay() RETURNS trigger LANGUAGE plpgsql "
                 "AS $test$ BEGIN " + body + " RETURN NEW; END $test$")
    conn.execute("CREATE TRIGGER test_runtime_delay AFTER INSERT ON ipfs.blocks "
                 "FOR EACH ROW EXECUTE FUNCTION ipfs.test_runtime_delay()")


def timeouts(conn):
    previous = b"runtime-previous-commit"
    assert request("PUT", "/internal/blocks/" + cid_for(previous), previous)[0] == 204
    facts = {}
    for mode in ("statement", "lock", "sql"):
        data = ("runtime-" + mode).encode()
        cid = cid_for(data)
        offset = len(audit()["db_errors"])
        started = time.monotonic()
        try:
            if mode == "statement":
                set_trigger(conn, "PERFORM pg_sleep(2);")
                response = request("PUT", "/internal/blocks/" + cid, data)
            elif mode == "sql":
                set_trigger(conn, "PERFORM 1 / 0;")
                response = request("PUT", "/internal/blocks/" + cid, data)
            else:
                with conn.transaction():
                    conn.execute("LOCK TABLE ipfs.blocks IN SHARE MODE")
                    response = request("PUT", "/internal/blocks/" + cid, data)
        finally:
            remove_trigger(conn)
        elapsed = time.monotonic() - started
        status = 500 if mode == "sql" else 503
        error(response, status)
        expected = {"statement": "57014", "lock": "55P03", "sql": "22012"}[mode]
        events = audit()["db_errors"][offset:]
        assert any(e["sqlstate"] == expected for e in events), events
        assert stored(conn, cid) is None
        no_transactions(conn)
        assert stored(conn, cid_for(previous)) == previous
        assert request("PUT", "/internal/blocks/" + cid, data)[0] == 204
        assert stored(conn, cid) == data
        facts[mode] = {"status": status, "sqlstate": expected, "elapsed": elapsed,
                       "rolled_back": True, "next_write": 204}
    conn.execute("REVOKE SELECT ON ipfs.blocks FROM CURRENT_USER")
    try:
        error(request("GET", "/internal/blocks/" + cid_for(previous)), 500)
        error(request("GET", "/health"), 500)
        assert request("GET", "/docs")[0] == 200
    finally:
        conn.execute("GRANT SELECT ON ipfs.blocks TO CURRENT_USER")
    assert request("GET", "/health")[0] == 200
    facts["permissions"] = {"status": 500, "restored_health": 200}
    return facts


def pool_checks(conn):
    control("hold")
    try:
        held = audit()
        assert held["held"] == 8 and held["stats"]["pool_available"] == 0
        offset = len(held["db_errors"])
        barrier = threading.Barrier(12)
        def health(_):
            barrier.wait(timeout=5)
            return request("GET", "/health")
        with concurrent.futures.ThreadPoolExecutor(12) as executor:
            responses = list(executor.map(health, range(12)))
        for response in responses:
            error(response, 503)
        state = audit()
        classes = {e["class"] for e in state["db_errors"][offset:]}
        assert {"PoolTimeout", "TooManyRequests"} <= classes, classes
        assert state["stats"]["pool_size"] == 8 and state["max_waiting"] == 8
        for path in ("/docs", "/openapi.json"):
            assert request("GET", path)[0] == 200
    finally:
        control("release")
    assert request("GET", "/health")[0] == 200
    no_transactions(conn)
    return {"statuses": [r[0] for r in responses], "max_size": 8, "max_waiting": 8,
            "exceptions": sorted(classes), "released": True, "next_health": 200}


def sleeping(conn):
    return conn.execute(
        "SELECT pid, extract(epoch FROM query_start) FROM pg_stat_activity "
        "WHERE application_name='ipfs-node' AND wait_event='PgSleep' AND state='active'"
    ).fetchall()


def slow_disconnect(conn):
    previous = b"slow-sql-previous"
    assert request("PUT", "/internal/blocks/" + cid_for(previous), previous)[0] == 204
    data = [f"cancelled-write-{i}".encode() for i in range(4)]
    sockets = []
    set_trigger(conn, "PERFORM pg_sleep(0.9);")
    try:
        for body in data:
            sock = socket.create_connection(("127.0.0.1", 8000), timeout=5)
            packet = (f"PUT /internal/blocks/{cid_for(body)} HTTP/1.1\r\nHost: localhost\r\n"
                      f"Content-Length: {len(body)}\r\n\r\n").encode() + body
            sock.sendall(packet)
            sockets.append(sock)
        wait_for(lambda: len(sleeping(conn)) == 4, timeout=2)
        for sock in sockets:
            sock.close()
        # All four real SQL operations are still running after disconnect.
        overloaded = request("GET", "/internal/blocks/" + cid_for(previous))
        assert overloaded[0] == 503 and overloaded[1]["retry-after"] == "1"
        latencies = []
        for path in ("/docs", "/openapi.json"):
            started = time.monotonic()
            assert request("GET", path)[0] == 200
            latencies.append(time.monotonic() - started)
        assert max(latencies) < 0.5
        assert audit()["leases"] > 0
        wait_for(lambda: audit()["leases"] == 0)
    finally:
        for sock in sockets:
            sock.close()
        remove_trigger(conn)
    no_transactions(conn)
    outcomes = [stored(conn, cid_for(body)) for body in data]
    assert all(value is None or value == body for value, body in zip(outcomes, data))
    assert stored(conn, cid_for(previous)) == previous
    assert request("GET", "/internal/blocks/" + cid_for(previous))[0] == 200
    return {"disconnected_clients": 4, "real_sleeping_backends": 4,
            "quota_retained": True, "docs_latencies": latencies,
            "committed_objects": sum(v is not None for v in outcomes), "partial_objects": 0,
            "transactions_after": 0, "next_read": 200}


def crash_ready(conn, body):
    with concurrent.futures.ThreadPoolExecutor(1) as executor:
        pending = executor.submit(request, "PUT", "/internal/blocks/" + cid_for(body), body)
        rows = wait_for(lambda: sleeping(conn), timeout=2)
        assert len(rows) == 1
        assert stored(conn, cid_for(body)) is None
        print(json.dumps({"phase": "after_insert_before_commit", "backend_pid": rows[0][0],
                          "query_start_epoch": float(rows[0][1]), "cid": cid_for(body)}), flush=True)
        # Host now kills/stops node or DB. A killed node also kills this exec.
        response = pending.result(timeout=10)
        print(json.dumps({"phase": "http_result", "status": response[0]}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", required=True, choices=("timeouts", "pool", "slow", "crash-ready"))
    parser.add_argument("--body", default="crash")
    args = parser.parse_args()
    with connect() as conn:
        if args.case == "crash-ready":
            crash_ready(conn, args.body.encode())
            return
        function = {"timeouts": timeouts, "pool": pool_checks, "slow": slow_disconnect}[args.case]
        result = function(conn)
    print(json.dumps({"case": args.case, "result": result}), flush=True)


if __name__ == "__main__":
    main()
