"""Host-side group 7 scenarios on Run's fresh, guarded PostgreSQL projects."""

from __future__ import annotations

import concurrent.futures
import datetime
import json
import random
import select
import subprocess
import time

from ipfs_node.content import cid_for


class Group7Checks:
    def wait_condition(self, predicate, timeout=30):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            value = predicate()
            if value:
                return value
            time.sleep(0.05)
        raise AssertionError("group7 test condition deadline")

    def identity(self, node):
        value = json.loads(self.command(["docker", "inspect", self.container(node)]))[0]
        return (value["Id"], value["State"]["Pid"], value["State"]["StartedAt"])

    def runtime_case(self, case):
        output = self.compose("exec", "-T", "node1", "python",
                              "/checks/runtime_client.py", "--case", case)
        facts = json.loads(output)
        self.record("runtime_" + case, **facts["result"])

    def db_short_outage(self):
        body = b"short-outage-previous"
        cid = cid_for(body)
        assert self.request("node1", "PUT", "/internal/blocks/" + cid, body)[0] == 204
        identity = self.identity("node1")
        before = self.audit("node1")
        started = time.monotonic()
        self.compose("stop", "postgres1")
        try:
            self.error(self.request("node1", "GET", "/internal/blocks/" + cid), 503, "unavailable")
            self.error(self.request("node1", "GET", "/health"), 503, "unavailable")
            for path in ("/docs", "/openapi.json"):
                assert self.request("node1", "GET", path)[0] == 200
            assert self.audit("node1")["http_attempts"] == before["http_attempts"]
        finally:
            self.compose("start", "postgres1")
        self.sql_stand.wait_running("postgres1", timeout=30)
        self.ready("node1")
        elapsed = time.monotonic() - started
        assert self.identity("node1") == identity
        assert self.audit("node1")["stats"]["reconnect_failures"] == before["stats"]["reconnect_failures"]
        assert self.request("node1", "GET", "/internal/blocks/" + cid)[2] == body
        assert self.stored("node1", "blocks", cid) == body
        self.record("short_db_outage", status=503, health=503, docs=200, elapsed=elapsed,
                    no_reconnect_exhaustion=True, same_process=True, recovered=True)

    def runtime_trigger(self, node, cid=None, seconds=2):
        assert seconds in (0.9, 2)
        condition = "true" if cid is None else f"NEW.cid='{cid}'"
        if cid is not None:
            assert len(cid) == 64 and all(c in "0123456789abcdef" for c in cid)
        self.sql(node, "DROP TRIGGER IF EXISTS test_runtime_delay ON ipfs.blocks; "
                 "DROP FUNCTION IF EXISTS ipfs.test_runtime_delay(); "
                 "CREATE FUNCTION ipfs.test_runtime_delay() RETURNS trigger LANGUAGE plpgsql "
                 f"AS $test$ BEGIN IF {condition} THEN PERFORM pg_sleep({seconds}); END IF; "
                 "RETURN NEW; END $test$; "
                 "CREATE TRIGGER test_runtime_delay AFTER INSERT ON ipfs.blocks "
                 "FOR EACH ROW EXECUTE FUNCTION ipfs.test_runtime_delay();")

    def drop_runtime_trigger(self, node):
        self.sql(node, "DROP TRIGGER IF EXISTS test_runtime_delay ON ipfs.blocks; "
                 "DROP FUNCTION IF EXISTS ipfs.test_runtime_delay();")

    def db_crashes(self):
        previous = b"previous-confirmed-before-runtime-crash"
        previous_cid = cid_for(previous)
        assert self.request("node1", "PUT", "/internal/blocks/" + previous_cid, previous)[0] == 204
        for mode in ("node", "database", "shutdown"):
            body = ("runtime-before-commit-" + mode).encode()
            cid = cid_for(body)
            assert self.stored("node1", "blocks", cid) is None
            self.runtime_trigger("node1", cid)
            target = "postgres1" if mode == "database" else "node1"
            target_id = self.container(target)  # outside the timing-critical window
            identity = self.identity("node1")
            command = self.prefix + ["exec", "-T", "node1", "python",
                                    "/checks/runtime_client.py", "--case", "crash-ready",
                                    "--body", body.decode()]
            child = subprocess.Popen(command, env=self.env, text=True,
                                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE)
            try:
                assert select.select([child.stdout], [], [], 10)[0], "no pre-commit handshake"
                ready = json.loads(child.stdout.readline())
                assert ready["phase"] == "after_insert_before_commit"
                action = ["docker", "stop", "--time", "10", target_id] if mode == "shutdown" else [
                    "docker", "kill", target_id]
                self.command(action)
                state = json.loads(self.command(["docker", "inspect", target_id]))[0]["State"]
                assert state["Running"] is False
                finished = datetime.datetime.fromisoformat(state["FinishedAt"].replace("Z", "+00:00")).timestamp()
                if mode != "shutdown":
                    assert 0 <= finished - ready["query_start_epoch"] < 1, "crash missed the SQL-timeout window"
                remaining, stderr = child.communicate(timeout=10)
                (self.artifacts / f"{mode}-client.stdout").write_text(json.dumps(ready) + "\n" + remaining)
                (self.artifacts / f"{mode}-client.stderr").write_text(stderr)
                if mode == "database":
                    assert json.loads(remaining.strip())["status"] == 503
                if mode == "shutdown":
                    assert state["ExitCode"] == 0
                    saved = self.artifacts / "shutdown-audit.json"
                    self.command(["docker", "cp", f"{target_id}:/tmp/ipfs-test-audit.json", str(saved)])
                    audit = json.loads(saved.read_text())
                    events = audit["runtime_events"]
                    assert events[-1]["event"] == "close_end" and audit["pool_closed"]
                    closing = [event for event in events if event["event"].startswith("close_")]
                    assert [event["event"] for event in closing] == ["close_begin", "close_end"]
                    assert all(event["leases"] == 0 for event in closing)
                    assert audit["leases"] == 0
                    assert int(self.sql("node1", "SELECT count(*) FROM pg_stat_activity "
                                        "WHERE application_name='ipfs-node';")) == 0
            finally:
                if child.poll() is None:
                    child.kill()
                    child.communicate(timeout=10)
            self.compose("start", target)
            if target == "postgres1":
                self.sql_stand.wait_running(target, timeout=30)
            self.ready("node1")
            if mode == "database":
                assert self.identity("node1") == identity
            self.drop_runtime_trigger("node1")
            assert int(self.sql("node1", "SELECT count(*) FROM pg_stat_activity "
                                f"WHERE pid={int(ready['backend_pid'])} "
                                f"AND backend_start <= to_timestamp({ready['query_start_epoch']});")) == 0
            assert self.stored("node1", "blocks", cid) is None
            assert self.stored("node1", "blocks", previous_cid) == previous
            self.no_transactions("node1")
            assert self.request("node1", "PUT", "/internal/blocks/" + cid, body)[0] == 204
            assert self.stored("node1", "blocks", cid) == body
            self.record("runtime_" + mode, pre_commit_handshake=True, uncommitted_absent=True,
                        previous_preserved=True, next_write=204, no_transactions=True,
                        same_node_process=mode == "database",
                        pool_closed_after_workers=mode == "shutdown")

    def database_access(self, node, enabled):
        # A warm server really refuses all application sessions (53300); the
        # isolated local superuser helper remains able to restore access.
        limit = -1 if enabled else 0
        role = "ipfs_node" + node[-1]
        statement = f"ALTER DATABASE ipfs CONNECTION LIMIT {limit};"
        if not enabled:
            statement += f" SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename='{role}';"
        self.sql(node, statement)

    def db_replica_recovery(self):
        for recover_inside in (False, True):
            body = ("replica-runtime-" + str(recover_inside)).encode() * 200
            cid = cid_for(body)
            self.control([{"path": "/internal/blocks/", "headers": {"Retry-After": "1"}}]
                         if recover_inside else [])
            identity = self.identity("node2")
            self.database_access("node2", False)
            try:
                if recover_inside:
                    with concurrent.futures.ThreadPoolExecutor(1) as executor:
                        future = executor.submit(self.upload, "node1", body)
                        self.wait_condition(lambda: any(c.get("forwarded_status") == 503 for c in self.calls()), 10)
                        self.database_access("node2", True)
                        response = future.result(timeout=30)
                    assert response[0] == 200
                    assert json.loads(response[2])["cid"] == self.audit_file("node1", body)["manifest"]
                    self.audit_file("node2", body)
                    calls = [c for c in self.calls() if c["path"] == "/internal/blocks/" + cid]
                    assert 2 <= len(calls) <= 3 and calls[0]["forwarded_status"] == 503
                    assert calls[-1]["forwarded_status"] == 204
                else:
                    response = self.upload("node1", body)
                    self.error(response, 503, "unavailable")
                    calls = self.calls()
                    assert len(calls) == 3 and all(c["forwarded_status"] == 503 for c in calls)
                    self.audit_file("node1", body)
                    assert self.stored("node2", "blocks", cid) is None
            finally:
                self.database_access("node2", True)
            self.ready("node2")
            assert self.identity("node2") == identity
            if not recover_inside:
                repeated = self.upload("node1", body)
                assert repeated[0] == 200
                self.audit_file("node1", body)
                self.audit_file("node2", body)
            self.record("replica_database_recovery", within_http_attempts=recover_inside,
                        initial_status=response[0], attempts=len(calls), same_peer_process=True,
                        both_sql_copies=True, cold_start_race=False)
        self.control([])

    def db_network_contract(self):
        for with_header in (False, True):
            self.control([{"path": "/internal/blocks/", "headers": {"Retry-After": "1"}}] if with_header else [])
            offset = len(self.audit("node1")["http_attempts"])
            self.database_access("node2", False)
            try:
                self.error(self.upload("node1", ("db-retry-" + str(with_header)).encode()), 503, "unavailable")
                calls = self.calls()
                assert len(calls) == 3 and all(c["forwarded_status"] == 503 for c in calls)
                gaps = [b["at"] - a["responded_at"] for a, b in zip(calls, calls[1:])]
                expected = [1, 1] if with_header else [0.1, 0.3]
                assert all(gap >= minimum for gap, minimum in zip(gaps, expected)), gaps
                events = self.audit("node1")["http_attempts"][offset:]
                assert len(events) == 3 and len({e["budget_id"] for e in events}) == 1
                assert len({e["budget_started"] for e in events}) == 1
                assert all(e["budget_seconds"] == 30 and e["leases"] == 0 for e in events)
                self.record("db_retry_intervals", retry_after=with_header, attempts=3, gaps=gaps,
                            same_budget_across_retries=True)
            finally:
                self.database_access("node2", True)
            self.ready("node2")
        self.sql("node2", "REVOKE INSERT ON ipfs.blocks FROM ipfs_node2;")
        try:
            for malformed in (False, True):
                self.control([{"path": "/internal/blocks/", "replace_body": "not-json"}] if malformed else [])
                status, code = (502, "bad_gateway") if malformed else (500, "internal_error")
                self.error(self.upload("node1", ("permission-runtime-" + str(malformed)).encode()), status, code)
                calls = self.calls()
                assert len(calls) == 1 and calls[0]["forwarded_status"] == 500
                self.record("db_500_not_retried", malformed=malformed, status=status, attempts=1)
        finally:
            self.sql("node2", "GRANT INSERT ON ipfs.blocks TO ipfs_node2;")
        self.control([])
        self.runtime_trigger("node2", seconds=0.9)
        data = random.Random(731).randbytes(8 * 1024 * 1024)
        (self.artifacts / "sql-budget-original.bin").write_bytes(data)
        offset = len(self.audit("node1")["http_attempts"])
        started = time.monotonic()
        try:
            self.error(self.upload("node1", data), 504, "deadline_exceeded")
        finally:
            self.drop_runtime_trigger("node2")
        elapsed = time.monotonic() - started
        events = self.audit("node1")["http_attempts"][offset:]
        calls = self.calls()
        assert 1 < len(events) < 32 and len(events) == len(calls)
        assert len({e["path"] for e in events}) == len(events)
        assert all(c["forwarded_status"] == 204 for c in calls)
        assert len({e["budget_id"] for e in events}) == 1
        assert all(e["budget_seconds"] == 30 and e["leases"] == 0 for e in events)
        assert all(e["timeouts"] == {"connect": 1.0, "read": 2.0, "write": 2.0, "pool": 0.5} for e in events)
        assert events[-1]["at"] - events[0]["budget_started"] < 28 and elapsed >= 28
        self.audit_file("node1", data)
        from ipfs_node.content import manifest_for_data
        raw, parts = manifest_for_data(data)
        assert self.stored("node2", "manifests", cid_for(raw)) is None
        by_cid = {cid_for(part): part for part in parts}
        for event in events:
            cid = event["path"].rsplit("/", 1)[1]
            assert self.stored("node2", "blocks", cid) == by_cid[cid]
        self.record("real_sql_peer_budget", status=504, elapsed=elapsed, attempts=len(events),
                    one_budget=30, phase_timeouts=[0.5, 1, 2, 2], no_new_attempt_after_budget=True,
                    no_manifest_ack=True, earlier_commits_preserved=True)
        # Preserve the pre-existing real HTTP phase/budget regression too:
        # read timeout 2 s, actual 30 s drip budget, and repeated Retry-After.
        self.errors_and_time()

    def db_uploader(self):
        self.control([])
        self.database_access("node1", False)
        try:
            self.error(self.request("uploader", "POST", "/uploads", b'{"seed":71}',
                                    {"Content-Type": "application/json"}), 503, "unavailable")
            assert len(self.calls()) == 1
            self.record("uploader_database_503", status=503, node_calls=1)
        finally:
            self.database_access("node1", True)
        self.ready("node1")
        self.control([])
        self.sql("node1", "REVOKE INSERT ON ipfs.blocks FROM ipfs_node1;")
        try:
            self.error(self.request("uploader", "POST", "/uploads", b'{"seed":72}',
                                    {"Content-Type": "application/json"}), 500, "internal_error")
            assert len(self.calls()) == 1
            self.record("uploader_database_500", status=500, node_calls=1)
        finally:
            self.sql("node1", "GRANT INSERT ON ipfs.blocks TO ipfs_node1;")
        self.control([])
        self.uploader_errors()  # includes the unchanged real 60-second timeout

    def w1(self):
        assert self.profile == "w1"
        configuration = json.loads(self.config.read_text())
        assert configuration["services"]["node1"]["healthcheck"]["disable"]
        assert not self.compose("ps", "--all", "-q", "uploader")
        assert self.request("node1", "GET", "/health")[0] == 200
        data = b"W1 confirmed file" * 1000
        response = self.upload("node1", data)
        assert response[0] == 200
        file_cid = json.loads(response[2])["cid"]
        identity = self.identity("node1")
        pool_id = self.audit("node1")["pool_id"]
        mtime = self.config.stat().st_mtime_ns
        failed_body = b"W1 failed write must never replay"
        failed_cid = cid_for(failed_body)
        self.compose("stop", "postgres1")
        stopped_at = time.monotonic()
        self.error(self.request("node1", "PUT", "/internal/blocks/" + failed_cid, failed_body),
                   503, "unavailable")
        failed_requests = self.audit("node1")["stats"]["requests_num"]
        def exhausted():
            state = self.audit("node1")
            stats = state["stats"]
            return state if (stats["pool_size"] == 0 and stats["pool_available"] == 0
                             and stats["requests_waiting"] == 0 and stats["reconnect_failures"] > 0) else None
        state = self.wait_condition(exhausted, 60)
        downtime = time.monotonic() - stopped_at
        assert downtime > 10
        assert state["stats"]["requests_num"] == failed_requests
        for path in ("/docs", "/openapi.json"):
            assert self.request("node1", "GET", path)[0] == 200
        assert exhausted()["stats"]["requests_num"] == failed_requests
        (self.artifacts / "w1-exhausted.json").write_text(json.dumps(state, indent=2))
        self.compose("start", "postgres1")
        self.sql_stand.wait_running("postgres1", timeout=30)
        restored_at = time.monotonic()
        self.ready("node1")  # explicit new demand, not a restored healthcheck
        recovery = time.monotonic() - restored_at
        assert recovery < 30
        assert self.identity("node1") == identity and self.audit("node1")["pool_id"] == pool_id
        assert self.config.stat().st_mtime_ns == mtime
        assert self.request("node1", "GET", "/files/" + file_cid)[2] == data
        assert self.stored("node1", "blocks", failed_cid) is None
        new = b"W1 new write after recovery"
        assert self.request("node1", "PUT", "/internal/blocks/" + cid_for(new), new)[0] == 204
        assert self.request("node1", "PUT", "/internal/blocks/" + failed_cid, failed_body)[0] == 204
        assert self.stored("node1", "blocks", failed_cid) == failed_body
        self.audit_file("node1", data)
        self.record("W1", downtime=downtime, recovery_after_server_ready=recovery,
                    exhausted_stats=state["stats"], same_process=True, same_pool=True,
                    no_background_demand=True, no_sql_replay=True, prior_file_preserved=True,
                    new_write=204, explicit_retry=204)
