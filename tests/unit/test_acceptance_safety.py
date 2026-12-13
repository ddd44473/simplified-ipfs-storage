"""The failure scenario must reject unconfirmed node failure (8.3)."""

from __future__ import annotations

import runpy
import json
import random
from pathlib import Path

import pytest

SCENARIO = runpy.run_path(str(Path(__file__).parents[1] / "integration" / "run_acceptance.py"))


@pytest.mark.parametrize("state", [
    {"Running": True, "Status": "running"},
    {"Running": False, "Status": "restarting"},
    {"Running": False, "Status": "created"},
])
def test_unconfirmed_failure_prevents_download(state: dict) -> None:
    with pytest.raises(AssertionError):
        SCENARIO["require_stopped"](state)


def test_confirmed_failure_allows_download() -> None:
    SCENARIO["require_stopped"]({"Running": False, "Status": "exited"})


def test_failure_upload_to_stop_has_no_replica_preparation(monkeypatch):
    run = SCENARIO["Run"]()
    events = []
    data = random.Random(42).randbytes(3 * 262144 + 123)

    def container(service):
        assert service == "node1"
        events.append("container-before-upload")
        return "node1-container"

    def upload(service, original):
        assert service == "node1" and original == data
        events.append("upload")
        return 200, {}, b'{"cid":"test-cid"}'

    def command(args, **kwargs):
        if args == ["docker", "stop", "node1-container"]:
            events.append("stop")
            return ""
        assert args == ["docker", "inspect", "node1-container"]
        events.append("inspect")
        return '[{"State":{"Running":false,"Status":"exited"}}]'

    def request(service, method, path, *args, **kwargs):
        assert events[-1] == "inspect"
        assert (service, method, path) == ("node2", "GET", "/files/test-cid")
        events.append("download")
        return 200, {}, data

    monkeypatch.setattr(run, "container", container)
    monkeypatch.setattr(run, "upload", upload)
    monkeypatch.setattr(run, "command", command)
    monkeypatch.setattr(run, "request", request)
    monkeypatch.setattr(run, "compose", lambda *args: events.append("start"))
    monkeypatch.setattr(run, "ready", lambda *args: events.append("ready"))
    run.failure()
    assert events == ["container-before-upload", "upload", "stop", "inspect", "download", "start", "ready"]


def test_locked_versions_check_normalizes_names_but_rejects_drift() -> None:
    check = SCENARIO["require_locked_versions"]
    check({"Typing_Extensions": "4.16.0"}, {"typing-extensions": "4.16.0"})
    with pytest.raises(AssertionError):
        check({"typing_extensions": "4.15.0"}, {"typing-extensions": "4.16.0"})
    with pytest.raises(AssertionError):
        check({"unexpected-package": "1.0"}, {"typing-extensions": "4.16.0"})


def test_saved_image_removes_all_builds_and_disables_pulls() -> None:
    config = {"services": {name: {"image": "old", "build": "."}
                           for name in ("node1", "node2", "uploader", "fault")}}
    SCENARIO["use_saved_image"](config, "baseline:rollback")
    for service in config["services"].values():
        assert service == {"image": "baseline:rollback", "pull_policy": "never"}


def test_saved_application_image_does_not_replace_postgresql():
    config = {"services": {
        "node1": {"image": "old", "build": "."},
        "fault": {"image": "old"},
        "postgres1": {"image": "postgres:pinned"},
    }}
    SCENARIO["use_saved_image"](config, "simplified-ipfs-storage:0.1.0")
    assert config["services"]["postgres1"] == {"image": "postgres:pinned", "pull_policy": "never"}
    assert config["services"]["fault"]["image"] == "simplified-ipfs-storage:0.1.0"


def test_saved_image_requires_expected_identity() -> None:
    with pytest.raises(ValueError):
        SCENARIO["Run"]("baseline:rollback")


def test_saved_image_mismatch_prevents_compose_start(monkeypatch) -> None:
    run = SCENARIO["Run"]("baseline:rollback", "sha256:expected")
    calls = []

    def command(args: list[str], **kwargs) -> str:
        calls.append(args)
        return "sha256:wrong"

    monkeypatch.setattr(run, "command", command)
    with pytest.raises(RuntimeError, match="identity changed"):
        run.start()
    assert calls == [["docker", "image", "inspect", "baseline:rollback", "--format", "{{.Id}}"]]


def test_saved_image_start_uses_no_build_no_pull_for_every_service(monkeypatch) -> None:
    run = SCENARIO["Run"]("baseline:rollback", "sha256:expected")
    config = {"services": {name: {"image": "old", "build": ".", "environment": {}, "volumes": []}
                           for name in ("node1", "node2", "uploader")}, "volumes": {}}
    calls = []

    class Started(Exception):
        pass

    def command(args: list[str], **kwargs) -> str:
        calls.append(args)
        if args[:3] == ["docker", "image", "inspect"]:
            return "sha256:expected"
        if args == ["docker", "compose", "config", "--format", "json"]:
            return json.dumps(config)
        if "up" in args:
            raise Started
        return ""

    monkeypatch.setattr(run, "command", command)
    with pytest.raises(Started):
        run.start()
    assert calls[-1][-7:] == ["up", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "120"]
    generated = json.loads(run.config.read_text())
    assert set(generated["services"]) == {"node1", "node2", "uploader", "fault"}
    for service in generated["services"].values():
        assert service["image"] == "baseline:rollback"
        assert service["pull_policy"] == "never" and "build" not in service


def test_w1_profile_disables_only_measured_health_and_never_starts_uploader(monkeypatch):
    run = SCENARIO["Run"]("new:runtime", "sha256:expected", profile="w1")
    config = {"services": {name: {
        "image": "new:runtime", "environment": {}, "volumes": [],
        "healthcheck": {"test": ["CMD", "test"]},
    } for name in ("node1", "node2", "uploader")}, "volumes": {}}
    calls = []
    class Started(Exception):
        pass
    def command(args, **kwargs):
        calls.append(args)
        if args[:3] == ["docker", "image", "inspect"]:
            return "sha256:expected"
        if args == ["docker", "compose", "config", "--format", "json"]:
            return json.dumps(config)
        if "up" in args:
            raise Started
        return ""
    monkeypatch.setattr(run, "command", command)
    with pytest.raises(Started):
        run.start()
    saved = json.loads(run.config.read_text())
    assert saved["services"]["node1"]["healthcheck"] == {"disable": True}
    assert saved["services"]["node2"]["healthcheck"] == {"test": ["CMD", "test"]}
    selected = calls[-1][-5:]
    assert selected == ["postgres1", "postgres2", "node1", "node2", "fault"]
    assert "uploader" not in run.http_services


@pytest.mark.parametrize("profile", ["normal", "w3"])
def test_commit_relay_is_only_enabled_in_w3_without_published_db_port(monkeypatch, profile: str) -> None:
    run = SCENARIO["Run"]("new:runtime", "sha256:expected", profile=profile)
    config = {"services": {name: {
        "image": "new:runtime", "environment": {"IPFS_DB_HOST": "postgres1" if name == "node1" else "postgres2"},
        "volumes": [], "depends_on": {}, "healthcheck": {"test": ["CMD", "test"]},
    } for name in ("node1", "node2", "uploader")}, "volumes": {}}
    class Started(Exception):
        pass
    def command(args: list[str], **kwargs) -> str:
        if args[:3] == ["docker", "image", "inspect"]:
            return "sha256:expected"
        if args == ["docker", "compose", "config", "--format", "json"]:
            return json.dumps(config)
        if "up" in args:
            raise Started
        return ""
    monkeypatch.setattr(run, "command", command)
    with pytest.raises(Started):
        run.start()
    saved = json.loads(run.config.read_text())
    fault = saved["services"]["fault"]
    node1 = saved["services"]["node1"]
    node2 = saved["services"]["node2"]
    assert fault["ports"] == [{"target": 8000, "published": "0", "host_ip": "127.0.0.1"}]
    assert not fault.get("secrets") and not fault.get("privileged")
    assert node2["environment"]["IPFS_DB_HOST"] == "postgres2"
    assert "PGGSSENCMODE" not in node2["environment"]
    if profile == "w3":
        assert node1["environment"]["IPFS_DB_HOST"] == "fault"
        assert node1["environment"]["IPFS_DB_PORT"] == "15432"
        assert node1["environment"]["PGGSSENCMODE"] == node1["environment"]["IPFS_DB_SSLMODE"] == "disable"
        assert fault["environment"] == {"IPFS_TEST_COMMIT_RELAY": "1"}
        assert node1["depends_on"]["fault"] == {"condition": "service_healthy"}
    else:
        assert node1["environment"]["IPFS_DB_HOST"] == "postgres1"
        assert "PGGSSENCMODE" not in node1["environment"]
        assert "environment" not in fault and "depends_on" not in fault
