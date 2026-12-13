"""Autonomous checks for the PostgreSQL stand helpers (no Docker or network)."""

from __future__ import annotations

import copy
import runpy
import subprocess
from pathlib import Path

MODULE = runpy.run_path(
    str(Path(__file__).parents[1] / "integration" / "postgres_stand.py")
)
Stand = MODULE["Stand"]
audit_findings = MODULE["audit_findings"]
create_secret_files = MODULE["create_secret_files"]
secret_modes = MODULE["secret_modes"]


def sample_audit() -> dict:
    return {
        "role": "ipfs_node1",
        "flags": {
            "super": False, "createdb": False, "createrole": False,
            "replication": False, "bypassrls": False,
        },
        "memberships": [],
        "password_scram": True,
        "schema": {
            "owner": "ipfs_node1", "usage": True, "create": True,
            "public_usage": False, "public_create": False,
            "public_schema_create": False,
        },
        "databases": [
            {
                "name": "ipfs", "connect": True, "temporary": False,
                "create": False, "public_connect": False,
                "public_temporary": False, "public_create": False,
            },
            {
                "name": "postgres", "connect": False, "temporary": False,
                "create": False, "public_connect": False,
                "public_temporary": False, "public_create": False,
            },
            {
                "name": "template1", "connect": False, "temporary": False,
                "create": False, "public_connect": False,
                "public_temporary": False, "public_create": False,
            },
        ],
        "tables": [],
    }


def test_clean_audit_has_no_findings() -> None:
    assert audit_findings(sample_audit()) == []


def test_leftover_public_grant_is_detected_even_with_direct_grant() -> None:
    audit = sample_audit()
    audit["databases"][0]["public_connect"] = True
    findings = audit_findings(audit)
    assert "PUBLIC CONNECT unexpectedly allowed on ipfs" in findings


def test_connect_to_foreign_database_is_detected() -> None:
    audit = sample_audit()
    audit["databases"][1]["connect"] = True
    assert "CONNECT unexpectedly allowed on postgres" in audit_findings(audit)


def test_privileged_flags_and_memberships_are_detected() -> None:
    audit = sample_audit()
    audit["flags"]["super"] = True
    audit["memberships"] = ["pg_read_all_data"]
    findings = audit_findings(audit)
    assert "role flag super=true" in findings
    assert any("membership" in item for item in findings)


def test_temporary_and_database_create_are_detected() -> None:
    audit = sample_audit()
    audit["databases"][2]["temporary"] = True
    audit["databases"][2]["create"] = True
    findings = audit_findings(audit)
    assert "TEMPORARY unexpectedly allowed on template1" in findings
    assert "database CREATE unexpectedly allowed on template1" in findings


def test_public_schema_create_is_detected() -> None:
    audit = sample_audit()
    audit["schema"]["public_schema_create"] = True
    findings = audit_findings(audit)
    assert "PUBLIC still has CREATE on schema public" in findings


def test_secret_files_are_private_and_distinct(tmp_path: Path) -> None:
    directory = tmp_path / "secrets"
    values = create_secret_files(directory)
    modes = secret_modes(directory)
    assert modes["directory"] == "0o700"
    assert set(modes["files"].values()) == {"0o444"}
    assert len(set(values.values())) == len(values)
    assert all(len(value) >= 32 for value in values.values())
    assert not any((tmp_path / "postgres1_app_password").exists() for _ in [0])


def test_password_value_is_not_put_in_argv(tmp_path: Path, monkeypatch) -> None:
    stand = Stand(project="test-project", secrets_dir=tmp_path, artifacts=tmp_path)
    calls: list[tuple[list[str], dict]] = []

    def fake_command(args: list[str], **kwargs) -> subprocess.CompletedProcess:
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(stand, "command", fake_command)
    password = "not-in-argv-secret"
    stand.sql(
        "postgres1", "ipfs", "SELECT 1;", user="ipfs_node1",
        password_value=password,
    )
    args, kwargs = calls[-1]
    assert password not in " ".join(args)
    assert kwargs["stdin"].splitlines()[0] == password


def test_password_file_path_is_not_a_secret(tmp_path: Path, monkeypatch) -> None:
    stand = Stand(project="test-project", secrets_dir=tmp_path, artifacts=tmp_path)
    calls: list[tuple[list[str], dict]] = []

    def fake_command(args: list[str], **kwargs) -> subprocess.CompletedProcess:
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(stand, "command", fake_command)
    stand.sql(
        "postgres1", "ipfs", "SELECT 1;", user="ipfs_node1",
        password_file="/run/secrets/postgres1_app_password",
    )
    args, kwargs = calls[-1]
    assert "/run/secrets/postgres1_app_password" in args
    assert kwargs["stdin"] == "SELECT 1;"
    assert not any("PGPASSWORD=" in arg and "cat" not in arg for arg in args)


def test_compose_and_bootstrap_static_safety() -> None:
    root = Path(__file__).resolve().parents[2]
    compose = (root / "compose.postgres.yaml").read_text()
    bootstrap = (root / "docker" / "postgres" / "init-app.sh").read_text()
    assert "POSTGRES_PASSWORD:" not in compose
    assert "IPFS_APP_PASSWORD:" not in compose
    assert "postgres:17.12-bookworm@sha256:1eff563f6c868b9b433566e9f3cf6e5c79fbd3b95bf70ec7277d376cdbfc50d7" in compose
    assert "pg_isready -h 127.0.0.1" in compose
    assert "ports:" not in compose
    assert "set -x" not in bootstrap
    assert "unset IPFS_APP_PASSWORD" in bootstrap
    assert "\\getenv app_password IPFS_APP_PASSWORD" in bootstrap
    assert "SCRAM-SHA-256" in bootstrap
