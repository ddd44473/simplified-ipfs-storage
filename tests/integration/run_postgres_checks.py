"""Run tasks 2.1-2.6 on an isolated PostgreSQL-only Compose project.

The script creates private test secrets outside the repository, starts only the
two PostgreSQL services, audits effective privileges and real TCP logins, tests
restart/no-auto-bootstrap, injects a leftover PUBLIC grant and a failed first
bootstrap, then removes containers but never volumes.

Run:
    uv run --locked --extra test python tests/integration/run_postgres_checks.py
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from postgres_stand import (  # noqa: E402
    ADMIN_USERS,
    APP_ROLES,
    DEFAULT_COMPOSE,
    ROOT,
    Stand,
    audit_findings,
    audit_role,
    create_secret_files,
    pinned_image,
    secret_modes,
)


def redact(text: str, values: list[str]) -> str:
    for value in values:
        text = text.replace(value, "[redacted]")
    return text


def assert_no_secrets(text: str, values: list[str], label: str) -> None:
    leaked = [value for value in values if value in text]
    assert not leaked, f"secret leak detected in {label}"


def docker(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], cwd=ROOT, text=True, capture_output=True)


def project_volumes(project: str) -> list[str]:
    result = docker(
        "volume", "ls",
        "--filter", f"label=com.docker.compose.project={project}",
        "--format", "{{.Name}}",
    )
    assert result.returncode == 0, result.stderr
    return sorted(line for line in result.stdout.splitlines() if line)


def check_config(stand: Stand, values: list[str]) -> dict:
    config = stand.config()
    text = json.dumps(config)
    assert_no_secrets(text, values, "docker compose config")
    services = config["services"]
    assert set(services) == {"postgres1", "postgres2"}, services
    volumes: list[str] = []
    for service, other in (("postgres1", "postgres2"), ("postgres2", "postgres1")):
        spec = services[service]
        assert spec["image"] == pinned_image()
        assert not spec.get("ports")
        assert not spec.get("build")
        assert spec.get("restart") == "no"
        environment = spec["environment"]
        assert "POSTGRES_PASSWORD" not in environment
        assert "IPFS_APP_PASSWORD" not in environment
        assert environment["POSTGRES_PASSWORD_FILE"].startswith("/run/secrets/")
        assert environment["IPFS_APP_PASSWORD_FILE"].startswith("/run/secrets/")
        assert environment["POSTGRES_INITDB_ARGS"].find("scram-sha-256") >= 0
        health = spec["healthcheck"]["test"]
        assert health[0] == "CMD-SHELL" and "pg_isready -h 127.0.0.1" in health[1], health
        data_mounts = [mount for mount in spec["volumes"]
                       if mount["target"] == "/var/lib/postgresql/data"]
        assert len(data_mounts) == 1 and data_mounts[0]["type"] == "volume"
        volumes.append(data_mounts[0]["source"])
        init_mounts = [mount for mount in spec["volumes"]
                       if mount["target"].startswith("/docker-entrypoint-initdb.d/")]
        assert len(init_mounts) == 1 and init_mounts[0]["read_only"] is True
        secret_sources = {item["source"] for item in spec["secrets"]}
        expected = {f"{service}_admin_password", f"{service}_app_password"}
        assert secret_sources == expected, secret_sources
        assert f"{other}_app_password" not in secret_sources
    assert len(set(volumes)) == 2
    top_secrets = config["secrets"]
    assert set(top_secrets) == {
        "postgres1_admin_password", "postgres1_app_password",
        "postgres2_admin_password", "postgres2_app_password",
    }
    for item in top_secrets.values():
        assert Path(item["file"]).parent == stand.secrets_dir, item["file"]
    return config


def check_inspect(stand: Stand, values: list[str], project: str) -> dict:
    info = stand.inspect("postgres1", "postgres2")
    by_service = dict(zip(("postgres1", "postgres2"), info))
    data_mounts: list[str] = []
    for service, container in by_service.items():
        state = container["State"]
        assert state["Running"] is True
        assert state["Health"]["Status"] == "healthy", state
        assert not any(container["NetworkSettings"]["Ports"].values()), (
            container["NetworkSettings"]["Ports"]
        )
        assert not container["HostConfig"]["PortBindings"], container["HostConfig"]["PortBindings"]
        assert_no_secrets(json.dumps(container), values, f"inspect {service}")
        mounts = container["Mounts"]
        data = [mount for mount in mounts if mount["Destination"] == "/var/lib/postgresql/data"]
        assert len(data) == 1 and data[0]["Type"] == "volume"
        assert data[0]["Name"].startswith(project + "_"), data[0]["Name"]
        data_mounts.append(data[0]["Name"])
        secret_targets = {mount["Destination"] for mount in mounts
                          if mount["Destination"].startswith("/run/secrets/")}
        assert secret_targets == {
            f"/run/secrets/{service}_admin_password",
            f"/run/secrets/{service}_app_password",
        }, secret_targets
    assert len(set(data_mounts)) == 2, data_mounts
    return by_service


def service_logs(stand: Stand, service: str) -> str:
    return stand.compose("logs", "--no-color", service, check=False).stdout


def check_role_audit(stand: Stand) -> dict:
    audited: dict[str, dict] = {}
    for service, role in APP_ROLES.items():
        audit = audit_role(stand, service, role)
        findings = audit_findings(audit)
        assert not findings, findings
        assert audit["password_scram"] is True, audit["password_scram"]
        assert audit["schema"]["owner"] == role
        assert audit["schema"]["usage"] is True and audit["schema"]["create"] is True
        names = {item["name"] for item in audit["databases"]}
        assert {"ipfs", "postgres", "template0", "template1"} <= names, names
        audited[service] = audit
    return audited


def check_real_logins(stand: Stand, values: list[str]) -> None:
    for service, role in APP_ROLES.items():
        password_file = f"/run/secrets/{service}_app_password"
        own = stand.app_sql(
            service,
            "SELECT current_user || '|' || current_database();",
            password_file=password_file,
        )
        assert own.stdout.strip() == f"{role}|ipfs", own.stdout
        stand.app_sql(
            service,
            "CREATE TABLE ipfs.group2_probe (id integer PRIMARY KEY, note text NOT NULL);"
            "INSERT INTO ipfs.group2_probe VALUES (1, 'kept');",
            password_file=password_file,
        )
        kept = stand.app_sql(
            service,
            "SELECT note FROM ipfs.group2_probe WHERE id = 1;",
            password_file=password_file,
        )
        assert kept.stdout.strip() == "kept"
        for statement in ("CREATE DATABASE group2_should_fail;",
                          "CREATE ROLE group2_should_fail;"):
            refused = stand.app_sql(service, statement, password_file=password_file, check=False)
            assert refused.returncode != 0, statement
        for target in ("postgres", "template1"):
            refused = stand.sql(
                service, target, "SELECT 1;", user=role,
                password_file=password_file, check=False,
            )
            assert refused.returncode != 0, target
        wrong = "wrong-" + secrets.token_urlsafe(16)
        refused = stand.sql(
            service, "ipfs", "SELECT 1;", user=role,
            password_value=wrong, check=False,
        )
        assert refused.returncode != 0
        raw_logs = stand.logs()
        assert_no_secrets(raw_logs, values, f"server logs after wrong password for {service}")
        assert wrong not in raw_logs


def check_restart(stand: Stand, values: list[str], project: str, volumes_before: list[str]) -> None:
    before = {
        service: service_logs(stand, service).count("bootstrap: complete")
        for service in ("postgres1", "postgres2")
    }
    stand.compose("restart", "postgres1", "postgres2")
    for service in ("postgres1", "postgres2"):
        stand.wait_running(service)
    after = {
        service: service_logs(stand, service).count("bootstrap: complete")
        for service in ("postgres1", "postgres2")
    }
    assert before == after == {"postgres1": 1, "postgres2": 1}, (before, after)
    for service in ("postgres1", "postgres2"):
        kept = stand.app_sql(
            service,
            "SELECT note FROM ipfs.group2_probe WHERE id = 1;",
            password_file=f"/run/secrets/{service}_app_password",
        )
        assert kept.stdout.strip() == "kept"
    check_role_audit(stand)
    volumes_after = [mount["Name"] for container in stand.inspect("postgres1", "postgres2")
                     for mount in container["Mounts"]
                     if mount["Destination"] == "/var/lib/postgresql/data"]
    assert sorted(volumes_after) == sorted(volumes_before)

    # One database can be stopped while the other still serves its own data.
    stand.compose("stop", "postgres2")
    assert stand.inspect("postgres2")[0]["State"]["Running"] is False
    kept = stand.app_sql(
        "postgres1", "SELECT note FROM ipfs.group2_probe WHERE id = 1;",
        password_file="/run/secrets/postgres1_app_password",
    )
    assert kept.stdout.strip() == "kept"
    stand.compose("start", "postgres2")
    stand.wait_running("postgres2")
    assert project_volumes(project) == sorted(volumes_before)


def check_public_grant_detection(stand: Stand) -> None:
    stand.admin_sql("postgres1", "postgres", "GRANT CONNECT ON DATABASE ipfs TO PUBLIC;")
    findings = audit_findings(audit_role(stand, "postgres1", APP_ROLES["postgres1"]))
    assert any("PUBLIC CONNECT unexpectedly allowed on ipfs" in item for item in findings), findings
    stand.admin_sql("postgres1", "postgres", "REVOKE CONNECT ON DATABASE ipfs FROM PUBLIC;")
    assert not audit_findings(audit_role(stand, "postgres1", APP_ROLES["postgres1"]))

    stand.admin_sql(
        "postgres1", "postgres",
        "CREATE DATABASE audit_probe OWNER ipfs_admin1;"
        "GRANT CONNECT ON DATABASE audit_probe TO PUBLIC;",
    )
    findings = audit_findings(audit_role(stand, "postgres1", APP_ROLES["postgres1"]))
    assert any("CONNECT unexpectedly allowed on audit_probe" in item for item in findings), findings
    assert any("PUBLIC CONNECT unexpectedly allowed on audit_probe" in item for item in findings), findings
    stand.admin_sql("postgres1", "postgres", "DROP DATABASE audit_probe;")


def check_bad_bootstrap(artifacts: Path, secrets_dir: Path, values: list[str]) -> tuple[str, list[str]]:
    override = artifacts / "negative-compose.override.yaml"
    override.write_text(
        "services:\n"
        "  postgres1:\n"
        "    environment:\n"
        "      IPFS_APP_PASSWORD_FILE: /run/secrets/missing_app_password\n"
    )
    project = "ipfs-pg-bad-" + uuid.uuid4().hex[:12]
    stand = Stand(
        project=project,
        secrets_dir=secrets_dir,
        artifacts=artifacts,
        compose_files=[DEFAULT_COMPOSE, override],
    )
    try:
        stand.up(wait=False)
        state = stand.wait_exit("postgres1")
        assert state["ExitCode"] != 0, state
        logs = service_logs(stand, "postgres1")
        assert "bootstrap failed:" in logs, logs
        assert_no_secrets(logs, values, "failed bootstrap logs")
        (artifacts / "bootstrap-failure.log").write_text(redact(logs, values))

        # Restart the non-empty PGDATA: init scripts must not run again and the
        # missing application role/database must remain visible as a failure.
        stand.compose("start", "postgres1")
        stand.wait_running("postgres1")
        restarted_logs = service_logs(stand, "postgres1")
        assert restarted_logs.count("bootstrap: complete") == 0
        assert "bootstrap failed:" in restarted_logs
        databases = int(stand.admin_sql(
            "postgres1", "postgres",
            "SELECT count(*) FROM pg_database WHERE datname = 'ipfs';",
        ))
        roles = int(stand.admin_sql(
            "postgres1", "postgres",
            "SELECT count(*) FROM pg_roles WHERE rolname = 'ipfs_node1';",
        ))
        assert databases == 0 and roles == 0, (databases, roles)
        assert_no_secrets(stand.logs(), values, "restarted failed bootstrap logs")
        return project, project_volumes(project)
    finally:
        stand.down()


def check_secret_exposure(artifacts: Path, secrets_dir: Path, values: list[str], config: dict) -> None:
    modes = secret_modes(secrets_dir)
    assert modes["directory"] == "0o700", modes
    assert set(modes["files"].values()) == {"0o444"}, modes
    assert not secrets_dir.is_relative_to(ROOT)

    assert_no_secrets(json.dumps(config), values, "saved Compose configuration")
    assert_no_secrets((artifacts / "commands.log").read_text(), values, "command log")
    for path in (ROOT / "compose.postgres.yaml", ROOT / "docker" / "postgres" / "init-app.sh",
                 ROOT / "README.md"):
        assert_no_secrets(path.read_text(), values, str(path))

    for image in (pinned_image(), "simplified-ipfs-storage:0.1.0"):
        inspected = docker("image", "inspect", image)
        assert inspected.returncode == 0, inspected.stderr
        assert_no_secrets(inspected.stdout, values, f"image {image}")

    readable = subprocess.run(
        [
            "docker", "run", "--rm", "--network", "none", "--user", "10001:10001",
            "--mount",
            f"type=bind,src={secrets_dir / 'postgres1_app_password'},dst=/run/secrets/app,readonly",
            "--entrypoint", "python", "simplified-ipfs-storage:0.1.0", "-c",
            "from pathlib import Path; print('readable', bool(Path('/run/secrets/app').read_text().strip()))",
        ],
        cwd=ROOT, text=True, capture_output=True,
    )
    assert readable.returncode == 0 and "readable True" in readable.stdout, readable.stderr

    separated = subprocess.run(
        [
            "docker", "run", "--rm", "--network", "none", "--user", "10001:10001",
            "--mount",
            f"type=bind,src={secrets_dir / 'postgres1_app_password'},dst=/run/secrets/app,readonly",
            "--entrypoint", "python", "simplified-ipfs-storage:0.1.0", "-c",
            "from pathlib import Path; print('app', bool(Path('/run/secrets/app').read_text().strip()), "
            "'admin', Path('/run/secrets/postgres1_admin_password').exists())",
        ],
        cwd=ROOT, text=True, capture_output=True,
    )
    assert separated.returncode == 0 and "app True admin False" in separated.stdout, separated.stderr


def main() -> None:
    artifacts = Path(tempfile.mkdtemp(prefix="ipfs-pg-"))
    secrets_dir = artifacts / "secrets"
    values = create_secret_files(secrets_dir)
    secret_values = list(values.values())
    project = "ipfs-pg-" + uuid.uuid4().hex[:12]
    stand = Stand(project=project, secrets_dir=secrets_dir, artifacts=artifacts)
    results: list[dict] = []

    def record(name: str, **facts: object) -> None:
        entry = {"check": name, **facts}
        results.append(entry)
        (artifacts / "results.json").write_text(json.dumps(results, indent=2) + "\n")
        print(json.dumps(entry), flush=True)

    started = False
    success = False
    volumes: list[str] = []
    bad_project = ""
    bad_volumes: list[str] = []
    project_image_id = ""
    try:
        record("artifacts", project=project, path=str(artifacts))

        config = check_config(stand, secret_values)
        (artifacts / "compose.config.json").write_text(json.dumps(config, indent=2) + "\n")
        record("compose_isolation", services=["postgres1", "postgres2"],
               published_db_ports=False, build_instructions=False,
               pinned_image=pinned_image())

        stand.up(wait=True)
        started = True
        project_image_id = docker(
            "image", "inspect", pinned_image(), "--format", "{{.Id}}"
        ).stdout.strip()
        containers = check_inspect(stand, secret_values, project)
        volumes = [mount["Name"] for container in containers.values()
                   for mount in container["Mounts"]
                   if mount["Destination"] == "/var/lib/postgresql/data"]
        record("containers", image_id=project_image_id, volumes=volumes,
               health=["healthy", "healthy"], no_host_ports=True)

        for service in ("postgres1", "postgres2"):
            ready = stand.compose(
                "exec", "-T", service, "pg_isready",
                "-h", "127.0.0.1", "-p", "5432",
                "-U", ADMIN_USERS[service], "-d", "postgres",
            )
            assert ready.returncode == 0, ready.stderr
        record("postgres_readiness", transport="tcp-loopback", status="ready")

        for service in ("postgres1", "postgres2"):
            logs = service_logs(stand, service)
            assert logs.count("bootstrap: complete") == 1, logs
            assert_no_secrets(logs, secret_values, f"bootstrap logs {service}")
            settings = {}
            for setting in ("log_statement", "log_min_error_statement",
                            "log_parameter_max_length", "log_parameter_max_length_on_error",
                            "lc_messages", "password_encryption"):
                settings[setting] = stand.admin_sql(
                    service, "postgres", f"SHOW {setting};"
                )
            assert settings["log_statement"] == "none"
            assert settings["log_min_error_statement"] == "panic"
            assert settings["log_parameter_max_length"] == "0"
            assert settings["log_parameter_max_length_on_error"] == "0"
            assert settings["lc_messages"] == "C"
            assert settings["password_encryption"] == "scram-sha-256"
            weak_hba = stand.admin_sql(
                service, "postgres",
                "SELECT count(*) FROM pg_hba_file_rules "
                "WHERE type = 'host' AND auth_method NOT IN ('scram-sha-256', 'reject');",
            )
            assert weak_hba == "0", weak_hba
        record("bootstrap_first_start", complete=True, settings_safe=True, host_auth_scram=True)

        audited = check_role_audit(stand)
        record("role_audit", roles={service: audit["role"] for service, audit in audited.items()},
               findings=[], connect_only="ipfs", temporary=False, database_create=False,
               schema_owner=True, scram=True)

        check_real_logins(stand, secret_values)
        record("real_logins", own_database="allowed", postgres="rejected",
               template1="rejected", create_database="rejected", create_role="rejected",
               wrong_password="rejected", secrets_in_logs=False)

        check_restart(stand, secret_values, project, volumes)
        record("restart", bootstrap_repeated=False, probe_data_kept=True,
               role_audit_after_restart=True, peer_database_stopped=True,
               independent_volume=True)

        check_public_grant_detection(stand)
        record("public_grant_detection", direct_grant_case=True, new_database_case=True,
               detected=True)

        case, bad_volumes = check_bad_bootstrap(artifacts, secrets_dir, secret_values)
        bad_project = case
        record("failed_bootstrap", project=bad_project, exited_nonzero=True,
               safe_stage_log=True, secrets_in_logs=False,
               restarted_without_bootstrap=True, role_database_absent=True)

        check_secret_exposure(artifacts, secrets_dir, secret_values, config)
        record("secret_exposure", directory_mode="0700", file_mode="0444",
               uid_10001_reads_app_secret=True, admin_secret_not_in_app_mount=True,
               config_argv_image_logs_clean=True)

        success = True
    finally:
        final_logs = stand.logs() if started else ""
        if started:
            (artifacts / "postgres.log").write_text(redact(final_logs, secret_values))
            # Keep containers on failure for diagnosis; on success remove them
            # without deleting either test volume.
            if success:
                stand.down()
        final_volumes = project_volumes(project)
        if success:
            assert len(final_volumes) == 2, final_volumes
        (artifacts / "volumes.json").write_text(json.dumps(
            {"main": final_volumes, "failed_bootstrap": bad_volumes}, indent=2
        ) + "\n")
        (artifacts / "secrets-modes.json").write_text(json.dumps(
            secret_modes(secrets_dir), indent=2
        ) + "\n")
        assert_no_secrets((artifacts / "results.json").read_text(), secret_values, "results")
        print(f"Artifacts: {artifacts}; volumes retained; success={success}", flush=True)


if __name__ == "__main__":
    main()
