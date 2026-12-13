"""Helpers for the isolated PostgreSQL-only stand (group 2).

No application service is started here. All SQL is sent through
``docker compose exec -T ... psql -f -`` on stdin; passwords never appear in
argv, Compose text or saved command logs.
"""

from __future__ import annotations

import json
import os
import secrets
import stat
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_COMPOSE = ROOT / "compose.postgres.yaml"
SECRET_NAMES = (
    "postgres1_admin_password",
    "postgres1_app_password",
    "postgres2_admin_password",
    "postgres2_app_password",
)
ADMIN_USERS = {"postgres1": "ipfs_admin1", "postgres2": "ipfs_admin2"}
APP_ROLES = {"postgres1": "ipfs_node1", "postgres2": "ipfs_node2"}


def pinned_image() -> str:
    record = json.loads((ROOT / "deployment" / "postgresql-image.json").read_text())
    return record["pinned"]


def create_secret_files(directory: Path) -> dict[str, str]:
    """Create distinct test secrets in a private directory, never in the repo."""
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(directory, 0o700)
    values = {name: secrets.token_urlsafe(32) for name in SECRET_NAMES}
    for name, value in values.items():
        path = directory / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(value + "\n")
        os.chmod(path, 0o444)
    return values


def secret_modes(directory: Path) -> dict[str, object]:
    return {
        "directory": oct(stat.S_IMODE(directory.stat().st_mode)),
        "files": {
            path.name: oct(stat.S_IMODE(path.stat().st_mode))
            for path in sorted(directory.iterdir())
        },
    }


def audit_findings(audit: dict, app_db: str = "ipfs") -> list[str]:
    """Return concrete violations from an effective-privilege audit."""
    findings: list[str] = []
    role = audit["role"]
    flags = audit.get("flags") or {}
    for name in ("super", "createdb", "createrole", "replication", "bypassrls"):
        if flags.get(name):
            findings.append(f"role flag {name}=true")
    if audit.get("memberships"):
        findings.append(f"role memberships {audit['memberships']}")
    if audit.get("password_scram") is not True:
        findings.append("password is not SCRAM-SHA-256")
    schema = audit.get("schema") or {}
    if schema.get("owner") != role:
        findings.append(f"schema ipfs owner is {schema.get('owner')!r}, not {role!r}")
    if not schema.get("usage") or not schema.get("create"):
        findings.append("schema ipfs lacks USAGE or CREATE")
    if schema.get("public_usage") or schema.get("public_create"):
        findings.append("PUBLIC still has privileges on schema ipfs")
    if schema.get("public_schema_create"):
        findings.append("PUBLIC still has CREATE on schema public")
    for database in audit.get("databases", []):
        name = database["name"]
        if name == app_db:
            if not database["connect"]:
                findings.append(f"CONNECT missing on {name}")
        elif database["connect"]:
            findings.append(f"CONNECT unexpectedly allowed on {name}")
        if database["temporary"]:
            findings.append(f"TEMPORARY unexpectedly allowed on {name}")
        if database["create"]:
            findings.append(f"database CREATE unexpectedly allowed on {name}")
        if database.get("public_connect"):
            findings.append(f"PUBLIC CONNECT unexpectedly allowed on {name}")
        if database.get("public_temporary"):
            findings.append(f"PUBLIC TEMPORARY unexpectedly allowed on {name}")
        if database.get("public_create"):
            findings.append(f"PUBLIC CREATE unexpectedly allowed on {name}")
    for table in audit.get("tables", []):
        for privilege in ("select", "insert", "update", "delete"):
            if not table[privilege]:
                findings.append(f"table {table['name']} lacks {privilege}")
    return findings


def audit_role(stand: "Stand", service: str, role: str) -> dict:
    query = r"""
\getenv app_role IPFS_AUDIT_ROLE
SELECT json_build_object(
  'role', :'app_role',
  'flags', (SELECT json_build_object(
      'super', rolsuper, 'createdb', rolcreatedb, 'createrole', rolcreaterole,
      'replication', rolreplication, 'bypassrls', rolbypassrls)
    FROM pg_roles WHERE rolname = :'app_role'),
  'memberships', (SELECT coalesce(json_agg(g.rolname), '[]'::json)
    FROM pg_auth_members m
    JOIN pg_roles g ON g.oid = m.roleid
    JOIN pg_roles r ON r.oid = m.member
    WHERE r.rolname = :'app_role'),
  'databases', (SELECT coalesce(json_agg(json_build_object(
      'name', d.datname,
      'connect', has_database_privilege(:'app_role', d.oid, 'CONNECT'),
      'temporary', has_database_privilege(:'app_role', d.oid, 'TEMPORARY'),
      'create', has_database_privilege(:'app_role', d.oid, 'CREATE'),
      'public_connect', EXISTS (
        SELECT 1 FROM aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) a
        WHERE a.grantee = 0 AND a.privilege_type = 'CONNECT'),
      'public_temporary', EXISTS (
        SELECT 1 FROM aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) a
        WHERE a.grantee = 0 AND a.privilege_type = 'TEMPORARY'),
      'public_create', EXISTS (
        SELECT 1 FROM aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) a
        WHERE a.grantee = 0 AND a.privilege_type = 'CREATE')) ORDER BY d.datname), '[]'::json)
    FROM pg_database d),
  'schema', (SELECT json_build_object(
      'owner', pg_get_userbyid(nspowner),
      'usage', has_schema_privilege(:'app_role', 'ipfs', 'USAGE'),
      'create', has_schema_privilege(:'app_role', 'ipfs', 'CREATE'),
      'public_usage', EXISTS (
        SELECT 1 FROM aclexplode(coalesce(nspacl, acldefault('n', nspowner))) a
        WHERE a.grantee = 0 AND a.privilege_type = 'USAGE'),
      'public_create', EXISTS (
        SELECT 1 FROM aclexplode(coalesce(nspacl, acldefault('n', nspowner))) a
        WHERE a.grantee = 0 AND a.privilege_type = 'CREATE'),
      'public_schema_create', (
        SELECT EXISTS (
          SELECT 1 FROM pg_namespace n
          CROSS JOIN LATERAL aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a
          WHERE n.nspname = 'public' AND a.grantee = 0 AND a.privilege_type = 'CREATE'))
    ) AS schema_info
    FROM pg_namespace WHERE nspname = 'ipfs'),
  'password_scram', (SELECT rolpassword LIKE 'SCRAM-SHA-256$%'
    FROM pg_authid WHERE rolname = :'app_role'),
  'tables', (SELECT coalesce(json_agg(json_build_object(
      'name', tablename,
      'select', has_table_privilege(:'app_role', format('ipfs.%I', tablename), 'SELECT'),
      'insert', has_table_privilege(:'app_role', format('ipfs.%I', tablename), 'INSERT'),
      'update', has_table_privilege(:'app_role', format('ipfs.%I', tablename), 'UPDATE'),
      'delete', has_table_privilege(:'app_role', format('ipfs.%I', tablename), 'DELETE')) ORDER BY tablename), '[]'::json)
    FROM pg_tables WHERE schemaname = 'ipfs')
);
"""
    output = stand.admin_sql(service, "ipfs", query, variables={"IPFS_AUDIT_ROLE": role})
    return json.loads(output)


class Stand:
    def __init__(
        self,
        *,
        project: str,
        secrets_dir: Path,
        artifacts: Path,
        compose_files: list[Path] | None = None,
    ) -> None:
        self.project = project
        self.secrets_dir = secrets_dir
        self.artifacts = artifacts
        self.compose_files = compose_files or [DEFAULT_COMPOSE]
        self.prefix = ["docker", "compose", "-p", project]
        for path in self.compose_files:
            self.prefix += ["-f", str(path)]
        self.env = os.environ | {"IPFS_SECRETS_DIR": str(secrets_dir)}
        self.commands_log = artifacts / "commands.log"

    def command(
        self,
        args: list[str],
        *,
        check: bool = True,
        stdin: str | None = None,
    ) -> subprocess.CompletedProcess:
        result = subprocess.run(
            args, cwd=ROOT, env=self.env, text=True, capture_output=True, input=stdin
        )
        with self.commands_log.open("a", encoding="utf-8") as log:
            # Never write stdin: it may contain SQL or a password for a negative test.
            log.write(json.dumps({"args": args, "code": result.returncode}) + "\n")
        if check and result.returncode:
            detail = (result.stderr or result.stdout).strip().splitlines()[-5:]
            raise RuntimeError(
                f"command failed: {args}; code={result.returncode}; "
                f"detail={detail}; see {self.commands_log}"
            )
        return result

    def compose(self, *args: str, check: bool = True, stdin: str | None = None) -> subprocess.CompletedProcess:
        return self.command(self.prefix + list(args), check=check, stdin=stdin)

    def config(self) -> dict:
        return json.loads(self.compose("config", "--format", "json").stdout)

    def up(self, *, wait: bool = True) -> None:
        args = ["up", "-d"]
        if wait:
            args += ["--wait", "--wait-timeout", "180"]
        self.compose(*args)

    def down(self) -> None:
        # Deliberately never pass -v: test volumes stay for inspection.
        self.compose("down", check=False)

    def container(self, service: str) -> str:
        result = self.compose("ps", "--all", "-q", service)
        container = result.stdout.strip()
        if not container:
            raise AssertionError(f"missing container for {service}")
        return container

    def inspect(self, *services: str) -> list[dict]:
        containers = [self.container(service) for service in services]
        return json.loads(self.command(["docker", "inspect", *containers]).stdout)

    def logs(self) -> str:
        return self.compose("logs", "--no-color", check=False).stdout

    def sql(
        self,
        service: str,
        database: str,
        statement: str,
        *,
        user: str,
        password_file: str | None = None,
        password_value: str | None = None,
        variables: dict[str, str] | None = None,
        check: bool = True,
    ) -> subprocess.CompletedProcess:
        if (password_file is None) == (password_value is None):
            raise ValueError("provide exactly one of password_file or password_value")
        arguments = self.prefix + ["exec", "-T"]
        for key, value in (variables or {}).items():
            arguments += ["-e", f"{key}={value}"]
        arguments += [service]
        if password_file is not None:
            shell = (
                'set -eu; PGPASSWORD=$(cat "$1"); export PGPASSWORD; '
                'exec psql -X -q -t -A -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 5432 '
                '-U "$2" -d "$3" -f -'
            )
            arguments += ["sh", "-c", shell, "sh", password_file, user, database]
            stdin = statement
        else:
            # The first stdin line is the password for a negative login test; it
            # is never part of argv.
            shell = (
                'set -eu; IFS= read -r PGPASSWORD; export PGPASSWORD; '
                'exec psql -X -q -t -A -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 5432 '
                '-U "$1" -d "$2" -f -'
            )
            arguments += ["sh", "-c", shell, "sh", user, database]
            stdin = f"{password_value}\n{statement}"
        return self.command(arguments, check=check, stdin=stdin)

    def admin_sql(
        self,
        service: str,
        database: str,
        statement: str,
        *,
        variables: dict[str, str] | None = None,
        check: bool = True,
    ) -> str:
        arguments = self.prefix + ["exec", "-T"]
        for key, value in (variables or {}).items():
            arguments += ["-e", f"{key}={value}"]
        arguments += [
            service,
            "psql", "-X", "-q", "-t", "-A", "-v", "ON_ERROR_STOP=1",
            "-U", ADMIN_USERS[service], "-d", database, "-f", "-",
        ]
        return self.command(arguments, check=check, stdin=statement).stdout.strip()

    def app_sql(
        self,
        service: str,
        statement: str,
        *,
        password_file: str | None = None,
        password_value: str | None = None,
        check: bool = True,
    ) -> subprocess.CompletedProcess:
        return self.sql(
            service,
            "ipfs",
            statement,
            user=APP_ROLES[service],
            password_file=password_file,
            password_value=password_value,
            check=check,
        )

    def wait_exit(self, service: str, timeout: float = 120) -> dict:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            state = self.inspect(service)[0]["State"]
            if state["Status"] in ("exited", "dead"):
                return state
            time.sleep(0.25)
        raise AssertionError(f"{service} did not exit during bootstrap failure test")

    def wait_running(self, service: str, timeout: float = 120) -> dict:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            state = self.inspect(service)[0]["State"]
            health = state.get("Health", {}).get("Status")
            if state["Running"] and health == "healthy":
                return state
            if state["Status"] in ("exited", "dead"):
                raise AssertionError(f"{service} exited unexpectedly")
            time.sleep(0.25)
        raise AssertionError(f"{service} did not become healthy")
