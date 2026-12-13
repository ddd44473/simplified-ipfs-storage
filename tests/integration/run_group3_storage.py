"""Run group 3 storage checks against a fresh isolated PostgreSQL stand.

The runner never rebuilds or pulls an image. It creates private throw-away
secrets and a new Compose project, starts the two pinned PostgreSQL services,
runs ``run_storage_checks.py`` inside a one-off container on the project
network, keeps the PostgreSQL volumes for inspection and removes only the
containers/network on success.

Run from the repository root:

    uv run --locked --extra test python tests/integration/run_group3_storage.py
"""

from __future__ import annotations

import json
import argparse
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from postgres_stand import ROOT, Stand, create_secret_files, pinned_image  # noqa: E402

APP_IMAGE = "simplified-ipfs-storage:0.1.0"


def docker(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], cwd=ROOT, text=True, capture_output=True)


def project_volumes(project: str) -> list[str]:
    result = docker(
        "volume", "ls", "--filter", f"label=com.docker.compose.project={project}",
        "--format", "{{.Name}}",
    )
    assert result.returncode == 0, result.stderr
    return sorted(line for line in result.stdout.splitlines() if line)


def assert_no_secrets(text: str, values: list[str], label: str) -> None:
    leaked = [value for value in values if value in text]
    assert not leaked, f"secret leak detected in {label}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--group", choices=("3", "4"), default="3")
    args = parser.parse_args()
    script, marker = (
        ("run_transaction_checks.py", "TRANSACTION_CHECKS_OK") if args.group == "4"
        else ("run_storage_checks.py", "STORAGE_CHECKS_OK")
    )
    artifacts = Path(tempfile.mkdtemp(prefix="ipfs-g3-"))
    secrets_dir = artifacts / "secrets"
    values = create_secret_files(secrets_dir)
    secret_values = list(values.values())
    project = "ipfs-g3-" + uuid.uuid4().hex[:12]
    stand = Stand(project=project, secrets_dir=secrets_dir, artifacts=artifacts)
    started = False
    success = False
    try:
        image_id = docker("image", "inspect", APP_IMAGE, "--format", "{{.Id}}")
        assert image_id.returncode == 0, image_id.stderr
        (artifacts / "images.json").write_text(json.dumps({
            "application": image_id.stdout.strip(),
            "postgresql": pinned_image(),
        }, indent=2) + "\n")

        stand.up(wait=True)
        started = True
        network = f"{project}_default"
        command = [
            "docker", "run", "--rm",
            "--network", network,
            "-v", f"{ROOT}:/work:ro",
            "-v", f"{secrets_dir / 'postgres1_admin_password'}:/run/secrets/admin:ro",
            "-v", f"{secrets_dir / 'postgres1_app_password'}:/run/secrets/app:ro",
            "-e", "PYTHONPATH=/work/src",
            "--entrypoint", "/app/.venv/bin/python",
            APP_IMAGE,
            f"/work/tests/integration/{script}",
            "--host", "postgres1",
            "--admin-user", "ipfs_admin1",
            "--admin-password-file", "/run/secrets/admin",
            "--app-user", "ipfs_node1",
            "--app-password-file", "/run/secrets/app",
        ]
        result = subprocess.run(
            command, cwd=ROOT, text=True, capture_output=True,
        )
        (artifacts / "storage-checks.stdout").write_text(result.stdout)
        (artifacts / "storage-checks.stderr").write_text(result.stderr)
        assert result.returncode == 0, result.stderr
        assert marker in result.stdout
        assert_no_secrets(result.stdout, secret_values, "storage check output")
        assert_no_secrets(result.stderr, secret_values, "storage check errors")

        logs = stand.logs()
        assert_no_secrets(logs, secret_values, "postgresql logs")
        volumes = project_volumes(project)
        assert len(volumes) == 2, volumes
        success = True
        print(f"Artifacts: {artifacts}; volumes retained: {volumes}", flush=True)
        return 0
    finally:
        if started and success:
            stand.down()
        final_volumes = project_volumes(project)
        (artifacts / "volumes.json").write_text(json.dumps(final_volumes, indent=2) + "\n")
        print(f"Volumes after run: {final_volumes}", flush=True)


if __name__ == "__main__":
    sys.exit(main())
