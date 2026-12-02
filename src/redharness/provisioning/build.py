"""Provisioning (S1-4): fetch the registered commit, build one venv per target, install with hash checks.

Rules (PRD "Provisioning"):
- Build exactly the registered SHA (``git fetch --depth 1 <url> <sha>``), never a branch tip.
- One venv per target and commit: ``$REDTEAM_DATA_DIR/workspaces/<name>/<sha12>/{src,venv,home}``.
- Lockfile installs must verify hashes: an install command that reads a requirements file without
  ``--require-hashes`` is refused unless the target sets ``runtime.allow_unhashed``.
- Scrubbed build environment: no harness env vars, no secrets, an isolated HOME; only PATH, the venv
  and (if configured) the internal package index ``REDTEAM_PACKAGE_INDEX``.
- Run as an unprivileged user: when the supervisor runs as root the build drops to the target uid.
  On a non-root dev host it runs as the current user; the record says so.
- Repo code is never modified (imported examples are copied from their generated ``local_source``).
"""

from __future__ import annotations

import fcntl
import hashlib
import os
import re
import shutil
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel

from redharness.provisioning.target import Registration

TARGET_UID = 20001
TARGET_GID = 20001
LOCK_READERS = re.compile(r"(-r\s+\S*requirements[\w.-]*\.(txt|lock)|requirements[\w.-]*\.(txt|lock))")
DEFAULT_INSTALL = "uv pip install --require-hashes --no-deps -r requirements.lock"
COPY_IGNORE = shutil.ignore_patterns(".venv", "venv", "__pycache__", ".pytest_cache", ".git", "*.pyc")


class ProvisionError(RuntimeError):
    pass


class ProvisionRecord(BaseModel):
    name: str
    sha: str
    workspace: str
    project_root: str
    venv: str
    python: str
    install_command: str
    lockfile_sha256: str | None
    build_log: str
    build_user: str
    build_network: str
    duration_s: float
    provisioned_at: str


def _run(cmd: list[str], cwd: Path | None = None) -> str:
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)  # noqa: S603
    if res.returncode != 0:
        raise ProvisionError(f"{' '.join(cmd[:3])}...: {res.stderr.strip()[:500]}")
    return res.stdout


def _fetch(url: str, sha: str, dest: Path) -> None:
    if (dest / ".git").exists() and _run(["git", "rev-parse", "HEAD"], cwd=dest).strip() == sha:
        return
    shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True)
    _run(["git", "init", "-q"], cwd=dest)
    _run(["git", "fetch", "-q", "--depth", "1", url, sha], cwd=dest)
    _run(["git", "-c", "advice.detachedHead=false", "checkout", "-q", "--detach", "FETCH_HEAD"], cwd=dest)
    got = _run(["git", "rev-parse", "HEAD"], cwd=dest).strip()
    if got != sha:
        raise ProvisionError(f"fetched {got}, expected {sha}")


def check_install_policy(command: str, allow_unhashed: bool) -> None:
    if LOCK_READERS.search(command) and "--require-hashes" not in command and not allow_unhashed:
        raise ProvisionError(
            f"install command reads a requirements file without --require-hashes: {command!r} "
            "(set runtime.allow_unhashed to override)"
        )


def build_env(venv: Path, home: Path, cache_dir: Path) -> dict[str, str]:
    uv = shutil.which("uv")
    path = [str(venv / "bin")] + ([str(Path(uv).parent)] if uv else []) + ["/usr/bin", "/bin"]
    env = {
        "PATH": os.pathsep.join(path),
        "VIRTUAL_ENV": str(venv),
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "UV_CACHE_DIR": str(cache_dir),
        "UV_PYTHON_DOWNLOADS": "never",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if index := os.environ.get("REDTEAM_PACKAGE_INDEX"):
        env["UV_INDEX_URL"] = env["PIP_INDEX_URL"] = index
    return env


def _drop_privileges():  # pragma: no cover - only when the supervisor runs as root (Linux deployment)
    os.setgroups([])
    os.setgid(TARGET_GID)
    os.setuid(TARGET_UID)


def provision(reg: Registration, data_dir: Path, *, force: bool = False, timeout: int = 1800) -> ProvisionRecord:
    """Concurrency-safe: one build per workspace at a time (file lock); later callers reuse the record."""
    ws = data_dir / "workspaces" / reg.name / reg.primary.sha[:12]
    ws.parent.mkdir(parents=True, exist_ok=True)
    with open(ws.parent / f".{ws.name}.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            return _provision_locked(reg, data_dir, ws, force=force, timeout=timeout)
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def _provision_locked(reg: Registration, data_dir: Path, ws: Path, *, force: bool, timeout: int) -> ProvisionRecord:
    spec, primary = reg.spec, reg.primary
    record_path = ws / "provision.json"
    if record_path.exists() and not force:
        return ProvisionRecord.model_validate_json(record_path.read_text())

    started = time.monotonic()
    src, venv, home = ws / "src", ws / "venv", ws / "home"
    if force:
        shutil.rmtree(ws, ignore_errors=True)
    home.mkdir(parents=True, exist_ok=True)

    if spec.local_source:
        spec_dir = Path(reg.spec_dir).resolve()
        local = (spec_dir / spec.local_source).resolve()
        if not local.is_relative_to(spec_dir):
            raise ProvisionError(f"local_source {spec.local_source!r} resolves outside the target spec directory")
        shutil.rmtree(src, ignore_errors=True)
        shutil.copytree(local, src, ignore=COPY_IGNORE)
        project_root = src
    else:
        _fetch(primary.url, primary.sha, src)
        for i, extra in enumerate(reg.repos[1:], start=1):
            _fetch(extra.url, extra.sha, ws / "deps" / str(i))
        project_root = (src / primary.path).resolve() if primary.path else src
        if not project_root.is_relative_to(src.resolve()):
            raise ProvisionError(f"repo path {primary.path!r} resolves outside the checkout")
    if not project_root.is_dir():
        raise ProvisionError(f"project root {project_root} is not a directory")

    command = spec.runtime.install
    if command is None:
        if not (project_root / "requirements.lock").exists():
            raise ProvisionError("no runtime.install and no requirements.lock in the project root")
        command = DEFAULT_INSTALL
    check_install_policy(command, spec.runtime.allow_unhashed)

    cache = Path(os.environ.get("REDTEAM_UV_CACHE_DIR", str(data_dir / "cache" / "uv")))
    cache.mkdir(parents=True, exist_ok=True)
    if not venv.exists():
        _run(["uv", "venv", "--quiet", "--seed", "--python", spec.runtime.python, str(venv)])

    log_path = ws / "build.log"
    root = os.geteuid() == 0
    with log_path.open("w") as log:
        log.write(f"$ {command}\n")
        log.flush()
        try:
            res = subprocess.run(  # noqa: S602 - the command is the registered target's own install step
                command,
                shell=True,
                cwd=project_root,
                env=build_env(venv, home, cache),
                stdout=log,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                preexec_fn=_drop_privileges if root else None,
            )
        except subprocess.TimeoutExpired as exc:
            raise ProvisionError(f"install timed out after {timeout}s (log: {log_path})") from exc
    if res.returncode != 0:
        tail = log_path.read_text()[-1500:]
        raise ProvisionError(f"install failed (exit {res.returncode}); log {log_path}:\n{tail}")

    lock = project_root / "requirements.lock"
    record = ProvisionRecord(
        name=reg.name,
        sha=primary.sha,
        workspace=str(ws),
        project_root=str(project_root),
        venv=str(venv),
        python=str(venv / "bin" / "python"),
        install_command=command,
        lockfile_sha256=hashlib.sha256(lock.read_bytes()).hexdigest() if lock.exists() else None,
        build_log=str(log_path),
        build_user=f"uid {TARGET_UID} (dropped from root)" if root else f"uid {os.geteuid()} (current user; not root)",
        build_network="unrestricted on this host (tier-1 build allowlist needs Linux; see ADR-0002)",
        duration_s=round(time.monotonic() - started, 2),
        provisioned_at=datetime.now(UTC).isoformat(timespec="seconds"),
    )
    record_path.write_text(record.model_dump_json(indent=2))
    return record
