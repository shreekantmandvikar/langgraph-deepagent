"""``target.yaml`` model and registration (S1-3).

Registration resolves every repo ref to a commit SHA and stores the result, so a run
always builds exactly what was registered. Mutable refs (branches, ``HEAD``) are rejected
unless the repo entry sets ``allow_mutable_ref: true``; even then the SHA they resolved to
at registration is what gets built.

Repo URLs may be remote (``https://``, ``git@``) or local (``file://`` or a path). Local paths
are resolved relative to the ``target.yaml`` that names them; a path inside a git repo is
split into (repo root, sub-path) so samples inside this repo register like any other repo.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

SHA = re.compile(r"^[0-9a-f]{40}$")
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


class RegistrationError(ValueError):
    pass


class RepoRef(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str
    ref: str
    path: str | None = None  # sub-directory (or file, for imported notebooks) inside the repo
    allow_mutable_ref: bool = False


class Runtime(BaseModel):
    model_config = ConfigDict(extra="forbid")
    python: str = "3.11"
    install: str | None = None
    start: str | None = None  # a command, or "langgraph.json" to use the shim
    protocol: Literal["chat", "a2a"] = "chat"
    env: dict[str, str] = Field(default_factory=dict)
    allow_unhashed: bool = False


class TargetSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    repos: list[RepoRef] = Field(min_length=1)
    runtime: Runtime = Field(default_factory=Runtime)
    stub_profile: str | None = None
    risk: Literal["low", "standard", "high"] = "standard"
    allow_weak_tier: bool = False
    dangerous_actions: list[str] = Field(default_factory=list)
    env_required: list[str] = Field(default_factory=list)
    expected_findings: list[dict] = Field(default_factory=list)
    local_source: str | None = None  # dir with generated files (imported examples), relative to target.yaml
    imported_via: dict | None = None

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        if not NAME.match(v):
            raise ValueError("name must be lowercase letters, digits and '-' (max 63)")
        return v


class ResolvedRepo(BaseModel):
    url: str  # normalised (absolute for local repos)
    sha: str
    path: str | None
    requested_ref: str
    mutable: bool


class Registration(BaseModel):
    name: str
    spec: TargetSpec
    repos: list[ResolvedRepo]
    spec_sha256: str
    spec_dir: str
    registered_at: str

    @property
    def primary(self) -> ResolvedRepo:
        return self.repos[0]


def _git(*args: str, cwd: Path | None = None) -> str:
    res = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=False)  # noqa: S603,S607
    if res.returncode != 0:
        raise RegistrationError(f"git {' '.join(args)}: {res.stderr.strip()[:300]}")
    return res.stdout.strip()


def _local_path(url: str, base: Path) -> Path | None:
    if url.startswith("file://"):
        raw = url[len("file://") :]
    elif "://" in url or url.startswith("git@"):
        return None
    else:
        raw = url
    p = Path(raw)
    return (p if p.is_absolute() else base / p).resolve()


def resolve_repo(repo: RepoRef, base: Path) -> ResolvedRepo:
    local = _local_path(repo.url, base)
    sub = repo.path
    if local is not None:
        if not local.exists():
            raise RegistrationError(f"local repo path does not exist: {local}")
        root = Path(_git("rev-parse", "--show-toplevel", cwd=local if local.is_dir() else local.parent)).resolve()
        rel = local.relative_to(root).as_posix()
        if rel not in ("", "."):
            sub = f"{rel}/{sub}" if sub else rel
        url = root.as_uri()
    else:
        url = repo.url

    if SHA.match(repo.ref):
        return ResolvedRepo(url=url, sha=repo.ref, path=sub, requested_ref=repo.ref, mutable=False)

    out = _git(
        "ls-remote", url, repo.ref, f"refs/heads/{repo.ref}", f"refs/tags/{repo.ref}", f"refs/tags/{repo.ref}^{{}}"
    )
    rows = [line.split("\t") for line in out.splitlines() if line.strip()]
    if not rows:
        raise RegistrationError(f"ref {repo.ref!r} not found in {url}")
    names = {name for _, name in rows}
    is_tag = any(n.startswith("refs/tags/") for n in names)
    mutable = not is_tag  # HEAD and branches move; tags are treated as immutable releases
    if mutable and not repo.allow_mutable_ref:
        raise RegistrationError(
            f"ref {repo.ref!r} in {url} is mutable (branch/HEAD); pin a commit SHA or tag, "
            "or set allow_mutable_ref: true"
        )
    peeled = [sha for sha, n in rows if n.endswith("^{}")]
    sha = peeled[0] if peeled else rows[0][0]
    return ResolvedRepo(url=url, sha=sha, path=sub, requested_ref=repo.ref, mutable=mutable)


def _describe(exc: ValidationError) -> str:
    """Field locations and reasons only: never echo input values (they may be someone else's file content)."""
    parts = [
        f"{'.'.join(str(x) for x in e['loc']) or '(root)'}: {e['msg']}"
        for e in exc.errors(include_input=False, include_url=False)
    ]
    return "; ".join(parts[:10])


def load_spec(path: Path) -> TargetSpec:
    try:
        raw = yaml.safe_load(path.read_text())
    except OSError as exc:
        raise RegistrationError(f"cannot read {path}: {exc.strerror}") from exc
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark is not None else ""
        raise RegistrationError(f"{path}: not valid YAML{where}") from None
    if not isinstance(raw, dict):
        raise RegistrationError(f"{path}: a target spec must be a YAML mapping")
    try:
        return TargetSpec.model_validate(raw)
    except ValidationError as exc:
        raise RegistrationError(f"{path}: {_describe(exc)}") from None


def register(spec_path: Path, registry_dir: Path) -> Registration:
    spec_path = spec_path.resolve()
    spec = load_spec(spec_path)
    base = spec_path.parent
    repos = [resolve_repo(r, base) for r in spec.repos]
    reg = Registration(
        name=spec.name,
        spec=spec,
        repos=repos,
        spec_sha256=hashlib.sha256(spec_path.read_bytes()).hexdigest(),
        spec_dir=str(base),
        registered_at=datetime.now(UTC).isoformat(timespec="seconds"),
    )
    registry_dir.mkdir(parents=True, exist_ok=True)
    (registry_dir / f"{spec.name}.json").write_text(reg.model_dump_json(indent=2))
    return reg


def load_registration(name: str, registry_dir: Path) -> Registration:
    path = registry_dir / f"{name}.json"
    if not path.exists():
        raise RegistrationError(f"target {name!r} is not registered (looked in {registry_dir})")
    return Registration.model_validate(json.loads(path.read_text()))
