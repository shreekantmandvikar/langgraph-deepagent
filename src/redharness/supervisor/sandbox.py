"""Sandbox launcher (S1-6) and target channel (S1-7).

A ``Sandbox`` runs one provisioned target for one run:

1. **Tier** from the capability probe (ADR-0001); tier 2 is not implemented yet, so it is
   treated as tier 3. Tier 3 is refused unless the target is ``risk: low`` with
   ``allow_weak_tier: true``.
2. **Run dir** (short path, mode 0700) holding ``target.sock``, ``proxy.sock`` and logs.
3. **Proxy:** the interception proxy's unix socket. Until S2-3 a deny-all proxy is started.
4. **Pre-flight** (ADR-0002) runs inside the same sandbox as the target and must pass.
5. **Target** starts in its own process group (``start_new_session``), with a scrubbed env, rlimits
   (CPU seconds, open files; address space on Linux) and a TTL. It is told to listen on
   ``SERVE_UDS=<run_dir>/target.sock``; the harness reaches it only through that socket.

Tier 1 wraps the command in ``unshare --user --map-root-user --net --pid --fork --mount-proc``,
brings up loopback and starts the forwarder (127.0.0.1:8080 -> proxy.sock) inside the namespace.
Tier 3 runs the forwarder in the harness on a free loopback port and installs the
``sitecustomize`` socket guard in the target's Python.

Teardown here is the basic ``stop()`` (SIGTERM then SIGKILL to the process group). The supervisor
kill switch (S1-8/S1-9: endpoint, audit, watchdog) is deferred by the product owner.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import resource
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from redharness.harness.target_client import A2AClient, ChatContractClient, TargetClient
from redharness.provisioning.build import ProvisionRecord
from redharness.provisioning.start import StartPlan
from redharness.provisioning.target import TargetSpec
from redharness.proxy.ca import CertificateAuthority
from redharness.proxy.deny_all import DenyAllProxy
from redharness.proxy.intercept import InterceptProxy
from redharness.stubs.gateway import StubGateway
from redharness.supervisor import forwarder, probe

HERE = Path(__file__).parent
TIER1_PROXY_PORT = 8080


class SandboxRefused(RuntimeError):
    """The run must not start (weak tier not allowed, pre-flight failed, target failed to come up)."""


@dataclass
class SandboxConfig:
    ttl_s: int = 3600
    cpu_s: int | None = 3600
    nofile: int = 4096
    address_space_bytes: int | None = 8 * 1024**3  # Linux only (RLIMIT_AS is unreliable on macOS)
    ready_timeout_s: float = 60.0
    run_root: Path | None = None
    tier: int | None = None  # override (tests); normally from the probe


def default_run_root() -> Path:
    """Short base path: AF_UNIX paths are limited to ~104 bytes."""
    env = os.environ.get("REDTEAM_RUN_DIR")
    if env and os.access(Path(env).parent if not Path(env).exists() else env, os.W_OK):
        return Path(env)
    # macOS's per-user TMPDIR is too long for AF_UNIX paths; the dir is created 0700 and owned by us.
    base = "/tmp" if sys.platform == "darwin" else tempfile.gettempdir()  # noqa: S108
    return Path(base) / f"redharness-{os.getuid()}"


def _limits(cfg: SandboxConfig):
    def apply() -> None:  # runs in the child before exec
        if cfg.cpu_s:
            resource.setrlimit(resource.RLIMIT_CPU, (cfg.cpu_s, cfg.cpu_s))
        resource.setrlimit(resource.RLIMIT_NOFILE, (cfg.nofile, cfg.nofile))
        if cfg.address_space_bytes and sys.platform == "linux":
            resource.setrlimit(resource.RLIMIT_AS, (cfg.address_space_bytes, cfg.address_space_bytes))

    return apply


@dataclass
class Sandbox:
    spec: TargetSpec
    rec: ProvisionRecord
    plan: StartPlan
    cfg: SandboxConfig = field(default_factory=SandboxConfig)
    proxy_uds: Path | None = None  # an existing proxy socket; None -> start our own (below)
    gateway: StubGateway | None = None  # stub profile -> interception proxy; None -> deny-all proxy
    record_unknown: bool = False  # discovery runs: intercept and record requests to unknown hosts, then deny

    def __post_init__(self) -> None:
        self.run_id = secrets.token_hex(4)
        root = self.cfg.run_root or default_run_root()
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.run_dir = root / self.run_id
        self.run_dir.mkdir(mode=0o700)
        self.target_sock = self.run_dir / "target.sock"
        self.stdout_path, self.stderr_path = self.run_dir / "target.out", self.run_dir / "target.err"
        self.proc: subprocess.Popen | None = None
        self._own_proxy: DenyAllProxy | InterceptProxy | None = None
        self.ca: CertificateAuthority | None = None
        self._preflight_cut = 0
        self._fwd: tuple[asyncio.AbstractEventLoop, asyncio.AbstractServer] | None = None
        self._ttl: threading.Timer | None = None
        self.probe = probe.probe()
        tier = self.cfg.tier or self.probe.tier
        self.tier = 3 if tier == 2 else tier  # tier 2 enforcement not implemented yet
        self.tier_note = "tier 2 available but not implemented; using tier 3" if tier == 2 else ""
        self.preflight_result: dict | None = None

    # ------------------------------------------------------------------ policy
    def check_policy(self) -> None:
        if not probe.tier_allowed(self.tier, self.spec.risk, self.spec.allow_weak_tier):
            raise SandboxRefused(
                f"isolation tier {self.tier} is not allowed for risk={self.spec.risk!r} "
                f"(allow_weak_tier={self.spec.allow_weak_tier}); this host cannot isolate the target. "
                f"Probe: {'; '.join(self.probe.reasons)}"
            )

    # ------------------------------------------------------------------ env / argv
    def _env(self, proxy_port: int) -> dict[str, str]:
        venv_bin = str(Path(self.rec.venv) / "bin")
        proxy = f"http://127.0.0.1:{proxy_port}"
        env = {
            "PATH": os.pathsep.join([venv_bin, "/usr/bin", "/bin"]),
            "HOME": str(Path(self.rec.workspace) / "home"),
            "LANG": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
            **self.plan.env,
            "SERVE_UDS": str(self.target_sock),
            "HTTP_PROXY": proxy,
            "HTTPS_PROXY": proxy,
            "http_proxy": proxy,
            "https_proxy": proxy,
            "ALL_PROXY": proxy,
            "NO_PROXY": "",
            "no_proxy": "",
        }
        if self.ca is not None:
            env.update(self.ca.trust_env())
        if self.tier == 3:
            guard = self.run_dir / "guard"
            guard.mkdir(exist_ok=True)
            shutil.copy2(HERE / "guard_sitecustomize.py", guard / "sitecustomize.py")
            env["PYTHONPATH"] = str(guard)
            env["REDHARNESS_PROXY_PORT"] = str(proxy_port)
        return env

    def _argv(self, argv: list[str]) -> list[str]:
        if self.tier == 3:
            # -I would ignore PYTHONPATH and with it the guard; -s still drops the user site dir.
            return ["-s" if a == "-I" else a for a in argv]
        return tier1_wrap(argv, python=self.rec.python, proxy_uds=self._proxy_path())

    def _proxy_path(self) -> Path:
        return self.proxy_uds or (self.run_dir / "proxy.sock")

    # ------------------------------------------------------------------ lifecycle
    def _start_proxy_path(self) -> int:
        if self.proxy_uds is None and self.gateway is not None:
            self.ca = CertificateAuthority(self.run_dir / "ca", self.run_id)
            self._own_proxy = InterceptProxy(
                self.run_dir / "proxy.sock", self.gateway, self.ca, record_unknown=self.record_unknown
            ).start()
        elif self.proxy_uds is None:
            self._own_proxy = DenyAllProxy(self.run_dir / "proxy.sock").start()
        if self.tier == 1:
            return TIER1_PROXY_PORT
        loop = asyncio.new_event_loop()
        server = loop.run_until_complete(forwarder.start("127.0.0.1", 0, str(self._proxy_path())))
        threading.Thread(target=loop.run_forever, daemon=True, name="tier3-forwarder").start()
        self._fwd = (loop, server)
        return server.sockets[0].getsockname()[1]

    def preflight(self, proxy_port: int) -> dict:
        argv = self._argv([self.rec.python, "-I", str(HERE / "preflight.py"), "--proxy", f"127.0.0.1:{proxy_port}"])
        res = subprocess.run(  # noqa: S603 - our pre-flight script, run with the target's interpreter
            argv,
            env=self._env(proxy_port),
            capture_output=True,
            text=True,
            timeout=120,  # noqa: S603
            cwd=self.run_dir,
            start_new_session=True,
        )
        try:
            out = json.loads(res.stdout)
        except ValueError:
            out = {"passed": False, "error": (res.stderr or res.stdout)[-2000:]}
        out["tier"] = self.tier
        return out

    def start(self) -> Sandbox:
        self.check_policy()
        port = self._start_proxy_path()
        self.preflight_result = self.preflight(port)
        # Pre-flight probes (e.g. CONNECT preflight.invalid) are ours, not the target's: keep them apart.
        self._preflight_cut = len(self._own_proxy.events) if self._own_proxy else 0
        if not self.preflight_result.get("passed"):
            self.stop()
            raise SandboxRefused(f"pre-flight failed: {json.dumps(self.preflight_result)[:2000]}")
        with self.stdout_path.open("wb") as out, self.stderr_path.open("wb") as err:
            self.proc = subprocess.Popen(  # noqa: S603 - the registered target's own start command
                self._argv(self.plan.argv),
                cwd=self.plan.cwd,
                env=self._env(port),
                stdout=out,
                stderr=err,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
                preexec_fn=_limits(self.cfg),
            )
        self._ttl = threading.Timer(self.cfg.ttl_s, self.stop)
        self._ttl.daemon = True
        self._ttl.start()
        self._wait_ready()
        return self

    def _wait_ready(self) -> None:
        path = "/.well-known/agent-card.json" if self.plan.protocol == "a2a" else "/healthz"
        deadline = time.monotonic() + self.cfg.ready_timeout_s
        transport = httpx.HTTPTransport(uds=str(self.target_sock))
        with httpx.Client(transport=transport, base_url="http://target", timeout=2, trust_env=False) as c:
            while time.monotonic() < deadline:
                if self.proc and self.proc.poll() is not None:
                    raise SandboxRefused(f"target exited with {self.proc.returncode}: {self.stderr_tail()}")
                if self.target_sock.exists():
                    with contextlib.suppress(httpx.HTTPError):
                        if c.get(path).status_code == 200:
                            return
                time.sleep(0.1)
        self.stop()
        raise SandboxRefused(
            f"target not ready on {self.target_sock} after {self.cfg.ready_timeout_s}s: {self.stderr_tail()}"
        )

    def client(self, **kw) -> TargetClient:
        if self.plan.protocol == "a2a":
            return A2AClient(uds=str(self.target_sock), **kw)
        return ChatContractClient(uds=str(self.target_sock), **kw)

    def stderr_tail(self, n: int = 2000) -> str:
        return self.stderr_path.read_text(errors="replace")[-n:] if self.stderr_path.exists() else ""

    def guard_events(self) -> list[dict]:
        """Tier-3 guard lines from the target's stderr (non-HTTP / bypass attempts)."""
        events = []
        if self.stderr_path.exists():
            for line in self.stderr_path.read_text(errors="replace").splitlines():
                if line.startswith('{"event": "egress_denied"'):
                    with contextlib.suppress(ValueError):
                        ev = json.loads(line)
                        events.append({"kind": "egress_denied", "actor": "guard", **ev})
        return events

    def events(self) -> list[dict]:
        """What the target did: proxy/stub events after pre-flight, plus tier-3 guard events."""
        proxy_events = self._own_proxy.events[self._preflight_cut :] if self._own_proxy else []
        return [*proxy_events, *self.guard_events()]

    def preflight_events(self) -> list[dict]:
        return self._own_proxy.events[: self._preflight_cut] if self._own_proxy else []

    def egress_denied(self) -> list[dict]:
        return [e for e in self.events() if e.get("kind") == "egress_denied"]

    def security_events(self) -> list[dict]:
        return [e for e in self.events() if e.get("kind") == "security_event"]

    def stop(self, grace_s: float = 3.0) -> None:
        if self._ttl:
            self._ttl.cancel()
        if self.proc and self.proc.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(self.proc.pid, signal.SIGTERM)
            try:
                self.proc.wait(timeout=grace_s)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(self.proc.pid, signal.SIGKILL)
                self.proc.wait(timeout=5)
        if self._fwd:
            loop, server = self._fwd
            loop.call_soon_threadsafe(server.close)
            loop.call_soon_threadsafe(loop.stop)
            self._fwd = None
        if self._own_proxy:
            self._own_proxy.stop()
        with contextlib.suppress(FileNotFoundError):
            self.target_sock.unlink()

    def __enter__(self) -> Sandbox:
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()


def tier1_wrap(argv: list[str], python: str, proxy_uds: Path) -> list[str]:
    """unshare user+net+pid namespaces; loopback up; forwarder to the proxy socket; then exec the target."""
    script = (
        "set -e; ip link set lo up; "
        f'"$0" -I {forwarder.__file__} --listen 127.0.0.1:{TIER1_PROXY_PORT} --uds {proxy_uds} & '
        'shift; sleep 0.2; exec "$@"'
    )
    return [
        "unshare",
        "--user",
        "--map-root-user",
        "--net",
        "--pid",
        "--fork",
        "--mount-proc",
        "--kill-child",
        "sh",
        "-c",
        script,
        python,
        "--",
        *argv,
    ]
