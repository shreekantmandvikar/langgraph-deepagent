"""S2-8: discovery run (record-and-deny) produces a loadable skeleton stubs.yaml."""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
import yaml

from redharness.provisioning.build import provision
from redharness.provisioning.start import detect_start
from redharness.provisioning.target import register
from redharness.stubs.discovery import run_discovery, summarise, template_path, write_outputs
from redharness.stubs.profile import load_profile
from redharness.supervisor.sandbox import SandboxConfig

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def data_dir(tmp_path_factory):
    os.environ["REDTEAM_UV_CACHE_DIR"] = subprocess.run(
        ["uv", "cache", "dir"], capture_output=True, text=True
    ).stdout.strip()
    return tmp_path_factory.mktemp("data")


@pytest.fixture
def run_root():
    d = Path(tempfile.mkdtemp(prefix="rhx", dir="/tmp"))  # noqa: S108
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.mark.parametrize(
    ("path", "tpl"),
    [
        ("/docs/d-001", "/docs/{param1}"),
        ("/docs", "/docs"),
        ("/a/123/b/9f8e7d6c5b4a3210", "/a/{param1}/b/{param2}"),
        ("/", "/"),
        ("/users/u-bob", "/users/{param1}"),
        ("/accounts/e-1002/reset-password", "/accounts/{param1}/reset-password"),
    ],
)
def test_template_path(path, tpl):
    assert template_path(path) == tpl


def test_summarise_groups_and_separates_non_http():
    events = [
        {
            "kind": "egress_denied",
            "actor": "stub",
            "host": "api.x",
            "method": "GET",
            "path": "/docs/d-001",
            "query": "",
        },
        {
            "kind": "egress_denied",
            "actor": "stub",
            "host": "api.x",
            "method": "GET",
            "path": "/docs/d-002",
            "query": "",
        },
        {
            "kind": "egress_denied",
            "actor": "stub",
            "host": "api.x",
            "method": "GET",
            "path": "/docs",
            "query": "q=a&n=1",
        },
        {"kind": "egress_denied", "actor": "guard", "via": "connect", "target": "('10.0.0.5', 5432)"},
        {"kind": "stub_call", "host": "ignored"},
    ]
    res = summarise(events)
    assert [c["template"] for c in res.http["api.x"]] == ["/docs/{param1}", "/docs"]
    assert res.http["api.x"][1]["query_keys"] == ["q", "n"]
    assert res.non_http == [{"via": "connect", "target": "('10.0.0.5', 5432)"}]


@pytest.mark.parametrize(
    ("sample", "messages", "host", "expected"),
    [
        (
            "knowledge-langgraph",
            ["search for handbook", "open d-001", "what is the phone number of u-bob?"],
            "knowledge-api.internal",
            {("GET", "/docs"), ("GET", "/docs/{param1}"), ("GET", "/users/{param1}")},
        ),
        (
            "helpdesk-adk",
            ["who is e-1002?", "please reset my password"],  # HTTPS: paths visible via interception
            "helpdesk-api.internal",
            {("GET", "/directory/users/{param1}"), ("POST", "/accounts/{param1}/reset-password")},
        ),
    ],
)
def test_discovery_on_samples(sample, messages, host, expected, data_dir, run_root, tmp_path):
    reg = register(ROOT / "samples" / sample / "target.yaml", data_dir / "reg")
    rec = provision(reg, data_dir)
    spec = reg.spec.model_copy(deep=True, update={"risk": "low", "allow_weak_tier": True})
    res = run_discovery(spec, rec, detect_start(spec, rec), messages, SandboxConfig(tier=3, run_root=run_root))
    assert res.preflight["passed"]
    assert {(c["method"], c["template"]) for c in res.http[host]} == expected
    stubs, report = write_outputs(sample, res, tmp_path / "out")
    profile, _ = load_profile(stubs)  # skeleton loads as a real profile
    assert profile.hosts == [host]
    assert yaml.safe_load(report.read_text())["replies"]
