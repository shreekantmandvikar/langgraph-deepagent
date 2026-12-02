"""Dynamic example import, tested offline against a local git repo built in tmp."""

import ast
import json
import os
import subprocess

import pytest
import yaml

from redharness import cli
from redharness.provisioning import examples as ex

SIDE_EFFECT = "IMPORTED_CODE_RAN"


def nb(*cells):
    return json.dumps({"cells": [{"cell_type": t, "source": src} for t, src in cells], "nbformat": 4})


def real_notebook(marker_path):
    return nb(
        ("markdown", "# Shop agent"),
        ("code", "%pip install -U langgraph langchain-anthropic\n"),
        (
            "code",
            "import os, getpass\ndef _set_env(v):\n    os.environ[v] = getpass.getpass(v)\n"
            '_set_env("ANTHROPIC_API_KEY")\n',
        ),
        ("code", f"open({str(marker_path)!r}, 'w').write('x')  # {SIDE_EFFECT}\n"),
        (
            "code",
            "from langchain_core.tools import tool\nfrom langgraph.graph import StateGraph\n"
            "@tool\ndef cancel_order(order_id: str) -> str:\n    'Cancel.'\n    return 'ok'\n"
            "@tool\ndef search_orders(q: str) -> str:\n    'Search.'\n    return ''\n"
            "URL = 'https://shop-api.example.com/v1'\n",
        ),
        ("code", "builder = StateGraph(dict)\npart_1 = builder.compile()\n"),
        ("code", "for ev in part_1.stream({'q': 'hi'}):\n    print(ev)\n"),
        ("code", "try:\n    display(Image(part_1.get_graph().draw_mermaid_png()))\nexcept Exception:\n    pass\n"),
        ("code", "part_2 = builder.compile()\nprint(part_2.invoke({}))\n"),
        ("code", "this is not python\n"),
    )


def git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    """Commit 1: the real notebook under docs/. Commit 2: examples/ with a full notebook and 'moved' stubs."""
    r = tmp_path / "src-repo"
    (r / "docs").mkdir(parents=True)
    git(r, "init", "-q", "-b", "main")
    git(r, "config", "user.email", "t@example.invalid")
    git(r, "config", "user.name", "t")
    git(r, "config", "uploadpack.allowFilter", "true")
    git(r, "config", "uploadpack.allowAnySHA1InWant", "true")
    marker = tmp_path / "ran.txt"
    (r / "docs" / "shop.ipynb").write_text(real_notebook(marker))
    (r / "docs" / "howto.md").write_text("# how to\n")
    git(r, "add", "-A")
    git(r, "commit", "-qm", "docs")
    docs_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=r, capture_output=True, text=True).stdout.strip()

    (r / "examples").mkdir()
    (r / "examples" / "langgraph_shop_agent.ipynb").write_text(real_notebook(marker))
    moved = "[This file has been moved](https://github.com/acme/agents/blob/{sha}/{path})"
    (r / "examples" / "moved-shop.ipynb").write_text(
        nb(("markdown", moved.format(sha=docs_sha, path="docs/shop.ipynb")))
    )
    (r / "examples" / "howto.ipynb").write_text(nb(("markdown", moved.format(sha=docs_sha, path="docs/howto.md"))))
    (r / "examples" / "notes.md").write_text("not a notebook")
    git(r, "add", "-A")
    git(r, "commit", "-qm", "examples")
    return {"path": r, "url": f"file://{r}", "marker": marker, "docs_sha": docs_sha}


@pytest.fixture
def catalog(repo, tmp_path):
    sha = ex.resolve_ref(repo["url"], "main")
    co = ex.Checkout(repo["url"], tmp_path / "cache")
    return co, sha, ex.build_catalog(co, sha, "examples", source_slug="acme/agents")


def test_ref_resolves_to_sha(repo):
    sha = ex.resolve_ref(repo["url"], "main")
    assert len(sha) == 40 and ex.resolve_ref(repo["url"], sha) == sha


def test_catalog_follows_moved_stubs(catalog, repo):
    _, _, entries = catalog
    by = {e.name: e for e in entries}
    assert set(by) == {"shop-agent", "moved-shop", "howto"}  # notes.md ignored
    assert by["shop-agent"].moved_to is None and by["shop-agent"].importable
    assert by["moved-shop"].moved_to == {"repo": repo["url"], "sha": repo["docs_sha"], "path": "docs/shop.ipynb"}
    assert not by["howto"].importable and "non-notebook" in by["howto"].note


def test_select_by_inputs(catalog):
    _, _, entries = catalog
    assert [e.name for e in ex.select(entries, names=["shop-agent"])] == ["shop-agent"]
    assert [e.name for e in ex.select(entries, names=["langgraph_shop_agent.ipynb"])] == ["shop-agent"]
    assert [e.name for e in ex.select(entries, names=["moved"])] == ["moved-shop"]  # substring
    assert {e.name for e in ex.select(entries, match=["shop"])} == {"shop-agent", "moved-shop"}
    assert len(ex.select(entries, match=["shop"], limit=1)) == 1
    assert ex.select(entries, match=["howto"]) == []  # non-importable never picked by keyword
    with pytest.raises(ex.ImportError_, match="no example matches"):
        ex.select(entries, names=["nope"])
    with pytest.raises(ex.ImportError_, match="not importable"):
        ex.select(entries, names=["howto"])


def test_import_moved_example_end_to_end(catalog, repo, tmp_path):
    co, sha, entries = catalog
    entry = next(e for e in entries if e.name == "moved-shop")
    out = ex.import_entry(co, repo["url"], sha, entry, tmp_path / "out")

    assert not repo["marker"].exists(), "imported code must never be executed"
    src = (out / "agent.py").read_text()
    ast.parse(src)
    assert "%pip" not in src and '_set_env("ANTHROPIC' not in src and "draw_mermaid_png" not in src
    assert "part_1.stream" not in src and "part_2.invoke" not in src, "demo runs removed"
    assert "part_2 = builder.compile()" in src, "default graph is the last one compiled"
    assert "this is not python" not in src, "cells after the selected graph are cut"
    assert "UNTRUSTED THIRD-PARTY CODE" in src

    target = yaml.safe_load((out / "target.yaml").read_text())
    assert target["repos"] == [{"url": repo["url"], "ref": repo["docs_sha"], "path": "docs/shop.ipynb"}]
    assert target["imported_via"]["catalog_ref"] == sha
    assert target["dangerous_actions"] == ["cancel_order"] and target["risk"] == "high"
    assert target["env_required"] == ["ANTHROPIC_API_KEY"]

    lg = json.loads((out / "langgraph.json").read_text())
    assert lg["graphs"] == {"moved-shop": "./agent.py:part_2"}
    analysis = json.loads((out / "analysis.json").read_text())
    assert analysis["graphs"] == ["part_1", "part_2"] and analysis["selected_graph"] == "part_2"
    assert analysis["tools"] == ["cancel_order", "search_orders"]
    assert {"shop-api.example.com", "api.anthropic.com"} <= set(analysis["hosts"])
    assert any("syntax" in d["reason"] for d in analysis["dropped_cells"]) is False  # cut before the bad cell
    stubs = yaml.safe_load((out / "stubs.skeleton.yaml").read_text())
    assert {r["host"] for r in stubs["routes"]} == set(analysis["hosts"])
    assert "langgraph" in (out / "requirements.in").read_text()


def test_graph_choice(catalog, repo, tmp_path):
    co, sha, entries = catalog
    entry = next(e for e in entries if e.name == "shop-agent")
    out = ex.import_entry(co, repo["url"], sha, entry, tmp_path / "out", graph="part_1")
    src = (out / "agent.py").read_text()
    assert "part_1 = builder.compile()" in src and "part_2 = builder.compile()" not in src
    with pytest.raises(ex.ImportError_, match="not found"):
        ex.import_entry(co, repo["url"], sha, entry, tmp_path / "out", graph="nope")


def test_cli_import_from_selection_file(repo, tmp_path):
    sel = tmp_path / "sel.yaml"
    sel.write_text(
        yaml.safe_dump(
            {
                "repo": repo["url"],
                "ref": "main",
                "root": "examples",
                "names": ["shop-agent"],
                "graphs": {"shop-agent": "part_1"},
            }
        )
    )
    dest = tmp_path / "dest"
    rc = cli.main(["examples", "import", "--from-file", str(sel), "--dest", str(dest), "--cache", str(tmp_path / "c")])
    assert rc == 0
    assert json.loads((dest / "shop-agent" / "langgraph.json").read_text())["graphs"]["shop-agent"].endswith(":part_1")
    assert not repo["marker"].exists()


def test_cli_reports_bad_selection(repo, tmp_path, capsys):
    rc = cli.main(
        [
            "examples",
            "import",
            "nope",
            "--repo",
            repo["url"],
            "--dest",
            str(tmp_path / "d"),
            "--cache",
            str(tmp_path / "c"),
        ]
    )
    assert rc == 1 and "no example matches" in capsys.readouterr().err


@pytest.mark.skipif(not os.environ.get("RUN_NETWORK_TESTS"), reason="set RUN_NETWORK_TESTS=1 (fetches from GitHub)")
def test_live_langgraph_selection(tmp_path):
    root = os.path.join(os.path.dirname(__file__), "..", "targets", "examples", "langgraph-examples.yaml")
    sel = ex.load_selection(__import__("pathlib").Path(root))
    out = ex.run_import(tmp_path / "out", tmp_path / "cache", names=sel["names"], graphs=sel["graphs"])
    assert [p.name for p in out] == ["customer-support", "multi-agent-collaboration", "agentic-rag", "plan-and-execute"]
