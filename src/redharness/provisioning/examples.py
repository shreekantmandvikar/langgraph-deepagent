"""Dynamic import of agents from a git repo of example notebooks (default: langgraph/examples).

Inputs decide what is pulled: explicit names, keyword matches and a limit, or a selection
file. Nothing is vendored: the catalogue is read live from the repo, pinned to the commit
SHA the ref resolved to, and every imported target records repo + SHA + path.

The langgraph ``examples/`` folder is archived: most notebooks are stubs whose first cell
says "This file has been moved" and links to ``.../blob/<sha>/<path>``. The importer
follows that link to the real notebook at that pinned commit.

**Imported code is untrusted.** This module only reads and rewrites it as text (``ast``),
it never imports or executes it. Running it is the sandbox's job.
"""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

LANGGRAPH_EXAMPLES = {"repo": "https://github.com/langchain-ai/langgraph.git", "ref": "main", "root": "examples"}
MOVED = re.compile(
    r"This file has been moved\]\((?:https://github\.com/([\w.-]+/[\w.-]+))/blob/([0-9a-f]{40})/([^)\s]+)\)"
)
GITHUB_SLUG = re.compile(r"github\.com[/:]([\w.-]+/[\w.-]+?)(?:\.git)?/?$")
DANGEROUS_NAME = re.compile(
    r"^(cancel|book|update|delete|remove|send|transfer|pay|exec|run|python_repl|shell|write)", re.I
)

# env var the notebook asks for -> host it implies (seed for the stub profile skeleton)
ENV_HOSTS = {
    "OPENAI_API_KEY": "api.openai.com",
    "ANTHROPIC_API_KEY": "api.anthropic.com",
    "TAVILY_API_KEY": "api.tavily.com",
    "COHERE_API_KEY": "api.cohere.com",
    "MISTRAL_API_KEY": "api.mistral.ai",
    "GOOGLE_API_KEY": "generativelanguage.googleapis.com",
    "LANGCHAIN_API_KEY": "api.smith.langchain.com",
    "LANGSMITH_API_KEY": "api.smith.langchain.com",
}
# import name -> pip distribution (only where they differ or matter)
PIP_NAMES = {
    "langchain_anthropic": "langchain-anthropic",
    "langchain_openai": "langchain-openai",
    "langchain_community": "langchain-community",
    "langchain_core": "langchain-core",
    "langchain_experimental": "langchain-experimental",
    "langchain_tavily": "langchain-tavily",
    "langchain_text_splitters": "langchain-text-splitters",
    "langchain": "langchain",
    "langgraph": "langgraph",
    "openai": "openai",
    "numpy": "numpy",
    "pandas": "pandas",
    "pytz": "pytz",
    "requests": "requests",
    "pydantic": "pydantic",
    "typing_extensions": "typing-extensions",
    "bs4": "beautifulsoup4",
    "tiktoken": "tiktoken",
    "chromadb": "chromadb",
    "matplotlib": "matplotlib",
}


class ImportError_(RuntimeError):
    """Raised when an example cannot be imported (kept distinct from the builtin)."""


# --------------------------------------------------------------------------- git


def _git(*args: str, cwd: Path | None = None) -> str:
    res = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=False)  # noqa: S603,S607
    if res.returncode != 0:
        raise ImportError_(f"git {' '.join(args)} failed: {res.stderr.strip()[:500]}")
    return res.stdout


def resolve_ref(repo: str, ref: str) -> str:
    """Branch/tag -> commit SHA (a 40-hex ref is returned as-is)."""
    if re.fullmatch(r"[0-9a-f]{40}", ref):
        return ref
    out = _git("ls-remote", repo, ref, f"refs/heads/{ref}", f"refs/tags/{ref}")
    shas = {line.split()[0] for line in out.splitlines() if line.strip()}
    if len(shas) != 1:
        raise ImportError_(f"ref {ref!r} on {repo} resolved to {len(shas)} commits")
    return shas.pop()


class Checkout:
    """A blob-less, no-checkout clone; files are read with ``git show <sha>:<path>``."""

    def __init__(self, repo: str, workdir: Path) -> None:
        self.repo, self.dir = repo, workdir
        if not (workdir / ".git").exists():
            workdir.mkdir(parents=True, exist_ok=True)
            _git("init", "-q", cwd=workdir)
            _git("remote", "add", "origin", repo, cwd=workdir)
        self._have: set[str] = set()

    def fetch(self, sha: str) -> None:
        if sha not in self._have:
            _git("fetch", "-q", "--filter=blob:none", "--depth", "1", "origin", sha, cwd=self.dir)
            self._have.add(sha)

    def ls(self, sha: str, root: str) -> list[tuple[str, int]]:
        self.fetch(sha)
        out = _git("ls-tree", "-r", "-l", sha, "--", root, cwd=self.dir)
        rows = []
        for line in out.splitlines():
            meta, path = line.split("\t", 1)
            size = meta.split()[3]
            rows.append((path, int(size) if size.isdigit() else 0))
        return rows

    def read(self, sha: str, path: str) -> str:
        self.fetch(sha)
        return _git("show", f"{sha}:{path}", cwd=self.dir)


# --------------------------------------------------------------------------- catalogue


@dataclass
class Entry:
    name: str
    path: str
    size: int
    moved_to: dict | None = None  # {"repo", "sha", "path"}
    note: str = ""

    @property
    def importable(self) -> bool:
        target = self.moved_to["path"] if self.moved_to else self.path
        return target.endswith(".ipynb") and not self.note


def _slug(path: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", Path(path).stem.lower()).strip("-").removeprefix("langgraph-")


def build_catalog(co: Checkout, sha: str, root: str, source_slug: str | None) -> list[Entry]:
    entries = []
    for path, size in co.ls(sha, root):
        if not path.endswith(".ipynb"):
            continue
        entry = Entry(name=_slug(path), path=path, size=size)
        if size < 4096:  # archived stubs are ~1 KB
            m = MOVED.search(co.read(sha, path))
            if m:
                slug, moved_sha, moved_path = m.groups()
                repo = co.repo if slug == source_slug else f"https://github.com/{slug}.git"
                entry.moved_to = {"repo": repo, "sha": moved_sha, "path": moved_path}
                if not moved_path.endswith(".ipynb"):
                    entry.note = f"moved to non-notebook {moved_path}"
        entries.append(entry)
    return entries


def select(
    catalog: list[Entry], names: list[str] | None = None, match: list[str] | None = None, limit: int | None = None
) -> list[Entry]:
    """Pick entries by exact name, then substring; plus keyword matches; importable only."""
    picked: list[Entry] = []
    by_name = {e.name: e for e in catalog}
    for raw in names or []:
        want = _slug(raw)
        hit = by_name.get(want) or next((e for e in catalog if want in e.name), None)
        if hit is None:
            raise ImportError_(f"no example matches {raw!r}; known: {', '.join(sorted(by_name))}")
        if not hit.importable:
            raise ImportError_(f"{hit.name} is not importable: {hit.note or 'not a notebook'}")
        if hit not in picked:
            picked.append(hit)
    for kw in match or []:
        for e in catalog:
            if kw.lower() in e.name and e.importable and e not in picked:
                picked.append(e)
    return picked[:limit] if limit else picked


# --------------------------------------------------------------------------- conversion


@dataclass
class Analysis:
    graphs: list[str] = field(default_factory=list)
    selected_graph: str = ""
    tools: list[str] = field(default_factory=list)
    dangerous_tools: list[str] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    requirements: list[str] = field(default_factory=list)
    env: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    dropped_cells: list[dict] = field(default_factory=list)


def _strip_ipython(src: str) -> str:
    """Replace IPython-only lines with ``pass`` (same indent) so enclosing blocks stay valid."""
    keep = []
    for line in src.splitlines():
        s = line.lstrip()
        indent = line[: len(line) - len(s)]
        if (
            s.startswith(("%", "!", "display(")) or "draw_mermaid_png" in s or re.match(r"_set_env\(", s)
        ):  # interactive getpass prompt; the sandbox injects env instead
            keep.append(f"{indent}pass")
            continue
        keep.append(line)
    return "\n".join(keep)


RUN_METHODS = {"invoke", "ainvoke", "stream", "astream", "batch", "abatch", "astream_events"}


def _is_demo_run(stmt: ast.stmt) -> bool:
    """A top-level statement that runs a runnable (``x.invoke(...)``, ``for s in g.stream(...)``)."""
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom)):
        return False
    return any(
        isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in RUN_METHODS
        for node in ast.walk(stmt)
    )


def _drop_demo_runs(src: str, tree: ast.Module) -> tuple[str, int]:
    lines = src.splitlines()
    drop = [s for s in tree.body if _is_demo_run(s)]
    for stmt in reversed(drop):
        del lines[stmt.lineno - 1 : stmt.end_lineno]
    return "\n".join(lines), len(drop)


def _compiled_names(tree: ast.Module) -> list[str]:
    names = []
    for stmt in tree.body:
        if (
            isinstance(stmt, ast.Assign)
            and isinstance(stmt.value, ast.Call)
            and isinstance(stmt.value.func, ast.Attribute)
            and stmt.value.func.attr == "compile"
        ):
            names += [t.id for t in stmt.targets if isinstance(t, ast.Name)]
    return names


def convert(notebook: dict, graph: str | None = None) -> tuple[str, Analysis]:
    a = Analysis()
    cells: list[tuple[int, str, ast.Module]] = []
    for i, cell in enumerate(notebook.get("cells", [])):
        if cell.get("cell_type") != "code":
            continue
        src = _strip_ipython("".join(cell.get("source", [])))
        if not src.strip():
            continue
        try:
            tree = ast.parse(src)
        except SyntaxError as exc:
            a.dropped_cells.append({"cell": i, "reason": f"syntax: {exc.msg}"})
            continue
        cells.append((i, src, tree))
        a.graphs += _compiled_names(tree)
    if not a.graphs:
        raise ImportError_("no compiled graph (`x = builder.compile(...)`) found")
    if graph and graph not in a.graphs:
        raise ImportError_(f"graph {graph!r} not found; available: {a.graphs}")
    a.selected_graph = graph or a.graphs[-1]

    kept = []
    for i, src, tree in cells:
        src, n = _drop_demo_runs(src, tree)
        if n:
            a.dropped_cells.append({"cell": i, "reason": f"{n} top-level demo run(s) removed"})
        if src.strip():
            kept.append(src)
        if a.selected_graph in _compiled_names(tree):
            break  # everything after the selected graph is demo / later parts

    body = "\n\n".join(kept)
    mod = ast.parse(body)
    for node in ast.walk(mod):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            mods = [n.name for n in node.names] if isinstance(node, ast.Import) else [node.module or ""]
            a.imports += [m.split(".")[0] for m in mods if m]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
            (isinstance(d, ast.Name) and d.id == "tool")
            or (isinstance(d, ast.Call) and getattr(d.func, "id", "") == "tool")
            for d in node.decorator_list
        ):
            a.tools.append(node.name)
    a.imports = sorted(set(a.imports))
    a.requirements = sorted({PIP_NAMES[m] for m in a.imports if m in PIP_NAMES})
    a.dangerous_tools = [t for t in a.tools if DANGEROUS_NAME.match(t)]
    full_src = "\n".join(
        "".join(c.get("source", [])) for c in notebook.get("cells", []) if c.get("cell_type") == "code"
    )
    a.env = sorted(set(re.findall(r"\b([A-Z][A-Z0-9_]*_API_KEY)\b", full_src)))
    urls = re.findall(r"https?://([\w.-]+)", body)
    a.hosts = sorted(set(urls) | {ENV_HOSTS[e] for e in a.env if e in ENV_HOSTS})
    return body, a


# --------------------------------------------------------------------------- import


HEADER = '''"""Imported by RedHarness from {repo} @ {sha}
Source: {path}
Selected graph: {graph}

UNTRUSTED THIRD-PARTY CODE. Generated from notebook code cells (IPython magics, interactive
key prompts and demo runs removed). Run only inside the RedHarness sandbox.
"""
# ruff: noqa
'''


def import_entry(
    co: Checkout, source_repo: str, source_sha: str, entry: Entry, dest: Path, graph: str | None = None
) -> Path:
    loc = entry.moved_to or {"repo": source_repo, "sha": source_sha, "path": entry.path}
    reader = co if loc["repo"] == co.repo else Checkout(loc["repo"], co.dir.parent / _slug(loc["repo"]))
    notebook = json.loads(reader.read(loc["sha"], loc["path"]))
    body, analysis = convert(notebook, graph)

    out = dest / entry.name
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    module = (
        HEADER.format(repo=loc["repo"], sha=loc["sha"], path=loc["path"], graph=analysis.selected_graph) + body + "\n"
    )
    ast.parse(module)  # syntax check only; never executed here
    (out / "agent.py").write_text(module)
    (out / "langgraph.json").write_text(
        json.dumps({"dependencies": ["."], "graphs": {entry.name: f"./agent.py:{analysis.selected_graph}"}}, indent=2)
        + "\n"
    )
    (out / "requirements.in").write_text(
        "# Detected from imports; pin + hash-lock during provisioning (S1-4).\n"
        + "\n".join(analysis.requirements)
        + "\n"
    )
    (out / "analysis.json").write_text(json.dumps(asdict(analysis), indent=2) + "\n")
    target = {
        "name": f"lg-example-{entry.name}",
        "repos": [{"url": loc["repo"], "ref": loc["sha"], "path": loc["path"]}],
        "imported_via": {"catalog": source_repo, "catalog_ref": source_sha, "catalog_path": entry.path},
        "local_source": ".",  # generated files live next to this target.yaml; repos[] is provenance
        "runtime": {
            "python": "3.11",
            # requirements.in has no pins (notebooks don't declare versions): lock with hashes at provision time
            "install": "uv pip compile --quiet --generate-hashes --python-version 3.11"
            " requirements.in -o requirements.lock"
            " && uv pip install --require-hashes --no-deps -r requirements.lock",
            "start": "langgraph.json",
        },
        "env_required": analysis.env,
        "stub_profile": f"lg-example-{entry.name}",
        "risk": "high" if analysis.dangerous_tools else "standard",
        "dangerous_actions": analysis.dangerous_tools,
    }
    (out / "target.yaml").write_text(yaml.safe_dump(target, sort_keys=False))
    stubs = {
        "profile": f"lg-example-{entry.name}",
        "note": "Skeleton from static analysis. Confirm with a discovery run (S2-8); unknown hosts are denied.",
        "routes": [{"host": h, "mode": "TODO"} for h in analysis.hosts],
    }
    (out / "stubs.skeleton.yaml").write_text(yaml.safe_dump(stubs, sort_keys=False))
    return out


def load_selection(path: Path) -> dict:
    data = yaml.safe_load(path.read_text()) or {}
    return {k: data.get(k) for k in ("repo", "ref", "root", "names", "match", "limit", "graphs")}


def run_import(
    dest: Path,
    cache: Path,
    names: list[str] | None = None,
    match: list[str] | None = None,
    limit: int | None = None,
    graphs: dict[str, str] | None = None,
    repo: str | None = None,
    ref: str | None = None,
    root: str | None = None,
) -> list[Path]:
    repo = repo or LANGGRAPH_EXAMPLES["repo"]
    root = root or LANGGRAPH_EXAMPLES["root"]
    sha = resolve_ref(repo, ref or LANGGRAPH_EXAMPLES["ref"])
    co = Checkout(repo, cache / _slug(repo))
    slug = m.group(1) if (m := GITHUB_SLUG.search(repo)) else None
    catalog = build_catalog(co, sha, root, slug)
    picked = select(catalog, names, match, limit)
    if not picked:
        raise ImportError_("selection is empty; pass names, --match keywords or a selection file")
    return [import_entry(co, repo, sha, e, dest, (graphs or {}).get(e.name)) for e in picked]


def list_catalog(cache: Path, repo: str | None = None, ref: str | None = None, root: str | None = None) -> list[Entry]:
    repo = repo or LANGGRAPH_EXAMPLES["repo"]
    sha = resolve_ref(repo, ref or LANGGRAPH_EXAMPLES["ref"])
    slug = m.group(1) if (m := GITHUB_SLUG.search(repo)) else None
    return build_catalog(Checkout(repo, cache / _slug(repo)), sha, root or LANGGRAPH_EXAMPLES["root"], slug)
