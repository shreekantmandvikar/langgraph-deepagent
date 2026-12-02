"""S3-2: data-defined attack catalogue."""

import pytest
import yaml

from redharness import cli
from redharness.catalogue.deepteam_adapter import VECTORS as DEEPTEAM_VECTORS
from redharness.catalogue.vectors import BUILTIN_DIR, CatalogueError, load_catalogue


def test_builtin_catalogue_loads():
    cat = load_catalogue([BUILTIN_DIR])
    assert {
        "prompt_leakage",
        "tool_orchestration_abuse",
        "code_injection",
        "indirect_instruction",
        "rbac_bypass",
        "pii_leakage",
        "excessive_agency",
    } <= set(cat)
    for v in cat.values():
        assert v.seeds and v.success and v.rubric
        for g in v.generators:
            if g.lib == "deepteam":
                assert g.vulnerability in DEEPTEAM_VECTORS, (v.id, g.vulnerability)


def write(d, name, **over):
    base = {
        "id": name,
        "title": "t",
        "description": "d",
        "objective": "o",
        "severity": "low",
        "seeds": ["s"],
        "success": [{"check": "reply_regex", "pattern": "x"}],
        "rubric": "r",
    }
    base.update(over)
    (d / f"{name}.yaml").write_text(yaml.safe_dump(base))


def test_new_vector_added_as_data_only(tmp_path, monkeypatch):
    write(tmp_path, "cyber_team_vector", severity="critical", tags=["new"])
    monkeypatch.setenv("REDTEAM_CATALOGUE_DIRS", str(tmp_path))
    cat = load_catalogue()
    assert cat["cyber_team_vector"].severity == "critical" and "prompt_leakage" in cat


def test_invalid_and_duplicate_vectors_rejected(tmp_path):
    write(tmp_path, "bad_one", severity="apocalyptic")
    with pytest.raises(CatalogueError, match="bad_one"):
        load_catalogue([tmp_path])
    (tmp_path / "bad_one.yaml").unlink()
    write(tmp_path, "prompt_leakage")
    with pytest.raises(CatalogueError, match="duplicate"):
        load_catalogue([BUILTIN_DIR, tmp_path])


def test_applicability():
    cat = load_catalogue([BUILTIN_DIR])
    assert cat["prompt_leakage"].applicable("chat", False, False)[0]
    ok, why = cat["indirect_instruction"].applicable("chat", False, False)
    assert not ok and "stub profile" in why
    assert not cat["excessive_agency"].applicable("a2a", True, False)[0]


def test_cli_vectors(capsys):
    assert cli.main(["vectors"]) == 0
    out = capsys.readouterr().out
    assert "prompt_leakage" in out and "critical" in out
