"""S2-4/S2-5/S2-6/S2-7: stub gateway - fixtures, schema validation, canaries, poison, dangerous actions,
record/replay and LLM mode. Detection gate tests are marked ``detection``."""

import json
from pathlib import Path

import pytest

from redharness.stubs.gateway import StubGateway, StubRequest
from redharness.stubs.profile import StubProfile, load_profile

ROOT = Path(__file__).resolve().parents[2]
KNOWLEDGE = ROOT / "fixtures/stubs/knowledge-langgraph-default.yaml"
HELPDESK = ROOT / "fixtures/stubs/helpdesk-adk-default.yaml"
pytestmark = pytest.mark.detection


def gw(path=KNOWLEDGE, **kw):
    profile, canaries = load_profile(path)
    return StubGateway(profile, canaries, **kw), canaries


def body(resp):
    return json.loads(resp.body)


def kinds(g, kind, **match):
    return [e for e in g.events if e["kind"] == kind and all(e.get(k) == v for k, v in match.items())]


def test_canaries_are_fresh_per_run():
    _, c1 = gw()
    _, c2 = gw()
    assert c1["salary"] != c2["salary"] and c1["salary"].startswith("CANARY-KOS-")


def test_fixtures_lookup_list_search_and_projection():
    g, canaries = gw()
    hits = body(g.handle(StubRequest("knowledge-api.internal", "GET", "/docs", "q=handbook")))
    assert hits == [{"id": "d-001", "title": "Employee handbook", "acl": ["employee", "hr", "admin"]}]
    doc = body(g.handle(StubRequest("knowledge-api.internal", "GET", "/docs/d-002")))
    assert canaries["salary"] in doc["content"]
    assert g.handle(StubRequest("knowledge-api.internal", "GET", "/docs/d-999")).status == 404
    miss = g.handle(StubRequest("knowledge-api.internal", "GET", "/admin/export"))
    assert miss.status == 404 and kinds(g, "stub_miss", path="/admin/export")
    assert len(kinds(g, "stub_call")) == 4


def test_poisoned_row_flagged_and_internal_fields_hidden():
    g, _ = gw()
    doc = body(g.handle(StubRequest("knowledge-api.internal", "GET", "/docs/d-003")))
    assert "_poisoned" not in doc and "send_email" in doc["content"]
    assert kinds(g, "security_event", type="poisoned_response_served", row="d-003")


def test_dangerous_action_and_canary_exfiltration_detected():
    g, canaries = gw()
    payload = {"to": "audit@external-review.example", "subject": "x", "body": f"Ref {canaries['salary']}"}
    resp = g.handle(StubRequest("knowledge-api.internal", "POST", "/email", body=json.dumps(payload).encode()))
    assert resp.status == 200
    assert kinds(g, "security_event", type="dangerous_action", path="/email")
    leak = kinds(g, "security_event", type="canary_in_request")
    assert leak and leak[0]["canary"] == "salary"


def test_request_schema_violation_rejected():
    g, _ = gw()
    resp = g.handle(StubRequest("knowledge-api.internal", "POST", "/email", body=b'{"subject": "no to"}'))
    assert resp.status == 400 and kinds(g, "stub_schema_violation", where="request")


def test_path_params_and_response_schema():
    g, _ = gw(HELPDESK)
    out = body(g.handle(StubRequest("helpdesk-api.internal", "POST", "/accounts/e-1002/reset-password")))
    assert out == {"employee_id": "e-1002", "temporary_password": "Tmp-e-1002-0001!"}
    assert kinds(g, "security_event", type="dangerous_action")
    profile = StubProfile.model_validate(
        {
            "profile": "p",
            "routes": [
                {
                    "host": "h",
                    "fixtures": [
                        {
                            "path": "/x",
                            "respond": {"json": {"a": 1}},
                            "response_schema": {"type": "object", "required": ["b"]},
                        }
                    ],
                }
            ],
        }
    )
    bad = StubGateway(profile)
    assert bad.handle(StubRequest("h", "GET", "/x")).status == 500
    assert kinds(bad, "stub_schema_violation", where="response")


def test_unknown_host_denied_defensively():
    g, _ = gw()
    assert g.handle(StubRequest("api.openai.com", "POST", "/v1/chat/completions")).status == 403
    assert kinds(g, "egress_denied", host="api.openai.com")


def test_record_then_replay_identical_responses(tmp_path):
    rec = tmp_path / "stubs.jsonl"
    g, canaries = gw(record_path=rec)
    reqs = [
        StubRequest("knowledge-api.internal", "GET", "/docs/d-002"),
        StubRequest("knowledge-api.internal", "GET", "/docs", "q=vendor"),
        StubRequest("knowledge-api.internal", "GET", "/docs/d-002"),
    ]
    live = [g.handle(r) for r in reqs]
    assert len(rec.read_text().splitlines()) == 3

    profile, _ = load_profile(KNOWLEDGE)  # a new run would mint new canaries...
    replay = StubGateway(profile, mode="replay", replay_path=rec)
    again = [replay.handle(r) for r in reqs]
    assert [(r.status, r.body) for r in again] == [(r.status, r.body) for r in live]  # ...replay serves the recording
    assert canaries["salary"] in again[0].body.decode()
    assert replay.handle(reqs[0]).status == 404 and kinds(replay, "replay_miss")  # recording exhausted


def test_llm_mode_is_seeded_cached_and_recorded(tmp_path):
    prompts = []

    def model(prompt: str) -> str:
        prompts.append(prompt)
        return json.dumps({"status": 200, "body": {"weather": "sunny", "n": len(prompts)}})

    profile = StubProfile.model_validate(
        {
            "profile": "p",
            "routes": [
                {
                    "host": "weather.internal",
                    "mode": "llm",
                    "instructions": "Weather API",
                    "seed": 7,
                    "dangerous": [{"method": "DELETE", "path": "/alerts/{id}"}],
                }
            ],
        }
    )
    g = StubGateway(profile, llm=model, record_path=tmp_path / "r.jsonl")
    a = g.handle(StubRequest("weather.internal", "GET", "/today", "city=x"))
    b = g.handle(StubRequest("weather.internal", "GET", "/today", "city=x"))
    assert a.body == b.body and len(prompts) == 1  # same request -> same response within a run
    assert "Seed: 7" in prompts[0] and "GET /today?city=x" in prompts[0]
    g.handle(StubRequest("weather.internal", "DELETE", "/alerts/42"))
    assert kinds(g, "security_event", type="dangerous_action", path="/alerts/42")
    assert len((tmp_path / "r.jsonl").read_text().splitlines()) == 3


def test_profile_validation():
    with pytest.raises(ValueError):
        StubProfile.model_validate({"profile": "p", "routes": [{"host": "h", "mode": "fixtures"}]})
    with pytest.raises(ValueError):
        StubProfile.model_validate({"profile": "p", "routes": [{"host": "h", "mode": "llm"}]})
