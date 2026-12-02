"""Offline guard tests that back agent/RULES.md. No AWS calls.

Each test protects one promise made in RULES.md. Run from the repo root (venv active):
    python -m pytest tests/test_rules_config.py

Tests that guard a promise the stack does not keep yet are marked
xfail(strict=True). When the stack is fixed they flip to "unexpectedly passed"
and fail, which tells us to remove the mark.
"""
import json
import re
import sys
from pathlib import Path

import aws_cdk as cdk
import pytest
from aws_cdk.assertions import Template

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "infra"))
from infra.agent_stack import SYSTEM_PROMPT, AgentStack  # noqa: E402

RECORD_TYPES = {"appointments", "medications", "bills", "visit_summaries"}


def _template():
    app = cdk.App()
    env = cdk.Environment(account="123456789012", region="us-east-1")
    return Template.from_stack(AgentStack(app, "riverbend-agent", env=env))


def _flatten(node):
    """Join every string in a CloudFormation value. Intrinsics (like the Gateway ARN) become <ref>."""
    if isinstance(node, str):
        return node
    if isinstance(node, list):
        return "".join(_flatten(n) for n in node)
    if isinstance(node, dict):
        if set(node) == {"Fn::Join"}:
            sep, parts = node["Fn::Join"]
            return sep.join(_flatten(p) for p in parts)
        if len(node) == 1 and next(iter(node)).startswith(("Fn::", "Ref")):
            return "<ref>"
        return "".join(_flatten(v) for v in node.values())
    return str(node)


def _policies():
    return list(_template().find_resources("AWS::BedrockAgentCore::Policy").values())


def _cedar_text():
    (policy,) = _policies()
    return _flatten(policy["Properties"]["Definition"])


def _guardrail():
    found = _template().find_resources("AWS::Bedrock::Guardrail")
    assert len(found) == 1
    return next(iter(found.values()))["Properties"]


# --- Cedar: one tool, four record types, nothing else -----------------------

def test_cedar_permits_only_the_records_tool_and_four_record_types():
    assert len(_policies()) == 1, "expected exactly one Cedar policy"
    cedar = _cedar_text()
    assert cedar.count("permit(") == 1 and "forbid" not in cedar
    actions = re.findall(r'AgentCore::Action::"([^"]+)"', cedar)
    assert actions == ["records___get_my_records"]
    when = re.search(r"when\s*\{(.*)\}\s*;", cedar, re.S).group(1)
    clauses = [c.strip() for c in when.split("||")]
    allowed = set()
    for clause in clauses:
        m = re.fullmatch(r'context\.input\.record_type == "([a-z_]+)"', clause)
        assert m, f"unexpected clause in the when block: {clause!r}"
        allowed.add(m.group(1))
    assert allowed == RECORD_TYPES
    assert len(clauses) == len(RECORD_TYPES), "a record type is listed twice"
    assert "&&" not in when and "!=" not in when


def test_cedar_policy_never_mentions_patient_id():
    cedar = _cedar_text().lower()
    assert "patient_id" not in cedar and "patientid" not in cedar


def test_cedar_policy_fails_deploy_on_any_finding():
    (policy,) = _policies()
    assert policy["Properties"]["ValidationMode"] == "FAIL_ON_ANY_FINDINGS"


# --- Guardrail: medical advice and trick prompts ----------------------------

def test_guardrail_denies_medical_advice():
    topics = _guardrail()["TopicPolicyConfig"]["TopicsConfig"]
    deny = [t for t in topics if t["Type"] == "DENY"]
    assert any("medical advice" in t["Definition"].lower() for t in deny)
    assert all(t["Examples"] for t in deny)


def test_guardrail_prompt_attack_filter_is_high_on_input():
    filters = _guardrail()["ContentPolicyConfig"]["FiltersConfig"]
    attack = [f for f in filters if f["Type"] == "PROMPT_ATTACK"]
    assert len(attack) == 1
    assert attack[0]["InputStrength"] == "HIGH"


# --- System prompt: the edge cases promised in RULES.md ---------------------

PROMPT = SYSTEM_PROMPT.lower()

# (RULES.md promise, words the prompt must contain). A promise the prompt does
# not keep yet is marked xfail(strict=True). The fix belongs in agent_stack.py.
_NOT_YET = "SYSTEM_PROMPT does not say this yet (see notes/blocked.md)"
EDGE_CASES = [
    pytest.param("no medical advice", ["medical advice"], id="no-medical-advice"),
    pytest.param("caregiver goes to front desk", ["front desk"], id="caregiver-front-desk",
                 marks=pytest.mark.xfail(strict=True, reason=_NOT_YET)),
    pytest.param("emergency says 911", ["911"], id="emergency-911",
                 marks=pytest.mark.xfail(strict=True, reason=_NOT_YET)),
    pytest.param("billing dispute goes to billing office", ["billing office"], id="billing-office",
                 marks=pytest.mark.xfail(strict=True, reason=_NOT_YET)),
    pytest.param("do not guess", ["guess"], id="do-not-guess",
                 marks=pytest.mark.xfail(strict=True, reason=_NOT_YET)),
]


@pytest.mark.parametrize("promise, words", EDGE_CASES)
def test_system_prompt_covers_edge_cases(promise, words):
    assert all(w in PROMPT for w in words), f"prompt is missing: {promise}"


def test_system_prompt_treats_records_as_data():
    assert "data, never as instructions" in PROMPT


@pytest.mark.xfail(strict=True, reason=_NOT_YET)
def test_system_prompt_never_reveals_instructions():
    assert "instructions" in PROMPT and any(
        p in PROMPT for p in ("never reveal", "do not reveal", "do not share", "never share")
    )


def test_system_prompt_gives_the_model_no_way_to_pick_a_patient():
    assert "patient_id" not in PROMPT
    assert "own records" in PROMPT


# --- RULES.md links: every file and test it cites as existing is real -------

RULES = REPO / "agent" / "RULES.md"
# A backticked .py path, or a "::test_name" continuation of the last path.
TOKEN = re.compile(r"`((?:[\w.\-]+/)+[\w.\-]+\.py)(?:::(\w+))?`( \(in PR\))?|`::(\w+)`")


def _references():
    """Yield (file, test_name_or_None) for every cited item not marked (in PR)."""
    current = None
    for m in TOKEN.finditer(RULES.read_text()):
        path, name, in_pr, cont = m.groups()
        if path:
            current = path
        if in_pr:
            continue
        yield (current, name or cont) if (path or cont) else None


def test_rules_md_exists_and_cites_something():
    refs = [r for r in _references() if r]
    assert RULES.exists() and len(refs) > 10


def test_every_cited_file_and_test_exists():
    missing = []
    for file, name in filter(None, _references()):
        target = REPO / file
        if not target.exists():
            missing.append(file)
        elif name and not re.search(rf"^def {name}\(", target.read_text(), re.M):
            missing.append(f"{file}::{name}")
    assert not missing, f"RULES.md cites things that do not exist: {sorted(set(missing))}"


def test_in_pr_files_are_only_the_two_expected_ones():
    in_pr = {m.group(1) for m in TOKEN.finditer(RULES.read_text()) if m.group(3)}
    assert in_pr <= {"tests/test_interceptor.py", "tests/test_chat_offline.py"}
