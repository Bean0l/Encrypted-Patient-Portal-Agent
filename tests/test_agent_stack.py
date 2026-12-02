"""Offline guard tests for the agent stack. No AWS calls.

Each test protects one promise. If someone edits agent_stack.py and breaks it,
the test fails before anything is deployed.

Run from the repo root (venv active):  python -m pytest tests/test_agent_stack.py
"""
import json
import sys
from pathlib import Path

import aws_cdk as cdk
from aws_cdk.assertions import Template

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "infra"))
from infra.agent_stack import AgentStack  # noqa: E402


def _template():
    app = cdk.App()
    env = cdk.Environment(account="123456789012", region="us-east-1")
    return Template.from_stack(AgentStack(app, "riverbend-agent", env=env))


def _harness():
    found = _template().find_resources("AWS::BedrockAgentCore::Harness")
    assert len(found) == 1, "expected exactly one harness"
    return next(iter(found.values()))["Properties"]


def test_harness_allows_only_the_records_tool():
    # "@" is required: a plain name matches only built-in tools (shell, files).
    assert _harness()["AllowedTools"] == ["@get_my_records"]


def test_harness_has_exactly_one_inline_tool_and_no_gateway_tool():
    tools = _harness()["Tools"]
    assert [t["Type"] for t in tools] == ["inline_function"]
    assert tools[0]["Name"] == "get_my_records"


def test_tool_has_no_patient_id_field():
    # The model picks WHICH record, never WHOSE.
    schema = _harness()["Tools"][0]["Config"]["InlineFunction"]["InputSchema"]
    assert list(schema["properties"]) == ["record_type"]
    assert "patient_id" not in json.dumps(schema)


def test_harness_memory_is_off():
    assert "Disabled" in _harness()["Memory"]


def test_harness_has_limits():
    h = _harness()
    assert h["MaxIterations"] and h["MaxTokens"] and h["TimeoutSeconds"]
    assert h["Model"]["BedrockModelConfig"]["MaxTokens"]


def _harness_role_actions():
    roles = _template().find_resources("AWS::IAM::Role")
    role = next(r for k, r in roles.items() if k.startswith("HarnessRole"))
    actions = []
    for policy in role["Properties"]["Policies"]:
        for s in policy["PolicyDocument"]["Statement"]:
            a = s["Action"]
            actions += [a] if isinstance(a, str) else a
    return actions


def test_harness_role_cannot_reach_the_gateway_or_other_agentcore_tools():
    banned = ("InvokeGateway", "Browser", "CodeInterpreter", "Memory", "AssumeRole")
    for action in _harness_role_actions():
        assert not any(b in action for b in banned), f"harness role has {action}"
        assert action != "*" and not action.endswith(":*"), f"wildcard action {action}"


def test_harness_role_only_trusts_agentcore_in_our_account():
    roles = _template().find_resources("AWS::IAM::Role")
    role = next(r for k, r in roles.items() if k.startswith("HarnessRole"))
    (trust,) = role["Properties"]["AssumeRolePolicyDocument"]["Statement"]
    assert trust["Principal"] == {"Service": "bedrock-agentcore.amazonaws.com"}
    assert "aws:SourceAccount" in json.dumps(trust["Condition"])


def test_guardrail_blocks_medical_advice_and_prompt_attacks():
    g = next(iter(_template().find_resources("AWS::Bedrock::Guardrail").values()))["Properties"]
    topics = g["TopicPolicyConfig"]["TopicsConfig"]
    assert any(t["Name"] == "MedicalAdvice" and t["Type"] == "DENY" for t in topics)
    filters = {f["Type"]: f for f in g["ContentPolicyConfig"]["FiltersConfig"]}
    assert filters["PROMPT_ATTACK"]["InputStrength"] == "HIGH"
    assert g["BlockedInputMessaging"] and g["BlockedOutputsMessaging"]


def test_guardrail_has_a_published_version():
    assert _template().find_resources("AWS::Bedrock::GuardrailVersion")


def test_gateway_enforces_cedar_and_only_permits_the_records_tool():
    t = _template()
    gw = next(iter(t.find_resources("AWS::BedrockAgentCore::Gateway").values()))["Properties"]
    assert gw["PolicyEngineConfiguration"]["Mode"] == "ENFORCE"
    policies = t.find_resources("AWS::BedrockAgentCore::Policy")
    assert len(policies) == 1, "expected exactly one Cedar policy"
    cedar = json.dumps(next(iter(policies.values()))["Properties"]["Definition"])
    assert cedar.count("permit(") == 1 and "forbid" not in cedar
    assert "records___get_my_records" in cedar
    for record_type in ("appointments", "medications", "bills", "visit_summaries"):
        assert record_type in cedar


def test_cedar_rule_never_mentions_patient_id():
    # The patient ID comes from the token, never from a policy or tool argument.
    cedar = json.dumps(next(iter(
        _template().find_resources("AWS::BedrockAgentCore::Policy").values()
    ))["Properties"]["Definition"])
    assert "patient_id" not in cedar


def test_gateway_calls_the_real_records_lambda():
    # The Gateway's one target is Carlos's records Lambda, not a stand-in.
    t = _template()
    targets = t.find_resources("AWS::BedrockAgentCore::GatewayTarget")
    assert len(targets) == 1, "expected exactly one Gateway target"
    target = next(iter(targets.values()))["Properties"]
    arn = json.dumps(target["TargetConfiguration"]["Mcp"]["Lambda"]["LambdaArn"])
    assert ":function:riverbend-records-tool" in arn


def test_no_echo_stand_in_left():
    # This stack builds only the interceptor Lambda. The records Lambda lives in riverbend-data.
    functions = _template().find_resources("AWS::Lambda::Function")
    names = [f["Properties"].get("FunctionName") for f in functions.values()]
    assert names == ["riverbend-gateway-interceptor"]


def test_gateway_role_may_invoke_the_records_lambda():
    t = _template()
    policies = json.dumps(t.find_resources("AWS::IAM::Policy"))
    assert "lambda:InvokeFunction" in policies
    assert ":function:riverbend-records-tool" in policies
