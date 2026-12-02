"""CDK template checks for the hosted page (web/deploy/web_stack.py). No AWS calls."""
import json
import sys
from pathlib import Path

import aws_cdk as cdk
import pytest
from aws_cdk.assertions import Match, Template

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "deploy"))
from web_stack import WebStack  # noqa: E402


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    code = tmp_path_factory.mktemp("code")
    (code / "lambda_handler.py").write_text("handler = None\n")
    deps = tmp_path_factory.mktemp("deps")
    (deps / "python").mkdir()
    app = cdk.App()
    stack = WebStack(app, "riverbend-web", code_dir=str(code), deps_dir=str(deps),
                     env=cdk.Environment(account="111111111111", region="us-east-1"))
    return Template.from_stack(stack)


def role_statements(template):
    policies = template.find_resources("AWS::IAM::Policy")
    return [s for p in policies.values() for s in p["Properties"]["PolicyDocument"]["Statement"]]


def test_function_url_is_https_and_public(template):
    template.has_resource_properties("AWS::Lambda::Url", {"AuthType": "NONE"})


def test_function_settings(template):
    template.has_resource_properties("AWS::Lambda::Function", {
        "FunctionName": "riverbend-web",
        "Handler": "lambda_handler.handler",
        "Runtime": "python3.13",
        "Timeout": 300,
        "Environment": {"Variables": {"RB_SESSION_TABLE": Match.any_value()}},
    })


def test_sessions_table_expires_rows(template):
    template.has_resource_properties("AWS::DynamoDB::Table", {
        "TableName": "riverbend-web-sessions",
        "KeySchema": [{"AttributeName": "k", "KeyType": "HASH"}],
        "TimeToLiveSpecification": {"AttributeName": "ttl", "Enabled": True},
        "BillingMode": "PAY_PER_REQUEST",
    })


def test_role_has_only_what_the_page_needs(template):
    actions = set()
    for s in role_statements(template):
        assert s["Effect"] == "Allow"
        a = s["Action"]
        actions.update(a if isinstance(a, list) else [a])
    assert actions == {
        "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem",
        "cloudformation:DescribeStacks",
        "bedrock-agentcore:InvokeHarness",
        "bedrock-agentcore:InvokeAgentRuntime",
        "bedrock:ApplyGuardrail",
    }


def test_role_cannot_touch_patient_records_or_the_key(template):
    text = json.dumps(role_statements(template))
    assert "kms:" not in text
    assert "riverbend-patient-records" not in text
    assert "sts:AssumeRole" not in text
    assert '"*"' not in text  # no wildcard resources


def test_dynamodb_access_is_only_the_sessions_table(template):
    (stmt,) = [s for s in role_statements(template) if s.get("Sid") == "Sessions"]
    assert stmt["Resource"] == {"Fn::GetAtt": [Match.string_like_regexp("Sessions"), "Arn"]} or \
        "Sessions" in json.dumps(stmt["Resource"])
