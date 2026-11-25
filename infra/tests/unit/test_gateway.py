"""Offline checks on the Gateway part of the agent stack. No AWS calls."""
import aws_cdk as cdk
from aws_cdk.assertions import Template

from infra.agent_stack import AgentStack


def _template():
    app = cdk.App()
    return Template.from_stack(AgentStack(app, "riverbend-agent"))


def _only(template, resource_type):
    resources = template.find_resources(resource_type)
    assert len(resources) == 1, f"expected exactly one {resource_type}"
    return next(iter(resources.values()))["Properties"]


def test_tool_has_no_patient_id_argument():
    # THE RULE: the model must never be able to pick whose records to read.
    target = _only(_template(), "AWS::BedrockAgentCore::GatewayTarget")
    tools = target["TargetConfiguration"]["Mcp"]["Lambda"]["ToolSchema"]["InlinePayload"]
    for tool in tools:
        assert "patient_id" not in tool["InputSchema"].get("Properties", {})
        assert "patient_id" not in tool["InputSchema"].get("Required", [])


def test_gateway_requires_cognito_login():
    gateway = _only(_template(), "AWS::BedrockAgentCore::Gateway")
    assert gateway["AuthorizerType"] == "CUSTOM_JWT"


def test_interceptor_sees_the_token():
    gateway = _only(_template(), "AWS::BedrockAgentCore::Gateway")
    (interceptor,) = gateway["InterceptorConfigurations"]
    assert interceptor["InterceptionPoints"] == ["REQUEST"]
    assert interceptor["InputConfiguration"]["PassRequestHeaders"] is True
