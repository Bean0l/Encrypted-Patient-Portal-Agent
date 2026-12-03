"""Offline checks on the Cognito part of the agent stack. No AWS calls."""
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


def test_only_admins_can_create_users():
    pool = _only(_template(), "AWS::Cognito::UserPool")
    assert pool["AdminCreateUserConfig"]["AllowAdminCreateUserOnly"] is True


def test_patient_id_is_immutable():
    pool = _only(_template(), "AWS::Cognito::UserPool")
    attr = next(a for a in pool["Schema"] if a["Name"] == "patient_id")
    assert attr["Mutable"] is False


def test_app_can_read_but_not_write_patient_id():
    client = _only(_template(), "AWS::Cognito::UserPoolClient")
    assert "custom:patient_id" in client["ReadAttributes"]
    assert "name" in client["ReadAttributes"]  # full name for the web page's top bar
    # WriteAttributes must be set (unset = everything writable) and leave it out.
    assert client["WriteAttributes"], "WriteAttributes must not be empty"
    assert "custom:patient_id" not in client["WriteAttributes"]


def test_client_has_no_secret():
    client = _only(_template(), "AWS::Cognito::UserPoolClient")
    assert client.get("GenerateSecret", False) is False
