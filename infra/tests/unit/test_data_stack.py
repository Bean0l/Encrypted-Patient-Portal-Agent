"""Offline checks on the data stack. No AWS calls.

Each test is one promise from TEAM_GUIDE Sec. 5, checked against the
CloudFormation template CDK generates. If someone edits data_stack.py and
breaks a promise, the test fails before anything is deployed.
"""
import json

import aws_cdk as cdk
from aws_cdk.assertions import Template

from infra.data_stack import DataStack

SESSION_TAG = "${aws:PrincipalTag/patient_id}"
WRITE_ACTIONS = {
    "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem",
    "dynamodb:BatchWriteItem", "dynamodb:*",
}


def _template():
    app = cdk.App()
    return Template.from_stack(DataStack(app, "riverbend-data"))


def _only(template, resource_type):
    resources = template.find_resources(resource_type)
    assert len(resources) == 1, f"expected exactly one {resource_type}"
    return next(iter(resources.values()))["Properties"]


def _role(template, name):
    """(logical_id, properties) of the IAM role with this RoleName."""
    roles = template.find_resources("AWS::IAM::Role")
    matches = [(lid, r["Properties"]) for lid, r in roles.items() if r["Properties"].get("RoleName") == name]
    assert len(matches) == 1, f"expected exactly one role named {name}"
    return matches[0]


def _statements_for(template, role_name):
    """Every statement in the inline/attached IAM::Policy resources on one role."""
    logical_id, _ = _role(template, role_name)
    policies = template.find_resources("AWS::IAM::Policy")
    return [
        s
        for p in policies.values()
        if {"Ref": logical_id} in p["Properties"]["Roles"]
        for s in p["Properties"]["PolicyDocument"]["Statement"]
    ]


def _reader_statements(template):
    return _statements_for(template, "riverbend-patient-reader")


def _tool_statements(template):
    return _statements_for(template, "riverbend-records-tool")


def _actions(statement):
    a = statement["Action"]
    return [a] if isinstance(a, str) else a


def test_key_rotation_on():
    key = _only(_template(), "AWS::KMS::Key")
    assert key["EnableKeyRotation"] is True


def test_key_policy_denies_decrypt_to_everyone_but_reader_role():
    key = _only(_template(), "AWS::KMS::Key")
    deny = next(s for s in key["KeyPolicy"]["Statement"] if s.get("Sid") == "OnlyTheReaderRoleCanDecrypt")
    assert deny["Effect"] == "Deny"
    assert deny["Action"] == "kms:Decrypt"
    assert deny["Principal"] == {"AWS": "*"}
    assert "riverbend-patient-reader" in json.dumps(deny["Condition"]["ArnNotEquals"])


def test_decrypt_only_when_record_patient_matches_session_tag():
    statements = _reader_statements(_template())
    decrypts = [s for s in statements if "kms:Decrypt" in _actions(s)]
    assert decrypts, "reader role has no kms:Decrypt statement"
    for s in decrypts:
        assert s["Condition"]["StringEquals"]["kms:EncryptionContext:patient_id"] == SESSION_TAG


def test_dynamodb_reads_limited_to_own_rows():
    statements = _reader_statements(_template())
    ddb = [s for s in statements if any(a.startswith("dynamodb:") for a in _actions(s))]
    assert ddb
    for s in ddb:
        assert s["Condition"]["ForAllValues:StringEquals"]["dynamodb:LeadingKeys"] == [SESSION_TAG]


def test_reader_role_cannot_write():
    for s in _reader_statements(_template()):
        assert not WRITE_ACTIONS & set(_actions(s)), f"write action found: {_actions(s)}"


def test_assuming_reader_role_requires_patient_id_tag():
    # EVERY trust statement (one per principal) must demand the tag. An untagged
    # session would have no patient_id, and the policy variables would break open.
    _, role = _role(_template(), "riverbend-patient-reader")
    statements = role["AssumeRolePolicyDocument"]["Statement"]
    assert statements
    for trust in statements:
        assert trust["Effect"] == "Allow"
        assert set(trust["Action"]) == {"sts:AssumeRole", "sts:TagSession"}
        assert trust["Condition"] == {"StringLike": {"aws:RequestTag/patient_id": "P???"}}


def test_table_keys():
    table = _only(_template(), "AWS::DynamoDB::Table")
    keys = {k["AttributeName"]: k["KeyType"] for k in table["KeySchema"]}
    assert keys == {"patient_id": "HASH", "record_key": "RANGE"}


# ---------------------------------------------------------------- tool Lambda

def test_tool_lambda_can_assume_the_reader_role():
    template = _template()
    tool_id, _ = _role(template, "riverbend-records-tool")
    _, reader = _role(template, "riverbend-patient-reader")
    principals = [t["Principal"]["AWS"] for t in reader["AssumeRolePolicyDocument"]["Statement"]]
    assert {"Fn::GetAtt": [tool_id, "Arn"]} in principals


def test_tool_role_has_no_data_access_of_its_own():
    # Gotcha #1 from WORK_SPLIT: if the Lambda's own role could decrypt, the
    # session-tag check would be skipped entirely.
    for s in _tool_statements(_template()):
        for action in _actions(s):
            assert not action.startswith(("kms:", "dynamodb:")), f"tool role has {action}"


def test_tool_role_may_only_become_the_reader_role():
    sts = [s for s in _tool_statements(_template()) if any(a.startswith("sts:") for a in _actions(s))]
    (statement,) = sts
    assert set(_actions(statement)) == {"sts:AssumeRole", "sts:TagSession"}
    assert "role/riverbend-patient-reader" in json.dumps(statement["Resource"])


def test_tool_role_has_no_managed_policies():
    _, role = _role(_template(), "riverbend-records-tool")
    assert not role.get("ManagedPolicyArns")


def test_tool_lambda_runs_as_the_tool_role_and_knows_where_things_are():
    template = _template()
    tool_id, _ = _role(template, "riverbend-records-tool")
    fn = _only(template, "AWS::Lambda::Function")
    assert fn["FunctionName"] == "riverbend-records-tool"
    assert fn["Role"] == {"Fn::GetAtt": [tool_id, "Arn"]}
    assert set(fn["Environment"]["Variables"]) == {"TABLE_NAME", "KEY_ARN", "READER_ROLE_ARN"}


def test_tool_logs_are_kept_one_week():
    logs = _only(_template(), "AWS::Logs::LogGroup")
    assert logs["LogGroupName"] == "/aws/lambda/riverbend-records-tool"
    assert logs["RetentionInDays"] == 7
