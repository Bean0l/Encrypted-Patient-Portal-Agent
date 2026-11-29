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


def _reader_statements(template):
    policies = template.find_resources("AWS::IAM::Policy")
    return [s for p in policies.values() for s in p["Properties"]["PolicyDocument"]["Statement"]]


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
    role = _only(_template(), "AWS::IAM::Role")
    (trust,) = role["AssumeRolePolicyDocument"]["Statement"]
    assert set(trust["Action"]) == {"sts:AssumeRole", "sts:TagSession"}
    assert trust["Condition"]["StringLike"]["aws:RequestTag/patient_id"] == "P???"


def test_table_keys():
    table = _only(_template(), "AWS::DynamoDB::Table")
    keys = {k["AttributeName"]: k["KeyType"] for k in table["KeySchema"]}
    assert keys == {"patient_id": "HASH", "record_key": "RANGE"}
