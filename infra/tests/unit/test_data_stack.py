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


def _named(template, resource_type, name_key, name):
    """Properties of the one resource of this type whose name_key == name."""
    matches = [r["Properties"] for r in template.find_resources(resource_type).values()
               if r.get("Properties", {}).get(name_key) == name]
    assert len(matches) == 1, f"expected exactly one {resource_type} named {name}"
    return matches[0]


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
    fn = _named(template, "AWS::Lambda::Function", "FunctionName", "riverbend-records-tool")
    assert fn["Role"] == {"Fn::GetAtt": [tool_id, "Arn"]}
    assert set(fn["Environment"]["Variables"]) == {"TABLE_NAME", "KEY_ARN", "READER_ROLE_ARN"}


def test_tool_logs_are_kept_one_week():
    logs = _named(_template(), "AWS::Logs::LogGroup", "LogGroupName", "/aws/lambda/riverbend-records-tool")
    assert logs["RetentionInDays"] == 7


# ------------------------------------------------- CloudTrail + tripwires

def test_trail_records_reads_too_and_streams_to_cloudwatch():
    trail = _only(_template(), "AWS::CloudTrail::Trail")
    assert trail["IsLogging"] is True
    assert trail["EnableLogFileValidation"] is True
    assert "CloudWatchLogsLogGroupArn" in trail
    # kms:Decrypt and sts:AssumeRole are READ events. A write-only trail
    # would record none of the calls our tripwires watch.
    (selector,) = trail["EventSelectors"]
    assert selector["IncludeManagementEvents"] is True
    assert selector["ReadWriteType"] == "All"


def test_trail_bucket_is_private_and_encrypted():
    bucket = _only(_template(), "AWS::S3::Bucket")
    assert bucket["PublicAccessBlockConfiguration"] == {
        "BlockPublicAcls": True, "BlockPublicPolicy": True,
        "IgnorePublicAcls": True, "RestrictPublicBuckets": True,
    }
    assert "BucketEncryption" in bucket


def _filters(template, metric_name):
    return [
        f for f in (r["Properties"] for r in template.find_resources("AWS::Logs::MetricFilter").values())
        if f["MetricTransformations"][0]["MetricName"] == metric_name
    ]


def test_honeytoken_tripwires_all_look_for_p999():
    filters = _filters(_template(), "HoneytokenTouched")
    assert len(filters) == 3  # tool asked, session became P999, P999 decrypted
    for f in filters:
        assert '"P999"' in f["FilterPattern"]
        assert f["MetricTransformations"][0]["MetricNamespace"] == "Riverbend"


def test_reseeding_does_not_trip_the_honeytoken():
    # seed.py calls kms:Encrypt with context P999. Only Decrypt may count.
    for f in _filters(_template(), "HoneytokenTouched"):
        if "kms.amazonaws.com" in f["FilterPattern"]:
            assert '$.eventName = "Decrypt"' in f["FilterPattern"]
            assert '"Encrypt"' not in f["FilterPattern"]


def test_lock_denied_tripwire_watches_reader_role_refusals():
    patterns = [f["FilterPattern"] for f in _filters(_template(), "LockDenied")]
    assert len(patterns) == 2
    kms_pattern = next(p for p in patterns if "kms.amazonaws.com" in p)
    assert "riverbend-patient-reader" in kms_pattern
    assert "AccessDenied" in kms_pattern and "InvalidCiphertextException" in kms_pattern


def test_alarms_fire_on_a_single_hit_and_notify():
    template = _template()
    for name in ("riverbend-honeytoken-touched", "riverbend-lock-denied"):
        alarm = _named(template, "AWS::CloudWatch::Alarm", "AlarmName", name)
        assert alarm["Threshold"] == 1
        assert alarm["ComparisonOperator"] == "GreaterThanOrEqualToThreshold"
        assert alarm["DatapointsToAlarm"] == 1
        assert alarm["EvaluationPeriods"] == 3  # 15 min window covers CloudTrail delay
        assert alarm["TreatMissingData"] == "notBreaching"
        assert alarm["AlarmActions"], "alarm has no action"


def test_no_email_address_is_baked_into_the_template():
    # The alert email is optional and comes from -c alert_email=... at deploy.
    assert not _template().find_resources("AWS::SNS::Subscription")
