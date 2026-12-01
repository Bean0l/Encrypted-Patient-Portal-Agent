"""Offline checks on the tool Lambda. No AWS calls: STS, DynamoDB and KMS are fakes.

Run from the repo root:  python -m pytest lambda/tests
"""
import json
import sys
from pathlib import Path

import pytest
from botocore.exceptions import ClientError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "records_tool"))
import handler as tool  # noqa: E402

KEY_ARN = "arn:aws:kms:us-east-1:111122223333:key/test"
ROLE_ARN = "arn:aws:iam::111122223333:role/riverbend-patient-reader"


# ------------------------------------------------------------------ fakes

def denied(code, op):
    return ClientError({"Error": {"Code": code, "Message": "no"}}, op)


class FakeKms:
    """Decrypts only when the context matches the patient the 'ciphertext' was sealed for."""

    def __init__(self, session_patient, fail_with=None):
        self.session_patient = session_patient
        self.fail_with = fail_with
        self.calls = []

    def decrypt(self, KeyId, CiphertextBlob, EncryptionContext):
        self.calls.append({"KeyId": KeyId, "EncryptionContext": EncryptionContext})
        if self.fail_with:
            raise denied(self.fail_with, "Decrypt")
        sealed_for, body = CiphertextBlob.split(b"|", 1)
        if EncryptionContext != {"patient_id": self.session_patient}:
            raise denied("AccessDeniedException", "Decrypt")
        if sealed_for.decode() != EncryptionContext["patient_id"]:
            raise denied("InvalidCiphertextException", "Decrypt")
        return {"Plaintext": body}


class FakeDynamo:
    def __init__(self, pages):
        self.pages = list(pages)
        self.calls = []

    def query(self, **kwargs):
        self.calls.append(kwargs)
        return self.pages.pop(0)


class FakeSession:
    def __init__(self, ddb, kms):
        self.clients = {"dynamodb": ddb, "kms": kms}

    def client(self, name):
        return self.clients[name]


class FakeSts:
    def __init__(self):
        self.calls = []

    def assume_role(self, **kwargs):
        self.calls.append(kwargs)
        return {"Credentials": {"AccessKeyId": "a", "SecretAccessKey": "b", "SessionToken": "c"}}


def item(patient_id, payload):
    return {"payload": {"B": f"{patient_id}|".encode() + json.dumps(payload).encode()}}


class Context:
    aws_request_id = "req-1"


@pytest.fixture
def aws(monkeypatch):
    """Wire the handler to fakes. Returns a dict the test can configure."""
    monkeypatch.setenv("TABLE_NAME", "riverbend-patient-records")
    monkeypatch.setenv("KEY_ARN", KEY_ARN)
    monkeypatch.setenv("READER_ROLE_ARN", ROLE_ARN)
    state = {"sts": FakeSts(), "pages": [{"Items": []}], "kms_fail": None, "sessions": []}
    monkeypatch.setattr(tool, "sts_client", lambda: state["sts"])

    def fake_session(**creds):
        # The tagged session: whatever patient_id the Lambda passed to assume_role.
        tag = state["sts"].calls[-1]["Tags"][0]["Value"]
        s = FakeSession(FakeDynamo(state["pages"]), FakeKms(tag, state["kms_fail"]))
        state["sessions"].append(s)
        return s

    monkeypatch.setattr(tool.boto3, "Session", fake_session)
    return state


def log_lines(capsys):
    return [json.loads(line) for line in capsys.readouterr().out.splitlines()]


# ------------------------------------------------------------------ tests

def test_returns_own_records_decrypted(aws, capsys):
    aws["pages"] = [{"Items": [item("P001", {"appointment_id": "P001-A001"}),
                               item("P001", {"appointment_id": "P001-A002"})]}]
    out = tool.handler({"record_type": "appointments", "patient_id": "P001"}, Context())

    assert out["ok"] is True and out["count"] == 2
    assert [r["appointment_id"] for r in out["records"]] == ["P001-A001", "P001-A002"]
    (line,) = log_lines(capsys)
    assert line["outcome"] == "allowed" and line["patient_id"] == "P001" and line["count"] == 2


def test_session_is_tagged_with_the_stamped_patient_id(aws):
    tool.handler({"record_type": "bills", "patient_id": "P003"}, Context())
    (call,) = aws["sts"].calls
    assert call["RoleArn"] == ROLE_ARN
    assert call["Tags"] == [{"Key": "patient_id", "Value": "P003"}]


def test_query_and_decrypt_are_scoped_to_that_patient_and_our_key(aws):
    aws["pages"] = [{"Items": [item("P003", {"bill_id": "B1"})]}]
    tool.handler({"record_type": "bills", "patient_id": "P003"}, Context())
    session = aws["sessions"][0]
    (q,) = session.clients["dynamodb"].calls
    assert q["ExpressionAttributeValues"] == {":p": {"S": "P003"}, ":t": {"S": "bills#"}}
    (d,) = session.clients["kms"].calls
    assert d == {"KeyId": KEY_ARN, "EncryptionContext": {"patient_id": "P003"}}


def test_follows_dynamodb_pagination(aws):
    aws["pages"] = [
        {"Items": [item("P001", {"n": 1})], "LastEvaluatedKey": {"k": {"S": "x"}}},
        {"Items": [item("P001", {"n": 2})]},
    ]
    out = tool.handler({"record_type": "medications", "patient_id": "P001"}, Context())
    assert [r["n"] for r in out["records"]] == [1, 2]
    second = aws["sessions"][0].clients["dynamodb"].calls[1]
    assert second["ExclusiveStartKey"] == {"k": {"S": "x"}}


def test_no_records_is_not_an_error(aws):
    out = tool.handler({"record_type": "medications", "patient_id": "P004"}, Context())
    assert out["ok"] is True and out["count"] == 0 and out["records"] == []
    assert "message" in out


@pytest.mark.parametrize("bad", [None, "", "p001", "P01", "P0011", "P00A", "P007 ", 7, ["P007"],
                                 "P001\nP007"])
def test_refuses_bad_patient_id_before_touching_aws(aws, capsys, bad):
    event = {"record_type": "appointments"}
    if bad is not None:
        event["patient_id"] = bad
    out = tool.handler(event, Context())
    assert out == {"ok": False, "error": {"code": "NOT_ALLOWED", "message": tool.MESSAGES["NOT_ALLOWED"]}}
    assert aws["sts"].calls == []
    (line,) = log_lines(capsys)
    assert line["outcome"] == "refused" and line["patient_id"] == "invalid"


@pytest.mark.parametrize("bad", [None, "", "everything", "appointments,bills", "Appointments", ["bills"]])
def test_refuses_bad_record_type_before_touching_aws(aws, bad):
    out = tool.handler({"record_type": bad, "patient_id": "P001"}, Context())
    assert out["ok"] is False and out["error"]["code"] == "BAD_RECORD_TYPE"
    assert aws["sts"].calls == []


def test_another_patients_ciphertext_is_denied_and_nothing_leaks(aws, capsys):
    # Pretend DynamoDB somehow returned P007's row to a P001 session.
    aws["pages"] = [{"Items": [item("P001", {"mine": True}), item("P007", {"secret": "P007 data"})]}]
    out = tool.handler({"record_type": "appointments", "patient_id": "P001"}, Context())

    assert out["ok"] is False and out["error"]["code"] == "NOT_ALLOWED"
    assert "records" not in out  # not even the partial list of own records
    captured = json.dumps(out) + capsys.readouterr().out
    assert "P007 data" not in captured


@pytest.mark.parametrize("code", ["AccessDeniedException", "InvalidCiphertextException"])
def test_kms_denials_map_to_not_allowed(aws, capsys, code):
    aws["pages"] = [{"Items": [item("P001", {"x": 1})]}]
    aws["kms_fail"] = code
    out = tool.handler({"record_type": "bills", "patient_id": "P001"}, Context())
    assert out["error"]["code"] == "NOT_ALLOWED"
    (line,) = log_lines(capsys)
    assert line["outcome"] == "denied" and line["reason"] == code


def test_sts_denial_maps_to_not_allowed(aws, monkeypatch):
    def refuse(**kwargs):
        raise denied("AccessDenied", "AssumeRole")
    monkeypatch.setattr(aws["sts"], "assume_role", refuse)
    out = tool.handler({"record_type": "bills", "patient_id": "P001"}, Context())
    assert out["error"]["code"] == "NOT_ALLOWED"


def test_outage_is_unavailable_and_hides_details(aws, capsys):
    aws["pages"] = [{"Items": [item("P001", {"x": 1})]}]
    aws["kms_fail"] = "ThrottlingException"
    out = tool.handler({"record_type": "bills", "patient_id": "P001"}, Context())
    assert out == {"ok": False, "error": {"code": "UNAVAILABLE", "message": tool.MESSAGES["UNAVAILABLE"]}}
    assert log_lines(capsys)[0]["outcome"] == "error"


def test_log_line_never_contains_record_contents(aws, capsys):
    aws["pages"] = [{"Items": [item("P001", {"diagnosis": "TOP-SECRET-VALUE"})]}]
    tool.handler({"record_type": "visit_summaries", "patient_id": "P001"}, Context())
    assert "TOP-SECRET-VALUE" not in capsys.readouterr().out


def test_extra_keys_are_ignored_and_logged_by_name_only(aws, capsys):
    out = tool.handler({"record_type": "bills", "patient_id": "P001", "patientId": "P007"}, Context())
    assert out["ok"] is True
    assert aws["sts"].calls[0]["Tags"][0]["Value"] == "P001"
    (line,) = log_lines(capsys)
    assert line["unexpected_keys"] == ["patientId"]
    assert "P007" not in json.dumps(line)
