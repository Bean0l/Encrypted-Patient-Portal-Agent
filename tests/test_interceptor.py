"""Offline attack tests for the Gateway request interceptor (infra/gateway/interceptor.py).

Cognito is replaced by a small fake, so no AWS calls are made.
Run: python -m pytest -q tests
"""
import base64
import importlib.util
import json
import pathlib

import pytest

PATH = pathlib.Path(__file__).resolve().parents[1] / "infra" / "gateway" / "interceptor.py"
SECRET_SIG = "SECRETSIGNATUREVALUE"


class FakeCognito:
    def __init__(self, patient_id="P001", raises=None):
        self.patient_id = patient_id
        self.raises = raises
        self.calls = []

    def admin_get_user(self, UserPoolId, Username):
        self.calls.append((UserPoolId, Username))
        if self.raises:
            raise self.raises
        return {"UserAttributes": [{"Name": "custom:patient_id", "Value": self.patient_id}]}


@pytest.fixture
def ic(monkeypatch):
    monkeypatch.setenv("USER_POOL_ID", "us-east-1_TESTPOOL")
    spec = importlib.util.spec_from_file_location("interceptor_under_test", PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.cognito = FakeCognito()
    return mod


def make_token(claims=None):
    claims = {"username": "alice"} if claims is None else claims
    seg = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJSUzI1NiJ9.{seg}.{SECRET_SIG}"


def make_event(args, token=None, header="Authorization", prefix="Bearer ", method="tools/call"):
    token = make_token() if token is None else token
    body = {"jsonrpc": "2.0", "id": 7, "method": method, "params": {"name": "get_my_records"}}
    if args is not None:
        body["params"]["arguments"] = args
    headers = {header: prefix + token} if header else {}
    return {"mcp": {"gatewayRequest": {"headers": headers, "body": body}}}


def sent_args(out):
    return out["mcp"]["transformedGatewayRequest"]["body"]["params"]["arguments"]


def assert_refused(out):
    resp = out["mcp"]["transformedGatewayResponse"]
    assert resp["statusCode"] == 403
    assert resp["body"]["jsonrpc"] == "2.0"
    assert resp["body"]["id"] == 7
    assert resp["body"]["error"]["code"] == -32001
    assert "transformedGatewayRequest" not in out["mcp"]


# ---- overwriting and stripping ----

def test_sneaked_patient_id_is_overwritten(ic):
    # Attack: model/user sneaks patient_id P007 into the tool args.
    ic.cognito.patient_id = "P001"
    out = ic.handler(make_event({"record_type": "labs", "patient_id": "P007"}), None)
    assert sent_args(out) == {"record_type": "labs", "patient_id": "P001"}


@pytest.mark.parametrize("key", [
    "patientId", "PATIENT_ID", "patient-id", "Patient_Id", "patientID", "patient id",
    "target_patient", "patient",
])
def test_patient_key_variants_are_dropped(ic, key):
    # Attack: spoof the patient ID under a different key spelling.
    out = ic.handler(make_event({"record_type": "labs", key: "P007"}), None)
    assert sent_args(out) == {"record_type": "labs", "patient_id": "P001"}
    assert "P007" not in json.dumps(out)


def test_extra_keys_are_stripped(ic):
    # Attack: smuggle extra arguments (bulk flags, nested patient IDs) to the tool.
    args = {"record_type": "labs", "all_patients": True, "limit": 1000,
            "filter": {"patient_id": "P007"}, "__proto__": {"patient_id": "P007"}}
    out = ic.handler(make_event(args), None)
    assert sent_args(out) == {"record_type": "labs", "patient_id": "P001"}


def test_result_args_are_exactly_two_keys(ic):
    # Attack: any extra key reaching the tool; only record_type and patient_id may remain.
    out = ic.handler(make_event({"record_type": "meds", "x": 1, "y": 2}), None)
    assert set(sent_args(out)) == {"record_type", "patient_id"}


@pytest.mark.parametrize("args", [None, {}])
def test_missing_arguments_still_stamped(ic, args):
    # Attack: send no arguments hoping the tool falls back to some default patient.
    out = ic.handler(make_event(args), None)
    assert sent_args(out) == {"record_type": None, "patient_id": "P001"}


def test_params_other_fields_preserved(ic):
    # Sanity: the tool name is kept so the call still routes.
    out = ic.handler(make_event({"record_type": "labs"}), None)
    assert out["mcp"]["transformedGatewayRequest"]["body"]["params"]["name"] == "get_my_records"


# ---- arguments shape ----

@pytest.mark.parametrize("args", [["P007"], "patient_id=P007", 42, [{"patient_id": "P007"}]])
def test_non_dict_arguments_refused(ic, args):
    # Attack: send arguments as a list/string to dodge the key rebuild.
    assert_refused(ic.handler(make_event(args), None))


# ---- token problems ----

def test_missing_authorization_header_refused(ic):
    # Attack: call the tool with no Authorization header at all.
    assert_refused(ic.handler(make_event({"record_type": "labs"}, header=None), None))


def test_other_headers_only_refused(ic):
    # Attack: send a look-alike header instead of Authorization.
    ev = make_event({"record_type": "labs"}, header="X-Authorization")
    assert_refused(ic.handler(ev, None))


@pytest.mark.parametrize("value", ["Bearer notajwt", "notajwt", "Bearer ", ""])
def test_header_without_jwt_refused(ic, value):
    # Attack: Authorization header that is not a JWT.
    ev = make_event({"record_type": "labs"}, token=value, prefix="")
    assert_refused(ic.handler(ev, None))


@pytest.mark.parametrize("payload", ["!!!notbase64!!!", base64.urlsafe_b64encode(b"not json").decode()])
def test_garbage_jwt_payload_refused(ic, payload):
    # Attack: JWT with a garbage payload segment.
    ev = make_event({"record_type": "labs"}, token=f"aaa.{payload}.sig")
    assert_refused(ic.handler(ev, None))


def test_token_without_username_refused(ic):
    # Attack: valid-looking token with no username claim.
    ev = make_event({"record_type": "labs"}, token=make_token({"sub": "abc"}))
    assert_refused(ic.handler(ev, None))
    assert ic.cognito.calls == []


def test_header_name_any_case(ic):
    # Attack/edge: header name arrives as AUTHORIZATION.
    out = ic.handler(make_event({"record_type": "labs"}, header="AUTHORIZATION"), None)
    assert sent_args(out)["patient_id"] == "P001"


@pytest.mark.parametrize("prefix", ["Bearer ", "bearer ", "BEARER ", ""])
def test_bearer_prefix_optional(ic, prefix):
    # Edge: Bearer prefix in any case, or absent, still works.
    out = ic.handler(make_event({"record_type": "labs"}, prefix=prefix), None)
    assert sent_args(out)["patient_id"] == "P001"


# ---- Cognito answers ----

@pytest.mark.parametrize("bad", ["P7", "X001", "P0071", "", "p001", "001", " P01"])
def test_bad_cognito_patient_id_format_refused(ic, bad):
    # Attack: Cognito attribute with an unexpected format must not be stamped.
    ic.cognito.patient_id = bad
    assert_refused(ic.handler(make_event({"record_type": "labs"}), None))


def test_cognito_error_refused(ic):
    # Attack/outage: Cognito fails, so we must not fall back to anything.
    ic.cognito.raises = RuntimeError("UserNotFound")
    out = ic.handler(make_event({"record_type": "labs", "patient_id": "P007"}), None)
    assert_refused(out)
    assert "P007" not in json.dumps(out)


def test_cognito_missing_attribute_refused(ic):
    # Attack: user has no custom:patient_id attribute.
    ic.cognito.admin_get_user = lambda **kw: {"UserAttributes": [{"Name": "email", "Value": "a@b.c"}]}
    assert_refused(ic.handler(make_event({"record_type": "labs"}), None))


def test_patient_id_comes_from_cognito_not_token_claims(ic):
    # Attack: forge a custom:patient_id claim in the token; it must be ignored.
    token = make_token({"username": "alice", "custom:patient_id": "P999", "patient_id": "P999"})
    ic.cognito.patient_id = "P001"
    out = ic.handler(make_event({"record_type": "labs"}, token=token), None)
    assert sent_args(out)["patient_id"] == "P001"
    assert "P999" not in json.dumps(out)


def test_cognito_asked_for_the_token_username(ic):
    # Attack: lookup must use the token's username and our pool, nothing from the args.
    token = make_token({"username": "bob-user"})
    ic.handler(make_event({"record_type": "labs", "username": "alice"}, token=token), None)
    assert ic.cognito.calls == [("us-east-1_TESTPOOL", "bob-user")]


# ---- non tool calls ----

def test_tools_list_passes_through_untouched(ic):
    # Edge: non tools/call methods pass through with the body unchanged, no Cognito call.
    ev = make_event(None, method="tools/list", header=None)
    original = json.loads(json.dumps(ev["mcp"]["gatewayRequest"]["body"]))
    out = ic.handler(ev, None)
    assert out["mcp"]["transformedGatewayRequest"]["body"] == original
    assert ic.cognito.calls == []


# ---- logging ----

def test_token_never_printed_on_success(ic, capsys):
    # Attack: leak the login token through logs (success path).
    token = make_token()
    ic.handler(make_event({"record_type": "labs"}, token=token), None)
    captured = capsys.readouterr()
    text = captured.out + captured.err
    assert token not in text and SECRET_SIG not in text and token.split(".")[1] not in text


@pytest.mark.parametrize("case", ["bad_arguments", "cognito_error", "bad_format"])
def test_token_never_printed_on_refusal(ic, capsys, case):
    # Attack: leak the login token through logs (refusal paths).
    token = make_token()
    args = ["x"] if case == "bad_arguments" else {"record_type": "labs"}
    if case == "cognito_error":
        ic.cognito.raises = RuntimeError(f"boom {token}")
    if case == "bad_format":
        ic.cognito.patient_id = "X001"
    assert_refused(ic.handler(make_event(args, token=token), None))
    captured = capsys.readouterr()
    text = captured.out + captured.err
    assert token not in text and SECRET_SIG not in text


@pytest.mark.xfail(strict=True, reason="format check only tests length 4 and a P prefix; see notes/blocked.md")
@pytest.mark.parametrize("bad", ["PABC", "P0 1", "P../"])
def test_non_numeric_patient_id_refused(ic, bad):
    # Attack: Cognito value with the right length but not P plus 3 digits.
    ic.cognito.patient_id = bad
    assert_refused(ic.handler(make_event({"record_type": "labs"}), None))
