"""Offline tests for the Riverbend chat web page. No AWS calls.

login() and Chat are faked, so these run anywhere:
    python -m pytest web/tests

The one rule we keep checking: the patient ID comes ONLY from the Cognito token.
The browser never picks it, and never sees the tokens.
"""
import base64
import importlib.util
import json
import logging
from pathlib import Path

import pytest
from botocore.exceptions import ClientError

WEB = Path(__file__).resolve().parent.parent
STATIC = WEB / "static"

# Load web/app.py under its own name (infra/ also has an app.py).
_spec = importlib.util.spec_from_file_location("riverbend_web_app", WEB / "app.py")
webapp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(webapp)

PASSWORD = "Correct-Horse-9!"
NOW = 1_800_000_000  # fixed clock for the tests


# ---------- fakes ----------

def fake_jwt(claims):
    """A JWT-shaped string (header.payload.signature). Not signed; the app only reads it."""
    def part(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
    return f"{part({'alg': 'none'})}.{part(claims)}.fakesig"


USERS = {
    "owen.kowalski@example.com": "P001",
    "john.smith@example.com": "P007",
}


def tokens_for(email, patient_id, exp=NOW + 3600):
    # Each token carries a unique marker so we can search responses for it.
    return {
        "IdToken": fake_jwt({"email": email, "custom:patient_id": patient_id,
                             "exp": exp, "marker": f"ID-SECRET-{patient_id}"}),
        "AccessToken": fake_jwt({"exp": exp, "marker": f"ACCESS-SECRET-{patient_id}"}),
    }


class FakeLogin:
    """Stands in for chat.login(). Knows two users with one shared password."""

    def __init__(self):
        self.calls = []
        self.claims_override = None  # set to change what the ID token says

    def __call__(self, session, email, password):
        self.calls.append(email)
        if email not in USERS or password != PASSWORD:
            raise ClientError(
                {"Error": {"Code": "NotAuthorizedException",
                           "Message": "Incorrect username or password."}},
                "InitiateAuth")
        tokens = tokens_for(email, USERS[email])
        if self.claims_override is not None:
            tokens["IdToken"] = fake_jwt(self.claims_override)
        return tokens


class FakeChat:
    """Stands in for chat.Chat. Remembers every question it was asked."""
    instances = []
    fail_with = None  # set to an exception to make ask() blow up

    def __init__(self, session, access_token, verbose=True):
        self.access_token = access_token
        self.verbose = verbose
        self.questions = []
        self.session_id = f"harness-session-{len(FakeChat.instances)}"
        FakeChat.instances.append(self)

    def ask(self, question):
        if FakeChat.fail_with:
            raise FakeChat.fail_with
        self.questions.append(question)
        return f"Here are your records. You asked: {question}"


@pytest.fixture
def fake_login(monkeypatch):
    fl = FakeLogin()
    monkeypatch.setattr(webapp.chat, "login", fl)
    monkeypatch.setattr(webapp.chat, "Chat", FakeChat)
    monkeypatch.setattr(webapp, "_aws_session", lambda: object())
    monkeypatch.setattr(webapp, "_now", lambda: NOW)
    monkeypatch.setattr(webapp, "STORE", webapp.MemoryStore())
    monkeypatch.setitem(webapp.app.config, "SECURE_COOKIE", False)
    FakeChat.instances = []
    FakeChat.fail_with = None
    webapp._chats.clear()
    yield fl
    webapp._chats.clear()


@pytest.fixture
def client(fake_login):
    return webapp.app.test_client()


def log_in(client, email="owen.kowalski@example.com", password=PASSWORD, **extra):
    return client.post("/api/login", json={"email": email, "password": password, **extra})


def all_token_strings():
    out = []
    for email, pid in USERS.items():
        t = tokens_for(email, pid)
        out += [t["IdToken"], t["AccessToken"], f"ID-SECRET-{pid}", f"ACCESS-SECRET-{pid}"]
    return out


# ---------- not logged in ----------

def test_ask_without_login_is_refused(client):
    r = client.post("/api/ask", json={"question": "What are my appointments?"})
    assert r.status_code == 401
    assert FakeChat.instances == []


def test_me_without_login_is_refused(client):
    assert client.get("/api/me").status_code == 401


def test_made_up_cookie_is_refused(client):
    client.set_cookie(webapp.COOKIE, "made-up-session-id")
    assert client.post("/api/ask", json={"question": "hi"}).status_code == 401


# ---------- login ----------

def test_login_works_and_cookie_is_httponly_and_strict(client):
    r = log_in(client)
    assert r.status_code == 200
    assert r.get_json() == {"name": "owen.kowalski@example.com", "patient_id": "P001"}
    cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie
    assert "Path=/" in cookie



def test_top_bar_name_is_the_full_name_from_the_id_token(client, fake_login):
    fake_login.claims_override = {"email": "owen.kowalski@example.com", "name": "Owen Kowalski",
                                  "custom:patient_id": "P001", "exp": NOW + 3600}
    assert log_in(client).get_json()["name"] == "Owen Kowalski"
    assert client.get("/api/me").get_json()["name"] == "Owen Kowalski"

def test_chat_is_built_with_the_access_token_and_quiet(client):
    log_in(client)
    (c,) = FakeChat.instances
    assert c.access_token == tokens_for("owen.kowalski@example.com", "P001")["AccessToken"]
    # verbose=True would print Gateway replies (record contents) to the terminal.
    assert c.verbose is False


def test_wrong_password_gives_friendly_error(client):
    r = log_in(client, password="wrong")
    assert r.status_code == 401
    assert r.get_json()["error"] == "Wrong email or password."
    assert "Set-Cookie" not in r.headers
    assert len(webapp.STORE) == 0


def test_unknown_user_gives_same_error_as_wrong_password(client):
    r = log_in(client, email="nobody@example.com")
    assert r.status_code == 401
    assert r.get_json()["error"] == "Wrong email or password."


@pytest.mark.parametrize("body", [
    {},
    {"email": "owen.kowalski@example.com"},
    {"email": "", "password": ""},
    {"email": ["owen.kowalski@example.com"], "password": PASSWORD},
    {"email": "owen.kowalski@example.com", "password": {"x": 1}},
])
def test_login_needs_email_and_password_strings(client, fake_login, body):
    r = client.post("/api/login", json=body)
    assert r.status_code == 400
    assert fake_login.calls == []


def test_login_must_be_json(client, fake_login):
    # A plain HTML form from another site can't send JSON, so this also blocks
    # cross-site form posts.
    r = client.post("/api/login", data={"email": "owen.kowalski@example.com", "password": PASSWORD})
    assert r.status_code == 400
    assert fake_login.calls == []


def test_token_without_patient_id_is_refused(client, fake_login):
    # Fail closed: no patient ID in the token means no chat.
    fake_login.claims_override = {"email": "owen.kowalski@example.com", "exp": NOW + 3600}
    r = log_in(client)
    assert r.status_code == 403
    assert len(webapp.STORE) == 0 and FakeChat.instances == []


@pytest.mark.parametrize("bad_id", ["P1", "p001", "P0011", "P001 ", "", 7])
def test_token_with_odd_patient_id_is_refused(client, fake_login, bad_id):
    fake_login.claims_override = {"email": "owen.kowalski@example.com",
                                  "custom:patient_id": bad_id, "exp": NOW + 3600}
    assert log_in(client).status_code == 403
    assert len(webapp.STORE) == 0


def test_logging_in_again_replaces_the_old_session(client):
    log_in(client)
    first = set(webapp.STORE.ids())
    log_in(client, email="john.smith@example.com")
    assert len(webapp.STORE) == 1
    assert set(webapp.STORE.ids()) != first
    assert client.get("/api/me").get_json()["patient_id"] == "P007"


def test_aws_failure_during_login_is_generic(client, monkeypatch):
    def broken(*a, **k):
        raise RuntimeError("stack riverbend-agent has no output UserPoolClientId")
    monkeypatch.setattr(webapp.chat, "login", broken)
    r = log_in(client)
    assert r.status_code == 502
    assert "riverbend-agent" not in r.get_data(as_text=True)


# ---------- the one rule: patient ID only from the token ----------

def test_patient_id_sent_to_login_is_ignored(client):
    r = log_in(client, patient_id="P007", **{"custom:patient_id": "P007"})
    assert r.get_json()["patient_id"] == "P001"
    assert client.get("/api/me").get_json()["patient_id"] == "P001"
    (c,) = FakeChat.instances
    assert c.access_token == tokens_for("owen.kowalski@example.com", "P001")["AccessToken"]


def test_patient_id_sent_to_ask_is_ignored(client):
    log_in(client)
    r = client.post("/api/ask", json={"question": "What are my appointments?",
                                      "patient_id": "P007", "session": "x", "token": "y"})
    assert r.status_code == 200
    (c,) = FakeChat.instances
    # Only the question text reaches the chatbot. No patient ID, no extra fields.
    assert c.questions == ["What are my appointments?"]
    assert "P007" not in r.get_data(as_text=True)


def test_two_patients_stay_separate(fake_login):
    owen, john = webapp.app.test_client(), webapp.app.test_client()
    log_in(owen)
    log_in(john, email="john.smith@example.com")
    owen.post("/api/ask", json={"question": "owen question"})
    john.post("/api/ask", json={"question": "john question"})
    by_token = {c.access_token: c.questions for c in FakeChat.instances}
    assert by_token[tokens_for("owen.kowalski@example.com", "P001")["AccessToken"]] == ["owen question"]
    assert by_token[tokens_for("john.smith@example.com", "P007")["AccessToken"]] == ["john question"]
    assert owen.get("/api/me").get_json()["patient_id"] == "P001"
    assert john.get("/api/me").get_json()["patient_id"] == "P007"


# ---------- tokens never reach the browser ----------

def test_tokens_never_appear_in_any_response(client):
    bodies = []
    for r in (
        client.get("/"),
        client.get("/static/app.js"),
        client.get("/static/style.css"),
        log_in(client),
        client.get("/api/me"),
        client.post("/api/ask", json={"question": "What are my bills?"}),
        client.post("/api/logout"),
    ):
        bodies.append(r.get_data(as_text=True) + str(r.headers))
    everything = "\n".join(bodies)
    for secret in all_token_strings():
        assert secret not in everything


def test_cookie_is_random_not_a_token(client):
    log_in(client)
    (sid,) = webapp.STORE.ids()
    assert client.get_cookie(webapp.COOKIE).value == sid
    assert len(sid) >= 32
    assert "." not in sid  # a JWT always has dots


def test_page_never_uses_browser_storage():
    for f in STATIC.iterdir():
        text = f.read_text(encoding="utf-8")
        assert "localStorage" not in text and "sessionStorage" not in text, f.name
        assert "patient_id\":" not in text, f"{f.name} must not send a patient_id"


def test_page_never_uses_innerhtml():
    # Bot replies are untrusted (a poisoned record could hold <script>). Text only.
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    assert "innerHTML" not in js and "outerHTML" not in js and "insertAdjacentHTML" not in js


# ---------- asking ----------

def test_ask_returns_reply(client):
    log_in(client)
    r = client.post("/api/ask", json={"question": "  What are my appointments?  "})
    assert r.status_code == 200
    assert r.get_json() == {"reply": "Here are your records. You asked: What are my appointments?"}


@pytest.mark.parametrize("question", ["", "   ", None, 42, ["hi"], "x" * 2001])
def test_bad_questions_are_refused(client, question):
    log_in(client)
    r = client.post("/api/ask", json={"question": question})
    assert r.status_code == 400
    assert FakeChat.instances[0].questions == []


def test_chat_error_is_generic(client):
    log_in(client)
    FakeChat.fail_with = RuntimeError("Harness error (validationException): P007 medications ...")
    r = client.post("/api/ask", json={"question": "hi"})
    assert r.status_code == 502
    body = r.get_data(as_text=True)
    assert "P007" not in body and "Harness" not in body


def test_busy_session_refuses_second_question(client):
    log_in(client)
    (sid,) = webapp.STORE.ids()
    assert webapp.STORE.try_start(sid, NOW) == "ok"  # pretend a question is still running
    r = client.post("/api/ask", json={"question": "hi"})
    assert r.status_code == 409
    webapp.STORE.finish(sid)
    assert client.post("/api/ask", json={"question": "hi"}).status_code == 200


# ---------- expiry and logout ----------

def test_expired_login_goes_back_to_login(client, monkeypatch):
    log_in(client)
    monkeypatch.setattr(webapp, "_now", lambda: NOW + 3600)  # token exp reached
    r = client.post("/api/ask", json={"question": "hi"})
    assert r.status_code == 401
    assert r.get_json()["expired"] is True
    assert len(webapp.STORE) == 0
    assert FakeChat.instances[0].questions == []
    assert client.get("/api/me").status_code == 401


def test_logout_removes_session(client):
    log_in(client)
    assert client.post("/api/ask", json={"question": "hi"}).status_code == 200
    r = client.post("/api/logout")
    assert r.status_code == 200
    assert len(webapp.STORE) == 0
    assert client.get_cookie(webapp.COOKIE) is None
    assert client.post("/api/ask", json={"question": "hi"}).status_code == 401


def test_old_cookie_is_dead_after_logout(fake_login):
    c = webapp.app.test_client()
    log_in(c)
    (sid,) = webapp.STORE.ids()
    c.post("/api/logout")
    c.set_cookie(webapp.COOKIE, sid)  # replay the old cookie
    assert c.post("/api/ask", json={"question": "hi"}).status_code == 401


# ---------- logging ----------

def test_logs_never_hold_password_tokens_or_replies(client, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    log_in(client)
    log_in(client, password="wrong-password-xyz")
    client.post("/api/ask", json={"question": "What are my appointments?"})
    client.post("/api/logout")
    logged = caplog.text + "".join(capsys.readouterr())
    for secret in [PASSWORD, "wrong-password-xyz", "Here are your records", *all_token_strings()]:
        assert secret not in logged


# ---------- server setup ----------

def test_page_and_headers(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"Riverbend Family Clinic" in r.data
    csp = r.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp and "unsafe-inline" not in csp
    assert r.headers["X-Content-Type-Options"] == "nosniff"


def test_api_responses_are_not_cached(client):
    assert client.get("/api/me").headers["Cache-Control"] == "no-store"


def test_runs_on_localhost_only_without_debug(monkeypatch):
    seen = {}
    monkeypatch.setattr(webapp.app, "run", lambda **kw: seen.update(kw))
    webapp.main(["--profile", "riverbend"])
    assert seen["host"] == "127.0.0.1"
    assert seen["port"] == 8000
    assert seen.get("debug") is False
    assert webapp.app.config["AWS_PROFILE"] == "riverbend"


# ---------- hosted copy (Lambda) behaviour ----------

def test_question_limit_per_login(client, monkeypatch):
    monkeypatch.setattr(webapp, "MAX_QUESTIONS", 2)
    log_in(client)
    assert client.post("/api/ask", json={"question": "one"}).status_code == 200
    assert client.post("/api/ask", json={"question": "two"}).status_code == 200
    r = client.post("/api/ask", json={"question": "three"})
    assert r.status_code == 429
    assert FakeChat.instances[0].questions == ["one", "two"]


def test_chat_is_rebuilt_from_stored_token_on_another_instance(client):
    # On Lambda the next request may land on a fresh instance with no cached Chat.
    log_in(client)
    original = FakeChat.instances[0]
    webapp._chats.clear()
    r = client.post("/api/ask", json={"question": "What are my bills?"})
    assert r.status_code == 200
    rebuilt = FakeChat.instances[-1]
    assert rebuilt is not original
    assert rebuilt.access_token == original.access_token  # same patient's token
    assert rebuilt.session_id == original.session_id      # same conversation
    assert rebuilt.verbose is False
    assert rebuilt.questions == ["What are my bills?"]


def test_https_mode_cookie_is_secure_host_cookie(client, monkeypatch):
    monkeypatch.setitem(webapp.app.config, "SECURE_COOKIE", True)
    r = log_in(client)
    cookie = r.headers["Set-Cookie"]
    assert cookie.startswith("__Host-rb_session=")
    assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert "Domain" not in cookie
    assert "Strict-Transport-Security" in r.headers
    # The plain-http cookie name is not accepted in https mode.
    (sid,) = webapp.STORE.ids()
    other = webapp.app.test_client()
    other.set_cookie(webapp.COOKIE, sid)
    assert other.get("/api/me").status_code == 401


def test_store_failure_at_login_is_generic(client, monkeypatch):
    def broken(*a):
        raise RuntimeError("table riverbend-web-sessions not found")
    monkeypatch.setattr(webapp.STORE, "put", broken)
    r = log_in(client)
    assert r.status_code == 502
    assert "riverbend-web-sessions" not in r.get_data(as_text=True)
    assert "Set-Cookie" not in r.headers


def test_aws_error_logs_which_call_failed_but_not_to_the_browser(client, caplog):
    caplog.set_level(logging.INFO)
    log_in(client)
    FakeChat.fail_with = ClientError(
        {"Error": {"Code": "AccessDeniedException",
                   "Message": "User: arn:aws:sts::1:assumed-role/x is not authorized to perform: y"}},
        "InvokeHarness")
    r = client.post("/api/ask", json={"question": "hi"})
    assert r.status_code == 502
    assert "InvokeHarness" not in r.get_data(as_text=True)
    assert "InvokeHarness AccessDeniedException User: arn:aws:sts" in caplog.text
