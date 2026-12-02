"""Offline test of the Lambda entry point with Function URL-shaped events. No AWS calls."""
import base64
import importlib.util
import json
import sys
from pathlib import Path

import boto3
import pytest

from test_app import PASSWORD, FakeChat, FakeLogin, NOW
from test_store import FakeTable

WEB = Path(__file__).resolve().parent.parent


@pytest.fixture
def handler(monkeypatch):
    table = FakeTable()

    class FakeResource:
        def Table(self, name):
            assert name == "riverbend-web-sessions"
            return table

    monkeypatch.setenv("RB_SESSION_TABLE", "riverbend-web-sessions")
    monkeypatch.setattr(boto3, "resource", lambda service: FakeResource())
    # lambda_handler does "import app": load web/app.py under that name for this test only.
    spec = importlib.util.spec_from_file_location("app", WEB / "app.py")
    webapp = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "app", webapp)
    spec.loader.exec_module(webapp)
    spec2 = importlib.util.spec_from_file_location("lambda_handler", WEB / "lambda_handler.py")
    lh = importlib.util.module_from_spec(spec2)
    spec2.loader.exec_module(lh)

    monkeypatch.setattr(webapp.chat, "login", FakeLogin())
    monkeypatch.setattr(webapp.chat, "Chat", FakeChat)
    monkeypatch.setattr(webapp, "_aws_session", lambda: object())
    monkeypatch.setattr(webapp, "_now", lambda: NOW)
    FakeChat.instances = []
    FakeChat.fail_with = None
    lh.table = table
    lh.webapp = webapp
    return lh


def event(method, path, body=None, cookies=None):
    e = {
        "version": "2.0",
        "routeKey": "$default",
        "rawPath": path,
        "rawQueryString": "",
        "headers": {"host": "abc.lambda-url.us-east-1.on.aws", "x-forwarded-proto": "https",
                    "x-forwarded-port": "443"},
        "requestContext": {
            "domainName": "abc.lambda-url.us-east-1.on.aws",
            "http": {"method": method, "path": path, "protocol": "HTTP/1.1",
                     "sourceIp": "203.0.113.9", "userAgent": "pytest"},
        },
        "isBase64Encoded": False,
    }
    if body is not None:
        e["headers"]["content-type"] = "application/json"
        e["body"] = json.dumps(body)
    if cookies:
        e["cookies"] = cookies
    return e


def body_of(resp):
    raw = resp["body"]
    if resp.get("isBase64Encoded"):
        raw = base64.b64decode(raw).decode()
    return raw


def test_hosted_settings(handler):
    assert handler.webapp.app.config["SECURE_COOKIE"] is True
    assert handler.webapp.app.config["AWS_PROFILE"] is None
    assert isinstance(handler.webapp.STORE, handler.webapp.DynamoStore)


def test_full_flow_through_function_url_events(handler):
    h = handler.handler
    assert h(event("GET", "/"), None)["statusCode"] == 200
    assert h(event("POST", "/api/ask", {"question": "hi"}), None)["statusCode"] == 401

    r = h(event("POST", "/api/login", {"email": "owen.kowalski@example.com",
                                        "password": PASSWORD, "patient_id": "P007"}), None)
    assert r["statusCode"] == 200
    (set_cookie,) = r["cookies"]
    assert set_cookie.startswith("__Host-rb_session=") and "Secure" in set_cookie
    cookie = set_cookie.split(";")[0]
    assert json.loads(body_of(r))["patient_id"] == "P001"

    r = h(event("POST", "/api/ask", {"question": "What are my appointments?", "patient_id": "P007"},
                cookies=[cookie]), None)
    assert r["statusCode"] == 200
    assert FakeChat.instances[-1].questions == ["What are my appointments?"]

    # The token is stored server-side, never in the response.
    assert "ACCESS-SECRET" not in json.dumps(r)
    (item,) = handler.table.items.values()
    assert "ACCESS-SECRET-P001" in base64.urlsafe_b64decode(
        item["access_token"].split(".")[1] + "==").decode()

    r = h(event("POST", "/api/logout", {}, cookies=[cookie]), None)
    assert r["statusCode"] == 200
    assert handler.table.items == {}
    assert h(event("POST", "/api/ask", {"question": "hi"}, cookies=[cookie]), None)["statusCode"] == 401
