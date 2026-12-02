"""Offline tests for DynamoStore (where the hosted copy keeps logins). No AWS calls."""
import hashlib
import importlib.util
from pathlib import Path

import pytest
from botocore.exceptions import ClientError

WEB = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("riverbend_web_app_store", WEB / "app.py")
webapp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(webapp)

NOW = 1_800_000_000


class FakeTable:
    """Just enough of a boto3 DynamoDB Table for DynamoStore."""

    def __init__(self):
        self.items = {}

    def put_item(self, Item):
        self.items[Item["k"]] = dict(Item)

    def get_item(self, Key, ConsistentRead=False):
        assert ConsistentRead, "reads must be consistent (logout must take effect at once)"
        item = self.items.get(Key["k"])
        return {"Item": dict(item)} if item else {}

    def delete_item(self, Key):
        self.items.pop(Key["k"], None)

    def update_item(self, Key, UpdateExpression, ConditionExpression, ExpressionAttributeValues):
        v = ExpressionAttributeValues
        item = self.items.get(Key["k"])
        ok = item is not None
        if ok and "busy_until < :now" in ConditionExpression:
            ok = item["busy_until"] < v[":now"] and item["questions"] < v[":max"]
        if not ok:
            raise ClientError({"Error": {"Code": "ConditionalCheckFailedException"}}, "UpdateItem")
        if ":until" in v:
            item["busy_until"] = v[":until"]
            item["questions"] += v[":one"]
        else:
            item["busy_until"] = v[":zero"]


def session():
    return webapp.Session("ACCESS-TOKEN", "P001", "owen.kowalski@example.com", NOW + 3600, "harness-1")


@pytest.fixture
def store():
    return webapp.DynamoStore(FakeTable())


def test_round_trip(store):
    store.put("cookie-1", session())
    got = store.get("cookie-1")
    assert (got.access_token, got.patient_id, got.expires, got.chat_session_id, got.questions) == \
        ("ACCESS-TOKEN", "P001", NOW + 3600, "harness-1", 0)


def test_table_key_is_a_hash_not_the_cookie(store):
    store.put("cookie-1", session())
    (key,) = store.table.items
    assert key == hashlib.sha256(b"cookie-1").hexdigest()
    assert "cookie-1" not in str(store.table.items)


def test_rows_expire_with_the_tokens(store):
    store.put("cookie-1", session())
    (item,) = store.table.items.values()
    assert item["ttl"] == NOW + 3600


def test_unknown_cookie_is_none(store):
    assert store.get("nope") is None
    assert store.try_start("nope", NOW) == "gone"


def test_one_question_at_a_time(store):
    store.put("c", session())
    assert store.try_start("c", NOW) == "ok"
    assert store.try_start("c", NOW) == "busy"
    store.finish("c")
    assert store.try_start("c", NOW) == "ok"


def test_stuck_question_frees_up_later(store):
    store.put("c", session())
    assert store.try_start("c", NOW) == "ok"
    assert store.try_start("c", NOW + webapp.BUSY_SECONDS + 1) == "ok"


def test_question_limit(store, monkeypatch):
    monkeypatch.setattr(webapp, "MAX_QUESTIONS", 2)
    store.put("c", session())
    for _ in range(2):
        assert store.try_start("c", NOW) == "ok"
        store.finish("c")
    assert store.try_start("c", NOW) == "limit"


def test_delete_then_finish_is_harmless(store):
    store.put("c", session())
    store.try_start("c", NOW)
    store.delete("c")
    store.finish("c")  # the user logged out while a question was running
    assert store.get("c") is None
