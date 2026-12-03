"""Riverbend chat web page: a small server in front of agent/chat.py.

Run it on the laptop, from the repo root (with infra/.venv active):
    python web/app.py --profile riverbend
then open http://127.0.0.1:8000

The same app also runs on AWS Lambda behind an HTTPS URL (see web/deploy/).

How it fits together:
    Browser  ->  this server  ->  agent/chat.py (login, Chat.ask)
                                    -> Guardrails -> harness -> Gateway -> records Lambda -> KMS

The one rule: the patient ID comes ONLY from the verified Cognito token.
  - The browser sends only email, password, and questions. Any other field is ignored.
  - Cognito tokens stay on the server (in memory on the laptop, in a DynamoDB table
    on Lambda). The browser gets a random session cookie (HttpOnly, SameSite=Strict)
    that means nothing on its own.
  - The name shown in the top bar is read from the ID token, for display only.
    The Gateway reads the patient ID from the access token, and that is the copy that counts.
Never logged: passwords, tokens, questions, or replies (replies can hold record contents).
"""
import argparse
import hashlib
import logging
import re
import secrets
import sys
import threading
import time
from pathlib import Path

import boto3
from botocore.exceptions import ClientError
from flask import Flask, jsonify, make_response, request, send_from_directory

WEB = Path(__file__).resolve().parent
sys.path.insert(0, str(WEB.parent / "agent"))  # on Lambda, chat.py sits next to this file
import chat  # noqa: E402  (Steve's agent/chat.py; reused, never copied)

HOST = "127.0.0.1"  # this laptop only; never 0.0.0.0
PORT = 8000
COOKIE = "rb_session"             # plain http on the laptop
SECURE_COOKIE = "__Host-rb_session"  # https on Lambda: the browser enforces Secure + Path=/
MAX_QUESTION = 2000       # characters per question
MAX_QUESTIONS = 40        # questions per login (cost guard for the hosted copy)
BUSY_SECONDS = 300        # a stuck question frees the session after this long
EXPIRY_MARGIN = 30        # seconds: treat the login as expired a little early
PATIENT_ID = re.compile(r"P\d{3}")
WRONG_LOGIN = "Wrong email or password."

log = logging.getLogger("riverbend.web")
app = Flask(__name__, static_folder=str(WEB / "static"), static_url_path="/static")
app.config["AWS_PROFILE"] = chat.PROFILE
app.config["SECURE_COOKIE"] = False


def _now():
    return time.time()


def _aws_session():
    # On Lambda the profile is None and boto3 uses the function's own role.
    return boto3.Session(profile_name=app.config["AWS_PROFILE"], region_name=chat.REGION)


# ---------- where logins are kept ----------

class Session:
    """One logged-in browser. The access token never leaves the server."""

    def __init__(self, access_token, patient_id, name, expires, chat_session_id, questions=0):
        self.access_token = access_token        # sent only to the Gateway, by chat.py
        self.patient_id = patient_id            # display only
        self.name = name                        # display only
        self.expires = expires                  # unix time the Cognito tokens stop working
        self.chat_session_id = chat_session_id  # the harness conversation ID
        self.questions = questions


class MemoryStore:
    """Logins in this process's memory. For the laptop server."""

    def __init__(self):
        self._items = {}
        self._busy = {}
        self._lock = threading.Lock()

    def put(self, sid, sess):
        with self._lock:
            self._items[sid] = sess

    def get(self, sid):
        with self._lock:
            return self._items.get(sid)

    def delete(self, sid):
        with self._lock:
            self._items.pop(sid, None)
            self._busy.pop(sid, None)

    def try_start(self, sid, now):
        """Mark a question as running. Returns "ok", "busy", "limit", or "gone"."""
        with self._lock:
            sess = self._items.get(sid)
            if sess is None:
                return "gone"
            if self._busy.get(sid, 0) > now:
                return "busy"
            if sess.questions >= MAX_QUESTIONS:
                return "limit"
            sess.questions += 1
            self._busy[sid] = now + BUSY_SECONDS
            return "ok"

    def finish(self, sid):
        with self._lock:
            self._busy.pop(sid, None)

    def purge_expired(self, now):
        with self._lock:
            for sid in [s for s, v in self._items.items() if now >= v.expires - EXPIRY_MARGIN]:
                del self._items[sid]
                self._busy.pop(sid, None)

    def __len__(self):
        return len(self._items)

    def ids(self):
        return list(self._items)

    def clear(self):
        with self._lock:
            self._items.clear()
            self._busy.clear()


class DynamoStore:
    """Logins in a DynamoDB table. For the Lambda copy, where many instances share them.

    The table key is a hash of the cookie, so reading the table never gives you a
    working cookie. DynamoDB's TTL deletes rows when the Cognito tokens expire.
    """

    def __init__(self, table):
        self.table = table

    @staticmethod
    def _key(sid):
        return hashlib.sha256(sid.encode()).hexdigest()

    def put(self, sid, sess):
        self.table.put_item(Item={
            "k": self._key(sid),
            "access_token": sess.access_token,
            "patient_id": sess.patient_id,
            "name": sess.name,
            "expires": int(sess.expires),
            "chat_session_id": sess.chat_session_id,
            "questions": 0,
            "busy_until": 0,
            "ttl": int(sess.expires),
        })

    def get(self, sid):
        item = self.table.get_item(Key={"k": self._key(sid)}, ConsistentRead=True).get("Item")
        if not item:
            return None
        return Session(item["access_token"], item["patient_id"], item["name"],
                       int(item["expires"]), item["chat_session_id"], int(item["questions"]))

    def delete(self, sid):
        self.table.delete_item(Key={"k": self._key(sid)})

    def try_start(self, sid, now):
        try:
            self.table.update_item(
                Key={"k": self._key(sid)},
                UpdateExpression="SET busy_until = :until ADD questions :one",
                ConditionExpression="attribute_exists(k) AND busy_until < :now AND questions < :max",
                ExpressionAttributeValues={":until": int(now + BUSY_SECONDS), ":now": int(now),
                                           ":one": 1, ":max": MAX_QUESTIONS},
            )
            return "ok"
        except ClientError as err:
            if err.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise
        sess = self.get(sid)
        if sess is None:
            return "gone"
        return "limit" if sess.questions >= MAX_QUESTIONS else "busy"

    def finish(self, sid):
        try:
            self.table.update_item(
                Key={"k": self._key(sid)},
                UpdateExpression="SET busy_until = :zero",
                ConditionExpression="attribute_exists(k)",
                ExpressionAttributeValues={":zero": 0},
            )
        except ClientError as err:
            if err.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise  # (that error just means the user logged out meanwhile)

    def purge_expired(self, now):
        pass  # DynamoDB TTL does this


STORE = MemoryStore()
_chats = {}  # cookie -> chat.Chat, cached per process so we don't rebuild it every question
_chats_lock = threading.Lock()


def _chat_for(sid, sess):
    with _chats_lock:
        found = _chats.get(sid)
    if found is not None:
        return found
    # A different Lambda instance (or a restart): rebuild the chat from the stored
    # token and continue the same harness conversation.
    rebuilt = chat.Chat(_aws_session(), sess.access_token, verbose=False)
    rebuilt.session_id = sess.chat_session_id
    with _chats_lock:
        if len(_chats) > 200:
            _chats.clear()
        _chats[sid] = rebuilt
    return rebuilt


def _forget_chat(sid):
    with _chats_lock:
        _chats.pop(sid, None)


# ---------- helpers ----------

def _cookie_name():
    return SECURE_COOKIE if app.config["SECURE_COOKIE"] else COOKIE


def _error(status, message, **extra):
    return jsonify(error=message, **extra), status


def _json_body():
    """The request body as a dict, or None if it isn't a JSON object."""
    body = request.get_json(silent=True)
    return body if isinstance(body, dict) else None


def _current_session():
    """(cookie, Session) for this browser; (cookie, "expired"); or (None, None)."""
    sid = request.cookies.get(_cookie_name())
    if not sid:
        return None, None
    sess = STORE.get(sid)
    if sess is None:
        return None, None
    if _now() >= sess.expires - EXPIRY_MARGIN:
        STORE.delete(sid)
        _forget_chat(sid)
        log.info("login expired for %s", sess.patient_id)
        return sid, "expired"
    return sid, sess


def _clear_cookie(resp):
    resp.delete_cookie(_cookie_name(), path="/", samesite="Strict", httponly=True,
                       secure=app.config["SECURE_COOKIE"])
    return resp


def _not_logged_in(state):
    if state == "expired":
        resp = make_response(_error(401, "Your login expired. Please log in again.", expired=True))
    else:
        resp = make_response(_error(401, "Please log in.", expired=False))
    return _clear_cookie(resp)


# ---------- pages ----------

@app.get("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.after_request
def security_headers(resp):
    # Scripts and styles only from our own files: no inline code, no other sites.
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    if app.config["SECURE_COOKIE"]:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


# ---------- API ----------

@app.post("/api/login")
def api_login():
    body = _json_body()
    if body is None:
        return _error(400, "Send email and password as JSON.")
    # Read ONLY these two fields. Anything else (like patient_id) is ignored.
    email, password = body.get("email"), body.get("password")
    if not (isinstance(email, str) and isinstance(password, str) and email.strip() and password):
        return _error(400, "Enter your email and password.")

    try:
        aws = _aws_session()
        auth = chat.login(aws, email.strip(), password)
    except ClientError as err:
        if err.response["Error"]["Code"] in ("NotAuthorizedException", "UserNotFoundException"):
            log.info("login refused (wrong email or password)")
            return _error(401, WRONG_LOGIN)
        log.warning("login failed: AWS error %s", err.response["Error"]["Code"])
        return _error(502, "Login isn't working right now. Please try again later.")
    except Exception as err:  # noqa: BLE001  (never echo details to the browser)
        log.warning("login failed: %s", type(err).__name__)
        return _error(502, "Login isn't working right now. Please try again later.")

    # The patient ID comes from the token Cognito just gave us, nowhere else.
    try:
        id_claims = chat.token_claims(auth["IdToken"])
        access_claims = chat.token_claims(auth["AccessToken"])
        patient_id = id_claims.get("custom:patient_id")
        expires = min(int(id_claims["exp"]), int(access_claims["exp"]))
    except (KeyError, ValueError, TypeError, IndexError):
        log.warning("login refused: tokens could not be read")
        return _error(403, "This account isn't set up for the patient portal.")
    if not (isinstance(patient_id, str) and PATIENT_ID.fullmatch(patient_id)):
        log.warning("login refused: token has no valid patient ID")
        return _error(403, "This account isn't set up for the patient portal.")
    name = id_claims.get("name") or id_claims.get("email") or email.strip()

    try:
        # verbose=False: chat.py's verbose mode prints Gateway replies (record contents).
        chat_obj = chat.Chat(aws, auth["AccessToken"], verbose=False)
    except Exception as err:  # noqa: BLE001
        log.warning("chat setup failed: %s", type(err).__name__)
        return _error(502, "The chatbot isn't available right now. Please try again later.")

    STORE.purge_expired(_now())
    old_sid = request.cookies.get(_cookie_name())
    if old_sid:  # logging in again replaces the old session
        STORE.delete(old_sid)
        _forget_chat(old_sid)
    sid = secrets.token_urlsafe(32)
    try:
        STORE.put(sid, Session(auth["AccessToken"], patient_id, name, expires, chat_obj.session_id))
    except Exception as err:  # noqa: BLE001
        log.warning("saving login failed: %s", type(err).__name__)
        return _error(502, "Login isn't working right now. Please try again later.")
    with _chats_lock:
        _chats[sid] = chat_obj
    log.info("login ok for %s", patient_id)

    resp = make_response(jsonify(name=name, patient_id=patient_id))
    resp.set_cookie(
        _cookie_name(), sid,
        max_age=max(0, int(expires - _now())),
        path="/",
        httponly=True,      # page JavaScript can't read it
        samesite="Strict",  # other sites can't make the browser send it
        secure=app.config["SECURE_COOKIE"],  # https only on Lambda
    )
    return resp


@app.get("/api/me")
def api_me():
    _, sess = _current_session()
    if not isinstance(sess, Session):
        return _not_logged_in(sess)
    return jsonify(name=sess.name, patient_id=sess.patient_id)


@app.post("/api/ask")
def api_ask():
    sid, sess = _current_session()
    if not isinstance(sess, Session):
        return _not_logged_in(sess)
    body = _json_body()
    if body is None:
        return _error(400, "Send the question as JSON.")
    # Read ONLY the question. A patient_id or anything else in the body is ignored.
    question = body.get("question")
    if not isinstance(question, str) or not question.strip():
        return _error(400, "Type a question first.")
    question = question.strip()
    if len(question) > MAX_QUESTION:
        return _error(400, f"Please keep questions under {MAX_QUESTION} characters.")

    started = _now()
    state = STORE.try_start(sid, started)
    if state == "gone":
        return _not_logged_in(None)
    if state == "busy":
        return _error(409, "Still working on your last question.")
    if state == "limit":
        return _error(429, "This login has reached its question limit. Log out and log in again.")
    try:
        reply = _chat_for(sid, sess).ask(question)
    except ClientError as err:
        # Log which AWS call failed. AWS error messages name actions and ARNs,
        # never tokens or record contents. Still nothing is sent to the browser.
        code = err.response["Error"]["Code"]
        detail = err.response["Error"].get("Message", "")[:300] if code == "AccessDeniedException" else ""
        log.warning("ask failed for %s: %s %s %s", sess.patient_id, err.operation_name, code, detail)
        return _error(502, "Sorry, something went wrong. Please try again.")
    except Exception as err:  # noqa: BLE001
        log.warning("ask failed for %s: %s", sess.patient_id, type(err).__name__)
        return _error(502, "Sorry, something went wrong. Please try again.")
    finally:
        STORE.finish(sid)
    log.info("answered %s in %.1fs (%d chars)", sess.patient_id, _now() - started, len(reply))
    return jsonify(reply=reply)


@app.post("/api/logout")
def api_logout():
    sid = request.cookies.get(_cookie_name())
    if sid:
        sess = STORE.get(sid)
        STORE.delete(sid)
        _forget_chat(sid)
        if sess:
            log.info("logout for %s", sess.patient_id)
    return _clear_cookie(make_response(jsonify(ok=True)))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Riverbend chat web page (local only).")
    parser.add_argument("--profile", default=chat.PROFILE,
                        help=f"AWS profile to use (default: {chat.PROFILE})")
    parser.add_argument("--port", type=int, default=PORT)
    args = parser.parse_args(argv)
    app.config["AWS_PROFILE"] = args.profile
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    print(f"Riverbend chat: open http://{HOST}:{args.port}  (AWS profile: {args.profile})")
    # debug=False: Flask's debugger would let anyone who reaches the page run code.
    app.run(host=HOST, port=args.port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
