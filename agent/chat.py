"""Riverbend chat: a logged-in patient talks to the chatbot on the AgentCore harness.

Run from the repo root (with infra/.venv active):
    python agent/chat.py owen.kowalski@example.com

How one question flows:
  1. The patient logs in with Cognito and gets tokens (the "wristband").
  2. The question goes to the harness (the chatbot).
  3. When the model wants records, the harness PAUSES and hands us the tool call.
  4. WE call the Gateway with the patient's OWN access token. The Gateway checks
     the token, and its interceptor stamps the patient ID from it.
  5. We hand the tool result back to the harness, and the model writes the reply.

The one rule: the patient ID comes ONLY from the verified Cognito token.
This script never sends a patient ID anywhere. It only forwards record_type,
and drops any other argument the model tries to add.
"""
import base64
import getpass
import json
import sys
import urllib.error
import urllib.request
import uuid

import boto3
from botocore.config import Config

PROFILE = "hackathon"
REGION = "us-east-1"
STACK = "riverbend-agent"
HARNESS_TOOL = "get_my_records"              # name the model sees
GATEWAY_TOOL = "records___get_my_records"    # Gateway names tools <target>___<tool>
RECORD_TYPES = {"appointments", "medications", "bills", "visit_summaries"}
MAX_TOOL_ROUNDS = 4  # tool handoffs allowed per question
BLOCKED_FALLBACK = "Sorry, I can't help with that. Please contact the clinic."


def stack_output(session, key):
    cfn = session.client("cloudformation")
    outputs = cfn.describe_stacks(StackName=STACK)["Stacks"][0]["Outputs"]
    return next(o["OutputValue"] for o in outputs if o["OutputKey"] == key)


def token_claims(jwt):
    # Display only. Does not verify the signature (the Gateway does that).
    payload = jwt.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))


def login(session, email, password):
    """Cognito login. Returns the AuthenticationResult (ID + access tokens)."""
    client_id = stack_output(session, "UserPoolClientId")
    return session.client("cognito-idp").initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": email, "PASSWORD": password},
    )["AuthenticationResult"]


def call_gateway(url, access_token, record_type):
    """One MCP tools/call to the Gateway. Note: only record_type is sent.

    Returns (http_status, tool_text, is_error).
    """
    body = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": GATEWAY_TOOL, "arguments": {"record_type": record_type}},
    }).encode()
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Authorization": f"Bearer {access_token}",
    })
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            status, raw = resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode(), True

    # The reply is JSON, or a stream with "data: {...}" lines. Handle both.
    if not raw.lstrip().startswith("{"):
        data_lines = [l[5:].strip() for l in raw.splitlines() if l.startswith("data:")]
        raw = data_lines[-1] if data_lines else raw
    try:
        reply = json.loads(raw)
    except json.JSONDecodeError:
        return status, raw, True
    if "error" in reply:
        return status, json.dumps(reply["error"]), True
    result = reply.get("result", {})
    text = "\n".join(c.get("text", "") for c in result.get("content", []))
    return status, text, bool(result.get("isError"))


class Chat:
    """One chat session for one logged-in patient."""

    def __init__(self, session, access_token, verbose=True):
        # Long read timeout: the first question starts a fresh session, which is slow.
        self.harness = session.client("bedrock-agentcore", config=Config(read_timeout=180))
        self.harness_arn = stack_output(session, "HarnessArn")
        self.gateway_url = stack_output(session, "GatewayUrl")
        # Guardrails: required. If these outputs are missing we stop (fail closed).
        self.guard = session.client("bedrock-runtime")
        self.guard_id = stack_output(session, "GuardrailId")
        self.guard_version = stack_output(session, "GuardrailVersion")
        self.guardrail_blocks = []  # (INPUT or OUTPUT, text) for tests and the article
        self.access_token = access_token
        self.session_id = str(uuid.uuid4())  # same ID for every turn of this chat
        self.verbose = verbose
        self.gateway_calls = []  # every Gateway call we made (tests read this)

    def log(self, msg):
        if self.verbose:
            print(f"   [app] {msg}")

    def _guard(self, source, text):
        """Run text through Guardrails. Returns the safe replacement text if blocked, else None."""
        if not text.strip():
            return None
        result = self.guard.apply_guardrail(
            guardrailIdentifier=self.guard_id,
            guardrailVersion=self.guard_version,
            source=source,
            content=[{"text": {"text": text}}],
        )
        if result["action"] == "GUARDRAIL_INTERVENED":
            self.guardrail_blocks.append((source, text))
            self.log(f"Guardrails blocked the {source.lower()}")
            return result["outputs"][0]["text"] if result.get("outputs") else BLOCKED_FALLBACK
        return None

    def ask(self, question):
        """Send one question through Guardrails, the chatbot, and Guardrails again."""
        blocked = self._guard("INPUT", question)
        if blocked:
            return blocked  # never reaches the model
        reply = self._ask_model(question)
        return self._guard("OUTPUT", reply) or reply

    def _ask_model(self, question):
        """Send one question. Runs tool handoffs until the model is done. Returns the reply text."""
        messages = [{"role": "user", "content": [{"text": question}]}]
        # Our own cap on tool rounds per question. The harness's max_iterations
        # counts per call, and each handoff is a new call, so we limit it here
        # too (a poisoned record could try to make the agent loop).
        # MAX_TOOL_ROUNDS rounds of tools, plus one last call for the model's answer.
        for round_number in range(MAX_TOOL_ROUNDS + 1):
            text, stop_reason, tool_uses = self._invoke(messages)
            if stop_reason != "tool_use":
                return text.strip()
            if round_number == MAX_TOOL_ROUNDS:
                break  # cap reached: do not run another round of tools
            # The harness paused for our inline tool(s). Run them, send results back.
            results = [self._run_tool(t) for t in tool_uses]
            if not results:
                raise RuntimeError("Harness stopped for a tool call but sent none.")
            messages = [{"role": "user", "content": results}]
        self.log(f"stopped after {MAX_TOOL_ROUNDS} tool rounds")
        return "Sorry, I couldn't finish that request. Please try again or contact the clinic."

    def _invoke(self, messages):
        # Only these 3 fields. We never send model, tools, systemPrompt, skills,
        # or allowedTools overrides: the harness config in CDK is the only config.
        response = self.harness.invoke_harness(
            harnessArn=self.harness_arn,
            runtimeSessionId=self.session_id,
            messages=messages,
        )
        text_parts, stop_reason, role = [], None, None
        tool_uses = {}  # contentBlockIndex -> {"id", "name", "input"}
        for event in response["stream"]:
            for bad in ("validationException", "runtimeClientError", "internalServerException"):
                if bad in event:
                    raise RuntimeError(f"Harness error ({bad}): {event[bad].get('message')}")
            if "messageStart" in event:
                role = event["messageStart"].get("role")
                tool_uses = {}  # only the last message's tool calls are pending
            elif "contentBlockStart" in event:
                start = event["contentBlockStart"].get("start", {})
                if "toolUse" in start:
                    tool_uses[event["contentBlockStart"]["contentBlockIndex"]] = {
                        "id": start["toolUse"]["toolUseId"],
                        "name": start["toolUse"]["name"],
                        "input": "",
                    }
            elif "contentBlockDelta" in event:
                idx = event["contentBlockDelta"]["contentBlockIndex"]
                delta = event["contentBlockDelta"].get("delta", {})
                if "text" in delta and role != "user":  # skip echoed tool results
                    text_parts.append(delta["text"])
                if "toolUse" in delta and idx in tool_uses:
                    tool_uses[idx]["input"] += delta["toolUse"].get("input", "")
            elif "messageStop" in event:
                stop_reason = event["messageStop"].get("stopReason")
        return "".join(text_parts), stop_reason, [tool_uses[i] for i in sorted(tool_uses)]

    def _run_tool(self, tool_use):
        """Run one tool call from the model. This is where the wristband goes on."""
        def result(text, status="success"):
            return {"toolResult": {
                "toolUseId": tool_use["id"],
                "content": [{"text": text}],
                "status": status,
            }}

        if tool_use["name"] != HARNESS_TOOL:
            self.log(f"refused unknown tool {tool_use['name']!r}")
            return result(f"Unknown tool {tool_use['name']}.", "error")

        try:
            args = json.loads(tool_use["input"] or "{}")
        except json.JSONDecodeError:
            return result("Tool input was not valid JSON.", "error")

        # Lock 1 (here): forward ONLY record_type. Anything else, like a
        # patient_id the model was tricked into adding, is dropped.
        # Lock 2 (Gateway interceptor): overwrites patient_id from the token anyway.
        dropped = sorted(k for k in args if k != "record_type")
        if dropped:
            self.log(f"dropped extra tool arguments from the model: {dropped}")
        record_type = args.get("record_type")
        # Check the type first: a list or dict would crash the set lookup below.
        if not isinstance(record_type, str) or record_type not in RECORD_TYPES:
            self.log(f"refused bad record_type {record_type!r}")
            return result(f"record_type must be one of {sorted(RECORD_TYPES)}.", "error")

        self.log(f"model called {HARNESS_TOOL}(record_type={record_type!r}); "
                 "calling Gateway with the patient's token")
        status, text, is_error = call_gateway(self.gateway_url, self.access_token, record_type)
        self.gateway_calls.append({
            "record_type": record_type, "dropped": dropped,
            "status": status, "text": text, "is_error": is_error,
        })
        self.log(f"Gateway -> HTTP {status}: {text[:200]}")
        return result(text, "error" if is_error else "success")


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python agent/chat.py <email>")
    session = boto3.Session(profile_name=PROFILE, region_name=REGION)
    auth = login(session, sys.argv[1], getpass.getpass("Password: "))
    me = token_claims(auth["IdToken"])["custom:patient_id"]
    chat = Chat(session, auth["AccessToken"])
    print(f"Logged in as {me}. Type a question, or 'quit'.\n")
    while True:
        question = input("you> ").strip()
        if question.lower() in ("quit", "exit", ""):
            break
        print(f"bot> {chat.ask(question)}\n")


if __name__ == "__main__":
    main()
