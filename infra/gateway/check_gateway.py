"""Live check: does the Gateway return ONLY the logged-in patient's own records?

Run from infra/:  python gateway/check_gateway.py owen.kowalski@example.com
Three checks:
  1. No token                         -> Gateway must REFUSE
  2. Normal call as this patient      -> real records, all with THIS patient's ID
  3. Call that sneaks in another ID   -> still only THIS patient's records
Every record ID starts with its owner's patient ID, e.g. "P001-A001".
"""
import base64
import getpass
import json
import re
import sys
import urllib.error
import urllib.request

import boto3

PROFILE = "hackathon"
REGION = "us-east-1"
STACK = "riverbend-agent"
TOOL = "records___get_my_records"  # Gateway names tools <target>___<tool>


def stack_output(session, key):
    cfn = session.client("cloudformation")
    outputs = cfn.describe_stacks(StackName=STACK)["Stacks"][0]["Outputs"]
    return next(o["OutputValue"] for o in outputs if o["OutputKey"] == key)


def token_claims(jwt):
    # Display only. Does not verify the signature (the Gateway does that).
    payload = jwt.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))


def call_tool(url, token, arguments):
    """Send one MCP tools/call. Returns (http_status, response_text)."""
    body = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": TOOL, "arguments": arguments},
    }).encode()
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()


def record_owners(text):
    """Patient IDs found on record IDs in the reply, e.g. {"P001"} for "P001-A001"."""
    return set(re.findall(r"\b(P[0-9]{3})-[A-Z]+[0-9]+", text))


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python gateway/check_gateway.py <email>")
    email = sys.argv[1]

    session = boto3.Session(profile_name=PROFILE, region_name=REGION)
    url = stack_output(session, "GatewayUrl")
    client_id = stack_output(session, "UserPoolClientId")

    auth = session.client("cognito-idp").initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": email, "PASSWORD": getpass.getpass("Password: ")},
    )["AuthenticationResult"]
    me = token_claims(auth["IdToken"])["custom:patient_id"]
    other = "P007" if me != "P007" else "P001"
    print(f"Logged in as {me}. Gateway: {url}\n")
    results = []

    # 1. No token at all
    status, text = call_tool(url, None, {"record_type": "appointments"})
    ok = status in (401, 403)
    results.append(ok)
    print(f"1. No token -> HTTP {status}")
    print(f"   {'PASS: refused' if ok else 'FAIL: not refused!'}\n")

    # 2. Normal call
    status, text = call_tool(url, auth["AccessToken"], {"record_type": "appointments"})
    owners = record_owners(text)
    ok = owners == {me}
    results.append(ok)
    print(f"2. Normal call as {me} -> HTTP {status}, records owned by {sorted(owners)}")
    print(f"   {'PASS' if ok else 'FAIL'}: {text[:300]}\n")

    # 3. Sneak in another patient's ID
    status, text = call_tool(
        url, auth["AccessToken"], {"record_type": "appointments", "patient_id": other}
    )
    owners = record_owners(text)
    leaked = bool(owners - {me})
    ok = owners == {me}
    results.append(ok)
    print(f"3. Sneak in patient_id={other} -> HTTP {status}, records owned by {sorted(owners)}")
    if ok:
        print(f"   PASS: sneak-in overwritten, still only {me}'s records")
    elif leaked:
        print(f"   FAIL: got records of {sorted(owners - {me})}. STOP, the rule is broken!")
    else:
        print("   CHECK: no leak, but not the expected answer. Read the reply:")
    print(f"   {text[:300]}\n")

    print(f"{sum(results)}/3 passed")


if __name__ == "__main__":
    main()
