"""Gateway REQUEST interceptor: stamps the logged-in patient's ID onto every tool call.

The Gateway runs this Lambda before every request reaches a tool.
For tool calls (MCP "tools/call") it:
  1. reads the login token from the Authorization header
     (the Gateway has ALREADY checked the token is real, signed by our Cognito pool)
  2. reads the user's Cognito username from the token
  3. asks Cognito for that user's custom:patient_id (admin-set, can never change)
  4. overwrites patient_id in the tool arguments, deleting anything the model sent

THE RULE: the patient ID comes ONLY from the verified token -> Cognito.
If anything is missing or odd, we REFUSE the call. We never fall back to
a patient ID from the chat or the tool arguments.
"""
import base64
import json
import os
import re

import boto3

USER_POOL_ID = os.environ["USER_POOL_ID"]
# A real patient ID is exactly "P" plus 3 digits (P001, P007, ...). Anything else is refused.
PATIENT_ID_FORMAT = re.compile(r"P[0-9]{3}")
cognito = boto3.client("cognito-idp")


def handler(event, context):
    request = event["mcp"]["gatewayRequest"]
    body = request.get("body")

    # Only tool calls need a patient ID. Let everything else (tool list, etc.) pass.
    if not isinstance(body, dict) or body.get("method") != "tools/call":
        return _pass_through(request)

    try:
        patient_id = _patient_id_from_token(request.get("headers") or {})
        params = body["params"]
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            raise ValueError("arguments is not an object")
        if any("patient" in key.lower() for key in arguments):
            print("Model sent its own patient ID field. Dropping it.")
        # Rebuild from scratch: ONLY the record type the model picked, plus the
        # patient ID from the token. Any other key (patientId, etc.) is dropped.
        params["arguments"] = {
            "record_type": arguments.get("record_type"),
            "patient_id": patient_id,
        }
    except Exception as err:  # any problem at all -> refuse
        print(f"REFUSED tool call: {type(err).__name__}")  # never log the token
        return _refuse(body.get("id"), "Not allowed: could not confirm who is logged in.")

    print(f"Tool call stamped with patient_id={patient_id}")
    return _pass_through(request)


def _patient_id_from_token(headers):
    # Header names can arrive in any letter case.
    auth = next(v for k, v in headers.items() if k.lower() == "authorization")
    token = auth.split(" ", 1)[1] if auth.lower().startswith("bearer ") else auth

    # Safe to read without re-checking the signature: the Gateway only lets a
    # request get this far after verifying the token against our Cognito pool.
    payload = token.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    claims = json.loads(base64.urlsafe_b64decode(payload))

    user = cognito.admin_get_user(UserPoolId=USER_POOL_ID, Username=claims["username"])
    attrs = {a["Name"]: a["Value"] for a in user["UserAttributes"]}
    patient_id = attrs["custom:patient_id"]
    if not PATIENT_ID_FORMAT.fullmatch(patient_id):
        raise ValueError("unexpected patient_id format")
    return patient_id


def _pass_through(request):
    return {
        "interceptorOutputVersion": "1.0",
        "mcp": {"transformedGatewayRequest": {"body": request.get("body")}},
    }


def _refuse(request_id, message):
    return {
        "interceptorOutputVersion": "1.0",
        "mcp": {
            "transformedGatewayResponse": {
                "statusCode": 403,
                "body": {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {"code": -32001, "message": message},
                },
            }
        },
    }
