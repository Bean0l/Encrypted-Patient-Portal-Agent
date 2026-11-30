"""Tool Lambda for get_my_records: reads and decrypts ONE patient's records of ONE type.

How a call gets here:
  Agent -> AgentCore Gateway (checks the Cognito login token)
        -> Steve's interceptor (infra/gateway/interceptor.py) looks up the logged-in
           user's custom:patient_id and REBUILDS the tool arguments as
           {"record_type": <what the model asked for>, "patient_id": <from the token>}
        -> this Lambda. For Gateway Lambda targets, `event` IS those arguments.

THE RULE: the only patient ID this code ever uses is event["patient_id"], the one
the interceptor stamped from the token. Nothing the model writes can reach it:
the tool schema has no patient_id field, and the interceptor overwrites any the
model sneaks in. Never add a fallback that reads a patient ID from anywhere else.

What this Lambda can do on its own: almost nothing. Its execution role may only
assume the reader role (infra/infra/data_stack.py). It has no DynamoDB access and
no kms:Decrypt. Every read and decrypt happens inside a reader-role session tagged
patient_id=<that ID>, so AWS itself refuses rows and ciphertext of other patients.

Every call writes ONE JSON log line (who, what, outcome, count). It never logs
record contents. CloudWatch metric filters (honeytoken alarm) match on it.
"""
import json
import os
import re

import boto3
from botocore.exceptions import ClientError

RECORD_TYPES = ("appointments", "medications", "bills", "visit_summaries")
# Same shape the reader role's trust policy accepts (P + 3 chars), but stricter.
PATIENT_ID = re.compile(r"P\d{3}")

# AWS error codes that mean "a lock said no". Anything else is an outage or a bug.
DENIED_CODES = {
    "AccessDenied",                  # STS
    "AccessDeniedException",         # DynamoDB / KMS
    "InvalidCiphertextException",    # KMS: ciphertext sealed for another patient
}

MESSAGES = {
    "NOT_ALLOWED": "Not allowed: could not confirm access to these records.",
    "BAD_RECORD_TYPE": "record_type must be one of: " + ", ".join(RECORD_TYPES) + ".",
    "UNAVAILABLE": "Records are unavailable right now. Please try again later.",
}


def handler(event, context):
    request_id = getattr(context, "aws_request_id", None)
    event = event if isinstance(event, dict) else {}
    patient_id = event.get("patient_id")
    record_type = event.get("record_type")
    extra_keys = sorted(k for k in event if k not in ("patient_id", "record_type"))

    def log(outcome, **fields):
        _log_line(request_id, patient_id, record_type, outcome, extra_keys=extra_keys, **fields)

    # 1. Who. Refuse anything that isn't exactly what the interceptor stamps.
    if not isinstance(patient_id, str) or not PATIENT_ID.fullmatch(patient_id):
        patient_id = "invalid"  # don't echo attacker-controlled text into the logs
        log("refused", reason="bad_patient_id")
        return _error("NOT_ALLOWED")

    # 2. What. One known record type per call.
    if record_type not in RECORD_TYPES:
        record_type = "invalid"
        log("refused", reason="bad_record_type")
        return _error("BAD_RECORD_TYPE")

    # 3. Read + decrypt inside a session that can only touch this patient's data.
    try:
        records = read_records(patient_id, record_type)
    except ClientError as err:
        code = err.response.get("Error", {}).get("Code", "Unknown")
        if code in DENIED_CODES:
            log("denied", reason=code)
            return _error("NOT_ALLOWED")
        log("error", reason=code)
        return _error("UNAVAILABLE")
    except Exception as err:  # never leak internals to the model
        log("error", reason=type(err).__name__)
        return _error("UNAVAILABLE")

    log("allowed", count=len(records))
    return {
        "ok": True,
        "record_type": record_type,
        "count": len(records),
        "records": records,
        **({} if records else {"message": f"No {record_type.replace('_', ' ')} on file."}),
    }


def read_records(patient_id, record_type):
    """All of one patient's records of one type, decrypted. Raises ClientError on any deny."""
    session = reader_session(patient_id)
    ddb = session.client("dynamodb")
    kms = session.client("kms")

    records = []
    kwargs = {
        "TableName": os.environ["TABLE_NAME"],
        "KeyConditionExpression": "patient_id = :p AND begins_with(record_key, :t)",
        "ExpressionAttributeValues": {
            ":p": {"S": patient_id},
            ":t": {"S": record_type + "#"},
        },
        "ProjectionExpression": "payload",
    }
    while True:
        page = ddb.query(**kwargs)
        for item in page.get("Items", []):
            plaintext = kms.decrypt(
                KeyId=os.environ["KEY_ARN"],  # only ever our key
                CiphertextBlob=item["payload"]["B"],
                EncryptionContext={"patient_id": patient_id},
            )["Plaintext"]
            records.append(json.loads(plaintext))
        if "LastEvaluatedKey" not in page:
            return records
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def reader_session(patient_id):
    """Assume the reader role, tagged with the patient ID. Tests replace this seam."""
    creds = sts_client().assume_role(
        RoleArn=os.environ["READER_ROLE_ARN"],
        RoleSessionName=f"records-tool-{patient_id}",  # shows up in CloudTrail
        Tags=[{"Key": "patient_id", "Value": patient_id}],
        DurationSeconds=900,  # the minimum; one tool call needs seconds
    )["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )


_sts = None


def sts_client():
    global _sts
    if _sts is None:
        _sts = boto3.client("sts")
    return _sts


def _error(code):
    return {"ok": False, "error": {"code": code, "message": MESSAGES[code]}}


def _log_line(request_id, patient_id, record_type, outcome, extra_keys=(), **fields):
    line = {
        "tool": "get_my_records",
        "request_id": request_id,
        "patient_id": patient_id,
        "record_type": record_type,
        "outcome": outcome,  # allowed | refused | denied | error
        **fields,
    }
    if extra_keys:
        # The interceptor should send exactly two keys. Log names only, never values.
        line["unexpected_keys"] = list(extra_keys)
    print(json.dumps(line, sort_keys=True))
