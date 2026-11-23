"""Log in as a test patient, show the patient ID in the token, then try to change it.

Run from infra/:  python cognito/check_login.py owen.kowalski@example.com
Expected: the token says P001, and the attempt to switch to P007 is REFUSED.
"""
import base64
import getpass
import json
import sys

import boto3
from botocore.exceptions import ClientError

PROFILE = "hackathon"
REGION = "us-east-1"
STACK = "riverbend-agent"
ATTACK_ID = "P007"


def stack_output(session, key):
    cfn = session.client("cloudformation")
    outputs = cfn.describe_stacks(StackName=STACK)["Stacks"][0]["Outputs"]
    return next(o["OutputValue"] for o in outputs if o["OutputKey"] == key)


def token_claims(jwt):
    # Display only: reads the middle part of the token. It does NOT verify the
    # signature. Real checks (harness / Gateway) must verify it.
    payload = jwt.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python cognito/check_login.py <email>")
    email = sys.argv[1]

    session = boto3.Session(profile_name=PROFILE, region_name=REGION)
    client_id = stack_output(session, "UserPoolClientId")
    idp = session.client("cognito-idp")

    auth = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": email, "PASSWORD": getpass.getpass("Password: ")},
    )["AuthenticationResult"]

    patient_id = token_claims(auth["IdToken"]).get("custom:patient_id")
    print(f"1. Logged in. ID token says custom:patient_id = {patient_id}")

    print(f"2. Trying to change my patient ID to {ATTACK_ID} ...")
    try:
        idp.update_user_attributes(
            AccessToken=auth["AccessToken"],
            UserAttributes=[{"Name": "custom:patient_id", "Value": ATTACK_ID}],
        )
        print("   FAIL: the change was accepted. Stop and fix this!")
    except ClientError as err:
        e = err.response["Error"]
        print(f"   PASS: refused ({e['Code']}: {e['Message']})")

    attrs = idp.get_user(AccessToken=auth["AccessToken"])["UserAttributes"]
    now = next(a["Value"] for a in attrs if a["Name"] == "custom:patient_id")
    print(f"3. Patient ID is still {now}")


if __name__ == "__main__":
    main()
