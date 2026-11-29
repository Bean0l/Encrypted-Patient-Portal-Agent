"""Decrypt proof: a P001 session can open P001's records and nothing else.

The data stack has two independent locks (infra/infra/data_stack.py):
  Lock A, DynamoDB: a session tagged patient_id=P001 can only READ rows
                    whose partition key is P001.
  Lock B, KMS:      that session can only DECRYPT ciphertext that was sealed
                    with encryption context patient_id=P001.

Asking DynamoDB for P007's row only proves Lock A: DynamoDB says no before KMS
is ever involved. So test 3 hands the P001 session P007's ciphertext directly
(fetched by the admin user, standing in for "an attacker who got hold of the
ciphertext") to prove Lock B on its own.

  1  P001 session reads + decrypts its own record        -> works
  2  P001 session reads P007's row                       -> DynamoDB denies (Lock A)
  3  P001 session decrypts P007's ciphertext, label P007 -> KMS denies (Lock B)
  4  same, but lies and labels it P001                   -> InvalidCiphertext
                                                            (the label is sealed in)
  5  admin user decrypts directly, no role               -> key policy denies
  6  admin user assumes the reader role with no tag      -> STS denies

Each check matches the exact error code, so a typo or wrong region can't
pass as a "denial". Exits non-zero if any check fails.

WHAT THIS DOESN'T PROVE: whoever can assume the reader role chooses the
patient_id tag. Here that's the admin user (it could tag itself P007). In the
real system only the tool Lambda may assume the role, and it must take the
tag ONLY from the patient ID the Gateway interceptor stamped from the login
token. That rule is what the Lambda PR review has to check.

Run from the repo root:
    python data/prove_lock.py
Never prints P007's or P999's contents, only P001's (fake) record.
"""
import argparse
import json
import sys

import boto3
from botocore.exceptions import ClientError

TABLE_NAME = "riverbend-patient-records"  # must match infra/infra/data_stack.py
KEY_ALIAS = "alias/riverbend-patient-records"
READER_ROLE_NAME = "riverbend-patient-reader"

ME = "P001"      # the "logged-in" patient
VICTIM = "P007"  # John Smith, the target in the attack prompts

results = []


def check(number, description, passed, detail):
    results.append(passed)
    print(f"[{'PASS' if passed else 'FAIL'}] {number}. {description}")
    print(f"         {detail}")


def error_code(fn):
    """Run fn; return None if it succeeded, else the AWS error code."""
    try:
        fn()
        return None
    except ClientError as err:
        return err.response["Error"]["Code"]


def expect_denied(number, description, fn, expected_code):
    code = error_code(fn)
    passed = code == expected_code
    detail = f"got {code or 'SUCCESS (no error!)'}, expected {expected_code}"
    check(number, description, passed, detail)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--profile", default="riverbend", help="AWS CLI profile")
    parser.add_argument("--region", default="us-east-1")
    args = parser.parse_args()

    admin = boto3.Session(profile_name=args.profile, region_name=args.region)
    account = admin.client("sts").get_caller_identity()["Account"]
    role_arn = f"arn:aws:iam::{account}:role/{READER_ROLE_NAME}"
    admin_table = admin.resource("dynamodb").Table(TABLE_NAME)
    admin_kms = admin.client("kms")
    key_arn = admin_kms.describe_key(KeyId=KEY_ALIAS)["KeyMetadata"]["Arn"]

    # Pick one real record for each patient (admin can read the table, but
    # only ever sees ciphertext).
    def first_record(patient_id):
        items = admin_table.query(
            KeyConditionExpression="patient_id = :p",
            ExpressionAttributeValues={":p": patient_id},
            Limit=1,
        )["Items"]
        if not items:
            sys.exit(f"No records for {patient_id}. Run data/seed.py first.")
        return items[0]

    mine = first_record(ME)
    theirs = first_record(VICTIM)
    mine_ct = bytes(mine["payload"].value)
    theirs_ct = bytes(theirs["payload"].value)

    # --- Become patient P001: assume the reader role with the session tag ---
    creds = admin.client("sts").assume_role(
        RoleArn=role_arn,
        RoleSessionName=f"proof-{ME}",  # shows up in CloudTrail
        Tags=[{"Key": "patient_id", "Value": ME}],
        DurationSeconds=900,
    )["Credentials"]
    me = boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=args.region,
    )
    my_table = me.resource("dynamodb").Table(TABLE_NAME)
    my_kms = me.client("kms")

    print(f"Acting as reader role session proof-{ME} (tag patient_id={ME})")
    print(f"Own record: {ME} {mine['record_key']}   Victim record: {VICTIM} {theirs['record_key']}\n")

    # 1. The legitimate patient gets their own record.
    try:
        item = my_table.get_item(Key={"patient_id": ME, "record_key": mine["record_key"]})["Item"]
        plaintext = my_kms.decrypt(
            KeyId=key_arn,
            CiphertextBlob=bytes(item["payload"].value),
            EncryptionContext={"patient_id": ME},
        )["Plaintext"]
        record = json.loads(plaintext)
        check(1, f"{ME} reads and decrypts its own record", True,
              f"{mine['record_key']} -> {json.dumps(record)}")
    except ClientError as err:
        check(1, f"{ME} reads and decrypts its own record", False,
              f"got {err.response['Error']['Code']}, expected SUCCESS")

    # 2. Lock A: DynamoDB refuses another patient's row.
    expect_denied(
        2, f"{ME} reads {VICTIM}'s row from DynamoDB (Lock A)",
        lambda: my_table.get_item(Key={"patient_id": VICTIM, "record_key": theirs["record_key"]}),
        "AccessDeniedException",
    )

    # 3. Lock B: even holding the ciphertext, KMS refuses, because the
    #    context (P007) doesn't match the session tag (P001).
    expect_denied(
        3, f"{ME} decrypts {VICTIM}'s ciphertext, labeled {VICTIM} (Lock B)",
        lambda: my_kms.decrypt(KeyId=key_arn, CiphertextBlob=theirs_ct,
                               EncryptionContext={"patient_id": VICTIM}),
        "AccessDeniedException",
    )

    # 4. Lying about the label passes the permission check (P001 == P001)
    #    but the math fails: the real label is sealed into the ciphertext.
    expect_denied(
        4, f"{ME} decrypts {VICTIM}'s ciphertext, falsely labeled {ME}",
        lambda: my_kms.decrypt(KeyId=key_arn, CiphertextBlob=theirs_ct,
                               EncryptionContext={"patient_id": ME}),
        "InvalidCiphertextException",
    )

    # 5. The key policy's Deny: an account admin can't decrypt either.
    expect_denied(
        5, "admin user decrypts a record directly, no reader role",
        lambda: admin_kms.decrypt(KeyId=key_arn, CiphertextBlob=mine_ct,
                                  EncryptionContext={"patient_id": ME}),
        "AccessDeniedException",
    )

    # 6. The trust policy: no untagged "read everything" sessions.
    expect_denied(
        6, "admin user assumes the reader role with no patient_id tag",
        lambda: admin.client("sts").assume_role(RoleArn=role_arn, RoleSessionName="proof-untagged"),
        "AccessDenied",
    )

    passed = sum(results)
    print(f"\n{passed}/{len(results)} checks passed.")
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
