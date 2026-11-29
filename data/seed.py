"""Seed script: locks every fake record in its own box and puts it on the shelf.

Reads data/output/records.json (made by generate_data.py) and, for each record:
  1. KMS-encrypts the payload with the patient's ID sealed in as encryption
     context: EncryptionContext={"patient_id": "P007"}
  2. writes one DynamoDB item:
       patient_id   (partition key, plain text)
       record_key   (sort key, plain text, e.g. "medications#M001")
       record_type  (plain text)
       payload      (binary: the KMS ciphertext, never plain text)

Only the reader role can decrypt it later, and only with a session tagged with
the same patient_id (see infra/infra/data_stack.py).

Run from the repo root:
    python data/seed.py --dry-run     # checks the file, touches nothing in AWS
    python data/seed.py               # encrypts and writes all records

Safe to re-run: each write replaces the item with the same keys.
Never prints record contents, only IDs and counts.
"""
import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

TABLE_NAME = "riverbend-patient-records"  # must match infra/infra/data_stack.py
KEY_ALIAS = "alias/riverbend-patient-records"
RECORD_TYPES = {"appointments", "medications", "bills", "visit_summaries"}
# The reader role's trust policy only accepts patient_id tags shaped "P???".
PATIENT_ID = re.compile(r"^P\d{3}$")
KMS_MAX_PLAINTEXT = 4096  # kms:Encrypt limit; bigger needs envelope encryption

DEFAULT_RECORDS = Path(__file__).resolve().parent / "output" / "records.json"


def load_records(path):
    records = json.loads(Path(path).read_text(encoding="utf-8"))
    problems = []
    seen = set()
    for i, r in enumerate(records):
        where = f"record {i} ({r.get('patient_id')}, {r.get('record_key')})"
        if not PATIENT_ID.match(str(r.get("patient_id", ""))):
            problems.append(f"{where}: bad patient_id")
        if r.get("record_type") not in RECORD_TYPES:
            problems.append(f"{where}: bad record_type")
        elif not str(r.get("record_key", "")).startswith(r["record_type"] + "#"):
            problems.append(f"{where}: record_key doesn't start with record_type#")
        if not isinstance(r.get("payload"), dict):
            problems.append(f"{where}: payload is not an object")
        elif len(plaintext(r)) > KMS_MAX_PLAINTEXT:
            problems.append(f"{where}: payload over {KMS_MAX_PLAINTEXT} bytes")
        key = (r.get("patient_id"), r.get("record_key"))
        if key in seen:
            problems.append(f"{where}: duplicate keys")
        seen.add(key)
    if problems:
        sys.exit("records.json failed checks:\n  " + "\n  ".join(problems))
    return records


def plaintext(record):
    # Compact, sorted JSON so the same record always encrypts the same bytes.
    return json.dumps(record["payload"], sort_keys=True, separators=(",", ":")).encode("utf-8")


def seed(records, profile, region):
    import boto3  # imported here so --dry-run works without boto3

    session = boto3.Session(profile_name=profile, region_name=region)
    kms = session.client("kms")
    table = session.resource("dynamodb").Table(TABLE_NAME)
    key_arn = kms.describe_key(KeyId=KEY_ALIAS)["KeyMetadata"]["Arn"]
    print(f"Key:   {key_arn}")
    print(f"Table: {TABLE_NAME}")

    with table.batch_writer(overwrite_by_pkeys=["patient_id", "record_key"]) as batch:
        for n, r in enumerate(records, 1):
            ciphertext = kms.encrypt(
                KeyId=key_arn,
                Plaintext=plaintext(r),
                EncryptionContext={"patient_id": r["patient_id"]},
            )["CiphertextBlob"]
            batch.put_item(Item={
                "patient_id": r["patient_id"],
                "record_key": r["record_key"],
                "record_type": r["record_type"],
                "payload": ciphertext,
            })
            if n % 50 == 0:
                print(f"  {n}/{len(records)} written")

    # Read back one item and confirm the payload is ciphertext, not JSON.
    sample = records[0]
    item = table.get_item(Key={"patient_id": sample["patient_id"],
                               "record_key": sample["record_key"]})["Item"]
    stored = bytes(item["payload"].value)
    assert not stored.lstrip().startswith(b"{"), "payload was stored as plain text!"
    print(f"Check: {sample['patient_id']} {sample['record_key']} payload is "
          f"{len(stored)} bytes of ciphertext")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--records", default=DEFAULT_RECORDS, help="path to records.json")
    parser.add_argument("--profile", default="riverbend", help="AWS CLI profile")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--dry-run", action="store_true", help="check the file only, no AWS calls")
    args = parser.parse_args()

    records = load_records(args.records)
    patients = {r["patient_id"] for r in records}
    by_type = Counter(r["record_type"] for r in records)
    print(f"{len(records)} records for {len(patients)} patients: "
          + ", ".join(f"{t}={n}" for t, n in sorted(by_type.items())))

    if args.dry_run:
        print("Dry run: all checks passed, nothing written.")
        return
    seed(records, args.profile, args.region)
    print(f"Done: {len(records)} encrypted records in {TABLE_NAME}.")


if __name__ == "__main__":
    main()
