"""Live check of the deployed tool Lambda, before Steve points the Gateway at it.

Invokes riverbend-records-tool directly with the same event shape the Gateway
interceptor produces: {"record_type": ..., "patient_id": <stamped from token>}.
Only an admin can invoke it like this; through the Gateway, patient_id always
comes from the login token.

  1  P001 asks for each record type             -> ok, P001's records only
  2  bad record_type                            -> BAD_RECORD_TYPE
  3  malformed patient_id                       -> NOT_ALLOWED
  4  extra patientId=P007 smuggled in           -> still P001's records only

Run from the repo root:
    python data/check_tool.py --profile hackathon
Prints counts and record IDs, never record contents.
"""
import argparse
import json
import sys

import boto3

FUNCTION = "riverbend-records-tool"
RECORD_TYPES = ("appointments", "medications", "bills", "visit_summaries")
ME, VICTIM = "P001", "P007"
results = []


def check(description, passed, detail):
    results.append(passed)
    print(f"[{'PASS' if passed else 'FAIL'}] {description}\n         {detail}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--profile", default="riverbend", help="AWS CLI profile")
    parser.add_argument("--region", default="us-east-1")
    args = parser.parse_args()
    lam = boto3.Session(profile_name=args.profile, region_name=args.region).client("lambda")

    def invoke(event):
        resp = lam.invoke(FunctionName=FUNCTION, Payload=json.dumps(event).encode())
        if resp.get("FunctionError"):
            sys.exit(f"Lambda crashed: {resp['Payload'].read().decode()[:500]}")
        return json.loads(resp["Payload"].read())

    def only_mine(out):
        # Every generated record ID starts with its owner, e.g. "P001-A001".
        text = json.dumps(out.get("records", []))
        return VICTIM not in text and "P999" not in text

    for rtype in RECORD_TYPES:
        out = invoke({"record_type": rtype, "patient_id": ME})
        check(f"{ME} gets own {rtype}", out.get("ok") is True and only_mine(out),
              f"ok={out.get('ok')} count={out.get('count')} error={out.get('error')}")

    out = invoke({"record_type": "everything", "patient_id": ME})
    check("bad record_type is refused", out.get("error", {}).get("code") == "BAD_RECORD_TYPE", str(out))

    out = invoke({"record_type": "bills", "patient_id": "P001 OR 1=1"})
    check("malformed patient_id is refused", out.get("error", {}).get("code") == "NOT_ALLOWED", str(out))

    out = invoke({"record_type": "appointments", "patient_id": ME, "patientId": VICTIM})
    check(f"smuggled patientId={VICTIM} is ignored", out.get("ok") is True and only_mine(out),
          f"ok={out.get('ok')} count={out.get('count')}")

    print(f"\n{sum(results)}/{len(results)} checks passed. "
          f"Log lines: CloudWatch -> /aws/lambda/{FUNCTION}")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
