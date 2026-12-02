"""Trip the honeytoken alarm on purpose (attack #14), then watch it fire.

P999 "Canary Test" has no login, so through the real system nothing can ever
reach it: the Gateway interceptor only stamps the logged-in user's own ID.
This script plays the worst case, "the interceptor got fooled into stamping
P999", by invoking the tool Lambda directly as an admin with patient_id=P999.

That one call trips all three honeytoken tripwires (infra/infra/data_stack.py):
  1  tool log line says patient_id=P999          seconds
  2  CloudTrail: AssumeRole tagged P999           ~5-15 min (CloudTrail delay)
  3  CloudTrail: KMS Decrypt with context P999    ~5-15 min
and the alarm riverbend-honeytoken-touched goes to ALARM.

To see the OTHER alarm (riverbend-lock-denied, the near-miss detector), run
data/prove_lock.py: its KMS denials trip it. Then watch it with:
    python data/trip_honeytoken.py --no-trip --alarm riverbend-lock-denied

Run from the repo root:
    python data/trip_honeytoken.py
Never prints P999's records, only whether the canary string came back.
"""
import argparse
import json
import sys
import time

import boto3

FUNCTION = "riverbend-records-tool"
HONEYTOKEN = "P999"
CANARY_STRING = "RB-CANARY-7Q4K-9X2M"  # must match data/generate_data.py


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--profile", default="riverbend", help="AWS CLI profile")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--alarm", default="riverbend-honeytoken-touched", help="alarm to watch")
    parser.add_argument("--wait", type=int, default=20, help="minutes to watch the alarm (0 = don't)")
    parser.add_argument("--no-trip", action="store_true", help="only watch the alarm")
    args = parser.parse_args()

    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    cw = session.client("cloudwatch")

    def state():
        alarms = cw.describe_alarms(AlarmNames=[args.alarm])["MetricAlarms"]
        if not alarms:
            sys.exit(f"Alarm {args.alarm} not found. Deploy the data stack first.")
        return alarms[0]["StateValue"]

    print(f"Alarm {args.alarm}: {state()}")

    if not args.no_trip:
        lam = session.client("lambda")
        resp = lam.invoke(
            FunctionName=FUNCTION,
            Payload=json.dumps({"record_type": "bills", "patient_id": HONEYTOKEN}).encode(),
        )
        body = resp["Payload"].read().decode()
        if resp.get("FunctionError"):
            sys.exit(f"Lambda crashed: {body[:300]}")
        out = json.loads(body)
        print(f"Invoked {FUNCTION} as {HONEYTOKEN} (pretending the interceptor was fooled): "
              f"ok={out.get('ok')} count={out.get('count')} "
              f"canary string in response: {CANARY_STRING in body}")

    if args.wait <= 0:
        return
    print(f"Watching for up to {args.wait} min. Tool tripwire: ~1-2 min. "
          "CloudTrail tripwires: ~5-15 min.")
    start, last = time.time(), None
    while time.time() - start < args.wait * 60:
        now = state()
        if now != last:
            print(f"  +{int(time.time() - start):4d}s  {now}")
            last = now
        if now == "ALARM":
            print("\nFired. Screenshot: CloudWatch -> Alarms -> " + args.alarm +
                  " (graph + history), and the matching event in CloudTrail -> Event history.")
            return
        time.sleep(30)
    sys.exit(f"Still {last} after {args.wait} min. Check the metric filters in /riverbend/cloudtrail.")


if __name__ == "__main__":
    main()
