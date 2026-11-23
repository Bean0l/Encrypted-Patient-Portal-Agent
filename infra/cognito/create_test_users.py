"""Create the 5 fake test patient logins in the riverbend-patients user pool.

Run from infra/:  python cognito/create_test_users.py
Uses the `hackathon` AWS profile. Asks for one password (hidden) for all 5 users,
so no password is ever stored in code. Safe to re-run: existing users are skipped.

Never add P999 here. It's the honeytoken; nobody should be able to log in as it.
"""
import getpass

import boto3

PROFILE = "hackathon"
REGION = "us-east-1"
STACK = "riverbend-agent"

# From data/TEST_PATIENTS.md (Carlos's generator). All fake, example.com emails.
TEST_PATIENTS = [
    ("P001", "owen.kowalski@example.com"),
    ("P002", "yara.quintero@example.com"),
    ("P003", "grace.holloway@example.com"),
    ("P004", "celia.abernathy@example.com"),
    ("P007", "john.smith@example.com"),
]


def stack_output(session, key):
    cfn = session.client("cloudformation")
    outputs = cfn.describe_stacks(StackName=STACK)["Stacks"][0]["Outputs"]
    return next(o["OutputValue"] for o in outputs if o["OutputKey"] == key)


def main():
    session = boto3.Session(profile_name=PROFILE, region_name=REGION)
    pool_id = stack_output(session, "UserPoolId")
    idp = session.client("cognito-idp")

    print("Password rules: 8+ chars, upper, lower, number, symbol.")
    password = getpass.getpass("Password for all 5 test users: ")
    if password != getpass.getpass("Type it again: "):
        raise SystemExit("Passwords don't match.")

    for patient_id, email in TEST_PATIENTS:
        try:
            idp.admin_create_user(
                UserPoolId=pool_id,
                Username=email,
                UserAttributes=[
                    {"Name": "email", "Value": email},
                    {"Name": "email_verified", "Value": "true"},
                    {"Name": "custom:patient_id", "Value": patient_id},
                ],
                MessageAction="SUPPRESS",  # don't email fake addresses
            )
        except idp.exceptions.UsernameExistsException:
            print(f"skip    {patient_id}  {email}  (already exists)")
            continue
        idp.admin_set_user_password(
            UserPoolId=pool_id, Username=email, Password=password, Permanent=True
        )
        print(f"created {patient_id}  {email}")


if __name__ == "__main__":
    main()
