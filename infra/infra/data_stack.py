"""Data side (Carlos): the locked boxes that hold patient records.

  1. KMS key       - the lock. Every record is encrypted with it.
  2. DynamoDB table - the shelf the locked boxes sit on.
  3. Reader role    - the only identity allowed to open a box, and only boxes
                      stamped with the same patient ID as its session tag.
  4. Tool Lambda    - get_my_records. Holds NO keys itself: it can only assume
                      the reader role, tagged with the patient ID the Gateway
                      interceptor stamped from the login token.

Later steps add: the honeytoken alarm and CloudTrail.

How a record gets locked (the seed script does this):
    kms.encrypt(KeyId=key, Plaintext=record,
                EncryptionContext={"patient_id": "P007"})
The encryption context is a label sealed into the ciphertext. Decrypt only
works if the caller supplies the same label, and our policies only allow
the label that matches the caller's session tag.
"""
from pathlib import Path

from aws_cdk import CfnOutput, Duration, RemovalPolicy, Stack
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from constructs import Construct

TABLE_NAME = "riverbend-patient-records"
KEY_ALIAS = "alias/riverbend-patient-records"
READER_ROLE_NAME = "riverbend-patient-reader"
TOOL_FUNCTION_NAME = "riverbend-records-tool"
TOOL_ROLE_NAME = "riverbend-records-tool"

TOOL_CODE = str(Path(__file__).resolve().parents[2] / "lambda" / "records_tool")

# The session tag that says "this session is acting for patient X".
# ${...} is an IAM policy variable: AWS fills it in at request time with the
# value of the caller's patient_id session tag.
SESSION_PATIENT_ID = "${aws:PrincipalTag/patient_id}"

# IAM users allowed to assume the reader role by hand, for the decrypt proof
# (own record works, P007 denied). Whoever is listed here can pick ANY patient_id
# tag, so empty this list before the final demo if the proof is no longer needed.
PROOF_USERS = ["carlvibecode"]


class DataStack(Stack):

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # Built from the fixed name (not role.role_arn) so the key policy and
        # the role don't depend on each other in a loop.
        reader_role_arn = self.format_arn(
            service="iam", region="", resource="role", resource_name=READER_ROLE_NAME
        )

        # --- 1. The lock: KMS key ------------------------------------------
        # A customer managed key, so WE write its policy (with an AWS managed
        # key, AWS decides who can use it).
        key = kms.Key(
            self,
            "PatientRecordsKey",
            alias=KEY_ALIAS,
            description="Encrypts each Riverbend patient record. Decrypt needs a matching patient_id.",
            enable_key_rotation=True,
            pending_window=Duration.days(7),  # shortest allowed wait before deletion
            removal_policy=RemovalPolicy.DESTROY,  # hackathon: OK to delete
        )

        # The default key policy lets IAM decide who may use the key, which
        # means any account admin could decrypt every record. This statement
        # overrides that for Decrypt only: nobody can decrypt except a session
        # of the reader role. A Deny beats any Allow, even an admin's.
        # Admins can still manage the key (and fix this policy), so we can't
        # lock ourselves out.
        key.add_to_resource_policy(
            iam.PolicyStatement(
                sid="OnlyTheReaderRoleCanDecrypt",
                effect=iam.Effect.DENY,
                principals=[iam.AnyPrincipal()],
                actions=["kms:Decrypt"],
                resources=["*"],
                conditions={"ArnNotEquals": {"aws:PrincipalArn": reader_role_arn}},
            )
        )

        # --- 2. The shelf: DynamoDB table ----------------------------------
        # One item per record. Partition key = whose record, sort key = which
        # record, e.g. ("P007", "medications#M001"). Only the `payload`
        # attribute is encrypted with our key; patient_id and record_key stay
        # readable so the table can look records up.
        table = dynamodb.Table(
            self,
            "PatientRecords",
            table_name=TABLE_NAME,
            partition_key=dynamodb.Attribute(name="patient_id", type=dynamodb.AttributeType.STRING),
            sort_key=dynamodb.Attribute(name="record_key", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,  # pay per read/write, ~$0 at our size
            removal_policy=RemovalPolicy.DESTROY,  # hackathon: data is fake and re-seedable
        )
        # The table also has AWS's own at-rest encryption (always on). That
        # protects the disk, not the patient: anyone with table read access
        # sees plaintext. Our KMS layer is what protects patient from patient.

        # --- 3a. The tool Lambda's own identity -----------------------------
        # Deliberately powerless: it can't read the table or use the key. All it
        # can do is ask for a reader-role session tagged with one patient ID.
        # (The key policy above would block its Decrypt anyway; this keeps the
        # role clean so nobody "fixes" a deny by granting it.)
        tool_role = iam.Role(
            self,
            "RecordsToolRole",
            role_name=TOOL_ROLE_NAME,
            description="Execution role for the records tool. No data access of its own.",
            assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
        )
        tool_logs = logs.LogGroup(
            self,
            "RecordsToolLogs",
            log_group_name=f"/aws/lambda/{TOOL_FUNCTION_NAME}",
            retention=logs.RetentionDays.ONE_WEEK,
            removal_policy=RemovalPolicy.DESTROY,
        )
        # Write its own log lines, nothing else in CloudWatch Logs.
        tool_logs.grant_write(tool_role)
        tool_role.add_to_policy(
            iam.PolicyStatement(
                sid="BecomeTheReaderForOnePatient",
                actions=["sts:AssumeRole", "sts:TagSession"],
                resources=[reader_role_arn],
            )
        )

        # --- 3b. The only key-holder: reader role --------------------------
        # Whoever assumes this role must attach a patient_id session tag, e.g.
        # patient_id=P001. Every permission below is scoped to that tag.
        proof_users = [
            iam.ArnPrincipal(self.format_arn(service="iam", region="", resource="user", resource_name=u))
            for u in PROOF_USERS
        ]
        reader_role = iam.Role(
            self,
            "PatientReaderRole",
            role_name=READER_ROLE_NAME,
            description="Reads and decrypts ONE patient's records: the one in the patient_id session tag.",
            # Trust policy: who may assume the role. with_session_tags() adds
            # sts:TagSession, which is required to pass the patient_id tag.
            # The condition refuses any session that doesn't carry a
            # patient_id tag shaped like P + 3 characters.
            assumed_by=iam.CompositePrincipal(iam.ArnPrincipal(tool_role.role_arn), *proof_users)
            .with_conditions({"StringLike": {"aws:RequestTag/patient_id": "P???"}})
            .with_session_tags(),
            max_session_duration=Duration.hours(1),
        )

        # Lock A, DynamoDB: may only READ items whose partition key equals the
        # session's patient_id. No PutItem/UpdateItem/DeleteItem: read only.
        reader_role.add_to_policy(
            iam.PolicyStatement(
                sid="ReadOnlyOwnRows",
                actions=["dynamodb:GetItem", "dynamodb:Query"],
                resources=[table.table_arn],
                conditions={
                    "ForAllValues:StringEquals": {"dynamodb:LeadingKeys": [SESSION_PATIENT_ID]}
                },
            )
        )

        # Lock B, KMS: may only decrypt ciphertext whose sealed-in patient_id
        # equals the session's patient_id. This is the headline lock: even if
        # someone hands this session P007's ciphertext, KMS says no.
        reader_role.add_to_policy(
            iam.PolicyStatement(
                sid="DecryptOwnRecordsOnly",
                actions=["kms:Decrypt"],
                resources=[key.key_arn],
                conditions={
                    "StringEquals": {"kms:EncryptionContext:patient_id": SESSION_PATIENT_ID}
                },
            )
        )

        # --- 4. The tool Lambda: get_my_records ----------------------------
        # The Gateway target (Steve's agent stack) points at this function.
        # Contract: event = {"record_type": ..., "patient_id": <stamped from the
        # login token by the interceptor>}. See lambda/records_tool/handler.py.
        records_tool = lambda_.Function(
            self,
            "RecordsTool",
            function_name=TOOL_FUNCTION_NAME,
            description="get_my_records: one record type for the logged-in patient only.",
            runtime=lambda_.Runtime.PYTHON_3_13,
            handler="handler.handler",
            code=lambda_.Code.from_asset(TOOL_CODE, exclude=["__pycache__", "*.pyc"]),
            role=tool_role,
            log_group=tool_logs,
            timeout=Duration.seconds(15),
            memory_size=256,
            environment={
                "TABLE_NAME": table.table_name,
                "KEY_ARN": key.key_arn,
                "READER_ROLE_ARN": reader_role_arn,
            },
        )

        # --- Outputs: values other scripts read after deploy ---------------
        CfnOutput(self, "TableName", value=table.table_name)
        CfnOutput(self, "KeyArn", value=key.key_arn)
        CfnOutput(self, "ReaderRoleArn", value=reader_role.role_arn)
        CfnOutput(self, "RecordsToolArn", value=records_tool.function_arn)
        CfnOutput(self, "RecordsToolName", value=records_tool.function_name)

        # Kept on the stack so app.py can hand them to other stacks.
        self.table = table
        self.key = key
        self.reader_role = reader_role
        self.records_tool = records_tool
