"""CDK stack for the hosted Riverbend chat page: riverbend-web.

    Browser --https--> Lambda Function URL --> riverbend-web Lambda (web/app.py)
                                                 |-- DynamoDB riverbend-web-sessions (logins)
                                                 '-- agent/chat.py -> Guardrails, harness, Gateway

This stack is separate from infra/ (Steve's agent stack and the data stack) and
changes nothing there. It can be deleted on its own: cdk destroy.

What the Lambda may do (and nothing else):
  - read/write its own sessions table
  - read the riverbend-agent stack's outputs (chat.py looks up the harness, Gateway, Guardrail)
  - invoke the riverbend harness and apply the Guardrail
It has NO access to the patient records table or the KMS key. Records are only
reached through the Gateway, with the logged-in patient's own token.
"""
from aws_cdk import (
    CfnOutput,
    Duration,
    RemovalPolicy,
    Stack,
    aws_dynamodb as dynamodb,
    aws_iam as iam,
    aws_lambda as lambda_,
    aws_logs as logs,
)
from constructs import Construct

AGENT_STACK = "riverbend-agent"
HARNESS_NAME = "riverbend_agent"
FUNCTION_NAME = "riverbend-web"
TABLE_NAME = "riverbend-web-sessions"


class WebStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, *, code_dir: str, deps_dir: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)

        # Logins (one row per browser). Rows delete themselves when the Cognito
        # tokens expire (TTL), and the table holds nothing worth keeping.
        table = dynamodb.Table(
            self, "Sessions",
            table_name=TABLE_NAME,
            partition_key=dynamodb.Attribute(name="k", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            time_to_live_attribute="ttl",
            removal_policy=RemovalPolicy.DESTROY,
        )

        # Flask, apig-wsgi, and a boto3 new enough to call the harness.
        deps = lambda_.LayerVersion(
            self, "Deps",
            code=lambda_.Code.from_asset(deps_dir),
            compatible_runtimes=[lambda_.Runtime.PYTHON_3_13],
            compatible_architectures=[lambda_.Architecture.X86_64],
            description="Riverbend web: flask, apig-wsgi, boto3",
        )

        log_group = logs.LogGroup(
            self, "Logs",
            log_group_name=f"/aws/lambda/{FUNCTION_NAME}",
            retention=logs.RetentionDays.ONE_WEEK,
            removal_policy=RemovalPolicy.DESTROY,
        )

        fn = lambda_.Function(
            self, "Web",
            function_name=FUNCTION_NAME,
            description="Riverbend chat page (web/app.py) behind an HTTPS Function URL",
            runtime=lambda_.Runtime.PYTHON_3_13,
            architecture=lambda_.Architecture.X86_64,
            handler="lambda_handler.handler",
            code=lambda_.Code.from_asset(code_dir),
            layers=[deps],
            memory_size=512,
            # One question can take a while (fresh harness session + tool rounds).
            timeout=Duration.minutes(5),
            environment={"RB_SESSION_TABLE": table.table_name},
            log_group=log_group,
        )

        fn.add_to_role_policy(iam.PolicyStatement(
            sid="Sessions",
            actions=["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"],
            resources=[table.table_arn],
        ))
        fn.add_to_role_policy(iam.PolicyStatement(
            sid="ReadAgentStackOutputs",
            actions=["cloudformation:DescribeStacks"],
            resources=[f"arn:aws:cloudformation:{self.region}:{self.account}:stack/{AGENT_STACK}/*"],
        ))
        fn.add_to_role_policy(iam.PolicyStatement(
            sid="InvokeHarness",
            # InvokeHarness runs on AgentCore Runtime, so AWS checks both actions
            # against the harness ARN (found live: InvokeHarness alone was denied).
            actions=["bedrock-agentcore:InvokeHarness", "bedrock-agentcore:InvokeAgentRuntime"],
            resources=[f"arn:aws:bedrock-agentcore:{self.region}:{self.account}:harness/{HARNESS_NAME}-*"],
        ))
        fn.add_to_role_policy(iam.PolicyStatement(
            sid="ApplyGuardrail",
            actions=["bedrock:ApplyGuardrail"],
            resources=[f"arn:aws:bedrock:{self.region}:{self.account}:guardrail/*"],
        ))

        # Public HTTPS URL. Anyone can load the page; only Cognito logins can chat.
        url = fn.add_function_url(auth_type=lambda_.FunctionUrlAuthType.NONE)

        CfnOutput(self, "WebUrl", value=url.url)
        CfnOutput(self, "SessionsTable", value=table.table_name)
