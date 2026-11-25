"""Agent side (Steve): Cognito, AgentCore Gateway + Cedar, Guardrails."""
from pathlib import Path

from aws_cdk import CfnOutput, Duration, RemovalPolicy, Stack
from aws_cdk import aws_bedrockagentcore as agentcore
from aws_cdk import aws_cognito as cognito
from aws_cdk import aws_lambda as lambda_
from constructs import Construct

GATEWAY_CODE = str(Path(__file__).resolve().parent.parent / "gateway")


class AgentStack(Stack):

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # --- Step 1: Patient login (Cognito) ---------------------------------
        # The patient ID lives ONLY in custom:patient_id, set once by an admin.
        # Three locks keep anyone else from setting or changing it:
        #   1. self sign-up is off (only an admin creates users)
        #   2. the attribute is immutable (can't change after creation)
        #   3. the app client can't write it (not in write_attributes)
        user_pool = cognito.UserPool(
            self,
            "PatientPool",
            user_pool_name="riverbend-patients",
            self_sign_up_enabled=False,
            sign_in_aliases=cognito.SignInAliases(email=True),
            custom_attributes={
                "patient_id": cognito.StringAttribute(
                    min_len=4, max_len=4, mutable=False
                ),
            },
            account_recovery=cognito.AccountRecovery.EMAIL_ONLY,
            removal_policy=RemovalPolicy.DESTROY,  # hackathon: OK to delete
        )

        client = user_pool.add_client(
            "PortalClient",
            user_pool_client_name="riverbend-portal",
            generate_secret=False,
            auth_flows=cognito.AuthFlow(user_password=True, user_srp=True),
            # The app may READ patient_id (so it shows up in the ID token)...
            read_attributes=cognito.ClientAttributes()
            .with_standard_attributes(email=True, email_verified=True)
            .with_custom_attributes("patient_id"),
            # ...but may only WRITE the display name. Never leave this unset:
            # if it's unset, Cognito lets the app write every attribute.
            write_attributes=cognito.ClientAttributes().with_standard_attributes(
                fullname=True
            ),
        )

        CfnOutput(self, "UserPoolId", value=user_pool.user_pool_id)
        CfnOutput(self, "UserPoolClientId", value=client.user_pool_client_id)

        # --- Step 5: Gateway stamps the patient ID from the token (spike) ----
        # Interceptor = the guard. Runs before every tool call, looks up the
        # logged-in user's patient_id in Cognito, overwrites the tool argument.
        interceptor_fn = lambda_.Function(
            self,
            "GatewayInterceptor",
            function_name="riverbend-gateway-interceptor",
            runtime=lambda_.Runtime.PYTHON_3_13,
            handler="interceptor.handler",
            code=lambda_.Code.from_asset(GATEWAY_CODE),
            timeout=Duration.seconds(10),
            environment={"USER_POOL_ID": user_pool.user_pool_id},
        )
        # Read-only: it may look users up, never change them.
        user_pool.grant(interceptor_fn, "cognito-idp:AdminGetUser")

        # Stand-in tool. Carlos's real records Lambda replaces this later.
        echo_fn = lambda_.Function(
            self,
            "EchoTool",
            function_name="riverbend-echo-tool",
            runtime=lambda_.Runtime.PYTHON_3_13,
            handler="echo_tool.handler",
            code=lambda_.Code.from_asset(GATEWAY_CODE),
            timeout=Duration.seconds(10),
        )

        gateway = agentcore.Gateway(
            self,
            "ToolGateway",
            gateway_name="riverbend-gateway",
            description="Riverbend tools. Patient ID comes only from the login token.",
            # Only tokens from OUR pool and OUR app client get in.
            authorizer_configuration=agentcore.GatewayAuthorizer.using_cognito(
                user_pool=user_pool,
                allowed_clients=[client],
            ),
            interceptor_configurations=[
                # pass_request_headers=True so the guard can see the token.
                agentcore.LambdaInterceptor.for_request(
                    interceptor_fn, pass_request_headers=True
                ),
            ],
        )

        # The tool the model sees. NOTE: there is NO patient_id field.
        # The model can only choose WHICH kind of record, never WHOSE.
        gateway.add_lambda_target(
            "RecordsTarget",
            gateway_target_name="records",
            description="Reads the logged-in patient's own records.",
            lambda_function=echo_fn,
            tool_schema=agentcore.ToolSchema.from_inline(
                [
                    agentcore.ToolDefinition(
                        name="get_my_records",
                        description="Get the logged-in patient's own records of one type.",
                        input_schema=agentcore.SchemaDefinition(
                            type=agentcore.SchemaDefinitionType.OBJECT,
                            properties={
                                "record_type": agentcore.SchemaDefinition(
                                    type=agentcore.SchemaDefinitionType.STRING,
                                    description="One of: appointments, medications, "
                                    "bills, visit_summaries",
                                ),
                            },
                            required=["record_type"],
                        ),
                    )
                ]
            ),
        )

        CfnOutput(self, "GatewayUrl", value=gateway.gateway_url or "")
