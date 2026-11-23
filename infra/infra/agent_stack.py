"""Agent side (Steve): Cognito, AgentCore Gateway + Cedar, Guardrails."""
from aws_cdk import CfnOutput, RemovalPolicy, Stack
from aws_cdk import aws_cognito as cognito
from constructs import Construct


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
