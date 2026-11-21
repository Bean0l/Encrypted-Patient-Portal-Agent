"""Agent side (Steve): Cognito, AgentCore Gateway + Cedar, Guardrails."""
from aws_cdk import Stack
from constructs import Construct


class AgentStack(Stack):

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # Steve: agent-side resources go here.
