import aws_cdk as cdk

from infra.agent_stack import AgentStack
from infra.data_stack import DataStack


def test_stacks_synthesize():
    app = cdk.App()
    DataStack(app, "riverbend-data")
    AgentStack(app, "riverbend-agent")
    app.synth()
