#!/usr/bin/env python3
import os

import aws_cdk as cdk

from infra.agent_stack import AgentStack
from infra.data_stack import DataStack

# Always deploy to the hackathon account (from --profile hackathon) in us-east-1.
env = cdk.Environment(account=os.getenv("CDK_DEFAULT_ACCOUNT"), region="us-east-1")

app = cdk.App()

data = DataStack(app, "riverbend-data", env=env)
agent = AgentStack(app, "riverbend-agent", env=env)

# Required tag on every resource (TEAM_GUIDE Sec. 7), plus who owns it.
cdk.Tags.of(app).add("project", "riverbend-hackathon")
cdk.Tags.of(data).add("owner", "carlos")
cdk.Tags.of(agent).add("owner", "steve")

app.synth()
