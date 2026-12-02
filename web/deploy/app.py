#!/usr/bin/env python3
"""CDK app for the hosted Riverbend chat page. Deploys ONE stack: riverbend-web.

From web/deploy/ (with infra/.venv active):
    cdk deploy --profile riverbend
    cdk destroy --profile riverbend     # take it down after judging
"""
import os

import aws_cdk as cdk

from bundle import build
from web_stack import WebStack

code_dir, deps_dir = build()

app = cdk.App()
WebStack(
    app, "riverbend-web",
    code_dir=code_dir,
    deps_dir=deps_dir,
    env=cdk.Environment(account=os.environ.get("CDK_DEFAULT_ACCOUNT"), region="us-east-1"),
    description="Riverbend chat web page (Lambda Function URL). Separate from riverbend-agent/data.",
)
app.synth()
