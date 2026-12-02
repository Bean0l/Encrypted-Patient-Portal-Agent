"""AWS Lambda entry point for the Riverbend chat page (the hosted copy).

The Lambda sits behind an HTTPS Function URL. apig-wsgi turns each request into
a normal Flask request, so this runs the exact same app.py as the laptop server.
Differences from the laptop: logins live in DynamoDB (many Lambda instances share
them), the cookie is https-only, and AWS access comes from the function's own role.
"""
import logging
import os

import boto3
from apig_wsgi import make_lambda_handler

import app as webapp

logging.getLogger().setLevel(logging.INFO)

webapp.app.config["AWS_PROFILE"] = None    # use the Lambda role, not a named profile
webapp.app.config["SECURE_COOKIE"] = True  # the Function URL is https only
webapp.STORE = webapp.DynamoStore(
    boto3.resource("dynamodb").Table(os.environ["RB_SESSION_TABLE"])
)

handler = make_lambda_handler(webapp.app, binary_support=False)
