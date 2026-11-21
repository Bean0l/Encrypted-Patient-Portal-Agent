"""Data side (Carlos): KMS, DynamoDB, reader role, tool Lambda, honeytoken alarm, CloudTrail."""
from aws_cdk import Stack
from constructs import Construct


class DataStack(Stack):

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # Carlos: data-side resources go here.
