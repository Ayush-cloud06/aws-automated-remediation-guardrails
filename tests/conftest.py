import importlib.util
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import boto3
import pytest
from botocore.stub import Stubber
from moto import mock_aws

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lambdas" / "common"))
REGION = "eu-central-1"


def load_handler(name: str):
    """Each function ships as handler.py, so load them under distinct module names."""
    spec = importlib.util.spec_from_file_location(f"{name}_handler", ROOT / "lambdas" / name / "handler.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(autouse=True)
def aws_env(monkeypatch):
    for key in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SECURITY_TOKEN", "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(key, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    monkeypatch.delenv("DRY_RUN", raising=False)
    monkeypatch.delenv("SNS_TOPIC_ARN", raising=False)


@pytest.fixture
def aws():
    with mock_aws():
        yield


@pytest.fixture
def alerts(aws, monkeypatch):
    """An SNS topic with an SQS subscriber, so tests can read what was published."""
    sns = boto3.client("sns", region_name=REGION)
    sqs = boto3.client("sqs", region_name=REGION)
    topic = sns.create_topic(Name="security-alerts")["TopicArn"]
    queue_url = sqs.create_queue(QueueName="alerts")["QueueUrl"]
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn, Attributes={"RawMessageDelivery": "true"})
    monkeypatch.setenv("SNS_TOPIC_ARN", topic)

    def received():
        msgs = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10).get("Messages", [])
        return [json.loads(m["Body"]) for m in msgs]

    return received


def config_event(resource_type: str, resource_id: str, status: str = "NON_COMPLIANT") -> dict:
    return {
        "id": "example-config-event",
        "source": "aws.config",
        "detail-type": "Config Rules Compliance Change",
        "detail": {
            "configRuleName": "restricted-ssh"
            if resource_type == "AWS::EC2::SecurityGroup"
            else "s3-bucket-public-read-prohibited",
            "resourceType": resource_type,
            "resourceId": resource_id,
            "newEvaluationResult": {"complianceType": status},
        },
    }


def evaluation(event, status="NON_COMPLIANT"):
    detail = event["detail"]
    return {
        "EvaluationResultIdentifier": {
            "EvaluationResultQualifier": {
                "ConfigRuleName": detail["configRuleName"],
                "ResourceType": detail["resourceType"],
                "ResourceId": detail["resourceId"],
            },
        },
        "ComplianceType": status,
        "ResultRecordedTime": datetime(2026, 12, 1, tzinfo=UTC),
    }


def invoke(handler, event, *, pages=None, error=None):
    """Stub only Config. The handlers still use moto for the resource and SNS."""
    config = boto3.client("config", region_name=REGION)
    request = {"ResourceType": event["detail"]["resourceType"], "ResourceId": event["detail"]["resourceId"]}
    operation = "get_compliance_details_by_resource"
    with Stubber(config) as stub:
        if error:
            stub.add_client_error(operation, error, expected_params=request)
        else:
            pages = pages or [[evaluation(event)]]
            for i, results in enumerate(pages):
                response = {"EvaluationResults": results}
                if i < len(pages) - 1:
                    response["NextToken"] = str(i + 1)
                stub.add_response(operation, response, request)
                request = {**request, "NextToken": str(i + 1)}
        entry = handler.lambda_handler(event, None, config=config)
        stub.assert_no_pending_responses()
        return entry
