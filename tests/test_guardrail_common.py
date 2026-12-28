import pytest

import guardrail
from conftest import config_event


@pytest.mark.parametrize(("value", "expected"), [(None, True), ("true", True), ("FALSE", False), ("false", False),
                                                 ("no", True), ("", True)])
def test_dry_run_is_the_default_and_fails_safe(monkeypatch, value, expected):
    if value is not None:
        monkeypatch.setenv("DRY_RUN", value)
    assert guardrail.dry_run() is expected


def test_exemption_needs_a_reason():
    tags = {"guardrails:exempt": "true", "guardrails:exempt-reason": "static website"}
    assert guardrail.exemption(tags) == "static website"
    assert guardrail.exemption({"guardrails:exempt": "true"}) is None
    assert guardrail.exemption({"guardrails:exempt": "true", "guardrails:exempt-reason": "  "}) is None
    assert guardrail.exemption({"guardrails:exempt-reason": "x"}) is None


def test_config_event_is_validated():
    assert guardrail.config_resource(config_event("AWS::S3::Bucket", "b"), "AWS::S3::Bucket") == "b"
    with pytest.raises(ValueError, match="expected"):
        guardrail.config_resource(config_event("AWS::EC2::Instance", "i-1"), "AWS::S3::Bucket")
    with pytest.raises(ValueError, match="NON_COMPLIANT"):
        guardrail.config_resource(config_event("AWS::S3::Bucket", "b", "COMPLIANT"), "AWS::S3::Bucket")
    with pytest.raises(ValueError, match="resourceId"):
        guardrail.config_resource(config_event("AWS::S3::Bucket", ""), "AWS::S3::Bucket")


def test_missing_topic_does_not_crash(caplog):
    guardrail.notify(object(), "subject", {"resource": "x"})
    assert "SNS_TOPIC_ARN not set" in caplog.text
