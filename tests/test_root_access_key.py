import pytest

from conftest import load_handler

h = load_handler("root_access_key")


def event(identity_type="Root", name="CreateAccessKey"):
    return {
        "source": "aws.iam",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventName": name,
            "eventTime": "2026-12-28T10:00:00Z",
            "sourceIPAddress": "198.51.100.7",
            "userIdentity": {"type": identity_type, "accountId": "123456789012"},
            "responseElements": {"accessKey": {"accessKeyId": "AKIAEXAMPLEKEY1234"}},
        },
    }


def test_root_key_creation_alerts_with_suffix_only(alerts):
    entry = h.lambda_handler(event(), None)
    assert entry["outcome"] == "alerted_manual_action_required"
    assert entry["key_id_suffix"] == "1234"
    msg = alerts()[0]
    assert "AKIAEXAMPLEKEY1234" not in str(msg)
    assert msg["source_ip"] == "198.51.100.7"


@pytest.mark.parametrize("bad", [event(identity_type="IAMUser"), event(name="DeleteAccessKey"), {}])
def test_other_events_are_rejected(bad):
    with pytest.raises(ValueError):
        h.lambda_handler(bad, None)
