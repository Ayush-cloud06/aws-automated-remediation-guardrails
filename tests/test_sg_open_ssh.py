import boto3
import pytest

from conftest import REGION, config_event, evaluation, invoke, load_handler

h = load_handler("sg_open_ssh")


@pytest.fixture
def ec2(aws):
    return boto3.client("ec2", region_name=REGION)


def group(ec2, permissions, tags=None):
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    gid = ec2.create_security_group(GroupName="g", Description="test", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=permissions)
    if tags:
        ec2.create_tags(Resources=[gid], Tags=[{"Key": k, "Value": v} for k, v in tags.items()])
    return gid


def ingress(ec2, gid):
    return ec2.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]["IpPermissions"]


def tcp(from_port, to_port, v4=(), v6=()):
    return {"IpProtocol": "tcp", "FromPort": from_port, "ToPort": to_port,
            "IpRanges": [{"CidrIp": c} for c in v4], "Ipv6Ranges": [{"CidrIpv6": c} for c in v6]}


def test_only_public_ssh_is_revoked(ec2, alerts, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    gid = group(ec2, [tcp(22, 22, v4=["0.0.0.0/0", "10.0.0.0/8"], v6=["::/0"]), tcp(443, 443, v4=["0.0.0.0/0"])])
    entry = invoke(h, config_event("AWS::EC2::SecurityGroup", gid))
    assert entry["outcome"] == "remediated"
    remaining = {(p["FromPort"], r["CidrIp"]) for p in ingress(ec2, gid) for r in p.get("IpRanges", [])}
    assert remaining == {(22, "10.0.0.0/8"), (443, "0.0.0.0/0")}
    assert all(not p.get("Ipv6Ranges") for p in ingress(ec2, gid))
    assert alerts()[0]["outcome"] == "remediated"


def test_dry_run_leaves_rules_in_place(ec2, alerts):
    gid = group(ec2, [tcp(22, 22, v4=["0.0.0.0/0"])])
    entry = h.remediate(gid)
    assert entry["outcome"] == "would_remediate"
    assert len(ingress(ec2, gid)) == 1


def test_wide_range_covering_ssh_is_revoked_and_flagged(ec2, alerts, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    gid = group(ec2, [tcp(0, 65535, v4=["0.0.0.0/0"])])
    entry = h.remediate(gid)
    assert entry["wide_rules"] == 1
    assert ingress(ec2, gid) == []


def test_group_without_public_ssh_is_compliant(ec2, alerts):
    gid = group(ec2, [tcp(22, 22, v4=["10.0.0.0/8"]), tcp(443, 443, v4=["0.0.0.0/0"])])
    assert h.remediate(gid)["outcome"] == "already_compliant"
    assert alerts() == []


def test_exempt_group_is_skipped(ec2, alerts, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    gid = group(ec2, [tcp(22, 22, v4=["0.0.0.0/0"])],
                tags={"guardrails:exempt": "true", "guardrails:exempt-reason": "bastion, review 2027-03"})
    assert h.remediate(gid)["outcome"] == "skipped_exempt"
    assert len(ingress(ec2, gid)) == 1


@pytest.mark.parametrize(("perm", "expected"), [
    ({"IpProtocol": "-1"}, True),
    ({"IpProtocol": "tcp", "FromPort": 20, "ToPort": 25}, True),
    ({"IpProtocol": "tcp", "FromPort": 23, "ToPort": 80}, False),
    ({"IpProtocol": "udp", "FromPort": 22, "ToPort": 22}, False),
])
def test_reaches_ssh(perm, expected):
    assert h.reaches_ssh(perm) is expected


def test_all_protocol_rule_is_shaped_without_ports():
    out = h.offending([{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []}])
    assert out == [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []}]


def test_stale_then_repeated_ssh_finding(ec2, alerts, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    gid = group(ec2, [tcp(22, 22, v4=["0.0.0.0/0"])])
    event = config_event("AWS::EC2::SecurityGroup", gid)
    stale = invoke(h, event, pages=[[evaluation(event, "COMPLIANT")]])
    assert stale["outcome"] == "skipped_stale"
    assert ingress(ec2, gid)
    assert alerts() == []
    repaired = invoke(h, event)
    assert repaired["outcome"] == "remediated"
    assert repaired["remaining"] == []
    assert invoke(h, event)["outcome"] == "already_compliant"
    assert alerts() == [repaired]


def test_unverified_revoke_never_reports_success(ec2, alerts, monkeypatch, caplog):
    monkeypatch.setenv("DRY_RUN", "false")
    gid = group(ec2, [tcp(22, 22, v4=["0.0.0.0/0"])])
    monkeypatch.setattr(ec2, "revoke_security_group_ingress", lambda **kwargs: {})
    with pytest.raises(RuntimeError, match="still present"):
        h.remediate(gid, ec2=ec2)
    assert "verification_failed" in caplog.text
    assert alerts() == []
