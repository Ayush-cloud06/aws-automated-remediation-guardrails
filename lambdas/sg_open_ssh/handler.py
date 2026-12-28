"""Corrective control: revoke SSH ingress from the internet.

Trigger: AWS Config rule restricted-ssh (INCOMING_SSH_DISABLED) reports NON_COMPLIANT.
Only the public CIDRs of rules that reach port 22 are revoked. A wide rule (for
example 0-65535 from 0.0.0.0/0) is revoked as a whole, because AWS cannot remove
one port from a range; the alert says so, so the owner can re-add what they need.
"""
from __future__ import annotations

import boto3

import guardrail

CONTROL = "EC2_OPEN_SSH"
PORT = 22
PUBLIC_V4 = "0.0.0.0/0"
PUBLIC_V6 = "::/0"


def reaches_ssh(permission: dict) -> bool:
    protocol = str(permission.get("IpProtocol"))
    if protocol == "-1":
        return True
    if protocol not in ("tcp", "6"):
        return False
    return permission.get("FromPort", 0) <= PORT <= permission.get("ToPort", 65535)


def offending(permissions: list[dict]) -> list[dict]:
    """The public part of every rule that reaches port 22, shaped for revoke_security_group_ingress."""
    result = []
    for p in permissions:
        if not reaches_ssh(p):
            continue
        v4 = [r for r in p.get("IpRanges", []) if r.get("CidrIp") == PUBLIC_V4]
        v6 = [r for r in p.get("Ipv6Ranges", []) if r.get("CidrIpv6") == PUBLIC_V6]
        if not (v4 or v6):
            continue
        perm = {"IpProtocol": p["IpProtocol"], "IpRanges": v4, "Ipv6Ranges": v6}
        if p["IpProtocol"] != "-1":
            perm["FromPort"], perm["ToPort"] = p["FromPort"], p["ToPort"]
        result.append(perm)
    return result


def remediate(group_id: str, ec2=None, sns=None) -> dict:
    ec2 = ec2 or boto3.client("ec2")
    sns = sns or boto3.client("sns")

    group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    reason = guardrail.exemption(guardrail.tags_to_dict(group.get("Tags")))
    if reason:
        entry = guardrail.record(CONTROL, group_id, "skipped_exempt", reason=reason)
        guardrail.notify(sns, f"Guardrail skipped (exempt): open SSH on {group_id}", entry)
        return entry

    to_revoke = offending(group.get("IpPermissions", []))
    if not to_revoke:
        return guardrail.record(CONTROL, group_id, "already_compliant")

    wide = [p for p in to_revoke if p["IpProtocol"] == "-1" or p["FromPort"] != p["ToPort"]]
    if guardrail.dry_run():
        entry = guardrail.record(CONTROL, group_id, "would_remediate", revoke=to_revoke, wide_rules=len(wide))
    else:
        ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=to_revoke)
        entry = guardrail.record(CONTROL, group_id, "remediated", revoked=to_revoke, wide_rules=len(wide))
    guardrail.notify(sns, f"Guardrail {entry['outcome']}: open SSH on {group_id}", entry)
    return entry


def lambda_handler(event, context):
    group_id = guardrail.config_resource(event, "AWS::EC2::SecurityGroup")
    return remediate(group_id)
