import json
from datetime import datetime, timezone

import boto3
import pytest
from moto import mock_aws

import aws_checks as ac

NOW = datetime(2026, 12, 31, tzinfo=timezone.utc)


def rule(cidr="0.0.0.0/0", protocol="tcp", first=22, last=22):
    r = {"IpProtocol": protocol, "IpRanges": [{"CidrIp": cidr}], "Ipv6Ranges": []}
    return r if protocol == "-1" else {**r, "FromPort": first, "ToPort": last}


def row(user="sam", **changes):
    base = {"user": user, "password_enabled": "false", "password_last_used": "N/A",
            "password_last_changed": "N/A", "mfa_active": "false"}
    for n in "12":
        base |= {f"access_key_{n}_active": "false", f"access_key_{n}_last_used_date": "N/A",
                 f"access_key_{n}_last_rotated": "N/A"}
    return base | changes


@pytest.mark.parametrize("given, expected", [
    (rule(), ["SSH (22)"]),
    (rule(first=3389, last=3389), ["RDP (3389)"]),
    (rule(first=0, last=65535), ["SSH (22)", "RDP (3389)"]),
    (rule(protocol="-1"), ["all traffic"]),
    (rule(first=443, last=443), []),
    (rule(cidr="10.0.0.0/8"), []),
    (rule(protocol="udp"), []),
])
def test_exposed_services(given, expected):
    assert ac.exposed_services(given) == expected


def test_ipv6_anywhere_counts():
    r = {**rule(), "IpRanges": [], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}
    assert ac.exposed_services(r) == ["SSH (22)"]


def test_unused_and_recent_credentials():
    rows = [
        row("old", password_enabled="true", password_last_used="2026-01-10T00:00:00+00:00"),
        row("recent", password_enabled="true", password_last_used="2026-12-20T00:00:00+00:00"),
        row("never", access_key_1_active="true", access_key_1_last_rotated="2026-02-01T00:00:00+00:00"),
        row("new", access_key_1_active="true", access_key_1_last_rotated="2026-12-30T00:00:00+00:00"),
    ]
    assert [f.resource for f in ac.check_unused_credentials(rows, 90, NOW)] == ["old", "never"]


def test_root_access_key_is_always_reported():
    found = ac.check_unused_credentials([row(ac.ROOT, access_key_1_active="true")], 90, NOW)
    assert [f.check for f in found] == ["root-access-key"]


def test_mfa():
    rows = [row("console", password_enabled="true"),
            row("safe", password_enabled="true", mfa_active="true"),
            row("keys-only"),
            row(ac.ROOT, password_enabled="not_supported")]
    assert [f.resource for f in ac.check_mfa(rows)] == ["console", ac.ROOT]
    assert ac.check_mfa([row(ac.ROOT, password_enabled="false")]) == []


@pytest.fixture
def session(monkeypatch):
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(name, "testing")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    with mock_aws():
        yield boto3.Session(region_name="us-east-1")


def test_whole_run_against_a_simulated_account(session):
    ec2 = session.client("ec2")
    group = ec2.create_security_group(GroupName="web", Description="test")["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])

    s3 = session.client("s3")
    for name in ("open-bucket", "blocked-bucket"):
        s3.create_bucket(Bucket=name)
    s3.delete_public_access_block(Bucket="open-bucket")
    s3.put_bucket_policy(Bucket="open-bucket", Policy=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*",
        "Action": "s3:GetObject", "Resource": "arn:aws:s3:::open-bucket/*"}]}))
    s3.put_public_access_block(Bucket="blocked-bucket", PublicAccessBlockConfiguration={
        name: True for name in ac.S3_SETTINGS})

    iam = session.client("iam")
    iam.create_user(UserName="sam")
    iam.create_login_profile(UserName="sam", Password="Example-Only-1!")

    findings, errors = ac.run_checks(session, ["us-east-1"], 90)
    assert errors == []
    seen = {(f.check, f.resource.split("/")[-1].split(" ")[0]) for f in findings}
    assert ("open-security-group", group) in seen
    assert ("s3-public-access", "open-bucket") in seen
    assert ("s3-public-access", "blocked-bucket") not in seen
    assert ("missing-mfa", "sam") in seen


def test_account_wide_block_covers_every_bucket(session):
    session.client("s3").create_bucket(Bucket="any")
    account = session.client("sts").get_caller_identity()["Account"]
    control = session.client("s3control")
    control.put_public_access_block(AccountId=account, PublicAccessBlockConfiguration={
        name: True for name in ac.S3_SETTINGS})
    assert ac.check_s3(session.client("s3"), control, account) == []


def test_a_failed_check_is_reported_and_the_rest_still_run(session, monkeypatch):
    def refuse(*_):
        raise PermissionError("no access")
    monkeypatch.setattr(ac, "check_s3", refuse)
    _, errors = ac.run_checks(session, ["us-east-1"], 90)
    assert len(errors) == 1 and errors[0].startswith("S3 public access")
