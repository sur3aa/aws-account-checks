import json
from datetime import datetime, timezone

import boto3
import pytest
from botocore.exceptions import ClientError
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
    (rule(cidr="128.0.0.0/1"), ["SSH (22)"]),    # half the internet, and its other half is often the next rule
    (rule(cidr="203.0.113.0/24"), []),
])
def test_exposed_services(given, expected):
    assert ac.exposed_services(given) == expected


@pytest.mark.parametrize("cidr, expected", [
    ("::/0", ["SSH (22)"]),
    ("2000::/3", ["SSH (22)"]),    # every public IPv6 address there is
    ("fc00::/7", []),              # private addresses
    ("2001:db8::/32", []),
])
def test_ipv6_anywhere_counts(cidr, expected):
    assert ac.exposed_services({**rule(), "IpRanges": [], "Ipv6Ranges": [{"CidrIpv6": cidr}]}) == expected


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
    assert [f.severity for f in findings if f.resource == "open-bucket"] == ["HIGH"]
    assert ("s3-public-access", "blocked-bucket") not in seen
    assert ("missing-mfa", "sam") in seen


def test_account_wide_block_covers_every_bucket(session):
    session.client("s3").create_bucket(Bucket="any")
    account = session.client("sts").get_caller_identity()["Account"]
    control = session.client("s3control")
    control.put_public_access_block(AccountId=account, PublicAccessBlockConfiguration={
        name: True for name in ac.S3_SETTINGS})
    assert ac.check_s3(session.client("s3"), control, account, []) == []


def test_account_and_bucket_settings_add_up(session):
    s3, control = session.client("s3"), session.client("s3control")
    account = session.client("sts").get_caller_identity()["Account"]
    first, *rest = ac.S3_SETTINGS
    control.put_public_access_block(AccountId=account, PublicAccessBlockConfiguration={first: True})
    for name, on in (("the-rest", rest), ("only-one", rest[:1])):
        s3.create_bucket(Bucket=name)
        s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={k: k in on for k in ac.S3_SETTINGS})
    found = {f.resource: f.detail for f in ac.check_s3(s3, control, account, [])}
    assert "the-rest" not in found
    assert found["only-one"] == f"Block Public Access is off for: {', '.join(rest[1:])}"


class Locked:
    """An S3 client that AWS refuses for one bucket, as a bucket policy with a deny does."""

    def __init__(self, s3, bucket):
        self.s3, self.bucket = s3, bucket

    def __getattr__(self, name):
        return getattr(self.s3, name)

    def get_public_access_block(self, Bucket):
        if Bucket == self.bucket:
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "GetPublicAccessBlock")
        return self.s3.get_public_access_block(Bucket=Bucket)


def test_one_locked_bucket_does_not_hide_the_others(session):
    s3 = session.client("s3")
    for name in ("a-locked", "b-open"):
        s3.create_bucket(Bucket=name)
        s3.delete_public_access_block(Bucket=name)
    account, not_checked = session.client("sts").get_caller_identity()["Account"], []
    found = ac.check_s3(Locked(s3, "a-locked"), session.client("s3control"), account, not_checked)
    assert [f.resource for f in found] == [f"account {account}", "b-open"]
    assert len(not_checked) == 1 and not_checked[0].startswith("S3 bucket a-locked: AccessDenied")


def test_a_failed_check_is_reported_and_the_rest_still_run(session, monkeypatch):
    def refuse(*_):
        raise PermissionError("no access")
    monkeypatch.setattr(ac, "check_s3", refuse)
    _, errors = ac.run_checks(session, ["us-east-1"], 90)
    assert len(errors) == 1 and errors[0].startswith("S3 public access")


def test_no_way_into_the_account_is_not_a_finding(session, monkeypatch, capsys):
    def refuse(*_):
        raise ClientError({"Error": {"Code": "ExpiredToken", "Message": "no"}}, "GetCallerIdentity")
    monkeypatch.setattr(ac, "run_checks", refuse)
    assert ac.main(["--region", "us-east-1"]) == 2
    assert "ExpiredToken" in capsys.readouterr().err


@pytest.mark.parametrize("findings, errors, code", [
    ([], [], 0),
    ([ac.Finding("c", "HIGH", "r", "d")], [], 1),
    ([ac.Finding("c", "HIGH", "r", "d")], ["S3: AccessDenied"], 2),
    ([], ["S3: AccessDenied"], 2),
])
def test_the_exit_code(monkeypatch, capsys, findings, errors, code):
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setattr(ac, "run_checks", lambda *_: (findings, errors))
    assert ac.main(["--region", "us-east-1"]) == code
    assert ("NOT CHECKED" in capsys.readouterr().err) == bool(errors)
