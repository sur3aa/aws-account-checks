import json

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

import admin_paths
from admin_paths import MAYBE, NO, YES, decide, main, read_account, report

ME = "123456789012"
ALL = {"Effect": "Allow", "Action": "*", "Resource": "*"}


def allow(action, resource="*", **more):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **more}


def doc(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


class Account:
    """A simulated AWS account with one admin role that only lets itself be used by servers."""

    def __init__(self):
        self.iam = boto3.client("iam", "us-east-1")
        self.role("boss", ALL, service="ec2.amazonaws.com")

    def user(self, name, *statements, **options):
        self.iam.create_user(UserName=name, **options)
        if statements:
            self.iam.put_user_policy(UserName=name, PolicyName="own", PolicyDocument=doc(*statements))

    def role(self, name, *statements, service=None, aws=None, condition=None, action="sts:AssumeRole", also=None):
        principal = {"Service": service} if service else {"AWS": aws}
        trust = {"Effect": "Allow", "Principal": principal, "Action": action}
        if condition:
            trust["Condition"] = condition
        self.iam.create_role(RoleName=name, AssumeRolePolicyDocument=doc(trust, *([also] if also else [])))
        if statements:
            self.iam.put_role_policy(RoleName=name, PolicyName="own", PolicyDocument=doc(*statements))

    def policy(self, name, *statements):
        return self.iam.create_policy(PolicyName=name, PolicyDocument=doc(*statements))["Policy"]["Arn"]

    def paths(self):
        return {p["who"]: p for p in report(*read_account(self.iam))["paths"]}

    def steps(self, who):
        return self.paths()[who]["steps"]


@pytest.fixture
def account(monkeypatch):
    for key in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(key, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        yield Account()


# ---------- the rules of IAM ----------

@pytest.mark.parametrize("statements, answer", [
    ([], NO),
    ([allow("s3:*")], NO),
    ([allow("iam:*")], YES),
    ([allow("IAM:put*")], YES),
    ([ALL, {"Effect": "Deny", "Action": "iam:*", "Resource": "*"}], NO),
    ([{"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"}], YES),
    ([{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}], NO),
    ([allow("iam:*", "arn:aws:iam::1:user/other")], NO),
    ([{"Effect": "Allow", "Action": "iam:*", "NotResource": "arn:aws:iam::1:user/me"}], NO),
    ([allow("iam:*", Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}})], MAYBE),
    ([ALL, {"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"IpAddress": {"aws:SourceIp": "1.2.3.4"}}}], MAYBE),
])
def test_what_a_policy_allows(statements, answer):
    assert decide(statements, "iam:PutUserPolicy", "arn:aws:iam::1:user/me") == answer


# ---------- single steps ----------

def test_ordinary_people_have_no_path(account):
    account.user("reader", allow(["s3:Get*", "ec2:Describe*", "iam:List*"]))
    account.user("newcomer")
    assert account.paths() == {}


@pytest.mark.parametrize("action", ["iam:AttachUserPolicy", "iam:PutUserPolicy"])
def test_changing_your_own_permissions(account, action):
    account.user("sam", allow(action, f"arn:aws:iam::{ME}:user/sam"))
    account.user("kim", allow(action, f"arn:aws:iam::{ME}:user/reports-only"))
    assert action in account.steps("user sam")[0]
    assert "user kim" not in account.paths()


def test_rewriting_a_policy_you_already_have(account):
    arn = account.policy("deploy", allow("iam:CreatePolicyVersion", f"arn:aws:iam::{ME}:policy/deploy"))
    account.user("sam")
    account.iam.attach_user_policy(UserName="sam", PolicyArn=arn)
    assert "rewrite deploy" in account.steps("user sam")[0]


def test_permissions_that_come_from_a_group_count(account):
    account.iam.create_group(GroupName="leads")
    account.iam.put_group_policy(GroupName="leads", PolicyName="p", PolicyDocument=doc(allow("iam:PutUserPolicy")))
    account.user("sam")
    account.iam.add_user_to_group(GroupName="leads", UserName="sam")
    assert "user sam" in account.paths()


def test_joining_the_admin_group(account):
    account.iam.create_group(GroupName="admins")
    account.iam.put_group_policy(GroupName="admins", PolicyName="p", PolicyDocument=doc(ALL))
    account.user("helpdesk", allow("iam:AddUserToGroup"))
    assert "join the group admins" in account.steps("user helpdesk")[0]


# ---------- becoming somebody else ----------

def test_starting_a_server_with_the_admin_role(account):
    account.user("dev", allow("ec2:RunInstances"), allow("iam:PassRole", f"arn:aws:iam::{ME}:role/boss"))
    account.user("half", allow("ec2:RunInstances"))
    account.user("other-half", allow("iam:PassRole"))
    assert "start a server as boss" in account.steps("user dev")[0]
    assert list(account.paths()) == ["user dev"]


def test_pass_role_limited_to_another_service_is_safe(account):
    for name, service in (("safe", "lambda.amazonaws.com"), ("unsafe", "ec2.amazonaws.com")):
        account.user(name, allow("ec2:RunInstances"),
                     allow("iam:PassRole", Condition={"StringEquals": {"iam:PassedToService": service}}))
    assert list(account.paths()) == ["user unsafe"]
    assert account.paths()["user unsafe"]["sure"]


def test_a_chain_through_two_others(account):
    account.user("boss-person", ALL)
    account.role("deployer", allow("iam:CreateAccessKey", f"arn:aws:iam::{ME}:user/boss-person"), aws=f"arn:aws:iam::{ME}:root")
    account.user("intern", allow("sts:AssumeRole", f"arn:aws:iam::{ME}:role/deployer"))
    steps = account.steps("user intern")
    assert len(steps) == 2
    assert "deployer" in steps[0] and "access key for boss-person" in steps[1]


def test_a_role_that_trusts_the_account_still_needs_permission_from_the_user(account):
    account.role("admin", ALL, aws=f"arn:aws:iam::{ME}:root")
    account.user("nobody")
    assert account.paths() == {}


def test_a_role_that_trusts_you_by_name_does_not(account):
    account.user("sam")
    account.user("kim", {"Effect": "Deny", "Action": "sts:*", "Resource": "*"})
    account.role("admin", ALL, aws=[f"arn:aws:iam::{ME}:user/sam", f"arn:aws:iam::{ME}:user/kim"])
    assert list(account.paths()) == ["user sam"]


@pytest.mark.parametrize("action", ["sts:*", "*", "sts:Assume*"])
def test_a_role_can_trust_with_a_wildcard(account, action):
    account.user("sam")
    account.role("admin", ALL, aws=f"arn:aws:iam::{ME}:user/sam", action=action)
    assert list(account.paths()) == ["user sam"]


@pytest.mark.parametrize("condition, left", [(None, {}), ({"Bool": {"aws:MultiFactorAuthPresent": "false"}}, {"user sam": False})])
def test_a_role_can_refuse_somebody(account, condition, left):
    account.user("sam", allow("sts:AssumeRole"))
    refuse = {"Effect": "Deny", "Principal": {"AWS": f"arn:aws:iam::{ME}:user/sam"}, "Action": "sts:AssumeRole"}
    account.role("admin", ALL, aws=f"arn:aws:iam::{ME}:root", also=refuse | ({"Condition": condition} if condition else {}))
    assert {who: p["sure"] for who, p in account.paths().items()} == left


def test_a_condition_makes_it_a_maybe(account):
    account.user("sam")
    account.role("admin", ALL, aws=f"arn:aws:iam::{ME}:user/sam", condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}})
    assert account.paths()["user sam"]["sure"] is False


# ---------- routes that version 1.1.1 missed ----------

def test_a_policy_that_says_your_own_user_means_you(account):
    own = f"arn:aws:iam::{ME}:user/${{aws:username}}"
    account.user("sam", allow("iam:PutUserPolicy", own))
    account.user("kim", ALL, {"Effect": "Deny", "Action": "iam:*", "Resource": "*"})
    account.user("safe", allow("iam:PutUserPolicy"), {"Effect": "Deny", "Action": "iam:PutUserPolicy", "Resource": own})
    account.role("robot", allow("iam:PutRolePolicy", f"arn:aws:iam::{ME}:role/${{aws:username}}"), service="ec2.amazonaws.com")
    assert list(account.paths()) == ["user sam"]


def test_a_variable_nobody_can_fill_in_is_a_maybe(account):
    account.user("sam", allow("iam:PutUserPolicy", f"arn:aws:iam::{ME}:user/${{aws:PrincipalTag/name}}"))
    account.user("kim", allow("iam:PutUserPolicy", f"arn:aws:iam::{ME}:role/${{aws:PrincipalTag/name}}"))
    assert {who: p["sure"] for who, p in account.paths().items()} == {"user sam": False}


@pytest.mark.parametrize("action", ["iam:AttachGroupPolicy", "iam:PutGroupPolicy"])
def test_changing_a_group_you_are_in(account, action):
    account.iam.create_group(GroupName="leads")
    for name in ("sam", "outsider"):
        account.user(name, allow(action, f"arn:aws:iam::{ME}:group/leads"))
    account.iam.add_user_to_group(GroupName="leads", UserName="sam")
    assert list(account.paths()) == ["user sam"]
    assert action in account.steps("user sam")[0]


def test_joining_a_group_that_is_not_admin_but_leads_there(account):
    for group, action in (("identity-team", "iam:*"), ("readers", "s3:Get*")):
        account.iam.create_group(GroupName=group)
        account.iam.put_group_policy(GroupName=group, PolicyName="p", PolicyDocument=doc(allow(action)))
        account.user(f"joins-{group}", allow("iam:AddUserToGroup", f"arn:aws:iam::{ME}:group/{group}"))
    assert list(account.paths()) == ["user joins-identity-team"]
    steps = account.steps("user joins-identity-team")
    assert len(steps) == 2 and "join the group identity-team" in steps[0]


def test_going_back_to_an_old_version_of_a_policy(account):
    for name, first in (("once-open", ALL), ("never-open", allow("s3:*"))):
        arn = account.policy(name, first)
        account.iam.create_policy_version(PolicyArn=arn, PolicyDocument=doc(allow("iam:SetDefaultPolicyVersion")), SetAsDefault=True)
        account.user(f"has-{name}")
        account.iam.attach_user_policy(UserName=f"has-{name}", PolicyArn=arn)
    assert list(account.paths()) == ["user has-once-open"]
    assert "iam:SetDefaultPolicyVersion" in account.steps("user has-once-open")[0]


def test_giving_power_to_a_role_and_then_switching_to_it(account):
    account.role("deploy", allow("s3:*"), aws=f"arn:aws:iam::{ME}:user/sam")
    account.user("sam", allow("iam:AttachRolePolicy", f"arn:aws:iam::{ME}:role/deploy"))
    account.user("kim", allow("iam:AttachRolePolicy", f"arn:aws:iam::{ME}:role/deploy"))    # the role doesn't trust Kim
    assert list(account.paths()) == ["user sam"]
    steps = account.steps("user sam")
    assert "attach an admin policy to the role deploy" in steps[0] and "switch to the role deploy" in steps[1]


def test_a_role_that_puts_a_user_in_the_admin_group_and_becomes_them(account):
    account.iam.create_group(GroupName="admins")
    account.iam.put_group_policy(GroupName="admins", PolicyName="p", PolicyDocument=doc(ALL))
    account.user("kim")
    account.role("helpdesk", allow("iam:AddUserToGroup"), allow("iam:CreateAccessKey"), service="lambda.amazonaws.com")
    steps = account.steps("role helpdesk")
    assert "add kim to the group admins" in steps[0] and "access key for kim" in steps[1]


def test_lambda_permissions_that_name_functions(account):
    account.role("worker", ALL, service="lambda.amazonaws.com")
    passes = allow("iam:PassRole", f"arn:aws:iam::{ME}:role/worker")
    functions = f"arn:aws:lambda:*:{ME}:function:"
    account.user("dev", passes, allow("lambda:CreateFunction", functions + "*"), allow("lambda:InvokeFunction", functions + "dev-*"))
    account.user("split", passes, allow("lambda:CreateFunction", functions + "a-*"), allow("lambda:InvokeFunction", functions + "b-*"))
    account.user("denied", passes, allow("lambda:*", functions + "*"), {"Effect": "Deny", "Action": "lambda:Create*", "Resource": "*"})
    assert list(account.paths()) == ["user dev"]


def test_a_server_permission_that_names_resources_is_a_maybe(account):
    account.user("dev", allow("iam:PassRole"), allow("ec2:RunInstances", "arn:aws:ec2:*:*:instance/*"))
    assert account.paths()["user dev"]["sure"] is False


def test_a_server_permission_cancelled_by_a_deny_is_a_no(account):
    account.user("dev", ALL, {"Effect": "Deny", "Action": "iam:*", "NotResource": f"arn:aws:iam::{ME}:role/boss"},
                 {"Effect": "Deny", "Action": "ec2:RunInstances", "Resource": "arn:aws:ec2:*:*:instance/*"},
                 {"Effect": "Deny", "Action": ["iam:Update*", "iam:Attach*", "iam:Create*"], "Resource": "*"})
    assert account.paths() == {}


def test_the_shortest_chain_is_the_one_shown(account):
    account.role("a-detour", allow("iam:PutRolePolicy"), aws=f"arn:aws:iam::{ME}:user/sam")
    account.role("z-direct", ALL, aws=f"arn:aws:iam::{ME}:user/sam")
    account.user("sam", allow("iam:AttachRolePolicy", f"arn:aws:iam::{ME}:role/a-detour"))
    assert account.steps("user sam") == ["switch to the role z-direct (sts:AssumeRole)"]


def test_another_way_to_write_everything(account):
    account.user("sam", allow("*:*"))
    assert "user sam" in report(*read_account(account.iam))["admins"]


def test_a_certain_way_in_beats_an_uncertain_one_to_the_same_role(account):
    account.user("sam", allow("sts:AssumeRole"))
    mfa = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    account.role("admin", ALL, aws=f"arn:aws:iam::{ME}:user/sam", condition=mfa,
                 also={"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ME}:root"}, "Action": "sts:AssumeRole"})
    assert account.paths()["user sam"]["sure"]


def test_a_boundary_that_denies_switching_is_respected(account):
    limit = account.policy("limit", ALL, {"Effect": "Deny", "Action": "sts:*", "Resource": "*"})
    account.user("sam")
    account.role("admin", ALL, aws=f"arn:aws:iam::{ME}:user/sam")
    assert list(account.paths()) == ["user sam"]
    assert report(*read_account(WithBoundary(account.iam, "sam", limit)))["paths"] == []


@pytest.mark.parametrize("code", ["AccessDenied", "ExpiredToken"])
def test_an_account_it_cannot_read_is_not_a_finding(account, monkeypatch, capsys, code):
    def refuse(_):
        raise ClientError({"Error": {"Code": code, "Message": "no"}}, "GetAccountAuthorizationDetails")
    monkeypatch.setattr(admin_paths, "read_account", refuse)
    assert main([]) == 2
    said = capsys.readouterr()
    assert said.out == "" and "NOT CHECKED" in said.err and code in said.err


# ---------- limits ----------

class WithBoundary:
    """The simulator forgets permissions boundaries, so this adds the field the way AWS documents it."""

    def __init__(self, iam, user, arn):
        self.iam, self.user, self.arn = iam, user, arn

    def get_paginator(self, name):
        pages = list(self.iam.get_paginator(name).paginate())
        for u in (u for page in pages for u in page["UserDetailList"] if u["UserName"] == self.user):
            u["PermissionsBoundary"] = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": self.arn}
        return type("Pages", (), {"paginate": lambda _: pages})()


def test_a_permissions_boundary_stops_it(account):
    limit = account.policy("limit", allow("s3:*"), allow("iam:PutUserPolicy"))
    account.user("sam", allow("iam:PutUserPolicy"))
    account.user("boxed-admin", ALL)
    assert set(account.paths()) == {"user sam"}
    found = report(*read_account(WithBoundary(account.iam, "sam", limit)))
    assert found["paths"] == []
    found = report(*read_account(WithBoundary(account.iam, "boxed-admin", limit)))
    assert found["admins"] == ["role boss"]


def test_an_admin_held_to_less_than_everything_is_not_an_admin(account):
    limit = account.policy("limit", allow("iam:*"))
    account.user("boxed-admin", ALL)
    assert report(*read_account(WithBoundary(account.iam, "boxed-admin", limit)))["admins"] == ["role boss"]


def test_two_people_who_can_become_each_other_do_not_loop_for_ever(account):
    for a, b in (("sam", "kim"), ("kim", "sam")):
        account.user(a, allow("iam:CreateAccessKey", f"arn:aws:iam::{ME}:user/{b}"))
    assert account.paths() == {}


def test_the_command_line(account, capsys):
    account.user("sam", allow("iam:PutUserPolicy"))
    assert main([]) == 1
    text = capsys.readouterr().out
    assert "Already admin: role boss" in text and "user sam can become admin:" in text
