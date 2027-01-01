"""Who in this AWS account could make themselves an admin, and how?

Reads every user, group, role and policy in one go, works out what each can do, then looks for
the shortest chain of steps from each one to full control. It never tries any of the steps.
"""
import argparse
import json
import sys
from collections import deque
from dataclasses import dataclass, field
from fnmatch import fnmatchcase

YES, MAYBE, NO = "yes", "maybe", "no"


def as_list(value):
    return value if isinstance(value, list) else [] if value is None else [value]


def matches(pattern, value):
    # fnmatch also understands [abc], which IAM doesn't.
    return fnmatchcase(value, pattern.replace("[", "[[]"))


# What a policy allows --------------------------------------------------------

def condition_holds(condition, context):
    """YES, NO, or MAYBE when it depends on something only known at the time of the request."""
    answer = YES
    for operator, pairs in (condition or {}).items():
        for key, wanted in pairs.items():
            actual = context.get(key.lower())
            if actual is None or operator not in ("StringEquals", "StringLike"):
                answer = MAYBE
            elif operator == "StringEquals" and actual not in as_list(wanted):
                return NO
            elif operator == "StringLike" and not any(matches(w, actual) for w in as_list(wanted)):
                return NO
    return answer


def applies(statement, action, resource, context):
    action = action.lower()
    if "NotAction" in statement:
        hit = not any(matches(a.lower(), action) for a in as_list(statement["NotAction"]))
    else:
        hit = any(matches(a.lower(), action) for a in as_list(statement.get("Action")))
    if "NotResource" in statement:
        hit = hit and not any(matches(r, resource) for r in as_list(statement["NotResource"]))
    else:
        hit = hit and any(matches(r, resource) for r in as_list(statement.get("Resource")))
    return condition_holds(statement.get("Condition"), context) if hit else NO


def decide(statements, action, resource, context=None):
    """The IAM rule: a deny always wins, then an allow is needed, and silence means no."""
    context = context or {}
    allow, deny = NO, NO
    for s in statements:
        result = applies(s, action, resource, context)
        if s["Effect"] == "Deny":
            deny = strongest(deny, result)
        else:
            allow = strongest(allow, result)
    if deny == YES or allow == NO:
        return NO
    return MAYBE if MAYBE in (deny, allow) else YES


def strongest(*answers):
    return YES if YES in answers else MAYBE if MAYBE in answers else NO


def weakest(*answers):
    return NO if NO in answers else MAYBE if MAYBE in answers else YES


# The account -----------------------------------------------------------------

@dataclass
class Identity:
    arn: str
    kind: str                     # "user" or "role"
    name: str
    statements: list
    boundary: list | None = None  # a limit on top: an action must be allowed here as well
    policies: set = field(default_factory=set)
    trust: list = field(default_factory=list)

    def can(self, action, resource, context=None):
        answer = decide(self.statements, action, resource, context)
        if self.boundary is not None:
            answer = weakest(answer, decide(self.boundary, action, resource, context))
        return answer

    @property
    def is_admin(self):
        def everything(statements):
            return any(s["Effect"] == "Allow" and "*" in as_list(s.get("Action")) and "*" in as_list(s.get("Resource"))
                       and not s.get("Condition") for s in statements)
        # A deny that covers changing your own access makes "everything" mean much less.
        return (everything(self.statements) and (self.boundary is None or everything(self.boundary))
                and self.can("iam:CreatePolicyVersion", "*") == YES)


def statements_of(document):
    if isinstance(document, str):
        document = json.loads(document)
    return as_list(document.get("Statement"))


def read_account(iam):
    users, groups, roles, policies = [], {}, [], {}
    for page in iam.get_paginator("get_account_authorization_details").paginate():
        users += page["UserDetailList"]
        groups |= {g["GroupName"]: g for g in page["GroupDetailList"]}
        roles += page["RoleDetailList"]
        policies |= {p["Arn"]: p for p in page["Policies"]}

    def managed(arn):
        for version in policies.get(arn, {}).get("PolicyVersionList", []):
            if version["IsDefaultVersion"]:
                return statements_of(version["Document"])
        raise LookupError(f"AWS didn't return the policy {arn}")

    def gather(detail, inline):
        found, attached = [], {p["PolicyArn"] for p in detail.get("AttachedManagedPolicies", [])}
        for p in detail.get(inline, []):
            found += statements_of(p["PolicyDocument"])
        for arn in attached:
            found += managed(arn)
        return found, attached

    def boundary(detail):
        limit = detail.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")
        return managed(limit) if limit else None

    identities = []
    for u in users:
        statements, attached = gather(u, "UserPolicyList")
        for name in u.get("GroupList", []):
            more, also = gather(groups[name], "GroupPolicyList")
            statements, attached = statements + more, attached | also
        identities.append(Identity(u["Arn"], "user", u["UserName"], statements, boundary(u), attached))
    for r in roles:
        statements, attached = gather(r, "RolePolicyList")
        identities.append(Identity(r["Arn"], "role", r["RoleName"], statements, boundary(r), attached,
                                   statements_of(r["AssumeRolePolicyDocument"])))
    admin_groups = [g["Arn"] for g in groups.values()
                    if Identity(g["Arn"], "group", g["GroupName"], gather(g, "GroupPolicyList")[0]).is_admin]
    return identities, admin_groups


# One step --------------------------------------------------------------------

def trusts(role, who):
    """How a role's trust policy treats a user or role: 'by name', 'by account' or not at all (None)."""
    account = who.arn.split(":")[4]
    found, deny = {"by name": NO, "by account": NO}, NO
    for s in role.trust:
        if not any(matches(a.lower(), "sts:assumerole") for a in as_list(s.get("Action"))):
            continue
        principal = s.get("Principal", {})
        names = ["*"] if principal == "*" else as_list(principal.get("AWS"))
        if who.arn in names:
            how = "by name"
        elif {"*", account, f"arn:aws:iam::{account}:root"} & set(names):
            how = "by account"
        else:
            continue
        sure = MAYBE if s.get("Condition") else YES
        if s["Effect"] == "Deny":
            deny = strongest(deny, sure)
        else:
            found[how] = strongest(found[how], sure)
    for how, sure in found.items():
        if sure != NO and deny != YES:
            return how, weakest(sure, MAYBE if deny == MAYBE else YES)
    return None, NO


def trusts_service(role, service):
    return any(s["Effect"] == "Allow" and service in as_list(s.get("Principal", {}).get("Service"))
               for s in role.trust if isinstance(s.get("Principal"), dict))


SERVICES = {"lambda.amazonaws.com": (("lambda:CreateFunction", "lambda:InvokeFunction"), "run a Lambda function as"),
            "ec2.amazonaws.com": (("ec2:RunInstances",), "start a server as")}


def grants_itself_admin(who, admin_groups):
    """Ways to change your own permissions, as (how, sure) pairs."""
    # A boundary still applies to whatever you give yourself, so these don't lead to admin.
    if who.boundary is not None:
        return
    title = who.kind.capitalize()
    yield f"attach an admin policy to itself (iam:Attach{title}Policy)", who.can(f"iam:Attach{title}Policy", who.arn)
    yield f"write itself a new policy (iam:Put{title}Policy)", who.can(f"iam:Put{title}Policy", who.arn)
    for arn in sorted(who.policies):
        if ":iam::aws:" not in arn:  # nobody can edit the policies AWS owns
            yield (f"rewrite {arn.split('/')[-1]}, a policy it already has (iam:CreatePolicyVersion)",
                   who.can("iam:CreatePolicyVersion", arn))
    if who.kind == "user":
        for group in admin_groups:
            yield f"join the group {group.split('/')[-1]} (iam:AddUserToGroup)", who.can("iam:AddUserToGroup", group)


def becomes(who, other):
    """Ways to act as another user or role, as (how, sure) pairs."""
    if other.kind == "user":
        yield f"make an access key for {other.name} (iam:CreateAccessKey)", who.can("iam:CreateAccessKey", other.arn)
        yield (f"set a password for {other.name} (iam:CreateLoginProfile or UpdateLoginProfile)",
               strongest(who.can("iam:CreateLoginProfile", other.arn), who.can("iam:UpdateLoginProfile", other.arn)))
        return
    how, sure = trusts(other, who)
    if how == "by name":
        # Named in the trust policy, so no permission of its own is needed. Only a deny stops it.
        blocked = decide([{"Effect": "Allow", "Action": "*", "Resource": "*"}]
                         + [s for s in who.statements if s["Effect"] == "Deny"], "sts:AssumeRole", other.arn)
        yield f"switch to the role {other.name} (sts:AssumeRole)", weakest(sure, blocked)
    elif how == "by account":
        yield f"switch to the role {other.name} (sts:AssumeRole)", weakest(sure, who.can("sts:AssumeRole", other.arn))
    yield (f"let itself into the role {other.name} (iam:UpdateAssumeRolePolicy)",
           who.can("iam:UpdateAssumeRolePolicy", other.arn))
    for service, (actions, words) in SERVICES.items():
        if trusts_service(other, service):
            passed = who.can("iam:PassRole", other.arn, {"iam:passedtoservice": service})
            yield (f"{words} {other.name} (iam:PassRole, {', '.join(actions)})",
                   weakest(passed, *(who.can(a, "*") for a in actions)))


# Chains of steps -------------------------------------------------------------

def find_path(start, identities, admin_groups):
    """The shortest chain from one identity to admin, as (steps, sure), or None. Certain chains win."""
    for accepted in ((YES,), (YES, MAYBE)):
        queue, seen = deque([(start, [])]), {start.arn}
        while queue:
            who, steps = queue.popleft()
            if who.is_admin:
                return steps, accepted[-1]
            for how, sure in grants_itself_admin(who, admin_groups):
                if sure in accepted:
                    return steps + [how], accepted[-1]
            for other in identities:
                if other.arn not in seen:
                    for how, sure in becomes(who, other):
                        if sure in accepted:
                            seen.add(other.arn)
                            queue.append((other, steps + [how]))
                            break
    return None


def report(identities, admin_groups):
    admins = [i for i in identities if i.is_admin]
    paths = []
    for who in identities:
        if not who.is_admin and (found := find_path(who, identities, admin_groups)):
            paths.append({"who": f"{who.kind} {who.name}", "sure": found[1] == YES, "steps": found[0]})
    return {"admins": [f"{a.kind} {a.name}" for a in admins], "paths": sorted(paths, key=lambda p: (not p["sure"], p["who"]))}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--profile", help="AWS CLI profile to use")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    args = parser.parse_args(argv)

    import boto3
    result = report(*read_account(boto3.Session(profile_name=args.profile).client("iam")))
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print("Already admin: " + (", ".join(result["admins"]) or "nobody"))
        for p in result["paths"]:
            print(f"\n{p['who']} {'can' if p['sure'] else 'might be able to'} become admin:")
            for n, step in enumerate(p["steps"], 1):
                print(f"  {n}. {step}")
        print(f"\n{len(result['paths'])} path(s) to admin found")
    return 1 if result["paths"] else 0


if __name__ == "__main__":
    sys.exit(main())
