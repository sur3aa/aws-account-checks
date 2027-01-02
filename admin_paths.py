"""Who in this AWS account could make themselves an admin, and how?

Reads every user, group, role and policy in one go, works out what each can do, then looks for
the shortest chain of steps from each one to full control. It never tries any of the steps.
"""
import argparse
import heapq
import json
import re
import sys
from dataclasses import dataclass, field, replace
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


def fill_in(pattern, context):
    """Put the real values into ${aws:username} and the like, as (pattern, whether that is certain)."""
    sure = YES

    def value(found):
        nonlocal sure
        name = found[1].strip().lower()
        if name == "aws:username":
            return context.get(name) or "\0"  # a role has no user name, so it never matches
        sure = MAYBE
        return "*"
    return re.sub(r"\$\{([^}]*)\}", value, pattern), sure


def covers(patterns, resource, context):
    answer = NO
    for pattern in as_list(patterns):
        filled, sure = fill_in(pattern, context)
        if matches(filled, resource):
            answer = strongest(answer, sure)
    return answer


def names_action(statement, action):
    action = action.lower()
    if "NotAction" in statement:
        return not any(matches(a.lower(), action) for a in as_list(statement["NotAction"]))
    return any(matches(a.lower(), action) for a in as_list(statement.get("Action")))


def applies(statement, action, resource, context):
    if not names_action(statement, action):
        return NO
    if "NotResource" in statement:
        hit = {YES: NO, MAYBE: MAYBE, NO: YES}[covers(statement["NotResource"], resource, context)]
    else:
        hit = covers(statement.get("Resource"), resource, context)
    return weakest(hit, condition_holds(statement.get("Condition"), context))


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
class Group:
    arn: str
    name: str
    statements: list
    policies: set


@dataclass
class Identity:
    arn: str
    kind: str                     # "user" or "role"
    name: str
    statements: list
    boundary: list | None = None  # a limit on top: an action must be allowed here as well
    policies: set = field(default_factory=set)
    trust: list = field(default_factory=list)
    groups: set = field(default_factory=set)
    old_versions: dict = field(default_factory=dict)  # earlier versions of its policies, by policy
    changed: str = ""             # what it did to its own permissions earlier in a chain

    @property
    def context(self):
        return {"aws:username": self.name} if self.kind == "user" else {}

    def can(self, action, resource, context=None):
        context = self.context | (context or {})
        answer = decide(self.statements, action, resource, context)
        if self.boundary is not None:
            answer = weakest(answer, decide(self.boundary, action, resource, context))
        return answer

    @property
    def is_admin(self):
        def everything(statements):
            return any(s["Effect"] == "Allow" and {"*", "*:*"} & set(as_list(s.get("Action"))) and "*" in as_list(s.get("Resource"))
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

    def older(arn):
        return [statements_of(v["Document"]) for v in policies[arn]["PolicyVersionList"] if not v["IsDefaultVersion"]]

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

    def identity(detail, kind, name, statements, attached, **more):
        return Identity(detail["Arn"], kind, name, statements, boundary(detail), attached,
                        old_versions={arn: older(arn) for arn in attached if not owned_by_aws(arn)}, **more)

    groups = {name: Group(g["Arn"], name, *gather(g, "GroupPolicyList")) for name, g in groups.items()}
    identities = []
    for u in users:
        statements, attached = gather(u, "UserPolicyList")
        member_of = [groups[name] for name in u.get("GroupList", [])]
        for group in member_of:
            statements, attached = statements + group.statements, attached | group.policies
        identities.append(identity(u, "user", u["UserName"], statements, attached, groups={g.arn for g in member_of}))
    for r in roles:
        identities.append(identity(r, "role", r["RoleName"], *gather(r, "RolePolicyList"),
                                   trust=statements_of(r["AssumeRolePolicyDocument"])))
    return identities, list(groups.values())


def owned_by_aws(arn):
    return ":iam::aws:" in arn  # nobody in the account can edit these


# One step --------------------------------------------------------------------

def trusts(role, who):
    """How sure it is that a role trusts a user or role, as (by name, by account)."""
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
    limit = {YES: NO, MAYBE: MAYBE, NO: YES}[deny]
    return weakest(found["by name"], limit), weakest(found["by account"], limit)


def trusts_service(role, service):
    return any(s["Effect"] == "Allow" and service in as_list(s.get("Principal", {}).get("Service"))
               for s in role.trust if isinstance(s.get("Principal"), dict))


def regions_and_names(who, service):
    """Regions and names that the policies mention for a service, plus one of each that they don't."""
    regions, names = {"any"}, {"any"}
    for s in who.statements + (who.boundary or []):
        for pattern in as_list(s.get("Resource")):
            parts = fill_in(pattern, who.context)[0].replace("*", "any").replace("?", "x").split(":")
            if len(parts) > 5 and parts[2] == service:
                regions.add(parts[3])
                names.add(parts[-1])
    return sorted(regions), sorted(names)


def can_run_lambda(who):
    """Create a function and run it. Both have to be allowed on the same function."""
    account, (regions, names) = who.arn.split(":")[4], regions_and_names(who, "lambda")
    functions = [f"arn:aws:lambda:{region}:{account}:function:{name}" for region in regions for name in names]
    return strongest(*(weakest(who.can("lambda:CreateFunction", f), who.can("lambda:InvokeFunction", f)) for f in functions))


def can_start_server(who):
    """Starting a server touches several things. MAYBE when only some of them are allowed by any name."""
    account, answer = who.arn.split(":")[4], NO
    for region in regions_and_names(who, "ec2")[0]:
        server = who.can("ec2:RunInstances", f"arn:aws:ec2:{region}:{account}:instance/any")
        rest = [who.can("ec2:RunInstances", f"arn:aws:ec2:{region}:{account}:{kind}/any")
                for kind in ("network-interface", "security-group", "subnet", "volume")]
        rest.append(who.can("ec2:RunInstances", f"arn:aws:ec2:{region}::image/any"))
        answer = strongest(answer, weakest(server, YES if weakest(*rest) == YES else MAYBE))
    return answer


SERVICES = {"lambda.amazonaws.com": (can_run_lambda, "run a Lambda function as", "lambda:CreateFunction, lambda:InvokeFunction"),
            "ec2.amazonaws.com": (can_start_server, "start a server as", "ec2:RunInstances")}


def makes_admin(who, target):
    """Ways for one identity to give another, or itself, full control, as (how, sure) pairs."""
    # A boundary still applies to whatever the target is given, so these don't lead to admin.
    if target.boundary is not None:
        return
    title, me = target.kind.capitalize(), who.arn == target.arn
    name = f"the {target.kind} {target.name}"
    yield (f"attach an admin policy to {'itself' if me else name} (iam:Attach{title}Policy)",
           who.can(f"iam:Attach{title}Policy", target.arn))
    yield (f"write {'itself a new policy' if me else 'a new policy for ' + name} (iam:Put{title}Policy)",
           who.can(f"iam:Put{title}Policy", target.arn))
    for arn in sorted(target.policies):
        if not owned_by_aws(arn):
            yield (f"rewrite {arn.split('/')[-1]}, a policy {'it already' if me else name} has (iam:CreatePolicyVersion)",
                   who.can("iam:CreatePolicyVersion", arn))
    for arn in sorted(target.groups):
        for action in ("iam:AttachGroupPolicy", "iam:PutGroupPolicy"):
            yield (f"give the group {arn.split('/')[-1]} an admin policy, with {'itself' if me else name} in it ({action})",
                   who.can(action, arn))


def changes(who, target, groups):
    """Ways to change what an identity can do without choosing the policy, as (how, sure, the identity afterwards)."""
    me = who.arn == target.arn
    if target.kind == "user":
        for g in groups:
            if g.arn not in target.groups:
                yield (f"{'join' if me else f'add {target.name} to'} the group {g.name} (iam:AddUserToGroup)",
                       who.can("iam:AddUserToGroup", g.arn),
                       replace(target, statements=target.statements + g.statements, groups=target.groups | {g.arn},
                               policies=target.policies | g.policies, changed=g.arn))
    for arn, versions in sorted(target.old_versions.items()):
        for n, old in enumerate(versions):
            yield (f"go back to an older version of {arn.split('/')[-1]} (iam:SetDefaultPolicyVersion)",
                   who.can("iam:SetDefaultPolicyVersion", arn),
                   replace(target, statements=target.statements + old, changed=f"{arn} {n}"))


def trusted_by_name(who, role):
    """Named in the trust policy, so no permission of its own is needed. Only a limit stops it."""
    denies = [s for s in who.statements + (who.boundary or []) if s["Effect"] == "Deny"]
    answer = decide([{"Effect": "Allow", "Action": "*", "Resource": "*"}] + denies, "sts:AssumeRole", role.arn, who.context)
    if who.kind == "role" and who.boundary is not None:  # for a role, the boundary has to allow it too
        answer = weakest(answer, decide(who.boundary, "sts:AssumeRole", role.arn, who.context))
    return answer


def becomes(who, other):
    """Ways to act as another user or role, as (how, sure) pairs."""
    if other.kind == "user":
        yield f"make an access key for {other.name} (iam:CreateAccessKey)", who.can("iam:CreateAccessKey", other.arn)
        yield (f"set a password for {other.name} (iam:CreateLoginProfile or UpdateLoginProfile)",
               strongest(who.can("iam:CreateLoginProfile", other.arn), who.can("iam:UpdateLoginProfile", other.arn)))
        return
    by_name, by_account = trusts(other, who)
    yield (f"switch to the role {other.name} (sts:AssumeRole)",
           strongest(weakest(by_name, trusted_by_name(who, other)),
                     weakest(by_account, who.can("sts:AssumeRole", other.arn))))
    yield (f"let itself into the role {other.name} (iam:UpdateAssumeRolePolicy)",
           who.can("iam:UpdateAssumeRolePolicy", other.arn))
    for service, (can_use, words, actions) in SERVICES.items():
        if trusts_service(other, service):
            passed = who.can("iam:PassRole", other.arn, {"iam:passedtoservice": service})
            yield f"{words} {other.name} (iam:PassRole, {actions})", weakest(passed, can_use(who))


# Chains of steps -------------------------------------------------------------

def next_steps(who, identities, groups, accepted):
    """What one identity can do next, as (steps, who it is then). None means it has full control."""
    for how, sure in makes_admin(who, who):
        if sure in accepted:
            yield [how], None
    if not who.changed:  # one change each is enough, and keeps the search small
        for how, sure, after in changes(who, who, groups):
            if sure in accepted:
                yield [how], after
    for other in identities:
        if other.arn == who.arn:
            continue
        way_in = next((how for how, sure in becomes(who, other) if sure in accepted), None)
        if not way_in:
            continue
        yield [way_in], other
        if not other.is_admin:
            for how, sure in [*makes_admin(who, other), *((h, s) for h, s, after in changes(who, other, groups) if after.is_admin)]:
                if sure in accepted:
                    yield [how, way_in], None
                    break


def find_path(start, identities, groups):
    """The shortest chain from one identity to admin, as (steps, sure), or None. Certain chains win."""
    for accepted in ((YES,), (YES, MAYBE)):
        queue, done, n = [(0, 0, [], start)], set(), 0
        while queue:
            _, _, steps, who = heapq.heappop(queue)
            if who is None or who.is_admin:
                return steps, accepted[-1]
            if (who.arn, who.changed) in done:
                continue
            done.add((who.arn, who.changed))
            for more, then in next_steps(who, identities, groups, accepted):
                n += 1
                heapq.heappush(queue, (len(steps + more), n, steps + more, then))
    return None


def report(identities, groups):
    admins = [i for i in identities if i.is_admin]
    paths = []
    for who in identities:
        if not who.is_admin and (found := find_path(who, identities, groups)):
            paths.append({"who": f"{who.kind} {who.name}", "sure": found[1] == YES, "steps": found[0]})
    return {"admins": [f"{a.kind} {a.name}" for a in admins], "paths": sorted(paths, key=lambda p: (not p["sure"], p["who"]))}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--profile", help="AWS CLI profile to use")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    args = parser.parse_args(argv)

    import boto3
    try:
        account = read_account(boto3.Session(profile_name=args.profile).client("iam"))
    except Exception as exc:  # No access, or an expired sign-in, must not look like an answer.
        print(f"NOT CHECKED  {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    result = report(*account)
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
