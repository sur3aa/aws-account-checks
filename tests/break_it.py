"""Do the tests notice when a check is wrong?

Puts one fault at a time into a copy of the code and runs the tests on it. They have to fail every time.

    python tests/break_it.py
"""
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
CHECKS, PATHS = "aws_checks.py", "admin_paths.py"

# What goes wrong, the file, the right code, the wrong code
FAULTS = [
    ("IPv6 is forgotten", CHECKS, ' + [r.get("CidrIpv6") for r in rule.get("Ipv6Ranges", [])]', ""),
    ("half the internet is fine", CHECKS, "prefixlen < 8", "prefixlen == 0"),
    ("private IPv6 addresses are the internet", CHECKS, "s != PRIVATE_IPV6 and ", ""),
    ("RDP is forgotten", CHECKS, '{22: "SSH", 3389: "RDP"}', '{22: "SSH"}'),
    ("only exact ports count, not ranges", CHECKS, "if first <= port <= last", "if first == port == last"),
    ("a rule for all traffic is skipped", CHECKS, 'return ["all traffic"]', "return []"),
    ("UDP is reported as SSH", CHECKS, 'not in ("tcp", "6")', 'not in ("tcp", "6", "udp")'),
    ("only the first rule of a group is read", CHECKS, 'group.get("IpPermissions", [])', 'group.get("IpPermissions", [])[:0]'),
    ("the account's S3 setting is ignored", CHECKS, "account[k] or own[k]", "own[k]"),
    ("the bucket's own S3 setting is ignored", CHECKS, "account[k] or own[k]", "account[k]"),
    ("one S3 setting out of four is enough", CHECKS, "if all(effective.values())", "if any(effective.values())"),
    ("a public bucket policy is only MEDIUM", CHECKS, '"HIGH", name, "bucket', '"MEDIUM", name, "bucket'),
    ("a locked bucket is left out without a word", CHECKS, 'not_checked.append(problem(f"S3 bucket {bucket[\'Name\']}", exc))', "pass"),
    ("unused means used", CHECKS, "last_used < cutoff", "last_used > cutoff"),
    ("a key that was never used is fine", CHECKS, "elif not last_used and set_on and set_on < cutoff", "elif False"),
    ("a key made yesterday is unused", CHECKS, "and set_on < cutoff", "and True"),
    ("the second access key is skipped", CHECKS, '"access_key_2_active"', '"access_key_1_active"'),
    ("root access keys are fine", CHECKS, 'if row.get(active) == "true"', "if False"),
    ("root without MFA is fine", CHECKS, 'has_password != "false"', "False"),
    ("people without a password need MFA", CHECKS, 'row["user"] != ROOT and has_password == "true"', 'row["user"] != ROOT'),
    ("a check that fails says nothing", CHECKS, "errors.append(problem(name, exc))", "pass"),
    ("the exit code hides a failed check", CHECKS, "return 2 if errors else 1", "return 1"),

    ("a deny doesn't win", PATHS, "if deny == YES or allow == NO", "if allow == NO"),
    ("upper and lower case matter in actions", PATHS, "    action = action.lower()\n", ""),
    ("NotAction is read as Action", PATHS, 'return not any(matches(a.lower(), action) for a in as_list(statement["NotAction"]))',
     'return any(matches(a.lower(), action) for a in as_list(statement["NotAction"]))'),
    ("NotResource is ignored", PATHS, "{YES: NO, MAYBE: MAYBE, NO: YES}[covers(statement", "{YES: YES, MAYBE: YES, NO: YES}[covers(statement"),
    ("conditions are ignored", PATHS, 'return weakest(hit, condition_holds(statement.get("Condition"), context))', "return hit"),
    ("${aws:username} is taken as it stands", PATHS, 'return context.get(name) or "\\0"', "return found[0]"),
    ("${aws:username} in a role's policy means anybody", PATHS, 'or "\\0"', 'or "*"'),
    ("a variable it can't fill in is certain", PATHS, "        sure = MAYBE\n        return", "        return"),
    ("permissions from groups are ignored", PATHS, 'u.get("GroupList", [])', "[]"),
    ("a permissions boundary is ignored for changing yourself", PATHS, "    if target.boundary is not None:\n        return\n", ""),
    ("a deny in the boundary doesn't stop a role that names you", PATHS, "who.statements + (who.boundary or []) if s", "who.statements if s"),
    ("a boxed-in admin still counts as admin", PATHS, "(self.boundary is None or everything(self.boundary))", "True"),
    ("only an exact sts:AssumeRole in a trust policy counts", PATHS, 'matches(a.lower(), "sts:assumerole")', 'a.lower() == "sts:assumerole"'),
    ("a deny in a trust policy is ignored", PATHS, "deny = strongest(deny, sure)", "pass"),
    ("a deny with a condition is certain", PATHS, "limit = {YES: NO, MAYBE: MAYBE,", "limit = {YES: NO, MAYBE: NO,"),
    ("only the first way a role trusts you is read", PATHS, "strongest(weakest(by_name, trusted_by_name(who, other)),\n                     weakest(by_account, who.can(\"sts:AssumeRole\", other.arn)))",
     "weakest(by_name, trusted_by_name(who, other)) if by_name != NO else weakest(by_account, who.can(\"sts:AssumeRole\", other.arn))"),
    ("trusting the account is the same as trusting you", PATHS, 'how = "by account"\n        else', 'how = "by name"\n        else'),
    ("a deny of your own doesn't stop a role that names you", PATHS, "weakest(by_name, trusted_by_name(who, other))", "by_name"),
    ("PassRole alone is enough", PATHS, "weakest(passed, can_use(who))", "passed"),
    ("starting a server is enough without PassRole", PATHS, "weakest(passed, can_use(who))", "can_use(who)"),
    ("two different Lambda functions will do", PATHS, 'weakest(who.can("lambda:CreateFunction", f), who.can("lambda:InvokeFunction", f)) for f in functions',
     'who.can("lambda:InvokeFunction", f) for f in functions'),
    ("names of functions in a policy are ignored", PATHS, "names.add(parts[-1])", "pass"),
    ("a server needs no permission for the server itself", PATHS, "weakest(server, YES", "weakest(YES, YES"),
    ("a server needs only the server", PATHS, "YES if weakest(*rest) == YES else MAYBE", "YES"),
    ("Lambda stands in for every service", PATHS, '{"iam:passedtoservice": service}', '{"iam:passedtoservice": "lambda.amazonaws.com"}'),
    ("a maybe is reported as certain", PATHS, '"sure": found[1] == YES', '"sure": True'),
    ("chains stop after one step", PATHS, "yield [way_in], other\n", "yield [way_in], who\n"),
    ("the first chain found is shown, not the shortest", PATHS, "(len(steps + more), n,", "(0, n,"),
    ("groups you are in can't be changed", PATHS, "for arn in sorted(target.groups):", "for arn in []:"),
    ("joining a group changes nothing", PATHS, "statements=target.statements + g.statements", "statements=target.statements"),
    ("old versions of a policy are ignored", PATHS, "sorted(target.old_versions.items())", "[]"),
    ("any old version of a policy will do", PATHS, "statements=target.statements + old,", "statements=target.statements + [{'Effect': 'Allow', 'Action': '*', 'Resource': '*'}],"),
    ("giving power to somebody else first is ignored", PATHS, "        if not other.is_admin:\n", "        if False:\n"),
    ("giving power to somebody you can't become is enough", PATHS, "        if not way_in:\n            continue\n", "        way_in = way_in or 'somehow'\n"),
    ("*:* isn't everything", PATHS, '{"*", "*:*"} &', '{"*"} &'),
    ("an account it can't read has no paths", PATHS, "        return 2\n", "        return 0\n"),
]


def notices(fault):
    """True if the tests fail on a copy of the code with this fault in it."""
    _, name, right, wrong = fault
    code = (HERE / name).read_text(encoding="utf-8")
    if code.count(right) != 1:
        raise SystemExit(f"This is in {name} {code.count(right)} times, not once: {right}")
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder)
        for file in (CHECKS, PATHS, "pytest.ini"):
            shutil.copy(HERE / file, copy)
        shutil.copytree(HERE / "tests", copy / "tests", ignore=shutil.ignore_patterns("__pycache__"))
        (copy / name).write_text(code.replace(right, wrong), encoding="utf-8")
        run = subprocess.run([sys.executable, "-m", "pytest", "-qx", "-p", "no:cacheprovider"],
                             cwd=copy, capture_output=True, text=True)
    # 1 means a test failed. Anything else means they never ran properly.
    if run.returncode not in (0, 1):
        raise SystemExit(run.stdout + run.stderr)
    return run.returncode == 1


def main():
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        results = list(pool.map(notices, FAULTS))
    for (what, *_), seen in zip(FAULTS, results):
        print(f"{'noticed' if seen else 'MISSED '}  {what}")
    print(f"\n{sum(results)} of {len(FAULTS)} faults noticed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
