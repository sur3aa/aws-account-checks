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
    ("IPv6 is forgotten", CHECKS, '{"0.0.0.0/0", "::/0"}', '{"0.0.0.0/0"}'),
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
    ("NotAction is read as Action", PATHS, "hit = not any(matches(a.lower(), action) for a in as_list(statement[\"NotAction\"]))",
     "hit = any(matches(a.lower(), action) for a in as_list(statement[\"NotAction\"]))"),
    ("NotResource is ignored", PATHS, "hit = hit and not any(matches(r, resource)", "hit = hit or any(matches(r, resource)"),
    ("conditions are ignored", PATHS, "return condition_holds(statement.get(\"Condition\"), context) if hit else NO", "return YES if hit else NO"),
    ("permissions from groups are ignored", PATHS, 'u.get("GroupList", [])', "[]"),
    ("a permissions boundary is ignored for changing yourself", PATHS, "    if who.boundary is not None:\n        return\n", ""),
    ("a boxed-in admin still counts as admin", PATHS, "(self.boundary is None or everything(self.boundary))", "True"),
    ("only an exact sts:AssumeRole in a trust policy counts", PATHS, 'matches(a.lower(), "sts:assumerole")', 'a.lower() == "sts:assumerole"'),
    ("a deny in a trust policy is ignored", PATHS, "deny = strongest(deny, sure)", "pass"),
    ("a deny with a condition is certain", PATHS, "sure != NO and deny != YES", "sure != NO and deny == NO"),
    ("trusting the account is the same as trusting you", PATHS, 'how = "by account"\n        else', 'how = "by name"\n        else'),
    ("a deny of your own doesn't stop a role that names you", PATHS, "weakest(sure, blocked)", "sure"),
    ("PassRole alone is enough", PATHS, "weakest(passed, *(who.can(a, \"*\") for a in actions))", "passed"),
    ("starting a server is enough without PassRole", PATHS, "weakest(passed, *(who.can(a, \"*\") for a in actions))",
     "weakest(*(who.can(a, \"*\") for a in actions))"),
    ("Lambda stands in for every service", PATHS, '{"iam:passedtoservice": service}', '{"iam:passedtoservice": "lambda.amazonaws.com"}'),
    ("a maybe is reported as certain", PATHS, '"sure": found[1] == YES', '"sure": True'),
    ("chains stop after one step", PATHS, "queue.append((other, steps + [how]))", "pass"),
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
