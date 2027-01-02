"""Read-only security checks for a small AWS account.

1. Security groups that open SSH, RDP or all traffic to the internet
2. S3 Block Public Access that is not fully switched on
3. IAM passwords and access keys nobody uses
4. Console users, and the root user, without MFA
"""
import argparse
import csv
import io
import ipaddress
import json
import sys
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone

ANYWHERE = {"0.0.0.0/0", "::/0"}
PRIVATE_IPV6 = "fc00::/7"
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
S3_SETTINGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
ROOT = "<root_account>"


@dataclass(frozen=True)
class Finding:
    check: str
    severity: str
    resource: str
    detail: str


def error_code(exc):
    """The AWS error code from a boto3 ClientError, or an empty string."""
    return getattr(exc, "response", {}).get("Error", {}).get("Code", "")


def problem(name, exc):
    """One line on a check that couldn't run."""
    return f"{name}: {error_code(exc) or type(exc).__name__}: {exc}"


# 1. Security groups ---------------------------------------------------------

def wide_open(rule):
    """The sources of a rule that cover a large part of the internet, such as 0.0.0.0/0 or 128.0.0.0/1."""
    sources = [r.get("CidrIp") for r in rule.get("IpRanges", [])] + [r.get("CidrIpv6") for r in rule.get("Ipv6Ranges", [])]
    return [s for s in sources if s and s != PRIVATE_IPV6 and ipaddress.ip_network(s, strict=False).prefixlen < 8]


def exposed_services(rule):
    """What one inbound rule exposes to the internet, as a list of names."""
    if not wide_open(rule):
        return []
    if rule["IpProtocol"] == "-1":
        return ["all traffic"]
    if rule["IpProtocol"] not in ("tcp", "6"):
        return []
    first, last = rule.get("FromPort", 0), rule.get("ToPort", 65535)
    return [f"{name} ({port})" for port, name in ADMIN_PORTS.items() if first <= port <= last]


def check_security_groups(ec2, region):
    findings = []
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for group in page["SecurityGroups"]:
            for rule in group.get("IpPermissions", []):
                sources = wide_open(rule)
                where = "the whole internet" if ANYWHERE & set(sources) else f"a large part of the internet ({', '.join(sources)})"
                for service in exposed_services(rule):
                    findings.append(Finding(
                        "open-security-group", "HIGH",
                        f"{region}/{group['GroupId']} ({group['GroupName']})",
                        f"{service} is open to {where}"))
    return findings


# 2. S3 Block Public Access --------------------------------------------------

def _block_settings(call, **kwargs):
    """The four Block Public Access settings. All False when none were ever set."""
    try:
        config = call(**kwargs)["PublicAccessBlockConfiguration"]
    except Exception as exc:
        if error_code(exc) != "NoSuchPublicAccessBlockConfiguration":
            raise
        config = {}
    return {name: bool(config.get(name)) for name in S3_SETTINGS}


def _policy_is_public(s3, bucket):
    try:
        return s3.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"]["IsPublic"]
    except Exception as exc:
        if error_code(exc) != "NoSuchBucketPolicy":
            raise
        return False


def check_s3(s3, s3control, account_id, not_checked):
    """The findings. Buckets that can't be read are added to not_checked, and the rest still count."""
    account = _block_settings(s3control.get_public_access_block, AccountId=account_id)
    if all(account.values()):
        return []  # The account setting covers every bucket.
    missing = ", ".join(name for name in S3_SETTINGS if not account[name])
    findings = [Finding("s3-public-access", "MEDIUM", f"account {account_id}",
                        f"account-wide Block Public Access is off for: {missing}")]
    for bucket in s3.list_buckets()["Buckets"]:
        try:
            findings += check_bucket(s3, bucket["Name"], account)
        except Exception as exc:  # A bucket's own policy can lock everybody out of it.
            not_checked.append(problem(f"S3 bucket {bucket['Name']}", exc))
    return findings


def check_bucket(s3, name, account):
    own = _block_settings(s3.get_public_access_block, Bucket=name)
    # AWS applies the stricter of the account and bucket settings.
    effective = {k: account[k] or own[k] for k in S3_SETTINGS}
    if all(effective.values()):
        return []
    if not effective["RestrictPublicBuckets"] and _policy_is_public(s3, name):
        return [Finding("s3-public-access", "HIGH", name, "bucket policy allows public access")]
    off = ", ".join(k for k in S3_SETTINGS if not effective[k])
    return [Finding("s3-public-access", "MEDIUM", name, f"Block Public Access is off for: {off}")]


# 3 and 4. IAM credential report --------------------------------------------

def credential_report(iam, attempts=20, wait=1.0):
    """Ask AWS for the credential report and return its rows as dictionaries."""
    for _ in range(attempts):
        if iam.generate_credential_report()["State"] == "COMPLETE":
            content = iam.get_credential_report()["Content"].decode("utf-8")
            return list(csv.DictReader(io.StringIO(content)))
        time.sleep(wait)
    raise TimeoutError("AWS did not finish the credential report in time")


def _date(value):
    """A report date, or None for N/A, no_information and not_supported."""
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def check_unused_credentials(rows, days, now):
    cutoff = now - timedelta(days=days)
    findings = []
    for row in rows:
        credentials = [("access key 1", "access_key_1_active",
                        "access_key_1_last_used_date", "access_key_1_last_rotated"),
                       ("access key 2", "access_key_2_active",
                        "access_key_2_last_used_date", "access_key_2_last_rotated")]
        if row["user"] == ROOT:
            for label, active, _, _ in credentials:
                if row.get(active) == "true":
                    findings.append(Finding("root-access-key", "HIGH", ROOT,
                                            f"the root user has an active {label}"))
            continue
        credentials.insert(0, ("password", "password_enabled",
                               "password_last_used", "password_last_changed"))
        for label, active, used, created in credentials:
            if row.get(active) != "true":
                continue
            last_used, set_on = _date(row.get(used)), _date(row.get(created))
            if last_used and last_used < cutoff:
                detail = f"{label} last used on {last_used:%Y-%m-%d}"
            elif not last_used and set_on and set_on < cutoff:
                detail = f"{label} has no recorded use since it was set on {set_on:%Y-%m-%d}"
            else:
                continue
            findings.append(Finding("unused-credential", "MEDIUM", row["user"], detail))
    return findings


def check_mfa(rows):
    findings = []
    for row in rows:
        if row.get("mfa_active") == "true":
            continue
        # Older reports show "not_supported" for the root password, so only
        # skip root when AWS says clearly that it has no password.
        has_password = row.get("password_enabled")
        if row["user"] == ROOT and has_password != "false":
            findings.append(Finding("missing-mfa", "HIGH", ROOT, "the root user has no MFA"))
        elif row["user"] != ROOT and has_password == "true":
            findings.append(Finding("missing-mfa", "HIGH", row["user"],
                                    "can sign in to the console without MFA"))
    return findings


# Command line ---------------------------------------------------------------

def run_checks(session, regions, days, now=None):
    """Run every check. Returns the findings and any checks that could not run."""
    now = now or datetime.now(timezone.utc)
    account_id = session.client("sts").get_caller_identity()["Account"]

    def iam_checks():
        rows = credential_report(session.client("iam"))
        return check_unused_credentials(rows, days, now) + check_mfa(rows)

    findings, errors = [], []
    jobs = [(f"security groups in {r}",
             lambda r=r: check_security_groups(session.client("ec2", region_name=r), r))
            for r in regions]
    jobs.append(("S3 public access", lambda: check_s3(
        session.client("s3"), session.client("s3control", region_name=regions[0]), account_id, errors)))
    jobs.append(("IAM credentials", iam_checks))

    for name, job in jobs:
        try:
            findings += job()
        except Exception as exc:  # One failed check must not hide the others.
            errors.append(problem(name, exc))
    findings.sort(key=lambda f: (f.severity != "HIGH", f.check, f.resource))
    return findings, errors


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read-only security checks for a small AWS account.")
    parser.add_argument("--profile", help="AWS CLI profile to use")
    parser.add_argument("--region", action="append", required=True,
                        help="region to check for security groups (repeat for more)")
    parser.add_argument("--days", type=int, default=90,
                        help="call a credential unused after this many days (default: 90)")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    args = parser.parse_args(argv)

    import boto3
    try:
        findings, errors = run_checks(boto3.Session(profile_name=args.profile), args.region, args.days)
    except Exception as exc:  # No access, or an expired sign-in, must not look like an answer.
        findings, errors = [], [problem("the whole account", exc)]

    if args.json:
        print(json.dumps({"findings": [asdict(f) for f in findings], "errors": errors}, indent=2))
    else:
        for f in findings:
            print(f"{f.severity:<7} {f.check:<20} {f.resource}: {f.detail}")
        print(f"\n{len(findings)} finding(s), {len(errors)} check(s) could not run")
        for message in errors:
            print(f"NOT CHECKED  {message}", file=sys.stderr)
    return 2 if errors else 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
