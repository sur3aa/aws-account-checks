# AWS account checks

![A scan passes four example findings: open SSH, a public bucket policy, a user without MFA and an old access key](assets/hero.svg)

[![tests](https://github.com/sur3aa/aws-account-checks/actions/workflows/tests.yml/badge.svg)](https://github.com/sur3aa/aws-account-checks/actions/workflows/tests.yml)

Two read-only tools for a small AWS account:

- **`aws_checks.py`** looks for four common gaps, such as SSH open to the internet.
- **`admin_paths.py`** answers a harder question: who isn't an admin today, but could make themselves one?

Neither ever changes anything.

## Who could become admin?

Permissions that look harmless alone can add up. Here the intern can only do one thing, switch to a role called `deployer`:

```text
$ python admin_paths.py
Already admin: user boss-person, role boss

role deployer can become admin:
  1. make an access key for boss-person (iam:CreateAccessKey)

user intern can become admin:
  1. switch to the role deployer (sts:AssumeRole)
  2. make an access key for boss-person (iam:CreateAccessKey)

2 path(s) to admin found
```

It reads every user, group, role and policy, works out what each one can really do, and finds the shortest chain. It says "might" when the answer depends on something like MFA. It lists the steps and never tries them.

[How it works, and what it can miss](docs/admin-paths.md)

## The four checks

| Check | What it reports |
| --- | --- |
| Security groups | SSH, RDP or all traffic open to the internet, or to a large part of it such as `128.0.0.0/1` |
| S3 | Block Public Access not fully on, and bucket policies that allow public access |
| Unused credentials | Passwords and access keys not used for 90 days, and any root access key |
| MFA | Console users, or the root user, without MFA |

## Run it

You need Python 3.10 or later and AWS credentials that the AWS CLI can use.

```bash
pip install -r requirements.txt
python aws_checks.py --region ap-southeast-2
python admin_paths.py
```

Add `--region` again for each extra region, `--days 30` to change the unused limit, or `--json` for machine-readable output.

Example output from `aws_checks.py`, on a simulated account:

```text
HIGH    missing-mfa          sam: can sign in to the console without MFA
HIGH    open-security-group  us-east-1/sg-22cf709260c18bad7 (web): SSH (22) is open to the whole internet
HIGH    s3-public-access     example-site: bucket policy allows public access
MEDIUM  s3-public-access     account 123456789012: account-wide Block Public Access is off for: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets

4 finding(s), 0 check(s) could not run
```

The exit code of both tools is `0` for no findings, `1` for findings and `2` if something could not be checked, such as after your sign-in has expired. A check that fails is listed as not checked, so a missing permission never looks like a clean result. One bucket that locks you out is listed the same way, and the other buckets are still checked.

## Permissions it needs

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "ec2:DescribeSecurityGroups",
      "iam:GenerateCredentialReport",
      "iam:GetAccountAuthorizationDetails",
      "iam:GetCredentialReport",
      "s3:GetAccountPublicAccessBlock",
      "s3:GetBucketPolicyStatus",
      "s3:GetBucketPublicAccessBlock",
      "s3:ListAllMyBuckets"
    ],
    "Resource": "*"
  }]
}
```

## Limits

- The tests use [moto](https://github.com/getmoto/moto), which simulates AWS. Neither tool has been run on a live account yet.
- It does not look at S3 access control lists, prefix lists in security groups, network ACLs or whether an open security group is attached to anything.
- It is a quick check and does not replace AWS Security Hub or a proper review.

## Run the tests

```bash
pip install -r requirements-dev.txt
python -m pytest
python tests/break_it.py
```

A security check that quietly stops working looks the same as a safe account. So `break_it.py` puts 58 faults into the code, one at a time, such as forgetting IPv6 or ignoring a deny, and makes sure the tests fail for each.

MIT licence.
