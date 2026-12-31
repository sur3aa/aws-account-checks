# AWS account checks

![A scan passes four example findings: open SSH, a public bucket policy, a user without MFA and an old access key](assets/hero.svg)

[![tests](https://github.com/sur3aa/aws-account-checks/actions/workflows/tests.yml/badge.svg)](https://github.com/sur3aa/aws-account-checks/actions/workflows/tests.yml)

A small Python tool that looks for four common security gaps in an AWS account. It only reads settings and never changes anything.

| Check | What it reports |
| --- | --- |
| Security groups | SSH, RDP or all traffic open to the whole internet |
| S3 | Block Public Access not fully on, and bucket policies that allow public access |
| Unused credentials | Passwords and access keys not used for 90 days, and any root access key |
| MFA | Console users, or the root user, without MFA |

## Run it

You need Python 3.10 or later and AWS credentials that the AWS CLI can use.

```bash
pip install -r requirements.txt
python aws_checks.py --region ap-southeast-2
```

Add `--region` again for each extra region, `--days 30` to change the unused limit, or `--json` for machine-readable output.

Example output, from a simulated account:

```text
HIGH    missing-mfa          sam: can sign in to the console without MFA
HIGH    open-security-group  us-east-1/sg-22cf709260c18bad7 (web): SSH (22) is open to the whole internet
HIGH    s3-public-access     example-site: bucket policy allows public access
MEDIUM  s3-public-access     account 123456789012: account-wide Block Public Access is off for: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets

4 finding(s), 0 check(s) could not run
```

The exit code is `0` for no findings, `1` for findings and `2` if any check could not run. A check that fails is listed as not checked, so a missing permission never looks like a clean result.

## Permissions it needs

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "ec2:DescribeSecurityGroups",
      "iam:GenerateCredentialReport",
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

- The tests use [moto](https://github.com/getmoto/moto), which simulates AWS. The tool has not been run on a live account yet.
- It does not look at S3 access control lists, network ACLs or whether an open security group is attached to anything.
- It is a quick check and does not replace AWS Security Hub or a proper review.

## Run the tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

MIT licence.
