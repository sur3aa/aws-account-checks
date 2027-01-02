# How the paths to admin are found

## 1. What can each user and role do?

One call, `GetAccountAuthorizationDetails`, returns everything. For each user and role, the tool collects their own policies, the attached ones and the ones from their groups. Then it follows the same rule as AWS: a deny always wins, otherwise something has to allow it, and silence means no.

Every answer is yes, no or **maybe**. A policy that only works with MFA, or from one address, can't be settled by reading it. Calling that "yes" would bury the real findings, and calling it "no" would hide some.

## 2. What is one step?

| Step | Needs |
| --- | --- |
| Give yourself a policy | `iam:AttachUserPolicy` or `iam:PutUserPolicy` on yourself (or the role versions) |
| Rewrite a policy you already have | `iam:CreatePolicyVersion` on it |
| Go back to an older version of it | `iam:SetDefaultPolicyVersion` on it, and an older version that allowed more |
| Change a group you are in | `iam:AttachGroupPolicy` or `iam:PutGroupPolicy` on it |
| Join a group | `iam:AddUserToGroup` on it. It doesn't have to be an admin group, only lead to one |
| Give power to somebody else, then become them | any of the steps above on them, plus one of the steps below |
| Sign in as another user | `iam:CreateAccessKey`, `iam:CreateLoginProfile` or `iam:UpdateLoginProfile` on them |
| Switch to a role | the role trusts you, and usually `sts:AssumeRole` as well |
| Let yourself into a role | `iam:UpdateAssumeRolePolicy` on it |
| Borrow a role through a service | `iam:PassRole` on it, plus starting a Lambda function or an EC2 server |

Five details are easy to get wrong:

- **Trust by name and trust by account are different.** If a role trusts `user/sam`, Sam needs no other permission. If it trusts the whole account, Sam needs `sts:AssumeRole` too.
- **A trust policy can use wildcards and can refuse people.** `sts:*` lets somebody in just like `sts:AssumeRole` does, and a deny beats both.
- **`iam:PassRole` is often limited to one service.** Being allowed to pass a role to Lambda doesn't help you start a server with it.
- **`${aws:username}` in a policy means you.** `user/${aws:username}` is Sam for Sam and Kim for Kim. Other variables, such as tags, can't be read here, so they give a "maybe".
- **Permissions often name their targets.** Creating the function `a-1` and running the function `b-1` isn't a way in. Both have to be allowed on the same function.

## 3. Join the steps up

A search goes outward from each person, one step at a time, so the first chain that reaches an admin is the shortest. It looks for a certain chain first and tries the "maybe" steps only if there isn't one.

## What it can miss

- **More than one change to the same person.** Joining two groups, where only both together lead to admin, isn't found.
- **Other routes.** Lambda and EC2 are covered. Glue, CloudFormation, SageMaker and others can borrow a role in the same way.
- **Limits set above the account.** An organisation's service control policies could block a path shown here.
- **Partial power.** Admin means "everything on everything". Somebody who can read every database but can't change IAM isn't reported.
- **Anyone with a permissions boundary** is treated as unable to widen their own permissions. That's true until they can remove the boundary.
- **Policies on the resource itself**, such as a bucket policy, aren't read.

No paths found means none of *these* paths. It isn't proof that the account is safe.

## Tests

The tests build small accounts in simulated AWS, one for each step and each limit above. The simulator doesn't return permissions boundaries, so one test adds that field by hand, the way AWS documents it.
