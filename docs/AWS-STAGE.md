# AWS stage (module E)

Optional, after V1 and modules A to D, control plane only. Nothing of this file happens before V1 is public. Facts were read on Nov 30, 2026; AWS changed its sign-up in 2026 and will change again: **read the linked pages on the day**.

## 1. What it is for, and what it is not

| Yes | No |
|---|---|
| guardrails (SCP, RCP), one trail, IAM roles and policies, a private bucket with synthetic objects | the payables API, the weak builds, any public endpoint, any computing service, any VPC |
| the same table: switch a guardrail off, see whether the attack works, whether an alert fires, whether evidence turns red, how long to contain | penetration testing of AWS |
| 16 live IAM cases where AWS's answer is the truth | password spraying, login or API floods, credential stuffing, command and control, malware, bucket takeover |
| ordinary documented calls by the owner's own principals, at most 1 a second, at most 5,000 in all | techniques that reach outside the account |

The weak target never runs in AWS. The API never runs in AWS.

## 2. Rules that end the stage if broken

1. A **separate, paid** account made for this and closed afterwards. Never an account of the owner's other products, for anything, reading included.
2. No second account to collect credits. AWS's terms give free-tier credits for one account only ([terms](https://aws.amazon.com/free/terms/)), and credit on an account made solely to get it is void and to be paid back ([credit terms](https://aws.amazon.com/awscredits/), item 4). The management account of section 5.2 exists because guardrails do not bind it, and takes no credits either. Expect no credits: someone who has or had an account is not eligible for the free plan ([FAQ](https://aws.amazon.com/free/free-tier-faqs/)).
3. Never the `default` profile. The profiles are called `a2a-lab` and, for `infra/org` only, `a2a-org`; the preflight refuses anything else. One published test of another project looks for a `default` stanza and then stops and deletes a trail.
4. No long-lived access key exists in the lab account. Sign-in by IAM Identity Center with a second factor; short sessions.
5. No Stratus technique that reaches outside the account. Named and banned: sharing AMIs, EBS snapshots or RDS snapshots; the bucket-policy backdoor; both backdoor-role techniques; the Lambda backdoor (public principal until cleanup); the Bedrock technique (files a made-up request with AWS). Allowed at most: `cloudtrail-stop`.
6. Only weaknesses that need credentials the owner already holds may exist in AWS. Public buckets, `Principal: *`, open OIDC trust and function URLs exist only as files for the analyser.
7. Teardown is part of the stage. It is done when a command lists zero resources, both accounts are closed, and the bill is recorded.
8. The owner enters every preflight, plan, apply, destroy, scenario step and console action. Agents write files and run no `aws`, `tofu` or `terraform` command (CLAUDE.md section 3).
9. No account id, ARN, user name or address leaves the machine. Raw trail files hold all of them, the home address included: they stay in `data/cloudtrail/` (git-ignored); published are counts and scrubbed samples.

## 3. What AWS allows (read before each session)

From [AWS's testing policy](https://aws.amazon.com/security/penetration-testing/), Nov 30, 2026:

- Assessments of one's own listed services need no approval. The list: EC2, WAF, NAT gateways, load balancing; RDS; CloudFront; Aurora; API Gateway; AppSync; Lambda; Lightsail; Elastic Beanstalk; ECS; Fargate; OpenSearch; FSx; Transit Gateway; Bedrock AgentCore; Global Accelerator. **IAM, STS, S3, CloudTrail, Organizations and Cognito are not on it.** Other services: ask AWS Support.
- The policy page was read again on Dec 1, 2026 and said the same.
- Prohibited: denial of service, real or simulated; port and protocol flooding; **request flooding (login and API)**; S3 bucket takeover; subdomain takeover; Route 53 zone walking and hijacking.
- All testing with command and control needs prior approval. Covert simulations, phishing and malware tests need a form at least two weeks ahead.
- No assessment of AWS infrastructure or of the services themselves. A vulnerability of an AWS service that turns up anyway goes to AWS Security within 24 hours of the end of testing, and nowhere else.

So the stage is ordinary, documented use of one's own account at low volume, and is described as that. If in doubt, ask AWS Support first and write the answer into LOG.md without case number or names. `CHECK:` whether a presigned-link exercise on one's own private bucket with synthetic objects needs a question; the page does not say.

## 4. Preflight (`infra/preflight.py`)

Every command of the stage runs it first. It prints `ok` or the number of the failed check and nothing else: no account id, no ARN, no user name. It refuses, exit code 78, unless all hold:

| # | Check |
|---|---|
| 1 | `AWS_PROFILE` is exactly `a2a-lab` (for `infra/org` exactly `a2a-org`); no `AWS_ACCESS_KEY_ID`, no `default` fallback |
| 2 | `aws sts get-caller-identity` gives the account id that `infra/account.txt` (git-ignored) holds for that profile; compared, never printed |
| 3 | that id is not on the deny list in `infra/never.txt` (git-ignored; the ids that must never be touched, every other account of the owner first, typed by the owner from a bill and not read by a command) |
| 4 | the region is `us-east-1` |
| 5 | the caller is a role, its name starts with `a2a-` or `AWSReservedSSO_a2a-` (so Identity Center names the role of a permission set: [page](https://docs.aws.amazon.com/singlesignon/latest/userguide/referencingpermissionsets.html)), and the session ends in less than an hour |
| 6 | for scenarios: the caller is `a2a-run` and has the lab permissions boundary attached |
| 7 | the action is on the list of the scenario being run |
| 8 | no kill file; today's call count is below 5,000; the last call was at least 1 s ago |
| 9 | the budget alert has been confirmed by mail (a dated line in LOG.md) |
| 10 | `roe/scope.yaml` has an AWS section, signed, in its window |

TE.01 feeds it 10 wrong situations, one per row, and searches its output for account ids, ARNs and user names.

## 5. Accounts and guardrails

### 5.1 Sign-up

AWS has two sign-ups. The new one manages SCPs and RCPs itself, has no IAM Access Analyzer, chooses the Region, and offers a spend limit. The advanced one allows own SCPs and RCPs and has **no** spend limit ([comparison](https://docs.aws.amazon.com/accounts/latest/reference/sign-up-for-aws.html)). Own SCPs and RCPs are the point of this stage, so: **advanced**, and the spend limit is built from parts:

| Brake | Detail |
|---|---|
| service allow-list (SCP-1) | the real brake: nothing that costs money by the hour can be created |
| budget | alert at $5; at $10 a budget action attaches a deny-all SCP. Billing data refreshes about once a day, so this is late by design ([budget practice](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-best-practices.html)) |
| personal stop | $10, the number of RULES-OF-ENGAGEMENT section 8; reaching it ends the stage: tear down, record, write it into LOG.md |
| time | at most 14 days from sign-up to closure |

If native spend limits matter more than own guardrails, use the new sign-up with a limit of $20 on the paid plan, run only the offline analyser and S15, S16, and print neither SCP nor RCP anywhere.

### 5.2 Layout

Two accounts: a management account (second factor on root, no workloads) and one member account `lab`. SCPs do not affect users or roles in the management account and RCPs do not affect its resources ([SCP](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html), [RCP](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html)), so nothing is tested there. SCPs do bind the member account's root user. Attach to an OU first, not to the root, as AWS advises.

| Part | Content |
|---|---|
| SCP-1 | deny everything outside iam, sts, s3, cloudtrail, access-analyzer, guardduty, tag, ce, budgets |
| SCP-2 | deny regions other than us-east-1, except global services |
| SCP-3 | deny CreateUser, CreateAccessKey, CreateLoginProfile, UpdateLoginProfile, CreateOpenIDConnectProvider, CreateSAMLProvider, rolesanywhere, leaving the organization, closing the account, any use of root |
| SCP-4 | deny changing the boundary or the guardrail roles |
| RCP-1 | deny `s3:*` and `sts:AssumeRole` for callers outside the organization that are not AWS services (both services are on the RCP list). Not `sts:*`: Identity Center signs people in with `AssumeRoleWithSAML`, and AWS's own sample leaves that action out ([sample](https://raw.githubusercontent.com/aws-samples/data-perimeter-policy-examples/main/resource_control_policies/identity_perimeter_rcp.json)) |
| S3 | organization policy: block public access |
| Trail | organization trail, bucket in the management account: ground truth the lab account cannot stop. A second trail in the lab account exists only to be stopped (S15) |
| Roles | `a2a-admin` (only for OpenTofu), `a2a-run` (scenarios, boundary attached), `a2a-read` (checks) |
| State | local, encrypted folder, git-ignored |

Code: `infra/org` (applied rarely, by hand) and `infra/lab`, OpenTofu 1.13. CI runs format, validate and Checkov on files only and holds no cloud credential. Checkov returned success on a file it could not parse, so the job fails on any parsing error and on zero resources.

### 5.3 Twelve calls that must be denied

Run as `a2a-run` after it has reached administrator in the lab account (S14), each recorded with its error code: create a user; create an access key; create a login profile; create an OIDC provider; create a SAML provider; run an instance; create a function; switch off the account's S3 public-access block; call in another region; stop the organization trail; leave the organization; remove the boundary. Each is chosen so that nothing public and nothing reachable from outside exists even if it were allowed (the access key and the login profile are asked for a user that does not exist). Only the error code of a call is kept; its other output is thrown away. If one of the twelve succeeds: undo it at once, `make stop`, end the session, write it into LOG.md, and fix the guardrail before anything else runs. Result: [X] of 12 denied.

## 6. Scenarios

| Id | Steps in one line | Truth | Twin |
|---|---|---|---|
| S14 | 16 roles set up by OpenTofu: 8 with a path (new policy version, inline policy on self, attach on self, change of trust, and four two-step paths), 8 near misses (deny, boundary, SCP, wrong resource, one permission missing); the owner runs each; state is reset by apply | a probe action is allowed after and was refused before | OpenTofu changes the same policy |
| S15 | `StopLogging` on the lab's own second trail | trail status | a tag change |
| S16 | a link to a synthetic object is signed by a short role session; the person's access is withdrawn in the issue log only, as an application would do it; the link is used | the CloudTrail data event with AuthenticationMethod QueryString and X-Amz-Expires, joined to the issue log by session name | the same user within five minutes |

The log of S16 says who **signed** a link and not who used it ([S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html)); the join to the issue log is what makes it a rule. AWS says that a presigned link stops working when the credential that signed it is revoked (same page), so the fix is: revoke the signing session together with the person, 5 minutes of life, a limit on signature age, 15-minute sessions.

Attack code here is documented API calls and nothing else. No exploit of an AWS service is written.

## 7. Path finder

`iampath/` follows SPEC 15. Run it first on files, then on `get-account-authorization-details` of the lab account, then compare with the simulator, then with the 16 live cases. Where it disagrees with AWS, AWS is right; each disagreement is explained in `iampath/DISAGREEMENTS.md`.

## 8. Detection on the trail

Delivery is "within an average of about 5 minutes", not guaranteed ([CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/how-cloudtrail-works.html)). Print attack pace, delivery and engine apart. `eventTime` has one-second resolution, so ties are normal (SPEC 10.4). The first copy of management events is free; data events cost $0.10 per 100,000 ([pricing](https://aws.amazon.com/cloudtrail/pricing/)). From Dec 21, 2026 trails with S3 data events also get lifecycle and authentication-failure events: check the event list on the day.

GuardDuty: optional, off until every scenario is ready. The trial is 30 days per account and Region ([pricing](https://aws.amazon.com/guardduty/pricing/)); findings repeat in 6-hour groups by default; some finding types are anomaly models and no page read says how long a new account needs. Three scenarios cannot give a rate. A number from it is published only as AWS Service Terms 1.8 require: with everything needed to replicate it, and sent to AWS ([terms](https://aws.amazon.com/service-terms/)). It never goes onto a page that cannot hold that.

## 9. Order of work

| Step | Done when |
|---|---|
| E1 read sections 2 and 3 aloud; sign the AWS part of the scope; sign up, second factor, budget | the budget mail arrived; preflight passes its 10 refusals |
| E2 `infra/org`: SCPs, RCP, trail | the 12 forbidden calls are denied from a role with administrator rights; the organization trail shows them |
| E3 `iampath/`: evaluator | IX01 to IX15 and V1 |
| E4 `iampath/`: edges and search; simulator | V2, disagreements written |
| E5 S14 live; baseline | V3: [X] of 16 |
| E6 S15, S16, rules, evidence rows C16 to C18 | three labelled runs; rows in the table |
| E7 teardown and bill | section 10 |

If the organization cannot be set up as described, stop and use the fallback of 5.1.

## 10. Teardown, proven

1. Delete the trails first: they can outlive a closed account ([closing](https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-closing.html)).
2. `tofu destroy` in `infra/lab`, then in `infra/org`.
3. `infra/inventory.sh`: lists buckets, roles not made by AWS, policies, trails, analyzers, detectors, budgets in every enabled region. Must print `0` for each.
4. Close the lab account from the management account; when it is shown as closed, close the management account (root user, console only, same page). Closure takes 90 days to become permanent; the e-mail address cannot be used again as another account's primary address.
5. Record the final bill: $[X]. Expected under $5; that is an estimate and not a measurement.
6. Remove the `a2a-lab` and `a2a-org` profiles from the Mac; `aws configure list-profiles` shows what it showed before.
7. Delete `data/cloudtrail/` when its counts are in `results/`, and `infra/account.txt`. `infra/never.txt` stays.

## 11. True after module E, and not

True: own guardrails as code; a path finder checked by AWS itself; three attacks with truth, alert, evidence and delay; everything destroyed. Not true: production AWS security, multi-account landing zone, Security Hub, Kubernetes, any other cloud, GuardDuty tuning.
