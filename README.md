# MedTech AI Data Storage Security Checker

Capstone project (Cloud Security Engineer, Option A: Security Compliance Checker).
Richard Kpangbai, Carnegie Mellon University.

A daily, read-only check of three configuration settings on an explicit list of
S3 buckets used by a fictional MedTech AI team. Scenario assumption: the team
stores synthetic training inputs and model-evaluation artifacts in S3, and one
cloud security engineer reviews bucket settings by hand today.

| Bucket alias      | Holds (fictional)                |
|-------------------|----------------------------------|
| `training-inputs` | Synthetic model training inputs  |
| `eval-artifacts`  | Model-evaluation artifacts       |

**Scope (v1):** one AWS account, one region, two listed buckets, configuration
metadata only. No object contents, patient data or real identifiers. Reports
and emails use aliases, never bucket names.

## Demo video

[docs/MedTech_S3_Checker_Demo.mp4](docs/MedTech_S3_Checker_Demo.mp4): about 6 minutes, local simulated run: first run (versioning FAIL) → fix → rerun (PASS) → access-denied test (UNKNOWN, 5/6 coverage) → 20 tests passing. Annotated screenshots are in [docs/screenshots/](docs/screenshots/).

## The three checks

| Check name | API call (IAM action) | PASS when | A failing input | What a result does NOT prove |
|---|---|---|---|---|
| `block_public_access` | `GetPublicAccessBlock` (`s3:GetBucketPublicAccessBlock`) | all four flags are `true` | `BlockPublicPolicy: false`, or no configuration (`NoSuchPublicAccessBlockConfiguration`) | Bucket-level only. Account-level BPA, bucket policy, ACLs and access points decide real exposure. FAIL = review, not "public". |
| `default_encryption_kms` | `GetBucketEncryption` (`s3:GetEncryptionConfiguration`) | a default rule uses `aws:kms` or `aws:kms:dsse` | `SSEAlgorithm: AES256` (SSE-S3) | Current default for new uploads only, not how existing objects were encrypted or which key policy applies. |
| `versioning_enabled` | `GetBucketVersioning` (`s3:GetBucketVersioning`) | `Status == "Enabled"` | `Status: "Suspended"`, or no `Status` (never enabled) | Current state only. Objects written while suspended have no earlier versions; lifecycle and MFA Delete not checked. |

Results: **PASS** (inspected, compliant), **FAIL** (inspected, not compliant),
**UNKNOWN** (the API call failed, e.g. `AccessDenied`, so the setting was *not*
inspected). A configuration S3 reports as missing is a FAIL; an error that stops
inspection is UNKNOWN. **Coverage = (PASS + FAIL) / (buckets × 3).**

Each finding carries: `bucket_alias`, `check`, `status`, `observed`, `expected`,
`api_call`, `next_action` (and `error_code` when there is one).

## Project layout

```
medtech-s3-checker/
├── README.md
├── template.yaml               # AWS SAM: Lambda, EventBridge schedule, results bucket, SNS, log group, alarm
├── requirements.txt            # none at runtime (boto3 ships with the Lambda runtime)
├── requirements-dev.txt        # pytest
├── src/checker/
│   ├── checks.py               # the 3 checks, PASS/FAIL/UNKNOWN rules, check limits
│   ├── runner.py               # runs all checks, coverage, report JSON, email text
│   ├── handler.py              # Lambda entry: report to S3, SNS email, logs, failure handling
│   └── fixture_client.py       # SIMULATED S3 client for local demo + tests
├── demo/
│   ├── fixtures/buckets.json        # SIMULATED responses: eval-artifacts versioning Suspended
│   ├── fixtures/access_denied.json  # SIMULATED AccessDenied on one API call
│   ├── run_local.py            # the demo command
│   ├── set_versioning.py       # flips the fixture to Enabled / Suspended
│   └── reset_demo.py           # restore starting state before presenting
├── tests/test_checker.py       # 20 focused tests
├── sandbox/targets.yaml        # OPTIONAL: two synthetic buckets for a real AWS run
└── docs/
    ├── PRESENTER_GUIDE.md      # slides, notes, timing, value/cost math, Q&A, rubric map
    ├── MedTech_S3_Checker_Capstone.pptx  # 11-slide presentation
    ├── MedTech_S3_Checker_Demo.mp4       # recorded demo
    ├── screenshots/            # annotated demo screenshots
    └── sample_output/          # captured output of every demo run (backup walkthrough)
```

## Local demo (no AWS account, credentials or boto3 needed)

Python 3.10+. From the project root:

```bash
python demo/reset_demo.py                                   # start state: eval-artifacts Suspended
python demo/run_local.py --fixture demo/fixtures/buckets.json
#   -> eval-artifacts / versioning_enabled FAIL (Suspended); 6/6 coverage; email preview
python demo/set_versioning.py eval-artifacts Enabled        # "the owner fixes it"
python demo/run_local.py --fixture demo/fixtures/buckets.json
#   -> ALL_PASS, no email, "CHANGES SINCE PREVIOUS RUN: FAIL (Suspended) -> PASS (Enabled)"

# separate access-denied test
python demo/run_local.py --fixture demo/fixtures/access_denied.json --out-dir demo/output-denied
#   -> training-inputs / default_encryption_kms UNKNOWN (AccessDenied); 5/6 = 83.3% coverage

python -m pip install pytest && python -m pytest -q          # 20 passed
```

All AWS responses in the local demo are **simulated** and labelled as such in
the output. The email shown is a **preview**; nothing is sent.

## Optional sandbox run in a real AWS account

Use a personal sandbox account only. Requires AWS CLI v2 and AWS SAM CLI.
Region in the examples: `us-east-1`.

```bash
# 1. Two synthetic target buckets (eval-artifacts starts Suspended)
aws cloudformation deploy --template-file sandbox/targets.yaml --stack-name medtech-checker-targets
aws cloudformation describe-stacks --stack-name medtech-checker-targets --query "Stacks[0].Outputs"

# 2. The checker
sam build
sam deploy --guided --stack-name medtech-s3-checker --capabilities CAPABILITY_IAM \
  --parameter-overrides AlertEmail=you@example.edu TrainingInputsBucket=<name> EvalArtifactsBucket=<name>
# 3. Open the "AWS Notification - Subscription Confirmation" email and click Confirm subscription.
#    Until then the subscription is PendingConfirmation and no findings arrive.

# 4. Run now instead of waiting for 12:00 UTC
FN=$(aws cloudformation describe-stacks --stack-name medtech-s3-checker --query "Stacks[0].Outputs[?OutputKey=='FunctionName'].OutputValue" --output text)
aws lambda invoke --function-name "$FN" --cli-binary-format raw-in-base64-out \
  --payload '{"id":"manual-001","time":"2026-12-08T12:00:00Z"}' out.json && cat out.json
aws logs tail "/aws/lambda/$FN" --since 10m
RB=$(aws cloudformation describe-stacks --stack-name medtech-s3-checker --query "Stacks[0].Outputs[?OutputKey=='ResultsBucketName'].OutputValue" --output text)
aws s3 ls "s3://$RB/reports/" --recursive

# 5. Fix as the bucket owner (the checker itself never changes target buckets), rerun with a new id
aws s3api put-bucket-versioning --bucket <eval-artifacts-name> --versioning-configuration Status=Enabled
```

### Cleanup

```bash
sam delete --stack-name medtech-s3-checker           # empty the results bucket first if this fails (see below)
# results bucket is versioned: remove all versions and delete markers, then retry sam delete
aws s3api delete-objects --bucket "$RB" --delete "$(aws s3api list-object-versions --bucket "$RB" \
  --query '{Objects: Versions[].{Key:Key,VersionId:VersionId}, Quiet: `true`}' --output json)"
aws s3api delete-objects --bucket "$RB" --delete "$(aws s3api list-object-versions --bucket "$RB" \
  --query '{Objects: DeleteMarkers[].{Key:Key,VersionId:VersionId}, Quiet: `true`}' --output json)"
aws cloudformation delete-stack --stack-name medtech-checker-targets
```

The sandbox commands have not been run against a real account as part of this
package; only the local demo and tests were executed.

## Design notes

- **Read-only on inspected buckets.** The role can call only the three `Get*`
  actions, only on the two listed bucket ARNs. Every call passes
  `ExpectedBucketOwner` so a renamed or re-created bucket in another account is
  not inspected by mistake.
- **Results bucket:** Block Public Access on, ACLs disabled, TLS-only bucket
  policy, versioned, reports expire after 90 days. The role can only
  `PutObject` under `reports/`.
- **Logs:** dedicated log group with 30-day retention; one JSON `run_summary`
  line per run plus a `check_not_inspected` line per UNKNOWN.
- **Failure handling:** see the docstring at the top of `src/checker/handler.py`.
  A CloudWatch alarm on the function's `Errors` metric emails the same topic if
  the checker itself fails.
