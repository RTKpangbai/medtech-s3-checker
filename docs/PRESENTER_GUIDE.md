# Presenter Guide: MedTech AI Data Storage Security Checker

Richard Kpangbai · Carnegie Mellon University · Cloud Security Engineer capstone (Option A)

Everything here uses the same names as the code: bucket aliases `training-inputs`
and `eval-artifacts`; checks `block_public_access`, `default_encryption_kms`,
`versioning_enabled`; statuses PASS / FAIL / UNKNOWN.

---

## 1. Scope summary

- **Scenario assumption.** A fictional MedTech AI team keeps synthetic training inputs (`training-inputs`) and model-evaluation artifacts (`eval-artifacts`) in Amazon S3. One cloud security engineer reviews the bucket settings by hand in the console.
- **v1 scope.** One AWS account, one region (us-east-1), an explicit list of two buckets, configuration metadata only. No object contents, no patient data, no real identifiers. Reports and emails show aliases, not bucket names.
- **Who gets a finding, and what they decide.** The cloud security engineer receives the email. For each FAIL they decide whether the deviation is intended (and record an exception) or must be fixed, then ask the bucket owner (the ML platform lead) to fix it and confirm it on the next run. For each UNKNOWN they fix the checker's access first, because the setting was not inspected.
- **What the automation changes.** The manual console sweep is replaced by a daily, consistent, logged check. The engineer's time goes into deciding about exceptions instead of collecting settings.

## 2. Measured results (what was actually run)

Run in this build environment (Python 3.13, Linux), local simulation only:

| Run | Command | Result |
|---|---|---|
| 1 | `python demo/run_local.py --fixture demo/fixtures/buckets.json` | PASS 5, FAIL 1 (`eval-artifacts / versioning_enabled`, observed `Suspended`), UNKNOWN 0, coverage 6/6 (100.0%), email preview shown |
| fix | `python demo/set_versioning.py eval-artifacts Enabled` | fixture changed Suspended → Enabled |
| 2 | same command as run 1 | ALL_PASS, PASS 6, no email, change line: `FAIL (Suspended) -> PASS (Enabled)` |
| denied | `python demo/run_local.py --fixture demo/fixtures/access_denied.json --out-dir demo/output-denied` | PASS 5, UNKNOWN 1 (`training-inputs / default_encryption_kms`, AccessDenied), coverage 5/6 (83.3%), email preview shown |
| tests | `python -m pytest -q` | 20 passed |

Wall-clock time of each full local demo command: 0.045–0.046 s. This is a simulated run with no network calls. **It is not AWS latency** and must not be presented as such. Report size: about 3.0–3.2 KB of JSON.

Not run: the SAM deployment and any real AWS call. Say so if asked.

Captured output of every run is in `docs/sample_output/` (text + JSON reports).

---

## 3. Slides (title, on-slide content, visual, speaker notes, timing)

Target total: **17:00**. Slides 8–9 together: **4:30** (limit 5:00).

### Slide 1: MedTech AI Data Storage Security Checker · 0:45
**On slide:** Title · "Daily, read-only S3 configuration checks for an AI team's training and evaluation data" · Richard Kpangbai, Carnegie Mellon University, Information Security & Policy Management · Cloud Security Engineer capstone, Option A · "Fictional MedTech scenario · synthetic data only"
**Visual:** Title band; small row showing the three check names.
**Notes:** "Good morning. I'm Richard Kpangbai. My capstone is a security compliance checker for a fictional MedTech AI team. Every day it asks Amazon S3 three questions about the buckets that hold the team's training and evaluation data, and it tells one engineer, in one short email, which answers need a decision. Everything you'll see is synthetic: no patient data and no real account."

### Slide 2: Where the AI team's data lives · 1:00
**On slide:** Two buckets: `training-inputs` (synthetic training inputs) and `eval-artifacts` (model-evaluation artifacts) · Data scientists write; training jobs read · One cloud security engineer reviews bucket settings · Scenario assumption, one account, one region
**Visual:** Data scientists → two bucket icons → training pipeline; engineer at the side with a checklist.
**Notes:** "Here's the scenario. The team keeps two buckets. `training-inputs` holds synthetic data that models train on; `eval-artifacts` holds evaluation results that decide whether a model ships. Data scientists write to them every day. One cloud security engineer is responsible for making sure the bucket settings stay within project policy. That engineer is the person this tool serves. The scenario is an assumption I'm making for the project, and v1 is deliberately small: one account, one region, an explicit list of buckets."

### Slide 3: The manual review problem · 1:45
**On slide:**
- Today: open console → each bucket → three settings → note result. ~10 min per bucket (assumed)
- Pain: easy to skip, no history, no record of what was not checked
- Three checks chosen:
  - `block_public_access`: all four bucket-level settings on
  - `default_encryption_kms`: default encryption uses AWS KMS (project policy)
  - `versioning_enabled`: versioning Enabled so earlier training inputs can be recovered
- Automation: same questions every day, a saved report, an email only when a decision is needed

**Visual:** Three-column card layout: exposure / key control / recoverability.
**Notes:** "Today the engineer clicks through the console. I'm assuming about ten minutes per bucket. The bigger problem isn't the minutes. It's that a manual sweep leaves no history and no record of what was skipped. I picked three checks, one per risk. Block Public Access covers exposure. KMS default encryption is what the fictional project policy requires, because a KMS key gives the team its own key policy and an audit trail of key use. Versioning covers recoverability: if someone overwrites a training file, the team can get the old one back. Each check is a single read-only API call with a clear yes-or-no answer and a clear owner action."

### Slide 4: Architecture · 1:45
**On slide:** Diagram (below) + three callouts: "Role: 3 Get* actions on 2 bucket ARNs · PutObject on reports/* · Publish to 1 topic", "Results bucket: private, versioned, TLS-only, 90-day expiry", "Logs: 30-day retention · alarm on Lambda Errors"
**Visual:** EventBridge rule (daily 12:00 UTC) → Lambda `CheckerFunction` (Python 3.12) → 3 Get* calls → `training-inputs`, `eval-artifacts` · Lambda → PutObject → results bucket · Lambda → Publish → SNS topic → email (engineer) · Lambda → CloudWatch Logs · CloudWatch alarm (Errors ≥ 1) → SNS.
**Notes:** "Everything is defined in one SAM template. An EventBridge rule fires once a day at noon UTC and invokes the Lambda function. The function makes three read-only calls per bucket. It writes a JSON report to a separate private results bucket and, only if something needs attention, publishes a short email through SNS. One detail for the sandbox: the email subscription does nothing until the recipient clicks the confirmation link. The execution role can call only the three Get actions, only on these two bucket ARNs. It can write only under `reports/` and publish only to this one topic. Two Well-Architected decisions sit here. That role is the Security pillar's least-privilege practice, SEC03-BP02. The structured logs and the alarm on the function's own errors are the Operational Excellence telemetry practice, OPS04-BP02."

### Slide 5: One finding, start to finish · 1:30
**On slide:** Timeline of six steps:
1. 12:00 UTC: EventBridge invokes the checker
2. `GetBucketVersioning(eval-artifacts)` → `{"Status": "Suspended"}`
3. Rule: PASS only if Status == "Enabled" → **FAIL**
4. Report saved: `reports/2026-12-08/<event-id>.json`
5. Email: "1 FAIL, 0 UNKNOWN - coverage 6/6"
6. Engineer: confirms with owner → owner enables versioning → next run shows PASS

**Visual:** Horizontal six-step flow with the finding JSON on the right.
**Notes:** "Let me trace one finding. At noon the rule fires. The checker asks S3 for the versioning state of `eval-artifacts`, and S3 answers Suspended. The pass condition is strict: only Enabled passes. So that's a FAIL. The finding records the alias, the check, what we observed, what we expected and the next action. The report is saved under a key built from the EventBridge event ID, which matters for retries. I'll come back to that. The email subject says one FAIL, zero UNKNOWN, full coverage. The engineer's decision is whether this was intentional. If not, the owner turns versioning back on and the next run confirms it. One limit worth saying out loud: objects written while versioning was suspended have no earlier versions, so the fix protects the future, not the past."

### Slide 6: Implementation logic · 1:30
**On slide:** Code excerpt from `src/checker/checks.py`:
```python
def check_versioning_enabled(s3, alias, bucket, **call_kwargs):
    try:
        resp = s3.get_bucket_versioning(Bucket=bucket, **call_kwargs)
    except Exception as exc:
        return unknown_finding(alias, CHECK_VERSIONING, exc)
    status = resp.get("Status")        # absent if never enabled
    if status == "Enabled":
        return Finding(alias, CHECK_VERSIONING, PASS, "Enabled", ...)
    return Finding(alias, CHECK_VERSIONING, FAIL, status or "Never enabled", ...)
```
Side panel: `checks.py` (3 checks) → `runner.py` (loop, coverage, report, email text) → `handler.py` (S3 write, SNS, logs)
**Visual:** Code block + three-box module flow.
**Notes:** "This is the actual versioning check. Three outcomes. If the API call raises, we return UNKNOWN and never guess. If Status is Enabled, PASS. Anything else is FAIL, including the case where S3 returns no Status at all because versioning was never turned on. The other two checks follow the same pattern. One nuance there: S3 answers 'not configured' for a missing Block Public Access or encryption configuration with an error code, and I treat those specific codes as FAIL, because S3 did answer the question. The runner loops over every bucket and check, so one bad call can't stop the others. The handler only deals with AWS: save, notify, log."

### Slide 7: Least privilege, errors, and why UNKNOWN matters · 1:30
**On slide:**
- Read-only: only `s3:GetBucketPublicAccessBlock`, `s3:GetEncryptionConfiguration`, `s3:GetBucketVersioning` on 2 ARNs; `ExpectedBucketOwner` on every call
- AccessDenied on one call → that check is UNKNOWN; the other 5 still run
- Coverage = evaluated ÷ planned: 6/6 = 100% → 5/6 = 83.3%
- UNKNOWN is never green: run status stays ATTENTION_REQUIRED
- Report write fails → email still sent ("NOT SAVED") → invocation errors → alarm + 1 retry
- Email fails → report already saved → invocation errors → retry may send a duplicate email; report key from event ID is overwritten, not duplicated

**Visual:** Two-column: "Permissions" | "Failure modes" table.
**Notes:** "Security of the checker itself. It can only read three settings on two buckets, and every call pins the expected account owner. Now errors. If the role is denied one call, that check becomes UNKNOWN and the other five finish. UNKNOWN is the point of this slide. Without it, a denied call either crashes the run or, worse, quietly looks like a pass. With it, coverage drops from six of six to five of six, and the email says plainly that the setting was not inspected. If saving the report fails, the email still goes out and says so; then the function raises an error, so the alarm fires and Lambda retries once. A retry overwrites the same report key, so no duplicate report. It can send a second email, which is why I limited retries to one."

### Slide 8: Demo, first run · 2:30
**On slide:** Command: `python demo/run_local.py --fixture demo/fixtures/buckets.json` · Terminal output: input table, evaluation table, report path, email preview · Label: "Local run against SIMULATED S3 responses (same checker code as Lambda)"
**Visual:** Live terminal, or the captured output from `docs/sample_output/run1_suspended.txt`.
**Notes:** "Now the demo. This runs the same checker code locally against simulated S3 responses, so it needs no AWS credentials. I've labelled everything simulated on screen. [Run.] Section one is the input: both buckets have all four public-access settings and aws:kms, but `eval-artifacts` versioning is Suspended. Section two is the evaluation: five PASS, one FAIL, coverage six of six. Section three: the JSON report is saved with a timestamp. Section four is the email preview. Only the failing item appears, with the observed value, the expected value and the next action. Nothing passing clutters the email."

### Slide 9: Fix, rerun, compare · 2:00
**On slide:** `python demo/set_versioning.py eval-artifacts Enabled` → same command again · Result: ALL_PASS, no email · "CHANGES SINCE PREVIOUS RUN: eval-artifacts / versioning_enabled: FAIL (Suspended) -> PASS (Enabled)" · Side box, access-denied test: `training-inputs / default_encryption_kms` UNKNOWN (AccessDenied) · coverage 5/6 = 83.3% · other 5 checks completed
**Visual:** Before/after diff of the one changed line; small inset of the denied run.
**Notes:** "Now I play the bucket owner and turn versioning on in the fixture. [Run fix.] Same command as before. [Run.] Six PASS, no email, because nothing needs a decision. Section five compares this run with the last saved report: exactly one result changed, versioning on `eval-artifacts`, FAIL to PASS. That's the evidence the engineer needs to close the finding. And here's the separate failure test from the test suite. When the encryption call is denied on `training-inputs`, that check is UNKNOWN, the other five complete, and coverage reads five of six, 83.3 percent. The run is still flagged for attention."

### Slide 10: Value, metrics and cost · 1:45
**On slide:**
- Time (worked example): 2 buckets × 10 min × 21 days = 420 min/month manual → minus 40 min reviewing findings and 30 min upkeep = **350 min ≈ 5.8 h/month saved**
- Coverage: 100% normal run; 83.3% in the access-denied test; target 100%
- Detection latency: up to ~24 h from a change to the next daily scan. Processing after the scan starts was not measured in AWS (local simulated run: 0.05 s)
- Cost (us-east-1, 30 runs/month): ≈ $0.10/month list price, all of it the error alarm; everything else < $0.01; $0 within always-free tiers
- Not a HIPAA compliance determination

**Visual:** Left: the formula with measured/assumed tags. Right: cost table.
**Notes:** "Value, with every assumption visible. Two buckets is measured from the config. Ten minutes per bucket and 21 review days are assumptions. That's 420 minutes a month. I subtract time the automation does not remove: about 40 minutes reviewing findings and 30 minutes keeping the checker up to date, both assumed. Net is about 350 minutes, almost six hours a month, and that grows with each bucket because the leftover time stays roughly flat. Coverage is the second metric. Latency has two parts I keep separate: a change can sit up to a day before the next scan, and processing after the scan starts is seconds, which I haven't measured in AWS. Cost is about ten cents a month at list price, and that's the error alarm; the rest is a fraction of a cent. For healthcare context: these checks support good storage hygiene, but three checks do not make anything HIPAA compliant."

### Slide 11: What's next · 1:00
**On slide:**
1. Event-driven checks on configuration-change events to cut the ~24 h window
2. Exception register: approved deviations stop alerting, with an owner and expiry
3. Multi-account: central security account assumes a read-only role in each account
4. Bucket discovery by tag instead of a fixed list
5. Weekly "all clear" summary so silence is never ambiguous

Closing: "The engineer used to check by hand and hope nothing was missed. Now every bucket is checked every day, and anything not checked is said out loud."
**Visual:** Numbered list + closing line in a band.
**Notes:** "If I kept going, first I'd react to configuration-change events, so a change is caught in minutes rather than up to a day. Second, an exception register, so an approved deviation stops alerting but has an owner and an expiry date. Then multi-account and tag-based discovery. The closing thought goes back to the start: the engineer used to check by hand and hope nothing was missed. Now every listed bucket is checked every day, and anything that wasn't checked is reported as UNKNOWN rather than hidden. Thank you. I'm happy to take questions."

---

## 4. Value and cost math

### Time saved, monthly

Formula: **saved = (buckets × manual minutes per bucket × review days) − (finding review + checker maintenance)**

| Input | Value | Type |
|---|---|---|
| Buckets in scope | 2 | Measured (config list) |
| Manual minutes per bucket | 10 min | Assumed |
| Review days per month | 21 days | Assumed (business days) |
| Finding review | 4 emails × 10 min = 40 min | Assumed |
| Checker maintenance | 30 min | Assumed |

2 buckets × 10 min/bucket × 21 days = 420 min/month
420 min − (40 min + 30 min) = **350 min/month ≈ 5.8 h/month**

Sensitivity: at 10 buckets, manual = 2,100 min; if review and upkeep stay near 70 min, savings ≈ 2,030 min ≈ 34 h/month. Present this as a projection, not a measurement.

### Coverage

coverage = checks evaluated (PASS + FAIL) ÷ checks planned (buckets × 3)
- Normal run: 6 ÷ 6 = 100.0%
- Access-denied test: 5 ÷ 6 = 83.3%

### Latency (two separate numbers)

- **Change → next scan:** with one scan at 12:00 UTC, a change made at 12:01 UTC waits about 23 h 59 min. Worst case ≈ 24 h; about 12 h on average if changes happen at random times (assumption).
- **Scan start → email sent:** 6 S3 Get calls + 1 PutObject + 1 Publish. Not measured in AWS. Locally, the whole simulated command took 0.045–0.046 s, which reflects no network latency. After a sandbox deploy, measure it from the Lambda Duration metric.

### Monthly AWS cost (us-east-1, 30 daily runs, 2 buckets, worst case: an email every day)

| Service | Quantity | Price assumption | Cost |
|---|---|---|---|
| Lambda requests | 30 | $0.20 per 1M | $0.000006 |
| Lambda compute | 30 × 2 s × 0.125 GB = 7.5 GB-s (2 s assumed) | $0.0000166667 per GB-s (x86; arm64 is lower) | $0.000125 |
| S3 config reads | 30 × 6 = 180 | $0.0004 per 1,000 (GET rate; assumed to apply to these "other" requests) | $0.000072 |
| S3 report writes | 30 | $0.005 per 1,000 PUT (third-party summary; confirm in AWS Pricing Calculator) | $0.00015 |
| S3 storage | ~3.2 KB × 90 retained ≈ 0.3 MB | $0.023 per GB-month (third-party summary) | < $0.00001 |
| SNS publishes | 30 | $0.50 per 1M | $0.000015 |
| SNS email deliveries | 30 | $2.00 per 100,000 | $0.0006 |
| CloudWatch Logs | ~45 KB ingested | $0.50 per GB | < $0.0001 |
| CloudWatch alarm | 1 standard alarm | $0.10 per alarm-month | $0.10 |
| EventBridge scheduled rule | 30 events | negligible | ≈ $0 |
| **Total (list price)** | | | **≈ $0.10/month** |

Always-free allowances (Lambda 1M requests and 400,000 GB-s; SNS 1M requests and 1,000 emails; CloudWatch 5 GB logs and 10 alarms) cover all of it, so the expected bill is $0. KMS costs on the target buckets belong to the project, not the checker, and `GetBucketEncryption` does not call KMS.

### Official sources used
- AWS Lambda pricing: https://aws.amazon.com/lambda/pricing/
- Amazon S3 pricing: https://aws.amazon.com/s3/pricing/
- Amazon SNS FAQs (pricing and free tier): https://aws.amazon.com/sns/faqs/
- Amazon CloudWatch pricing: https://aws.amazon.com/cloudwatch/pricing/
- Amazon EventBridge pricing: https://aws.amazon.com/eventbridge/pricing/
- GetBucketVersioning: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketVersioning.html
- GetPublicAccessBlock: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPublicAccessBlock.html
- S3 default encryption FAQ: https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-encryption-faq.html
- SNS email subscriptions: https://docs.aws.amazon.com/sns/latest/dg/sns-email-notifications.html
- Lambda async retries: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-error-handling.html
- Well-Architected SEC03-BP02: https://docs.aws.amazon.com/wellarchitected/latest/framework/sec_permissions_least_privileges.html
- Well-Architected OPS04-BP02: https://docs.aws.amazon.com/wellarchitected/latest/framework/ops_observability_application_telemetry.html

### Healthcare framing (say it this way)
"In a healthcare company, storage settings like these support the safeguards a security program needs to show, such as limiting access, protecting data at rest, and being able to recover data. This checker produces daily evidence for three of those settings. It does not establish HIPAA compliance, and this project uses only synthetic data."

---

## 5. Demo runbook

**Before presenting (2 minutes):**
1. `python demo/reset_demo.py`. Confirms `Enabled -> Suspended`, clears output.
2. Terminal font ≥ 18 pt; window ≥ 100 columns wide.
3. Have `docs/sample_output/` open in a second tab as backup.

**On stage (target 4:30 for slides 8–9):**

| Time | Say / do |
|---|---|
| 0:00 | "Same checker code, simulated S3 responses, no credentials." Run `python demo/run_local.py --fixture demo/fixtures/buckets.json` |
| 0:20 | Point at [1] INPUT: `eval-artifacts` versioning Suspended |
| 0:50 | Point at [2] EVALUATION: 5 PASS / 1 FAIL / coverage 6/6 |
| 1:30 | [3] report path · [4] email preview: only the FAIL, with next action |
| 2:30 | Slide 9. Run `python demo/set_versioning.py eval-artifacts Enabled` |
| 2:45 | Run the same command again: ALL_PASS, no email |
| 3:15 | Point at [5] CHANGES: `FAIL (Suspended) -> PASS (Enabled)` |
| 3:40 | Access-denied: show the slide inset, or run `python demo/run_local.py --fixture demo/fixtures/access_denied.json --out-dir demo/output-denied`: UNKNOWN, 5/6 = 83.3% |
| 4:30 | Done |

### Screenshot capture list
1. Run 1, sections [1]–[2]: input table and evaluation with the FAIL row
2. Run 1, sections [3]–[4]: report path and email preview
3. `report_run1_suspended.json` open in an editor, the `eval-artifacts / versioning_enabled` finding highlighted
4. The `set_versioning.py` output line (Suspended → Enabled)
5. Run 2, sections [2], [4], [5]: ALL_PASS, "No email", the changes line
6. Access-denied run, sections [2]–[4]: UNKNOWN row, coverage 5/6, email with the "NOT inspected" sentence
7. `python -m pytest -q` showing `20 passed`
8. `template.yaml` Policies block (least-privilege role)
9. (Optional, only if you deploy to a sandbox) SNS subscription confirmed, CloudWatch Logs `run_summary` line, report object in the results bucket

### Backup walkthrough if the live demo fails
Say: "I'll switch to the captured run. It's the same output, recorded from these exact commands." Then walk through screenshots 1 → 2 → 4 → 5 → 6 with the same lines as the live script. The text versions are `docs/sample_output/run1_suspended.txt`, `run2_enabled.txt`, `run3_access_denied.txt`. Slides 8 and 9 already show this output, so you can present straight from the deck.

---

## 6. Rubric crosswalk

| Category | Evidence |
|---|---|
| Solution Design (30) | Slides 2–5; README scope table; `template.yaml` (scheduled trigger, private results bucket, SNS, log group, alarm); explicit check limits in `checks.py` `CHECK_CATALOG` |
| Technical Understanding (25) | Slides 4, 6, 7; exact API calls and IAM actions per check; missing-configuration error codes = FAIL vs API errors = UNKNOWN (`checks.py`); `ExpectedBucketOwner`; async retry behaviour (`handler.py` docstring) |
| Implementation Plan (20) | `template.yaml`, `handler.py` failure paths, README deploy/cleanup commands, `sandbox/targets.yaml`; 20 tests in `tests/test_checker.py` incl. report-write and email failures, retry idempotency |
| Demo/Walkthrough (15) | Slides 8–9; `demo/run_local.py` with input → evaluation → report → email → diff; access-denied fixture; captured outputs in `docs/sample_output/` |
| Professional Quality (10) | Consistent names across code, report, email and slides; measured vs assumed labels on slide 10; cited pricing; timed speaker notes |

---

## 7. Likely questions and short answers

**1. Why these three checks?**
Each covers a different risk for training data: exposure (Block Public Access), key control (KMS default encryption, which the project policy requires because it adds a key policy and logged key use), and recoverability (versioning, because a silently overwritten training file changes the model). Each needs only one read-only call, has an unambiguous pass rule, and points to one owner action. I left out bucket-policy analysis because it needs policy reasoning and IAM Access Analyzer already does it better.

**2. What does a failed check actually prove?**
Only that the setting S3 returned at scan time differs from project policy. A Block Public Access FAIL is not proof of exposure, because account-level settings, the bucket policy and ACLs also matter. An encryption FAIL says nothing about objects already stored. It's a signal to review, not a verdict.

**3. How does partial failure affect coverage?**
A failed call makes that one check UNKNOWN. It's excluded from the numerator and still counted in the denominator, so one denied call out of six gives 5/6 = 83.3%. The run stays ATTENTION_REQUIRED and the email says the setting was not inspected. A run with UNKNOWNs can never show as all green.

**4. What is the detection latency of a daily scan?**
Two numbers. A change can wait up to about 24 hours for the next scan, around 12 hours on average if changes happen at random times. After a scan starts, processing is six API calls, one write and one publish. I measured that only locally against simulated responses, so I won't claim an AWS number. To shrink the first number, I'd add an EventBridge rule on the relevant configuration-change API events, or use AWS Config rules.

**5. What does it cost per month?**
About ten cents at list price in us-east-1, and that's the one CloudWatch alarm. Thirty Lambda runs, 180 config reads, 30 report writes, 30 emails and a few kilobytes of logs add up to less than a cent. Within the always-free tiers the bill is zero.

**6. What changes for a multi-account deployment?**
Deploy a read-only role into each account (for example with CloudFormation StackSets) and let the checker in a central security account assume it, with a trust policy limited to that role. Discover buckets by tag instead of a fixed list, add the account ID to each finding, and run accounts in parallel or through Step Functions so one slow account doesn't time out the rest. At that point I'd also compare against AWS Config managed rules or Security Hub before growing custom code.

**Also prepare:**
- *False positives?* The checks read authoritative configuration, so wrong answers are unlikely. The real noise is intended deviations, which the exception register (slide 11) handles.
- *How do you update it?* Change the code or template, run `pytest`, `sam deploy`. Adding a bucket is one parameter plus one ARN in the role.
- *Why not just AWS Config?* For a whole organization, Config or Security Hub is the right base. This project shows the logic, the evidence format and the UNKNOWN handling in a form small enough to explain and test.
