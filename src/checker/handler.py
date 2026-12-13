"""AWS Lambda entry point (deployed by template.yaml).

Flow: EventBridge daily schedule -> run 3 checks per bucket (read-only) ->
write JSON report to the private results bucket -> SNS email if any FAIL or
UNKNOWN -> one JSON summary line in CloudWatch Logs.

Failure handling
- AWS error on one check: that finding is UNKNOWN; every other check still runs.
- Report write fails: still try to send the email (it says the report was not
  saved), then raise so Lambda records an error and the CloudWatch alarm fires.
- Email publish fails: the report is already saved; raise for the same reason.
- Retry: EventBridge invokes Lambda asynchronously, so Lambda retries a failed
  run (MaximumRetryAttempts is set to 1 in the template). The report key comes
  from the EventBridge event id, so a retry overwrites the same object instead
  of adding a second report. A retry CAN send a second email.
"""
from __future__ import annotations

import json
import logging
import os
import time
from datetime import datetime, timezone

from .runner import build_report, needs_notification, render_notification, run_checks

log = logging.getLogger()
log.setLevel(logging.INFO)


def _load_config() -> dict:
    return {
        "targets": json.loads(os.environ["TARGET_BUCKETS"]),  # {"alias": "bucket-name"}
        "results_bucket": os.environ["RESULTS_BUCKET"],
        "topic_arn": os.environ["TOPIC_ARN"],
        "region": os.environ.get("AWS_REGION", "unknown"),
        "expected_owner": os.environ.get("EXPECTED_BUCKET_OWNER") or None,
    }


def _report_key(event: dict, context) -> tuple[str, str]:
    run_id = event.get("id") or getattr(context, "aws_request_id", None) or str(int(time.time()))
    when = event.get("time") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return run_id, f"reports/{when[:10]}/{run_id}.json"


def lambda_handler(event, context, s3=None, sns=None):
    cfg = _load_config()
    if s3 is None or sns is None:  # injected in tests; real clients in Lambda
        import boto3
        s3 = s3 or boto3.client("s3")
        sns = sns or boto3.client("sns")

    run_id, key = _report_key(event or {}, context)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    started = time.perf_counter()
    findings = run_checks(s3, cfg["targets"], cfg["expected_owner"])
    elapsed_ms = (time.perf_counter() - started) * 1000
    report = build_report(findings, run_id=run_id, generated_at=generated_at, region=cfg["region"],
                          mode="aws", targets=cfg["targets"], duration_ms=elapsed_ms)
    for f in report["findings"]:
        if f["status"] == "UNKNOWN":
            log.warning(json.dumps({"event": "check_not_inspected", "run_id": run_id, **f}))

    errors = []
    location = f"s3://{cfg['results_bucket']}/{key}"
    try:
        s3.put_object(Bucket=cfg["results_bucket"], Key=key, ContentType="application/json",
                      Body=json.dumps(report, indent=2).encode(),
                      **({"ExpectedBucketOwner": cfg["expected_owner"]} if cfg["expected_owner"] else {}))
    except Exception as exc:  # noqa: BLE001
        errors.append(f"report_write_failed: {exc}")
        location = "NOT SAVED (report write failed; see CloudWatch Logs for this run)"
        log.error(json.dumps({"event": "report_write_failed", "run_id": run_id, "error": str(exc)}))

    notified = False
    if needs_notification(report) or errors:
        subject, body = render_notification(report, location)
        try:
            sns.publish(TopicArn=cfg["topic_arn"], Subject=subject, Message=body)
            notified = True
        except Exception as exc:  # noqa: BLE001
            errors.append(f"notification_failed: {exc}")
            log.error(json.dumps({"event": "notification_failed", "run_id": run_id, "error": str(exc)}))

    log.info(json.dumps({"event": "run_summary", "run_id": run_id, "overall": report["summary"]["overall"],
                         "counts": report["summary"]["counts"], "coverage": report["summary"]["coverage"],
                         "report": location, "notified": notified, "errors": errors}))
    if errors:
        raise RuntimeError("; ".join(errors))  # marks the invocation failed -> alarm + async retry
    return {"run_id": run_id, "overall": report["summary"]["overall"], "report": location, "notified": notified}
