"""Focused tests. Run from the project root:  python -m pytest -q"""
import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from checker import checks  # noqa: E402
from checker.checks import FAIL, PASS, UNKNOWN  # noqa: E402
from checker.fixture_client import FixtureS3Client, SimulatedClientError  # noqa: E402
from checker.handler import lambda_handler  # noqa: E402
from checker.runner import build_report, needs_notification, render_notification, run_checks  # noqa: E402

BASE = json.loads((ROOT / "demo/fixtures/buckets.json").read_text())
DENIED = json.loads((ROOT / "demo/fixtures/access_denied.json").read_text())
TRAIN, EVAL = "medtech-ai-training-inputs-demo", "medtech-ai-eval-artifacts-demo"


def fixture(overrides=None):
    """Baseline fixture (eval-artifacts Suspended) with per-bucket/op overrides."""
    f = copy.deepcopy(BASE)
    f["responses"][EVAL]["GetBucketVersioning"] = {"Status": "Suspended"}
    for (bucket, op), value in (overrides or {}).items():
        f["responses"][bucket][op] = value
    return f


def report_for(f):
    findings = run_checks(FixtureS3Client(f), f["targets"])
    return build_report(findings, run_id="t", generated_at="2026-12-08T12:00:00Z",
                        region="us-east-1", mode="test", targets=f["targets"])


def status(report, alias, check):
    return next(x for x in report["findings"] if x["bucket_alias"] == alias and x["check"] == check)


# ---- demo scenario ---------------------------------------------------------

def test_first_run_eval_artifacts_fails_only_versioning():
    r = report_for(fixture())
    non_pass = [(f["bucket_alias"], f["check"], f["status"], f["observed"]) for f in r["findings"] if f["status"] != PASS]
    assert non_pass == [("eval-artifacts", "versioning_enabled", FAIL, "Suspended")]
    assert r["summary"]["coverage"] == {"evaluated": 6, "planned": 6, "percent": 100.0}
    assert needs_notification(r)


def test_after_fix_all_pass_and_no_email():
    r = report_for(fixture({(EVAL, "GetBucketVersioning"): {"Status": "Enabled"}}))
    assert r["summary"]["overall"] == "ALL_PASS"
    assert not needs_notification(r)


# ---- access denied / partial failure ----------------------------------------

def test_access_denied_is_unknown_and_other_checks_complete():
    r = report_for(DENIED)
    f = status(r, "training-inputs", "default_encryption_kms")
    assert f["status"] == UNKNOWN and f["error_code"] == "AccessDenied"
    assert "s3:GetEncryptionConfiguration" in f["next_action"]
    assert r["summary"]["counts"] == {"PASS": 5, "FAIL": 0, "UNKNOWN": 1}
    assert r["summary"]["coverage"] == {"evaluated": 5, "planned": 6, "percent": 83.3}
    assert r["summary"]["overall"] == "ATTENTION_REQUIRED"   # UNKNOWN is never a pass


def test_unexpected_exception_in_a_check_becomes_unknown():
    class Exploding(FixtureS3Client):
        def get_bucket_versioning(self, **kw):
            raise TimeoutError("connect timeout")
    findings = run_checks(Exploding(fixture()), BASE["targets"])
    assert len(findings) == 6
    assert {f.status for f in findings if f.check == "versioning_enabled"} == {UNKNOWN}


def test_missing_bucket_is_unknown_not_fail():
    f = fixture()
    targets = dict(f["targets"], typo="medtech-ai-does-not-exist")
    findings = run_checks(FixtureS3Client(f), targets)
    assert {x.status for x in findings if x.bucket_alias == "typo"} == {UNKNOWN}


# ---- exact pass conditions ---------------------------------------------------

@pytest.mark.parametrize("cfg,expected", [
    ({"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}, PASS),
    ({"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": False, "RestrictPublicBuckets": True}, FAIL),
    ({"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True}, FAIL),  # flag absent
])
def test_bpa_requires_all_four(cfg, expected):
    r = report_for(fixture({(TRAIN, "GetPublicAccessBlock"): {"PublicAccessBlockConfiguration": cfg}}))
    assert status(r, "training-inputs", "block_public_access")["status"] == expected


def test_bpa_not_configured_is_fail_not_unknown():
    err = {"__error__": {"Code": "NoSuchPublicAccessBlockConfiguration"}}
    r = report_for(fixture({(TRAIN, "GetPublicAccessBlock"): err}))
    assert status(r, "training-inputs", "block_public_access")["status"] == FAIL


@pytest.mark.parametrize("alg,expected", [("aws:kms", PASS), ("aws:kms:dsse", PASS), ("AES256", FAIL)])
def test_encryption_algorithms(alg, expected):
    cfg = {"ServerSideEncryptionConfiguration": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": alg}}]}}
    r = report_for(fixture({(TRAIN, "GetBucketEncryption"): cfg}))
    assert status(r, "training-inputs", "default_encryption_kms")["status"] == expected


def test_versioning_never_enabled_is_fail():
    r = report_for(fixture({(TRAIN, "GetBucketVersioning"): {}}))
    f = status(r, "training-inputs", "versioning_enabled")
    assert f["status"] == FAIL and f["observed"].startswith("Never enabled")


# ---- report / notification content ----------------------------------------

def test_report_and_email_use_aliases_not_bucket_names():
    r = report_for(fixture())
    subject, body = render_notification(r, "s3://results/reports/x.json")
    text = json.dumps(r) + subject + body
    assert TRAIN not in text and EVAL not in text
    assert "eval-artifacts / versioning_enabled" in body and "training-inputs" not in body  # passing items omitted
    assert len(subject) <= 100


def test_every_finding_has_required_fields():
    for f in report_for(DENIED)["findings"]:
        assert {"bucket_alias", "check", "status", "observed", "expected", "next_action"} <= f.keys()


# ---- Lambda handler with fake AWS clients -----------------------------------

class FakeS3(FixtureS3Client):
    def __init__(self, f, fail_put=False):
        super().__init__(f)
        self.puts, self.fail_put = [], fail_put

    def put_object(self, **kw):
        if self.fail_put:
            raise SimulatedClientError("AccessDenied", "denied", "PutObject")
        self.puts.append(kw)


class FakeSNS:
    def __init__(self, fail=False):
        self.published, self.fail = [], fail

    def publish(self, **kw):
        if self.fail:
            raise SimulatedClientError("InternalError", "boom", "Publish")
        self.published.append(kw)


EVENT = {"id": "evt-123", "time": "2026-12-08T12:00:00Z", "source": "aws.events"}


@pytest.fixture(autouse=True)
def env(monkeypatch):
    monkeypatch.setenv("TARGET_BUCKETS", json.dumps(BASE["targets"]))
    monkeypatch.setenv("RESULTS_BUCKET", "medtech-checker-results-demo")
    monkeypatch.setenv("TOPIC_ARN", "arn:aws:sns:us-east-1:111122223333:demo")
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setenv("EXPECTED_BUCKET_OWNER", "111122223333")


def test_handler_writes_report_with_event_id_key_and_emails():
    s3, sns = FakeS3(fixture()), FakeSNS()
    out = lambda_handler(EVENT, None, s3=s3, sns=sns)
    assert s3.puts[0]["Key"] == "reports/2026-12-08/evt-123.json"
    assert s3.puts[0]["Bucket"] == "medtech-checker-results-demo"
    assert len(sns.published) == 1 and out["notified"]
    # read-only on inspected buckets: only Get* calls, all pinned to the expected owner
    assert all(op.startswith("Get") and kw["ExpectedBucketOwner"] == "111122223333" for op, kw in s3.calls)


def test_handler_no_email_when_all_pass():
    s3, sns = FakeS3(fixture({(EVAL, "GetBucketVersioning"): {"Status": "Enabled"}})), FakeSNS()
    lambda_handler(EVENT, None, s3=s3, sns=sns)
    assert len(s3.puts) == 1 and sns.published == []


def test_report_write_failure_still_emails_then_raises():
    s3, sns = FakeS3(fixture(), fail_put=True), FakeSNS()
    with pytest.raises(RuntimeError, match="report_write_failed"):
        lambda_handler(EVENT, None, s3=s3, sns=sns)
    assert "NOT SAVED" in sns.published[0]["Message"]


def test_notification_failure_keeps_report_then_raises():
    s3, sns = FakeS3(fixture()), FakeSNS(fail=True)
    with pytest.raises(RuntimeError, match="notification_failed"):
        lambda_handler(EVENT, None, s3=s3, sns=sns)
    assert len(s3.puts) == 1


def test_retry_overwrites_same_report_key():
    s3 = FakeS3(fixture())
    lambda_handler(EVENT, None, s3=s3, sns=FakeSNS())
    lambda_handler(EVENT, None, s3=s3, sns=FakeSNS())
    assert {p["Key"] for p in s3.puts} == {"reports/2026-12-08/evt-123.json"}
