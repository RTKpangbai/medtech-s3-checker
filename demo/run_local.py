"""Local demo: run the real checker code against SIMULATED S3 responses.

    python demo/run_local.py --fixture demo/fixtures/buckets.json

Prints input -> evaluation -> saved report -> notification preview, and, if
an earlier report exists in the output folder, exactly which results changed.
No AWS credentials, network access or boto3 needed.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from checker.fixture_client import FixtureS3Client  # noqa: E402
from checker.runner import build_report, needs_notification, render_notification, run_checks  # noqa: E402

RULE = "-" * 78


def show_input(fixture: dict) -> None:
    print("[1] INPUT  (SIMULATED GetPublicAccessBlock / GetBucketEncryption / GetBucketVersioning)")
    print(f"    {'bucket alias':<16} {'public access block':<22} {'default SSE':<20} versioning")
    for alias, bucket in fixture["targets"].items():
        r = fixture["responses"].get(bucket, {})

        def show(op, fn):
            e = r.get(op, {})
            return f"ERROR {e['__error__']['Code']}" if "__error__" in e else fn(e)

        bpa = show("GetPublicAccessBlock", lambda e: "4/4 true" if all(
            e.get("PublicAccessBlockConfiguration", {}).values()) else "some false")
        sse = show("GetBucketEncryption", lambda e: e["ServerSideEncryptionConfiguration"]["Rules"][0][
            "ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"])
        ver = show("GetBucketVersioning", lambda e: e.get("Status", "(none)"))
        print(f"    {alias:<16} {bpa:<22} {sse:<20} {ver}")


def show_evaluation(report: dict) -> None:
    print("\n[2] EVALUATION")
    print(f"    {'bucket alias':<16} {'check':<24} {'status':<8} observed")
    for f in report["findings"]:
        print(f"    {f['bucket_alias']:<16} {f['check']:<24} {f['status']:<8} {f['observed']}")
    s = report["summary"]
    cov = s["coverage"]
    print(f"    => {s['overall']}  PASS {s['counts']['PASS']} | FAIL {s['counts']['FAIL']} | "
          f"UNKNOWN {s['counts']['UNKNOWN']} | coverage {cov['evaluated']}/{cov['planned']} ({cov['percent']}%)")


def diff(prev: dict, cur: dict) -> list[str]:
    key = lambda f: (f["bucket_alias"], f["check"])  # noqa: E731
    before = {key(f): f for f in prev["findings"]}
    out = []
    for f in cur["findings"]:
        b = before.get(key(f))
        if b and (b["status"], b["observed"]) != (f["status"], f["observed"]):
            out.append(f"    {f['bucket_alias']} / {f['check']}: {b['status']} ({b['observed']}) "
                       f"-> {f['status']} ({f['observed']})")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--fixture", default=str(ROOT / "demo/fixtures/buckets.json"))
    ap.add_argument("--out-dir", default=str(ROOT / "demo/output"))
    args = ap.parse_args()

    fixture = json.loads(Path(args.fixture).read_text())
    out_dir = Path(args.out_dir)
    (out_dir / "reports").mkdir(parents=True, exist_ok=True)
    previous = sorted((out_dir / "reports").glob("run-*.json"))

    now = datetime.now(timezone.utc)
    run_id = "local-" + now.strftime("%Y%m%dT%H%M%S%fZ")
    print(RULE)
    print("MedTech AI Data Storage Security Checker  |  LOCAL SIMULATION (no AWS calls)")
    print(f"fixture: {Path(args.fixture).name}   region (simulated): {fixture['region']}   run: {run_id}")
    print(RULE)
    show_input(fixture)

    client = FixtureS3Client(fixture)
    t0 = time.perf_counter()
    findings = run_checks(client, fixture["targets"])
    elapsed = (time.perf_counter() - t0) * 1000
    report = build_report(findings, run_id=run_id, generated_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                          region=fixture["region"], mode="local-simulated", targets=fixture["targets"],
                          duration_ms=elapsed)
    show_evaluation(report)

    path = out_dir / "reports" / f"run-{now.strftime('%Y%m%dT%H%M%S%fZ')}.json"
    path.write_text(json.dumps(report, indent=2))
    print(f"\n[3] REPORT saved: {path.relative_to(ROOT) if path.is_relative_to(ROOT) else path}")
    print(f"    API calls made: {len(client.calls)} (all Get*, read-only)   check time: {elapsed:.1f} ms (local)")

    print("\n[4] NOTIFICATION PREVIEW  (SIMULATED SNS email, not sent)")
    if needs_notification(report):
        subject, body = render_notification(report, f"file://{path.name}")
        print(f"    Subject: {subject}")
        for line in body.splitlines():
            print(f"    | {line}")
    else:
        print("    No email: all checks PASS and coverage is complete.")

    if previous:
        prev = json.loads(previous[-1].read_text())
        changes = diff(prev, report)
        print(f"\n[5] CHANGES SINCE PREVIOUS RUN ({prev['run_id']})")
        print("\n".join(changes) if changes else "    No result changed.")
    print(RULE)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
