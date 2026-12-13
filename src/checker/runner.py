"""Run every check against every configured bucket and build the report."""
from __future__ import annotations

from typing import Any, Optional

from .checks import CHECKS, CHECK_CATALOG, FAIL, PASS, UNKNOWN, Finding, unknown_finding

REPORT_VERSION = "1.0"


def run_checks(s3: Any, targets: dict[str, str], expected_owner: Optional[str] = None) -> list[Finding]:
    """Evaluate each (bucket, check) pair. One failure never stops the others.

    targets maps a bucket alias (used in reports) to the real bucket name
    (used only for API calls, never written to the report or email).
    """
    call_kwargs = {"ExpectedBucketOwner": expected_owner} if expected_owner else {}
    findings: list[Finding] = []
    for alias, bucket in targets.items():
        for check_name, check in CHECKS:
            try:
                findings.append(check(s3, alias, bucket, **call_kwargs))
            except Exception as exc:  # noqa: BLE001 - a bug in one check must not drop the rest
                findings.append(unknown_finding(alias, check_name, exc))
    return findings


def coverage(findings: list[Finding], planned: int) -> dict:
    evaluated = sum(1 for f in findings if f.status in (PASS, FAIL))
    pct = round(100.0 * evaluated / planned, 1) if planned else 0.0
    return {"evaluated": evaluated, "planned": planned, "percent": pct}


def build_report(findings: list[Finding], *, run_id: str, generated_at: str, region: str,
                 mode: str, targets: dict[str, str], duration_ms: Optional[float] = None) -> dict:
    planned = len(targets) * len(CHECKS)
    counts = {s: sum(1 for f in findings if f.status == s) for s in (PASS, FAIL, UNKNOWN)}
    needs_attention = counts[FAIL] > 0 or counts[UNKNOWN] > 0
    report = {
        "report_version": REPORT_VERSION,
        "tool": "MedTech AI Data Storage Security Checker",
        "mode": mode,
        "run_id": run_id,
        "generated_at": generated_at,
        "scope": {"region": region, "bucket_aliases": list(targets), "checks": [c for c, _ in CHECKS]},
        "summary": {
            "overall": "ATTENTION_REQUIRED" if needs_attention else "ALL_PASS",
            "counts": counts,
            "coverage": coverage(findings, planned),
        },
        "findings": [f.to_dict() for f in findings],
        "check_limits": {name: meta["limits"] for name, meta in CHECK_CATALOG.items()},
    }
    if duration_ms is not None:
        report["summary"]["check_duration_ms"] = round(duration_ms, 1)
    return report


def needs_notification(report: dict) -> bool:
    return report["summary"]["overall"] != "ALL_PASS"


def render_notification(report: dict, report_location: str) -> tuple[str, str]:
    """Short email subject and body. Lists only FAIL and UNKNOWN items."""
    s = report["summary"]
    c, cov = s["counts"], s["coverage"]
    subject = (f"[MedTech S3 Checker] {c['FAIL']} FAIL, {c['UNKNOWN']} UNKNOWN "
               f"- coverage {cov['evaluated']}/{cov['planned']}")[:100]
    lines = [
        f"Run {report['run_id']} at {report['generated_at']} ({report['scope']['region']})",
        f"Result: {s['overall']}   PASS {c['PASS']} | FAIL {c['FAIL']} | UNKNOWN {c['UNKNOWN']}",
        f"Coverage: {cov['evaluated']} of {cov['planned']} planned checks evaluated ({cov['percent']}%)",
        "",
        "Needs review:",
    ]
    for f in report["findings"]:
        if f["status"] == "PASS":
            continue
        lines.append(f"- [{f['status']}] {f['bucket_alias']} / {f['check']}")
        lines.append(f"    observed: {f['observed']} | expected: {f['expected']}")
        lines.append(f"    next: {f['next_action']}")
    if c["UNKNOWN"]:
        lines += ["", "UNKNOWN means the setting was NOT inspected. Do not treat it as a pass."]
    lines += ["", f"Full report: {report_location}"]
    return subject, "\n".join(lines)
