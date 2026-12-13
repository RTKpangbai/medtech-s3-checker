"""The three MedTech S3 configuration checks.

Each check makes exactly one read-only S3 API call against one bucket and
returns one Finding. A check never raises for an AWS error: it turns the
error into an UNKNOWN finding so the other checks keep running.

Status meanings
  PASS     The API answered and the setting meets the project requirement.
  FAIL     The API answered and the setting is missing or wrong.
  UNKNOWN  The API call itself failed (for example AccessDenied), so the
           setting was NOT inspected. UNKNOWN is never counted as a pass.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Any, Callable, Optional

PASS, FAIL, UNKNOWN = "PASS", "FAIL", "UNKNOWN"

CHECK_BPA = "block_public_access"
CHECK_KMS = "default_encryption_kms"
CHECK_VERSIONING = "versioning_enabled"

BPA_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
KMS_ALGORITHMS = ("aws:kms", "aws:kms:dsse")  # SSE-KMS and dual-layer SSE-KMS both use AWS KMS

# Error codes S3 returns when a configuration was never set. These are an
# answer about the bucket (FAIL), not a failure to inspect it (UNKNOWN).
MISSING_BPA_CODE = "NoSuchPublicAccessBlockConfiguration"
MISSING_SSE_CODE = "ServerSideEncryptionConfigurationNotFoundError"


@dataclass
class Finding:
    bucket_alias: str
    check: str
    status: str
    observed: str
    expected: str
    api_call: str
    next_action: str
    error_code: Optional[str] = None

    def to_dict(self) -> dict:
        d = asdict(self)
        if d["error_code"] is None:
            del d["error_code"]
        return d


# What each check calls, the IAM action that call needs, and what a result can
# and cannot prove. Written into every report so a reader sees the limits.
CHECK_CATALOG = {
    CHECK_BPA: {
        "api_call": "s3:GetPublicAccessBlock",
        "iam_action": "s3:GetBucketPublicAccessBlock",
        "expected": "All four bucket-level settings true",
        "limits": (
            "Bucket-level settings only. Account-level Block Public Access, the bucket "
            "policy, ACLs and access points also decide effective exposure, so FAIL "
            "means 'review', not 'publicly exposed'."
        ),
    },
    CHECK_KMS: {
        "api_call": "s3:GetBucketEncryption",
        "iam_action": "s3:GetEncryptionConfiguration",
        "expected": "Default SSE algorithm aws:kms or aws:kms:dsse",
        "limits": (
            "Current default for NEW uploads only. Does not prove how existing objects "
            "were encrypted, which KMS key policy applies, or that uploads cannot "
            "request a different algorithm."
        ),
    },
    CHECK_VERSIONING: {
        "api_call": "s3:GetBucketVersioning",
        "iam_action": "s3:GetBucketVersioning",
        "expected": "Status = Enabled",
        "limits": (
            "Current state only. Objects written while versioning was suspended have a "
            "null version ID; lifecycle rules can still expire old versions; MFA Delete "
            "is not checked."
        ),
    },
}


def error_code(exc: BaseException) -> str:
    """Return the AWS error code from a botocore-style ClientError, else the exception type."""
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = response.get("Error", {}).get("Code")
        if code:
            return str(code)
    return type(exc).__name__


def unknown_finding(alias: str, check: str, exc: BaseException) -> Finding:
    meta = CHECK_CATALOG[check]
    code = error_code(exc)
    if code in ("AccessDenied", "AccessDeniedException", "AllAccessDisabled"):
        action = (
            f"Not inspected. Confirm the checker role has {meta['iam_action']} on this bucket "
            "and that no bucket policy or SCP denies it, then rerun."
        )
    elif code == "NoSuchBucket":
        action = "Not inspected. Bucket not found: verify the alias-to-bucket mapping in the checker config."
    else:
        action = "Not inspected. Check the CloudWatch Logs entry for this run, then rerun."
    return Finding(alias, check, UNKNOWN, f"API error: {code}", meta["expected"],
                   meta["api_call"], action, error_code=code)


def check_block_public_access(s3: Any, alias: str, bucket: str, **call_kwargs) -> Finding:
    meta = CHECK_CATALOG[CHECK_BPA]
    try:
        resp = s3.get_public_access_block(Bucket=bucket, **call_kwargs)
    except Exception as exc:  # noqa: BLE001 - classified below
        if error_code(exc) == MISSING_BPA_CODE:
            return Finding(alias, CHECK_BPA, FAIL, "No bucket-level configuration",
                           meta["expected"], meta["api_call"],
                           "Enable all four Block Public Access settings on the bucket, "
                           "then review bucket policy and ACLs.", error_code=MISSING_BPA_CODE)
        return unknown_finding(alias, CHECK_BPA, exc)

    cfg = resp.get("PublicAccessBlockConfiguration", {})
    off = [flag for flag in BPA_FLAGS if cfg.get(flag) is not True]
    if not off:
        return Finding(alias, CHECK_BPA, PASS, "All four true", meta["expected"],
                       meta["api_call"], "None")
    return Finding(alias, CHECK_BPA, FAIL, "Not true: " + ", ".join(off), meta["expected"],
                   meta["api_call"],
                   "Confirm with the data owner, enable the missing settings, then review "
                   "bucket policy and ACLs for public grants.")


def check_default_encryption_kms(s3: Any, alias: str, bucket: str, **call_kwargs) -> Finding:
    meta = CHECK_CATALOG[CHECK_KMS]
    try:
        resp = s3.get_bucket_encryption(Bucket=bucket, **call_kwargs)
    except Exception as exc:  # noqa: BLE001
        if error_code(exc) == MISSING_SSE_CODE:
            return Finding(alias, CHECK_KMS, FAIL, "No default encryption configuration",
                           meta["expected"], meta["api_call"],
                           "Set default encryption to SSE-KMS with the project key.",
                           error_code=MISSING_SSE_CODE)
        return unknown_finding(alias, CHECK_KMS, exc)

    rules = resp.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
    algorithms = [
        r.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm", "none") for r in rules
    ] or ["none"]
    if any(a in KMS_ALGORITHMS for a in algorithms):
        return Finding(alias, CHECK_KMS, PASS, "/".join(algorithms), meta["expected"],
                       meta["api_call"], "None")
    return Finding(alias, CHECK_KMS, FAIL, "/".join(algorithms), meta["expected"],
                   meta["api_call"],
                   "Change default encryption to SSE-KMS with the project key; plan a "
                   "re-encryption job for existing objects if the policy requires it.")


def check_versioning_enabled(s3: Any, alias: str, bucket: str, **call_kwargs) -> Finding:
    meta = CHECK_CATALOG[CHECK_VERSIONING]
    try:
        resp = s3.get_bucket_versioning(Bucket=bucket, **call_kwargs)
    except Exception as exc:  # noqa: BLE001
        return unknown_finding(alias, CHECK_VERSIONING, exc)

    status = resp.get("Status")  # absent when versioning was never enabled
    if status == "Enabled":
        return Finding(alias, CHECK_VERSIONING, PASS, "Enabled", meta["expected"],
                       meta["api_call"], "None")
    observed = status if status else "Never enabled (no Status returned)"
    return Finding(alias, CHECK_VERSIONING, FAIL, observed, meta["expected"], meta["api_call"],
                   "Ask the bucket owner why versioning is off; re-enable it. Objects written "
                   "while it was off have no prior versions to recover.")


CHECKS: list[tuple[str, Callable[..., Finding]]] = [
    (CHECK_BPA, check_block_public_access),
    (CHECK_KMS, check_default_encryption_kms),
    (CHECK_VERSIONING, check_versioning_enabled),
]
