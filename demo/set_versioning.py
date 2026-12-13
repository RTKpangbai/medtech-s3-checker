"""Edit the SIMULATED versioning status of one bucket in the demo fixture.

    python demo/set_versioning.py eval-artifacts Enabled
    python demo/set_versioning.py eval-artifacts Suspended
"""
import json
import sys
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "buckets.json"

if len(sys.argv) != 3 or sys.argv[2] not in ("Enabled", "Suspended"):
    sys.exit("usage: python demo/set_versioning.py <bucket-alias> Enabled|Suspended")
alias, status = sys.argv[1], sys.argv[2]
data = json.loads(FIXTURE.read_text())
bucket = data["targets"][alias]
old = data["responses"][bucket]["GetBucketVersioning"].get("Status", "(none)")
data["responses"][bucket]["GetBucketVersioning"] = {"Status": status}
FIXTURE.write_text(json.dumps(data, indent=2) + "\n")
print(f"fixture updated: {alias} GetBucketVersioning Status {old} -> {status}")
