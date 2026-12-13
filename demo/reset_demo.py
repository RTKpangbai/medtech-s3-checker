"""Put the demo back to its starting state before you present.

Sets eval-artifacts versioning back to Suspended and deletes earlier local
reports, so the first run has no "previous run" to compare against.
"""
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
subprocess.run([sys.executable, str(ROOT / "demo/set_versioning.py"), "eval-artifacts", "Suspended"], check=True)
for folder in ("demo/output", "demo/output-denied"):
    shutil.rmtree(ROOT / folder, ignore_errors=True)
print("demo reset: output folders cleared")
