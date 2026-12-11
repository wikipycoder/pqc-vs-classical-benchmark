"""Run the whole pipeline: benchmark -> V2X analysis -> mitigation -> charts.

    python run_all.py            full run (about 1 minute)
    python run_all.py --quick    fast smoke run (about 15 seconds)
"""

import os
import subprocess
import sys

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "src")
extra = sys.argv[1:]

for script, args in [("benchmark.py", extra), ("v2x_analysis.py", []),
                     ("mitigation.py", []), ("plots.py", [])]:
    print(f"\n=== {script} ===")
    subprocess.run([sys.executable, os.path.join(SRC, script), *args],
                   check=True)
print("\nDone. See the results/ folder.")
