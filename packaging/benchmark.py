import csv
import json
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

binary = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as directory:
    def run(*args):
        return subprocess.check_output([binary, *args], cwd=directory)
    run("demo")
    with (Path(directory) / "assets.csv").open("w", newline="") as file:
        rows = csv.writer(file)
        rows.writerow(["id", "vendor", "product", "version"])
        for i in range(10000):
            rows.writerow([i, "Aster", "Relay 8", "2.4" if i % 2 else "3.0"])
    run("inventory", "assets.csv")
    samples = []
    for _ in range(5):
        start = time.perf_counter()
        result = run("assess", "--json")
        samples.append(time.perf_counter() - start)
        report = json.loads(result)
        assert report["assets"] == 10000
        assert len(report["findings"]) == 5000
        assert all(r["status"] == "CONFLICT" and int(r["id"]) % 2 for r in report["findings"])
    print(f"10,000 assets, 6 reports, 5,000 conflicts. Median of five runs {statistics.median(samples):.3f}s")
