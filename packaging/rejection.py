import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

binary = Path(sys.argv[1]).resolve()
env = {k: v for k, v in os.environ.items() if not k.startswith("IRONTRACE_")}
rng = random.Random(1500)

with tempfile.TemporaryDirectory() as work:
    def run(*args, expected=0):
        proc = subprocess.run([binary, *args], env=env, cwd=work, capture_output=True, timeout=10)
        if proc.returncode != expected:
            raise RuntimeError((args, proc.returncode, proc.stderr[:250]))
        return proc.stdout

    run("demo")
    run("checkpoint", "original.sha256")
    before = run("assess", "--json")
    path = Path(work) / "input.csv"
    header = b"id,vendor,product\n"
    for i in range(1500):
        token = bytes(rng.choice(b"abcdXYZ1234") for _ in range(rng.randint(1, 200)))
        invalid = (
            header + b"A,V," + token + b"\nA,B,C",
            header + b"A,V,\"" + token,
            header + b"A,V," + token + b"\x00",
            header + b"A,V," + token + b"\xff",
            header + b"A,V," + token + b",extra",
            header + b"A,," + token,
            b"id,id,product\nA,V," + token,
            header + b"A,V," + token + b"\x1b[0m",
            header + b"A,V," + token + "\u202e".encode(),
            header + b'A,V,"' + token + b'"junk',
        )
        path.write_bytes(invalid[i % len(invalid)])
        run("inventory", "input.csv", expected=2)
    run("verify", "original.sha256")
    if run("assess", "--json") != before:
        raise RuntimeError("assessment changed during failed imports")
    print("1,500 invalid imports rejected. Workspace and assessment unchanged.")
