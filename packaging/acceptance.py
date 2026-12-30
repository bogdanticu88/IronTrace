import os
import json
import subprocess
import sys
import shutil
import tempfile
from pathlib import Path

binary = Path(sys.argv[1]).resolve()

with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    env = {k: v for k, v in os.environ.items() if not k.startswith("IRONTRACE_")}

    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, env=env, check=True, capture_output=True)

    def cli(*args, error=None):
        proc = subprocess.run([binary, *args], cwd=root, env=env, capture_output=True, text=True)
        if error is None and proc.returncode:
            raise RuntimeError((args, proc.stderr))
        if error is not None and (proc.returncode != 2 or error not in proc.stderr):
            raise RuntimeError((args, error, proc.returncode, proc.stderr))
        return proc.stdout

    for name in ("owner", "publisher", "recipient"):
        openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", name)
        openssl("pkey", "-in", name, "-pubout", "-out", name + ".pub")
    openssl("req", "-new", "-x509", "-key", "recipient", "-subj", "/CN=Acceptance",
            "-days", "1", "-out", "recipient.pem")
    env.update(IRONTRACE_KEY=str(root / "recipient"),
               IRONTRACE_INVENTORY_KEY=str(root / "owner.pub"),
               IRONTRACE_REPORT_KEY=str(root / "publisher.pub"))
    cli("vault", "recipient.pem", "publisher.pub")
    for rev in (1, 2):
        for cmd, key, content in (
            ("inventory", "owner", f"id,vendor,product,version,revision\nR,Aster,Relay,2.{rev},{rev}\n"),
            ("import", "publisher", f"id,subject,title,vendor,product,source,published,claim,version,revision\nX,Y,T,Aster,Relay,P,2026-01-01,affected,2.2,{rev}\n")
        ):
            file = cmd + str(rev)
            (root / file).write_text(content)
            openssl("dgst", "-sha256", "-sign", key, "-out", file + ".sig", file)
            cli(cmd, file, file + ".sig")
        cli("checkpoint", "baseline" + str(rev))

    for cmd in ("inventory", "import"):
        cli(cmd, cmd + "1", cmd + "1.sig", error="revision")
    cli("preflight", error="deployment checks failed")
    env["IRONTRACE_CHECKPOINT"] = str(root / "baseline2")
    cli("preflight")
    intel = json.loads(cli("intel", "-", "2", "--json"))
    assert intel["baseline"] == 2 and intel["checkpoint_verified"]
    assert intel["inventory_verified"] and intel["reports_verified"]
    assert any(item["kind"] == "CHANGE" for item in intel["items"])
    result = json.loads(cli("assess", "--json"))
    assert result["inventory_verified"] and result["findings"][0]["status"] == "MATCH"
    cli("case", "new", "oops", error="read-only")
    cli("restore", "restored", "baseline2")
    cli("--workspace", "restored", "preflight")
    env["IRONTRACE_REPORT_KEY"] = str(root / "owner.pub")
    cli("preflight", error="IRONTRACE_REPORT_KEY")
    env["IRONTRACE_REPORT_KEY"] = str(root / "publisher.pub")
    env.pop("IRONTRACE_CHECKPOINT")
    for name in ("assets.csv", "assets.sig"):
        shutil.copyfile(root / "restored" / "00000001" / name, root / "restored" / "00000003" / name)
    cli("--workspace", "restored", "doctor", error="revision did not advance")
    env["IRONTRACE_CHECKPOINT"] = str(root / "baseline2")
    for n in (4, 3):
        (root / ".irontrace" / f"{n:08}").rename(root / str(n))
    cli("assess", error="IRONTRACE_CHECKPOINT")
    print("Verified signed vault, both revision sequences, external keys, read-only policy, restore and rollback rejection.")
