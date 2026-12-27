"""Signature, counter-signature and evidence-tampering tests. Keys are generated per run."""
import base64, getpass, io, contextlib, json, shutil, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "reference"))
import sign_vfa, verify_vfa as v  # noqa: E402

getpass.getpass = lambda *_: "correct horse battery"
T = Path(tempfile.mkdtemp())
ATT, EVI, SCH = ROOT / "examples/v0.2/confirmed-path-traversal.json", ROOT / "examples/v0.2/evidence", ROOT / "schema"
bad = 0


def run(*args):
    sys.argv = ["sign_vfa", *map(str, args)]
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return sign_vfa.main()


def check(name, got, want):
    global bad
    ok = got == want
    bad += not ok
    print(("ok        " if ok else "!! FAILED ") + name + ("" if ok else f" (got {got!r}, want {want!r})"))


def level(path, key="p", rec=None, evi=None):
    r = v.verify(path, SCH, key=v.load_key(T / f"{key}.pub"), recipient_key=v.load_key(T / f"{rec}.pub") if rec else None, evidence_dir=evi)
    return r.level if r.ok else r.errors[0].split("]")[0][1:]


try:
    for n in ("p", "m", "x"):
        run("keygen", T / n)
    check("private key is 0600", oct((T / "p.key").stat().st_mode & 0o777), "0o600")
    check("signs a conformant attestation", run("sign", ATT, "--key", T / "p.key", "--out", T / "s.json", "--evidence-dir", EVI), 0)
    check("refuses a non-conformant one", run("sign", ROOT / "tests/negative/20-v02-attempt-without-evidence.json", "--key", T / "p.key", "--out", T / "n.json"), 1)
    check("producer signature gives L2", level(T / "s.json", evi=EVI), "L2")
    check("wrong key is rejected", level(T / "s.json", "x"), "E-SIG-1")
    check("L3 needs the recipient signature", level(T / "s.json", rec="m"), "E-SIG-2")
    run("countersign", T / "s.json", "--key", T / "m.key", "--out", T / "l3.json")
    check("counter-signature gives L3", level(T / "l3.json", rec="m"), "L3")
    check("producer cannot be its own recipient", level(T / "s.json", rec="p"), "E-SIG-3")
    env = json.loads((T / "s.json").read_text())
    body = base64.b64decode(env["payload"]).replace(b"VFA-2026-0001", b"VFA-2026-0009")
    (T / "t.json").write_text(json.dumps({**env, "payload": base64.b64encode(body).decode()}))
    check("altered payload is rejected", level(T / "t.json"), "E-SIG-1")
    (T / "u.json").write_text(json.dumps({**env, "signatures": []}))
    check("stripped signature is rejected", level(T / "u.json"), "E-SIG-1")
    check("unsigned file with a key is rejected", level(ATT), "E-SIG-4")
    shutil.copytree(EVI, T / "e")
    next((T / "e/confirmed-path-traversal").iterdir()).write_text("changed after signing")
    check("altered evidence is rejected", level(T / "s.json", evi=T / "e"), "E-EV-7")
finally:
    shutil.rmtree(T)
sys.exit(1 if bad else 0)
