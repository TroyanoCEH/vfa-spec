#!/usr/bin/env python3
"""Reproduce, sobre el repositorio publico, el fallo de identidad de VFA v0.1.0.

Clona el repo en una carpeta temporal, usa el comando que documentaba su README y
compara la version afectada con la corregida. No toca nada mas.
Uso: python3 vfa-repro.py SALIDA.json"""
import hashlib, json, platform, subprocess, sys, tempfile
from datetime import datetime, timezone
from pathlib import Path

REPO = "https://github.com/TroyanoCEH/vfa-spec"
VERSIONES = {"afectada": "370ff61a944b9ba5870e667b683d389cc50847f9", "corregida": "afe7c9716c37b98dde57ec8ad7ca7edc2a65c697"}
QUIEN = "agent-a@example-consulting.co"
INTENTOS = 5

if len(sys.argv) != 2 or Path(sys.argv[1]).exists():
    sys.exit("uso: python3 vfa-repro.py SALIDA.json   (la salida no debe existir)")
try:
    import jsonschema  # noqa: F401
except ImportError:
    sys.exit("falta jsonschema: pip install jsonschema")

def git(*a): return subprocess.run(["git", *a], check=True, capture_output=True, text=True).stdout.strip()

def atestacion(base, verificador):
    d = json.loads(base.read_text(encoding="utf-8")); p = d["predicate"]
    for fase in ("discovery", "exploitation"): p["provenance"]["phases"][fase]["identity"] = QUIEN
    for fase in ("refutation", "reporting"): p["provenance"]["phases"][fase]["identity"] = verificador
    p["refutation"]["blind_verifier"] = p["provenance"]["independent_verification"]["verifier"] = verificador
    p["provenance"]["human_review"]["reviewer"] = verificador
    return json.dumps(d, indent=2, ensure_ascii=True) + "\n"

with tempfile.TemporaryDirectory() as t:
    t = Path(t); git("clone", "-q", REPO, str(t / "origen")); datos = {}
    for v, c in VERSIONES.items():
        git("-C", str(t / "origen"), "worktree", "add", "-q", "--detach", str(t / v), c)
        assert git("-C", str(t / v), "rev-parse", "HEAD") == c
    base = t / "afectada/examples/confirmed-path-traversal.json"
    casos = {"ataque": atestacion(base, QUIEN + "\u200b"), "control_mismo_nombre": atestacion(base, QUIEN), "control_legitimo": base.read_text(encoding="utf-8")}
    for v in VERSIONES:
        for n, texto in casos.items():
            f = t / f"{n}.json"; f.write_text(texto, encoding="utf-8"); filas = []
            for _ in range(INTENTOS if n == "ataque" else 3):
                r = subprocess.run([sys.executable, "reference/verify_vfa.py", "--schema", "schema/vfa-v0.1.schema.json", "--assume-signed", str(f)], cwd=t / v, capture_output=True, text=True)
                linea = lambda k: next((x.strip() for x in r.stdout.splitlines() if k in x), None)
                filas.append({"exit": r.returncode, "level": linea("level:"), "error": linea("ERROR")})
            datos[f"{v}/{n}"] = {"runs": filas, "accepted": sum(x["exit"] == 0 for x in filas)}

ok = {
    "ataque_aceptado_en_afectada": datos["afectada/ataque"]["accepted"] == INTENTOS and all("L2" in (x["level"] or "") for x in datos["afectada/ataque"]["runs"]),
    "mismo_nombre_rechazado_en_afectada": datos["afectada/control_mismo_nombre"]["accepted"] == 0,
    "legitimo_aceptado_en_ambas": all(datos[f"{v}/control_legitimo"]["accepted"] == 3 for v in VERSIONES),
    "ataque_rechazado_en_corregida": datos["corregida/ataque"]["accepted"] == 0,
}
salida = {"repo": REPO, "commits": VERSIONES, "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
          "host": {"system": platform.system(), "machine": platform.machine(), "python": platform.python_version()},
          "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
          "attack_sha256": hashlib.sha256(casos["ataque"].encode()).hexdigest(), "checks": ok, "results": datos}
Path(sys.argv[1]).write_text(json.dumps(salida, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
for k, v in ok.items(): print(("OK    " if v else "FALLO ") + k)
print("REPRODUCIDO" if all(ok.values()) else "NO REPRODUCIDO", f"-> {sys.argv[1]}")
sys.exit(0 if all(ok.values()) else 1)
