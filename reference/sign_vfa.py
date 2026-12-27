#!/usr/bin/env python3
"""
VFA reference signer: Ed25519 over DSSE.

    sign_vfa.py keygen  NAME                          writes NAME.key (encrypted, 0600) and NAME.pub
    sign_vfa.py sign    att.json --key NAME.key --out att.dsse.json
    sign_vfa.py countersign att.dsse.json --key maintainer.key --out att.l3.json

It refuses to sign an attestation that is not conformant. Never share the .key file.
Requires: cryptography, jsonschema.  Apache-2.0
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_vfa as v  # noqa: E402
from cryptography.hazmat.primitives import serialization as ser  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

SCHEMAS = Path(__file__).resolve().parent.parent / "schema"


def write_new(path: Path, data: bytes, mode: int) -> None:
    """Never overwrites: losing a key or a signed record is not recoverable."""
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "wb") as f:
        f.write(data)


def signature(key: Ed25519PrivateKey, body: bytes) -> dict[str, str]:
    der = key.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
    return {"keyid": hashlib.sha256(der).hexdigest(),
            "sig": base64.b64encode(key.sign(v.pae(v.PAYLOAD_TYPE, body))).decode()}


def main() -> int:
    ap = argparse.ArgumentParser(prog="sign_vfa")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen").add_argument("name", type=Path)
    for c in ("sign", "countersign"):
        p = sub.add_parser(c)
        p.add_argument("file", type=Path)
        p.add_argument("--key", type=Path, required=True)
        p.add_argument("--out", type=Path, required=True)
        p.add_argument("--evidence-dir", type=Path)
    a = ap.parse_args()

    if a.cmd == "keygen":
        pw = getpass.getpass("Passphrase (12+ characters): ")
        if len(pw) < 12 or pw != getpass.getpass("Repeat: "):
            print("passphrases differ or are too short", file=sys.stderr)
            return 2
        key = Ed25519PrivateKey.generate()
        write_new(a.name.with_suffix(".key"), key.private_bytes(
            ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.BestAvailableEncryption(pw.encode())), 0o600)
        write_new(a.name.with_suffix(".pub"), key.public_key().public_bytes(
            ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo), 0o644)
        print(f"created {a.name.with_suffix('.key')} (secret) and {a.name.with_suffix('.pub')}")
        return 0

    result = v.verify(a.file, SCHEMAS, evidence_dir=a.evidence_dir)
    if not result.ok:
        v.render(result, True)
        print("not signed: the attestation is not conformant", file=sys.stderr)
        return 1
    raw = a.file.read_bytes()
    doc = json.loads(raw)
    if (a.cmd == "sign") == ("payload" in doc):
        print("sign takes a statement; countersign takes a signed envelope", file=sys.stderr)
        return 2
    key = ser.load_pem_private_key(a.key.read_bytes(), getpass.getpass("Key passphrase: ").encode())
    if not isinstance(key, Ed25519PrivateKey):
        print("only Ed25519 keys are supported", file=sys.stderr)
        return 2
    if a.cmd == "sign":
        doc = {"payloadType": v.PAYLOAD_TYPE, "payload": base64.b64encode(raw).decode(),
               "signatures": [signature(key, raw)]}
    else:
        doc["signatures"].append(signature(key, base64.b64decode(doc["payload"], validate=True)))
    write_new(a.out, (json.dumps(doc, indent=2) + "\n").encode(), 0o644)
    print(f"written {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
