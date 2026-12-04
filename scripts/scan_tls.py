#!/usr/bin/env python3
"""Read-only TLS scan for certexpiry: connects to each endpoint in a hosts file, reads the certificate it presents and
writes tls.csv. It only opens a TLS connection and reads the handshake; it sends no request. Standard library only;
the key size and signature algorithm need the `openssl` command, and are left empty without it.

    python scripts/scan_tls.py hosts.txt --out data

hosts.txt, one endpoint per line (# for comments), comma-separated:
    host[:port], service, owner, public (yes/no), auto (yes if renewed by ACME or autoenrollment)
    www.example.com, Public website, Web team, yes, yes
    erp.corp.example.com:8443, ERP, ERP team, no, no
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path

HEADER = ["Host", "Port", "Service", "Owner", "Subject", "SANs", "Issuer", "NotBefore", "NotAfter", "KeyAlgorithm", "KeyBits", "SignatureAlgorithm",
          "ChainValid", "Thumbprint", "AutoRenew", "Public"]


def fetch(host: str, port: int, timeout: float) -> tuple[bytes, bool]:
    """The server's certificate (DER) and whether its chain and name validate with the system's trust store."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock, ctx.wrap_socket(sock, server_hostname=host) as tls:
            return tls.getpeercert(binary_form=True), True
    except ssl.SSLError:
        pass
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock, ctx.wrap_socket(sock, server_hostname=host) as tls:
        return tls.getpeercert(binary_form=True), False


def decode(der: bytes) -> dict:
    """Subject, issuer, validity and names, decoded by the ssl module itself."""
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
        fh.write(ssl.DER_cert_to_PEM_cert(der))
        path = fh.name
    try:
        return ssl._ssl._test_decode_cert(path)  # noqa: SLF001 - the stdlib's own decoder; no third-party packages needed
    finally:
        os.unlink(path)


def openssl_details(der: bytes) -> tuple[str, str, str]:
    if not shutil.which("openssl"):
        return "", "", ""
    out = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout", "-text"], input=der, capture_output=True, timeout=20).stdout.decode("utf-8", "replace")
    alg = "EC" if "id-ecPublicKey" in out else "RSA" if "rsaEncryption" in out else ""
    bits = next((w.strip("()").split(" ")[0] for line in out.splitlines() if "Public-Key:" in line for w in [line.split("Public-Key:")[1].strip()]), "")
    sig = next((line.split(":", 1)[1].strip() for line in out.splitlines() if "Signature Algorithm:" in line), "")
    return alg, bits, sig


def name(parts) -> str:
    d = {k: v for rdn in parts for k, v in rdn}
    return d.get("commonName") or d.get("organizationName") or ""


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("hosts", type=Path)
    p.add_argument("--out", type=Path, default=Path("data"))
    p.add_argument("--timeout", type=float, default=8.0)
    a = p.parse_args()
    rows = []
    for line in a.hosts.read_text(encoding="utf-8").splitlines():
        line = line.split("#")[0].strip()
        if not line:
            continue
        f = [x.strip() for x in line.split(",")] + [""] * 5
        host, _, port = f[0].partition(":")
        port = int(port or 443)
        try:
            der, ok = fetch(host, port, a.timeout)
            c = decode(der)
        except (OSError, ssl.SSLError, ValueError) as exc:
            print(f"{host}:{port}: {exc}", file=sys.stderr)
            continue
        alg, bits, sig = openssl_details(der)
        sans = ";".join(v for k, v in c.get("subjectAltName", ()) if k == "DNS")
        rows.append([host, port, f[1], f[2], name(c.get("subject", ())), sans, name(c.get("issuer", ())), c.get("notBefore", ""), c.get("notAfter", ""),
                     alg, bits, sig, str(ok).lower(), hashlib.sha1(der).hexdigest().upper(), f[4] or "no", f[3] or "no"])
        print(f"{host}:{port}: ends {c.get('notAfter', '?')}{'' if ok else ' (chain or name does not validate)'}")
    a.out.mkdir(parents=True, exist_ok=True)
    with (a.out / "tls.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(HEADER)
        w.writerows(rows)
    print(f"{a.out / 'tls.csv'}: {len(rows)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
