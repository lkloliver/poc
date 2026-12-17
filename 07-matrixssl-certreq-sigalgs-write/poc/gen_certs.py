#!/usr/bin/env python3
"""Test certificates for the TLS cases: a CA that the client trusts and a server certificate
for 127.0.0.1 signed by it.  argv[1] = output directory."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import run

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", out + "/ca.key",
    "-out", out + "/ca.pem", "-days", "3650", "-subj", "/O=PoC/CN=poc-tls-root",
    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    "-addext", "subjectKeyIdentifier=hash")
run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", out + "/leaf.key",
    "-out", out + "/leaf.csr", "-subj", "/CN=127.0.0.1")
open(out + "/leaf.ext", "w").write(
    "subjectAltName = IP:127.0.0.1\nbasicConstraints = CA:FALSE\n"
    "keyUsage = critical, digitalSignature, keyEncipherUse\nextendedKeyUsage = serverAuth\n"
    "authorityKeyIdentifier = keyid\n".replace("keyEncipherUse", "keyEncipherment"))
run("openssl", "x509", "-req", "-in", out + "/leaf.csr", "-CA", out + "/ca.pem", "-CAkey", out + "/ca.key",
    "-CAcreateserial", "-out", out + "/leaf.pem", "-days", "3650", "-extfile", out + "/leaf.ext")
print("ca.pem, leaf.pem written")
