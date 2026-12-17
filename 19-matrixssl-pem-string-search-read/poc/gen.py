#!/usr/bin/env python3
"""PEM inputs.  argv[1] = output directory.
  cert_text.pem     an ordinary certificate in PEM, produced with openssl
  cert_no_end.pem   the same text with the END line removed
  overlap.pem       BEGIN and END markers share one line (81 bytes)"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import run

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", out + "/key.pem",
    "-out", out + "/cert_text.pem", "-days", "3650", "-subj", "/O=PoC/CN=poc-pem")
pem = open(out + "/cert_text.pem", "rb").read()
open(out + "/cert_no_end.pem", "wb").write(pem[:pem.index(b"-----END")])
open(out + "/overlap.pem", "wb").write(
    b"-----BEGIN CERTIFICATE-----END CERTIFICATE-----\n"
    b"QUJDRA\n"
    b"-----END CERTIFICATE-----\n")
for f in ("cert_text.pem", "cert_no_end.pem", "overlap.pem"):
    print(f, os.path.getsize(out + "/" + f), "bytes")
