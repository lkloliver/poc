#!/usr/bin/env python3
"""Self-signed RSA certificate (openssl) and the same certificate cut off right after its
SubjectPublicKeyInfo, with the lengths made consistent.  argv[1] = output directory."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import run, tlv, parse_tlv

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", out + "/key.pem",
    "-out", out + "/cert.pem", "-days", "3650", "-subj", "/O=PoC/CN=poc-cert")
der = run("openssl", "x509", "-in", out + "/cert.pem", "-outform", "DER")
open(out + "/cert_ok.der", "wb").write(der)

_, hl, cl, end = parse_tlv(der, 0)
assert end == len(der)
tbs_off = hl
_, hl2, cl2, tbs_end = parse_tlv(der, tbs_off)
c = tbs_off + hl2
if der[c] == 0xA0:                               # optional version [0]
    _, h, l, e = parse_tlv(der, c); c = e
for _ in range(6):                               # serial, signature, issuer, validity, subject, SPKI
    _, h, l, e = parse_tlv(der, c); c = e
spki_end = c
assert spki_end < tbs_end
trunc = tlv(0x30, tlv(0x30, der[tbs_off + hl2:spki_end]))   # no issuerUniqueID, extensions, signature
open(out + "/cert_spki_end.der", "wb").write(trunc)
print("cert_ok.der %d bytes, cert_spki_end.der %d bytes" % (len(der), len(trunc)))
