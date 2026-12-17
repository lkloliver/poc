#!/usr/bin/env python3
"""OCSP response inputs (openssl + edits).  argv[1] = output directory.
A real, signed response is produced first; then the signature BIT STRING of the
BasicOCSPResponse is removed or emptied, and the embedded certificates are dropped so that the
response ends exactly where the parser has to look further.
  ocsp_ok.der                    original signature, no embedded certificates (control)
  ocsp_no_signature.der          signature BIT STRING missing
  ocsp_empty_signature.der       signature BIT STRING with length 0, ending the response
  ocsp_empty_signature_00.der    the same followed by one 0x00 byte
  ocsp_no_response_octets.der    ResponseBytes ends after the response type OID (20 bytes)
  ocsp_empty_status.der          responseStatus is an empty ENUMERATED (4 bytes)"""
import os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import run, tlv, parse_tlv

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", out + "/ca.key",
    "-out", out + "/ca.pem", "-days", "3650", "-subj", "/O=PoC/CN=poc-ocsp-issuer",
    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", out + "/leaf.key",
    "-out", out + "/leaf.csr", "-subj", "/O=PoC/CN=poc-leaf")
run("openssl", "x509", "-req", "-in", out + "/leaf.csr", "-CA", out + "/ca.pem", "-CAkey", out + "/ca.key",
    "-CAcreateserial", "-out", out + "/leaf.pem", "-days", "3650")
serial = subprocess.run(["openssl", "x509", "-in", out + "/leaf.pem", "-noout", "-serial"],
                        check=True, capture_output=True, text=True).stdout.strip().split("=")[1]
subj = subprocess.run(["openssl", "x509", "-in", out + "/leaf.pem", "-noout", "-subject"],
                      check=True, capture_output=True, text=True).stdout.strip().split("=", 1)[1]
open(out + "/index.txt", "w").write("V\t400101000000Z\t\t%s\tunknown\t%s\n" % (serial, subj))
run("openssl", "ocsp", "-issuer", out + "/ca.pem", "-cert", out + "/leaf.pem", "-reqout", out + "/req.der",
    "-no_nonce")
run("openssl", "ocsp", "-index", out + "/index.txt", "-CA", out + "/ca.pem", "-rsigner", out + "/ca.pem",
    "-rkey", out + "/ca.key", "-reqin", out + "/req.der", "-respout", out + "/resp.der", "-ndays", "30")

b = open(out + "/resp.der", "rb").read()
def parse(buf, off):
    """(tag, content start, content length) of the TLV at off"""
    tag = buf[off]; i = off + 1; n = buf[i]; i += 1
    if n & 0x80:
        k = n & 0x7F; n = int.from_bytes(buf[i:i + k], "big"); i += k
    return tag, i, n

_, c, n = parse(b, 0)                           # OCSPResponse SEQUENCE
_, c1, n1 = parse(b, c)                     # responseStatus ENUMERATED
rbytes_off = c1 + n1
_, c2, n2 = parse(b, rbytes_off)            # [0] responseBytes
_, c3, n3 = parse(b, c2)                    # ResponseBytes SEQUENCE
_, c4, n4 = parse(b, c3)                    # responseType OID
oct_off = c4 + n4
_, c5, n5 = parse(b, oct_off)               # response OCTET STRING
_, c6, n6 = parse(b, c5)                    # BasicOCSPResponse SEQUENCE
tbs_off = c6
_, c7, n7 = parse(b, tbs_off)               # tbsResponseData
alg_off = c7 + n7
_, c8, n8 = parse(b, alg_off)               # signatureAlgorithm
sig_off = c8 + n8
_, c9, n9 = parse(b, sig_off)               # signature BIT STRING
assert b[sig_off] == 0x03
tbs_alg = b[tbs_off:sig_off]
oid_tlv = b[c3:oct_off]

def ocsp(rb_body):
    rb = tlv(0xA0, tlv(0x30, oid_tlv + tlv(0x04, tlv(0x30, rb_body))))
    return tlv(0x30, b[c:rbytes_off] + rb)

files = {
    "ocsp_ok.der": ocsp(tbs_alg + b[sig_off:sig_off + 4 + n9]),   # original signature, no certs
    "ocsp_no_signature.der": ocsp(tbs_alg),
    "ocsp_empty_signature.der": ocsp(tbs_alg + b"\x03\x00"),
    "ocsp_empty_signature_00.der": ocsp(tbs_alg + b"\x03\x00\x00"),
}
basic_oid = tlv(0x06, bytes.fromhex("2b0601050507300101"))
files["ocsp_no_response_octets.der"] = tlv(0x30, b"\x0a\x01\x00" + tlv(0xA0, tlv(0x30, basic_oid)))
files["ocsp_empty_status.der"] = tlv(0x30, b"\x0a\x00")
for name, data in files.items():
    open(out + "/" + name, "wb").write(data)
    print(name, len(data), "bytes")
