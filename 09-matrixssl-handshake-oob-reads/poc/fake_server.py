#!/usr/bin/env python3
"""Scriptable TLS 1.2 peer (server role) for replaying a malicious server against a client.

The handshake is carried in clear text up to ServerHelloDone: ServerHello, Certificate,
ServerKeyExchange (only for ECDHE), CertificateRequest, ServerHelloDone.  The script then
prints what the client sends back.  No TLS library is needed.

Usage: fake_server.py --port P (--leaf leaf.pem | --leaf-der leaf.der) [--key leaf.key] [options]
  --sig-algs N          N entries in supported_signature_algorithms of CertificateRequest
  --ca-wrap L           certificate_authorities: list length L, one entry of length L,
                        L bytes of name data up to the end of the message
  --cert-tail3          certificate list length 3 bytes longer than the data present
  --sh-tail-ecpf        ec_point_formats extension with empty data as the last ServerHello
                        extension
  --cert-status FILE   send a CertificateStatus message (OCSP, type 1) with the bytes of FILE
                        right after the Certificate message
  --split NAME:OFF      deliver handshake message NAME (sh, cert, ske, status, cr, shd) in two
                        records, the first holding OFF bytes of the message
"""
import argparse
import base64
import hashlib
import os
import re
import socket
import sys
import time

RSA_KX_SUITES = [0x002F, 0x0035, 0x003C, 0x003D, 0x009C, 0x009D, 0x006B, 0x006C]
ECDHE_RSA_SUITES = [0xC02F, 0xC027, 0xC030, 0xC028, 0xC023, 0xCCA8, 0xC02B, 0xC024]
P256_G = bytes.fromhex("046B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296"
                      "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5")
SHA256_DIGESTINFO = bytes.fromhex("3031300d060960864801650304020105000420")
# SEQ{SET{SEQ{OID 2.5.4.3, PrintableString "A"}}}
DN_ENTRY = bytes.fromhex("300c310a30080603550403130141")


def rec(body, ctype=22):
    return bytes([ctype]) + b"\x03\x03" + len(body).to_bytes(2, "big") + body


def hs(ctype, body):
    return bytes([ctype]) + len(body).to_bytes(3, "big") + body


def u16(b):
    return len(b).to_bytes(2, "big") + b


def u24(b):
    return len(b).to_bytes(3, "big") + b


def pem_blob(path, kind="CERTIFICATE"):
    text = open(path).read()
    m = re.search(r"-----BEGIN " + kind + r"-----(.*?)-----END " + kind + r"-----", text, re.S)
    return base64.b64decode("".join(m.group(1).split()))


def tlv(buf, off):
    """DER TLV at off -> (tag, value bytes, offset after)."""
    tag = buf[off]
    n = buf[off + 1]
    p = off + 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[p:p + k], "big")
        p += k
    return tag, buf[p:p + n], p + n


def rsa_sign_sha256(key_pem, data):
    """PKCS#1 v1.5 with SHA-256, done directly with the private exponent."""
    der = pem_blob(key_pem, "PRIVATE KEY")
    _, v, _ = tlv(der, 0)                     # SEQUENCE
    off = 0
    tag, val, off = tlv(v, off)
    if tag == 0x30:                           # PKCS#1
        body = val
    else:                                     # PKCS#8
        _, _, off = tlv(v, off)               # AlgorithmIdentifier
        tag, val, off = tlv(v, off)           # OCTET STRING wrapping RSAPrivateKey
        body = tlv(val, 0)[1]
    ints = []
    i = 0
    while i < len(body):
        t2, v2, i = tlv(body, i)
        if t2 == 0x02:
            ints.append(v2)
    n = int.from_bytes(ints[1], "big")
    d = int.from_bytes(ints[3], "big")
    k = (n.bit_length() + 7) // 8
    t = SHA256_DIGESTINFO + hashlib.sha256(data).digest()
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")


def send_records(sock, data):
    off = 0
    n = 0
    while off < len(data):
        sock.sendall(rec(data[off:off + 16384]))
        off += 16384
        n += 1
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--leaf", help="server certificate, PEM")
    ap.add_argument("--leaf-der", help="server certificate, DER: sent as is")
    ap.add_argument("--key")
    ap.add_argument("--sig-algs", type=int, default=32)
    ap.add_argument("--ca-wrap", type=int, default=0)
    ap.add_argument("--cert-tail3", action="store_true")
    ap.add_argument("--sh-tail-ecpf", action="store_true")
    ap.add_argument("--cert-status")
    ap.add_argument("--split", action="append", default=[])
    a = ap.parse_args()
    splits = {}
    for spec in a.split:
        name, off = spec.split(":")
        splits[name] = int(off)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", a.port))
    srv.listen(1)
    srv.settimeout(40)
    print("listening on 127.0.0.1:%d" % a.port, flush=True)
    conn, addr = srv.accept()
    conn.settimeout(15)
    data = b""
    while len(data) < 43 or len(data) < 5 + int.from_bytes(data[3:5], "big"):
        part = conn.recv(65536)
        if not part:
            break
        data += part
    if len(data) < 43:
        print("no ClientHello")
        conn.close()
        srv.close()
        return
    hs_len = int.from_bytes(data[5:9], "big")
    ch = data[9:9 + hs_len]
    client_random = ch[2:34]
    p = 34
    p += 1 + ch[p]                            # session id
    cs_len = int.from_bytes(ch[p:p + 2], "big")
    suites = [int.from_bytes(ch[p + 2 + i:p + 4 + i], "big") for i in range(0, cs_len, 2)]
    p += 2 + cs_len
    p += 1 + ch[p]                            # compression methods
    exts = {}
    if p + 2 <= len(ch):
        e = p + 2 + int.from_bytes(ch[p:p + 2], "big")
        p += 2
        while p + 4 <= e:
            et = int.from_bytes(ch[p:p + 2], "big")
            el = int.from_bytes(ch[p + 2:p + 4], "big")
            exts[et] = ch[p + 4:p + 4 + el]
            p += 4 + el
    sig_algs = exts.get(13, b"")
    offered_sig = {int.from_bytes(sig_algs[i:i + 2], "big") for i in range(0, len(sig_algs) - 1, 2)}

    chosen = next((s for s in suites if s in RSA_KX_SUITES), None)
    kx = "rsa"
    if chosen is None:
        chosen = next((s for s in suites if s in ECDHE_RSA_SUITES), None)
        kx = "ecdhe"
    if chosen is None or (kx == "ecdhe" and not a.key) or (kx == "ecdhe" and 0x0401 not in offered_sig):
        print("ClientHello version=%s suites=%s sigalgs=%s: cannot pick a suite" %
              (ch[0:2].hex(), [hex(s) for s in suites], sorted(hex(s) for s in offered_sig)))
        conn.close()
        srv.close()
        return
    print("ClientHello version=%s, %d suites offered, chosen 0x%04X (%s)" %
          (ch[0:2].hex(), len(suites), chosen, kx), flush=True)

    ext_list = [bytes.fromhex("ff01000100"), bytes.fromhex("000b00020100")]
    if a.cert_status:
        ext_list.append(bytes.fromhex("00050000"))    # status_request: a stapled response follows
    if a.sh_tail_ecpf:
        ext_list.append(bytes.fromhex("000b0000"))
    server_random = bytes(range(32))
    server_hello = hs(2, b"\x03\x03" + server_random + b"\x00" + chosen.to_bytes(2, "big") + b"\x00"
                      + u16(b"".join(ext_list)))
    leaf_der = open(a.leaf_der, "rb").read() if a.leaf_der else pem_blob(a.leaf)
    cert_entry = u24(leaf_der)
    if a.cert_tail3:
        # the list says 3 bytes more than are present
        certificate = hs(11, (len(cert_entry) + 3).to_bytes(3, "big") + cert_entry)
    else:
        certificate = hs(11, u24(cert_entry))
    messages = [("sh", server_hello), ("cert", certificate)]
    if a.cert_status:
        resp = open(a.cert_status, "rb").read()
        messages.append(("status", hs(22, b"\x01" + u24(resp))))
    if kx == "ecdhe":
        dh_params = b"\x03\x00\x17" + bytes([len(P256_G)]) + P256_G
        sig = rsa_sign_sha256(a.key, client_random + server_random + dh_params)
        messages.append(("ske", hs(12, dh_params + b"\x04\x01" + u16(sig))))
    if a.ca_wrap:
        L = a.ca_wrap
        # the list vector says L bytes but holds 2 + L: the single entry says L and has L bytes
        ca = L.to_bytes(2, "big") + L.to_bytes(2, "big") + (DN_ENTRY * (L // len(DN_ENTRY) + 1))[:L]
    else:
        ca = u16(b"")
    cert_request = hs(13, b"\x01\x40" + u16(b"\x04\x01" * a.sig_algs) + ca)
    messages.append(("cr", cert_request))
    messages.append(("shd", hs(14, b"")))

    for name, m in messages:
        off = splits.get(name)
        if off:
            conn.sendall(rec(m[:off]))
            n = 1 + send_records(conn, m[off:])
        else:
            n = send_records(conn, m)
        print("%s: %d bytes in %d record(s)%s" % (name, len(m), n, " (split at %d)" % off if off else ""),
              flush=True)
    reply = b""
    try:
        while len(reply) < 65536:
            part = conn.recv(16384)
            if not part:
                break
            reply += part
            if len(reply) >= 7 and reply[0] == 21:
                break
    except socket.timeout:
        pass
    kinds = []
    off = 0
    while off + 5 <= len(reply):
        ln = int.from_bytes(reply[off + 3:off + 5], "big")
        kinds.append("type %d (%d bytes)" % (reply[off], ln))
        off += 5 + ln
    print("client replied %d bytes: %s" % (len(reply), "; ".join(kinds) if kinds else "nothing"), flush=True)
    if len(reply) >= 7 and reply[0] == 21:
        print("alert level %d description %d" % (reply[5], reply[6]))
    conn.close()
    srv.close()


main()
