#!/usr/bin/env python3
"""Orchestrator's own material for the MX-DEEP2 (2) review: the certificate's declared signatureAlgorithm
versus the signature that is actually there.

A well-formed leaf is built with cryptography, the identifier inside TBSCertificate is replaced by the declared one,
and the *new* TBS bytes are signed with whatever scheme and hash the case calls for.  The outer identifier is the
declared one as well.

  e_*  EC P-256 root:   e_honest       ecdsa-with-SHA256 declared and used
                       e_decl_rsa     declares sha256WithRSAEncryption, signature is ECDSA over SHA-256(TBS)
                       e_decl_sha384  declares ecdsa-with-SHA384,       signature is ECDSA over SHA-256(TBS)
                       e_decl_sha1rsa declares sha1WithRSAEncryption,  signature is ECDSA over SHA-1(TBS)
  r_*  RSA root:        r_honest       sha256WithRSAEncryption declared and used
                       r_decl_ec      declares ecdsa-with-SHA256,      signature is PKCS#1 v1.5 over SHA-256(TBS)
                       r_decl_sha384  declares sha384WithRSA,          signature is PKCS#1 v1.5 over SHA-256(TBS)
                       r_decl_sha1    declares sha1WithRSA,            signature is PKCS#1 v1.5 over SHA-1(TBS)

usage: mxalg_orch_gen.py <out-dir>
"""
import base64
import datetime
import ipaddress
import os
import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

OUT = sys.argv[1]
OSSL = "/tmp/manual_hunt2/latest/install/openssl-4.0.4/bin/openssl"
UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 1, 1, tzinfo=UTC)
END = datetime.datetime(2040, 1, 1, tzinfo=UTC)
KU_CA = x509.KeyUsage(False, False, False, False, False, True, True, False, False)
KU_EE = x509.KeyUsage(True, False, True, False, False, False, False, False, False)
ALG = {
    "ecdsa256": bytes.fromhex("300a06082a8648ce3d040302"),
    "ecdsa384": bytes.fromhex("300a06082a8648ce3d040303"),
    "rsa256": bytes.fromhex("300d06092a864886f70d01010b0500"),
    "rsa384": bytes.fromhex("300d06092a864886f70d01010c0500"),
    "rsa1": bytes.fromhex("300d06092a864886f70d0101050500"),
}


def tlv(b, off):
    tag, i, n = b[off], off + 1, b[off + 1]
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[off + 2:off + 2 + k], "big")
        i = off + 2 + k
    else:
        i = off + 2
    return tag, i, n


def enc(tag, content):
    n = len(content)
    if n < 0x80:
        l = bytes([n])
    else:
        k = n.to_bytes((n.bit_length() + 7) // 8, "big")
        l = bytes([0x80 | len(k)]) + k
    return bytes([tag]) + l + content


def children(b, start, end):
    out, off = [], start
    while off < end:
        tag, cstart, clen = tlv(b, off)
        out.append((off, cstart + clen, tag))
        off = cstart + clen
    return out


def tbs_with(cert_der, alg):
    """TBSCertificate of cert_der with its inner signature identifier replaced by alg (the outer signature is dropped)"""
    _, cs, cl = tlv(cert_der, 0)
    top = children(cert_der, cs, cs + cl)
    _, t_c0, _ = tlv(cert_der, top[0][0])
    inner = children(cert_der, t_c0, top[0][1])
    idx = 2 if inner[0][2] == 0xA0 else 1                 # [0] version (optional), serialNumber, signature, ...
    assert inner[idx][2] == 0x30
    return enc(0x30, cert_der[t_c0:inner[idx][0]] + alg + cert_der[inner[idx][1]:top[0][1]])


def assemble(tbs, alg, sig):
    return enc(0x30, tbs + alg + enc(0x03, b"\x00" + sig))


def pem(der):
    b64 = base64.b64encode(der).decode()
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) + "\n-----END CERTIFICATE-----\n"


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MXALG Orch"), x509.NameAttribute(NameOID.COMMON_NAME, cn)])


ek, rk, lk = ec.generate_private_key(ec.SECP256R1()), rsa.generate_private_key(65537, 2048), rsa.generate_private_key(65537, 2048)
lke = ec.generate_private_key(ec.SECP256R1())      # the sample client's TLS 1.2 suites are all ECDSA: EC leaves need an EC key
E = (x509.CertificateBuilder().subject_name(name("EC Root")).issuer_name(name("EC Root")).public_key(ek.public_key())
     .serial_number(1).not_valid_before(NOW).not_valid_after(END)
     .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).add_extension(KU_CA, critical=True)
     .add_extension(x509.SubjectKeyIdentifier.from_public_key(ek.public_key()), critical=False).sign(ek, hashes.SHA256()))
Rr = (x509.CertificateBuilder().subject_name(name("RSA Root")).issuer_name(name("RSA Root")).public_key(rk.public_key())
      .serial_number(1).not_valid_before(NOW).not_valid_after(END)
      .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).add_extension(KU_CA, critical=True)
      .add_extension(x509.SubjectKeyIdentifier.from_public_key(rk.public_key()), critical=False).sign(rk, hashes.SHA256()))
leaf_key_pem = lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
tmp = os.path.join(OUT, "_tmp")
os.makedirs(tmp, exist_ok=True)


def keyfile(n, k):
    p = os.path.join(tmp, n)
    open(p, "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return p


def ec_sign(digest):
    return lambda tbs: ek.sign(tbs, ec.ECDSA(digest()))


def rsa_sign(digest):
    return lambda tbs: rk.sign(tbs, padding.PKCS1v15(), digest())


def ossl_ec_sha1():
    """the installed cryptography refuses SHA-1 signatures; let the OpenSSL 4.0.4 command line do that one"""
    k = keyfile("ec.key", ek)

    def f(tbs):
        t = os.path.join(tmp, "tbs.der")
        open(t, "wb").write(tbs)
        r = subprocess.run([OSSL, "pkeyutl", "-sign", "-inkey", k, "-rawin", "-digest", "sha1", "-in", t],
                           capture_output=True, env=dict(os.environ, LD_LIBRARY_PATH=os.path.dirname(OSSL) + "/../lib"))
        if r.returncode != 0:
            raise RuntimeError(r.stderr.decode()[:160])
        return r.stdout
    return f


def base_leaf(issuer):
    lk_ = lke if issuer is E else lk
    return (x509.CertificateBuilder().subject_name(name("www.alg.example")).issuer_name(issuer.subject)
             .public_key(lk_.public_key()).serial_number(0x21).not_valid_before(NOW).not_valid_after(END)
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
             .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(lk_.public_key()), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(
                 x509.SubjectKeyIdentifier.from_public_key(issuer.public_key())), critical=False)
             .add_extension(x509.SubjectAlternativeName(
                 [x509.DNSName("www.alg.example"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
             .sign(ek if issuer is E else rk, hashes.SHA256()))


BASE = {E: base_leaf(E), Rr: base_leaf(Rr)}
CASES = {                                   # case: (root, declared, signer, expect)
    "e_honest": (E, None, None, "accept"),
    "e_decl_rsa": (E, "rsa256", ec_sign(hashes.SHA256), "reject"),
    "e_decl_sha384": (E, "ecdsa384", ec_sign(hashes.SHA256), "reject"),
    "e_decl_sha1rsa": (E, "rsa1", ossl_ec_sha1(), "reject"),
    "r_honest": (Rr, None, None, "accept"),
    "r_decl_ec": (Rr, "ecdsa256", rsa_sign(hashes.SHA256), "reject"),
    "r_decl_sha384": (Rr, "rsa384", rsa_sign(hashes.SHA256), "reject"),
}
for case, (root, declared, signer, expect) in CASES.items():
    d = os.path.join(OUT, case)
    os.makedirs(d, exist_ok=True)
    base_der = BASE[root].public_bytes(serialization.Encoding.DER)
    if declared is None:
        der = base_der
    else:
        try:
            der = assemble(tbs_with(base_der, ALG[declared]), ALG[declared], signer(tbs_with(base_der, ALG[declared])))
        except Exception as e:                   # a signer the local tools cannot produce: say so and skip the case
            print("SKIP", case, type(e).__name__, str(e)[:80])
            os.rmdir(d)
            continue
    open(d + "/root.pem", "wb").write(root.public_bytes(serialization.Encoding.PEM))
    open(d + "/leaf.pem", "w").write(pem(der))
    open(d + "/expect", "w").write(expect + "\n")
open(os.path.join(OUT, "leaf_e.key"), "wb").write(
    lke.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
open(os.path.join(OUT, "leaf_r.key"), "wb").write(leaf_key_pem)
print("wrote", sorted(c for c in os.listdir(OUT) if os.path.isdir(os.path.join(OUT, c))))
