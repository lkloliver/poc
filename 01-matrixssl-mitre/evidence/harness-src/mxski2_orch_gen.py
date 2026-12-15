#!/usr/bin/env python3
"""Three-certificate chains for the MX-DEEP2 review side observation: does an RSA root that has an SKI but no AKI,
sent by the server at the top of the chain, break the MatrixSSL sample client?   EC root as the control.
usage: mxski2_orch_gen.py <out-dir>"""
import datetime
import ipaddress
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

OUT = sys.argv[1]
UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 1, 1, tzinfo=UTC)
END = datetime.datetime(2040, 1, 1, tzinfo=UTC)
KU_CA = x509.KeyUsage(False, False, False, False, False, True, True, False, False)
KU_EE = x509.KeyUsage(True, False, True, False, False, False, False, False, False)
SAN = [x509.DNSName("www.ski.example"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MXSKI Orch"), x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def key(kind):
    return ec.generate_private_key(ec.SECP256R1()) if kind == "ec" else rsa.generate_private_key(65537, 2048)


def build(kind, tag):
    rk, ik, lk = key(kind), key(kind), key(kind)
    ski_of = lambda k: x509.SubjectKeyIdentifier.from_public_key(k.public_key())
    aki_of = lambda k: x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski_of(k))
    root = (x509.CertificateBuilder().subject_name(name("Root " + tag)).issuer_name(name("Root " + tag)).public_key(rk.public_key())
            .serial_number(1).not_valid_before(NOW).not_valid_after(END)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(KU_CA, critical=True)
            .add_extension(ski_of(rk), critical=False).sign(rk, hashes.SHA256()))
    inter = (x509.CertificateBuilder().subject_name(name("Inter " + tag)).issuer_name(root.subject).public_key(ik.public_key())
             .serial_number(2).not_valid_before(NOW).not_valid_after(END)
             .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
             .add_extension(KU_CA, critical=True)
             .add_extension(ski_of(ik), critical=False).add_extension(aki_of(rk), critical=False).sign(rk, hashes.SHA256()))
    leaf = (x509.CertificateBuilder().subject_name(name("www.ski.example")).issuer_name(inter.subject).public_key(lk.public_key())
            .serial_number(3).not_valid_before(NOW).not_valid_after(END)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(KU_EE, critical=True)
            .add_extension(x509.SubjectAlternativeName(SAN), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(aki_of(ik), critical=False).sign(ik, hashes.SHA256()))
    return root, inter, leaf, lk


for kind in ("rsa", "ec"):
    d = os.path.join(OUT, "three_" + kind)
    os.makedirs(d, exist_ok=True)
    root, inter, leaf, lk = build(kind, kind)
    for n, c in (("root", root), ("inter", inter), ("leaf", leaf)):
        open("%s/%s.pem" % (d, n), "wb").write(c.public_bytes(serialization.Encoding.PEM))
    open(d + "/leaf.key", "wb").write(lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                        serialization.NoEncryption()))
print("wrote three_rsa, three_ec")
