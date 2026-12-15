#!/usr/bin/env python3
"""IPv6 iPAddress SAN vs IPv4 expectedName, MatrixSSL 4.6.0-open (independent material for MX-DEEP1 H-B).

Anchor R (RSA-2048).  Leaves, all signed by R, subject CN=www.rel.example:
  leaf6_a   SAN = iPAddress 7f00:1::1234   (first 4 octets 7f 00 00 01 -> text "127.0.0.1")
  leaf6_b   SAN = iPAddress 2001:db8::1    (first 4 octets 20 01 0d b8)
  leaf6_ab  SAN = iPAddress 2001:db8::1, iPAddress 7f00:1::1234   (IPv6 first, then the matching one)
  leaf4     SAN = iPAddress 127.0.0.1      (positive control)
  leaf_dns  SAN = DNS:www.rel.example      (negative control)

usage: mx_ipsan_gen.py <out-dir>
"""
import datetime
import ipaddress
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)
UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 1, 1, tzinfo=UTC)
END = datetime.datetime(2040, 1, 1, tzinfo=UTC)
V6_A = ipaddress.IPv6Address("7f00:1::1234")
V6_B = ipaddress.IPv6Address("2001:db8::1")
V4 = ipaddress.IPv4Address("127.0.0.1")


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


rk = key()
R = (x509.CertificateBuilder().subject_name(name("MX Orch Test Root"))
     .issuer_name(name("MX Orch Test Root")).public_key(rk.public_key()).serial_number(100)
     .not_valid_before(NOW).not_valid_after(END)
     .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
     .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
     .sign(rk, hashes.SHA256()))


def leaf(tag, sans, serial):
    b = (x509.CertificateBuilder().subject_name(name("www.rel.example")).issuer_name(R.subject)
         .public_key(srv_key.public_key()).serial_number(serial)
         .not_valid_before(NOW).not_valid_after(END)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.SubjectAlternativeName(sans), critical=False))
    return b.sign(rk, hashes.SHA256())


A, B, V = x509.IPAddress(V6_A), x509.IPAddress(V6_B), x509.IPAddress(V4)
srv_key = key()
certs = {"leaf6_a": leaf("leaf6_a", [A], 101), "leaf6_b": leaf("leaf6_b", [B], 102),
         "leaf6_ab": leaf("leaf6_ab", [B, A], 103), "leaf4": leaf("leaf4", [V], 105),
         "leaf_dns": leaf("leaf_dns", [x509.DNSName("www.rel.example")], 106)}
open(os.path.join(OUT, "ca.pem"), "wb").write(R.public_bytes(serialization.Encoding.PEM))
for tag, c in certs.items():
    open(os.path.join(OUT, tag + ".pem"), "wb").write(c.public_bytes(serialization.Encoding.PEM))
open(os.path.join(OUT, "leaf6.key"), "wb").write(
    srv_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()))
print("IPv6 SAN A = %s, first 4 octets = %s" % (V6_A, ".".join(str(b) for b in V6_A.packed[:4])))
