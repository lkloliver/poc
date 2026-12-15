#!/usr/bin/env python3
"""Generate the certificate material for the wolfSSL name-constraint reproduction
(SUB-WOLFSSL).  Every cell is root -> I(critical critical NameConstraints) -> leaf.

The malformed iPAddress / URI / dNSName / rfc822 constraint bases are hand-built DER
(python cryptography cannot express them), everything else uses the high level API.

Cells (directory name -> excluded/permitted constraint, leaf SAN, API expectation):
  E1    excluded iPAddress 10.66.99.0/255.255.255.0 (8B, well formed)   leaf IP 10.66.99.1  -> REJECT (control)
  E2    excluded iPAddress base of 5 octets (addr+1 mask byte)          leaf IP 10.66.99.1  -> RFC: REJECT cert; wolfSSL ACCEPTS
  E3    excluded iPAddress base of 16 octets (addr+12 mask bytes)       leaf IP 10.66.99.1  -> RFC: REJECT cert; wolfSSL ACCEPTS
  E4    excluded iPAddress base of 4 octets (bare address, no mask)     leaf IP 10.66.99.1  -> RFC: REJECT cert; wolfSSL ACCEPTS
  E5    excluded: the 8B base AND the 5B base together                  leaf IP 10.66.99.1  -> REJECT (valid base still present)
  P1    permitted iPAddress base of 5 octets                            leaf IP 10.66.99.1  -> observe (see FINDINGS)
  X1    excluded URI base "example.com:443" (port in host)              leaf URI https://example.com/ -> RFC: REJECT; wolfSSL ACCEPTS
  X2    excluded dNSName base "example.com:443"                         leaf DNS example.com -> RFC: REJECT; wolfSSL ACCEPTS
  X3    excluded rfc822 base "@example.com" ('@' prefix)                leaf RFC822 user@example.com -> RFC: REJECT; wolfSSL ACCEPTS
  X3b   excluded rfc822 base "example.com:443"                          leaf RFC822 user@example.com -> RFC: REJECT; wolfSSL ACCEPTS
  X0    excluded URI base "example.com" (well formed)                   leaf URI https://example.com/ -> REJECT (control)
  X0d   excluded dNSName base "example.com" (well formed)               leaf DNS example.com -> REJECT (control)
  C0    excluded URI base "other.example" (no overlap)                  leaf URI https://example.com/ -> ACCEPT (control)

Every leaf additionally carries dNSName localhost and iPAddress 127.0.0.1 so the stock
examples/client can complete a name check against 127.0.0.1 (see README).

usage: gen.py <out-dir>          (writes <out-dir>/<cell>/{root,inter_1,leaf}.pem etc.)
"""
import datetime
import ipaddress
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ObjectIdentifier

OUT = sys.argv[1]
UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 1, 1, tzinfo=UTC)
END = datetime.datetime(2040, 1, 1, tzinfo=UTC)
NC_OID = ObjectIdentifier("2.5.29.30")
KU_CA = x509.KeyUsage(False, False, False, False, False, True, True, False, False)
KU_EE = x509.KeyUsage(True, False, True, False, False, False, False, False, False)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SUBW Repro"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def l1(n):
    """DER length octets for n < 65536."""
    if n < 0x80:
        return bytes([n])
    return bytes([0x81, n])


def tlv(tag, content):
    return bytes([tag]) + l1(len(content)) + content


def nc_der(field, bases):
    """Hand-built NameConstraints.  field: 'excluded_subtrees' | 'permitted_subtrees'.
    bases: list of (tag, bytes) where tag is the GeneralName context tag:
      0x81 rfc822, 0x82 dNSName, 0x86 URI, 0x87 iPAddress."""
    subs = b"".join(tlv(0x30, tlv(tag, b)) for tag, b in bases)
    one = (b"\xa0" if field == "permitted_subtrees" else b"\xa1") + l1(len(subs)) + subs
    return tlv(0x30, one)


IP = lambda octets: (0x87, octets)
URI = lambda s: (0x86, s.encode())
DNS = lambda s: (0x82, s.encode())
EMAIL = lambda s: (0x81, s.encode())

B_ADDR = bytes([10, 66, 99, 0])                       # 10.66.99.0
LEAF_IP = ipaddress.ip_address("10.66.99.1")


def san_common(uri=None, dns_extra=None, email=None, ip=None):
    """dNSName localhost + iPAddress 127.0.0.1 always present (loopback name check)."""
    out = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    if ip:
        out.append(x509.IPAddress(ipaddress.ip_address(ip)))
    if uri:
        out.append(x509.UniformResourceIdentifier(uri))
    if email:
        out.append(x509.RFC822Name(email))
    if dns_extra:
        out.append(x509.DNSName(dns_extra))
    return out


# tag -> (constraint bases, leaf SAN args)
CASES = {
    "E1":  ({"excluded_subtrees": [IP(B_ADDR + bytes([255, 255, 255, 0]))]},
            dict(ip="10.66.99.1")),
    "E2":  ({"excluded_subtrees": [IP(B_ADDR + bytes([255]))]},
            dict(ip="10.66.99.1")),
    "E3":  ({"excluded_subtrees": [IP(B_ADDR + bytes([255] * 12))]},
            dict(ip="10.66.99.1")),
    "E4":  ({"excluded_subtrees": [IP(B_ADDR)]},
            dict(ip="10.66.99.1")),
    "E5":  ({"excluded_subtrees": [IP(B_ADDR + bytes([255, 255, 255, 0])), IP(B_ADDR + bytes([255]))]},
            dict(ip="10.66.99.1")),
    "P1":  ({"permitted_subtrees": [IP(B_ADDR + bytes([255]))]},
            dict(ip="10.66.99.1")),
    "X1":  ({"excluded_subtrees": [URI("example.com:443")]},
            dict(uri="https://example.com/")),
    "X2":  ({"excluded_subtrees": [DNS("example.com:443")]},
            dict(dns_extra="example.com")),
    "X3":  ({"excluded_subtrees": [EMAIL("@example.com")]},
            dict(email="user@example.com")),
    "X3b": ({"excluded_subtrees": [EMAIL("example.com:443")]},
            dict(email="user@example.com")),
    "X0":  ({"excluded_subtrees": [URI("example.com")]},
            dict(uri="https://example.com/")),
    "X0d": ({"excluded_subtrees": [DNS("example.com")]},
            dict(dns_extra="example.com")),
    "C0":  ({"excluded_subtrees": [URI("other.example")]},
            dict(uri="https://example.com/")),
}

rk, ik, lk = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(3))
R = (x509.CertificateBuilder().subject_name(name("SUBW Root")).issuer_name(name("SUBW Root"))
     .public_key(rk.public_key()).serial_number(1).not_valid_before(NOW).not_valid_after(END)
     .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
     .add_extension(KU_CA, critical=True).sign(rk, hashes.SHA256()))

pem = lambda c: c.public_bytes(serialization.Encoding.PEM)  # noqa: E731

for idx, (cell, (fields, san_args)) in enumerate(sorted(CASES.items()), start=1):
    d = os.path.join(OUT, cell)
    os.makedirs(d, exist_ok=True)
    exts = [x509.BasicConstraints(ca=True, path_length=None), KU_CA]
    crit = [True, True]
    for field, bases in fields.items():
        exts.append(x509.UnrecognizedExtension(NC_OID, nc_der(field, bases)))
        crit.append(True)
    builder = (x509.CertificateBuilder().subject_name(name("SUBW Inter")).issuer_name(R.subject)
               .public_key(ik.public_key()).serial_number(0x1000 + idx)
               .not_valid_before(NOW).not_valid_after(END))
    for e, c in zip(exts, crit):
        builder = builder.add_extension(e, critical=c)
    I = builder.sign(rk, hashes.SHA256())

    leaf = (x509.CertificateBuilder().subject_name(name("SUBW Leaf")).issuer_name(I.subject)
            .public_key(lk.public_key()).serial_number(0x2000 + idx)
            .not_valid_before(NOW).not_valid_after(END)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(KU_EE, critical=True)
            .add_extension(x509.SubjectAlternativeName(san_common(**san_args)), critical=False)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ik, hashes.SHA256()))

    open(os.path.join(d, "root.pem"), "wb").write(pem(R))
    open(os.path.join(d, "inter_1.pem"), "wb").write(pem(I))
    open(os.path.join(d, "leaf.pem"), "wb").write(pem(leaf))
    with open(os.path.join(d, "server.pem"), "wb") as f:      # what the TLS server sends: leaf then intermediate
        f.write(pem(leaf) + pem(I))

open(os.path.join(OUT, "key-leaf.pem"), "wb").write(
    lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                     serialization.NoEncryption()))
open(os.path.join(OUT, "key-inter.pem"), "wb").write(
    ik.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                     serialization.NoEncryption()))
print("wrote %d cells to %s" % (len(CASES), OUT))
