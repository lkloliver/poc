#!/usr/bin/env python3
"""Generate the certificate material for this PoC (MatrixSSL 4.7.0-open).

Trusted side
  ca.pem        "MX PoC Root", a self-signed RSA-2048 CA.  Its signatureValue is
                public information (it is in every copy of the certificate).

Attacker (owns only an unrelated RSA key, attacker.key; no CA key)
  forged_single.pem     end-entity certificate, SAN DNS:www.rel.example, public
                        key = attacker's key, issuer = "CN=Unrelated Issuer",
                        signatureValue = byte copy of ca.pem's signatureValue
  forged_chain.pem      [l2, forged_sub]:
        l2              end-entity certificate signed by the ATTACKER key
        forged_sub      CA certificate, issuer = "CN=Unrelated Issuer",
                        signatureValue = byte copy of ca.pem's signatureValue

Controls (must be rejected / accepted as stated)
  leaf_ok.pem           honest leaf signed by the CA                         -> accepted
  ctrl_single_realsig   like forged_single, with a real self-consistent
                        signature made by the attacker key                 -> rejected
  ctrl_chain_realsig    [l2, sub signed by the attacker key]                -> rejected
  ctrl_chain_trunc      [l2, forged_sub with the copied signatureValue
                        shortened by one byte]                              -> rejected
  ctrl_chain_dnmatch    [l2, forged_sub whose issuer DN equals the CA's
                        subject DN]  (takes the normal signature check)    -> rejected

Annex (ip6/): IPv6 iPAddress SAN compared against an IPv4 expectedName
  leaf6_a     SAN iPAddress 7f00:1::1234          (first 4 octets = 127.0.0.1)
  leaf6_b     SAN iPAddress 2001:db8::1
  leaf6_ab    SAN iPAddress 2001:db8::1, 7f00:1::1234
  leaf4       SAN iPAddress 127.0.0.1             (positive control)
  leaf_dns    SAN DNS:www.rel.example             (negative control)

usage: gen.py [out-dir]      (default: certs/ next to this script)
needs: python3 + cryptography + asn1crypto
"""
import datetime
import ipaddress
import os
import sys

import asn1crypto.core as ac
import asn1crypto.pem as apem
import asn1crypto.x509 as ax
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "certs")
os.makedirs(OUT, exist_ok=True)
UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 1, 1, tzinfo=UTC)
END = datetime.datetime(2040, 1, 1, tzinfo=UTC)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def ku_ca():
    return x509.KeyUsage(False, False, False, False, False, True, True, False, False)


def pem(c):
    return c.public_bytes(serialization.Encoding.PEM)


def pk(k):
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption())


rk, ak = key(), key()
CA = (x509.CertificateBuilder().subject_name(name("MX PoC Root")).issuer_name(name("MX PoC Root"))
      .public_key(rk.public_key()).serial_number(1).not_valid_before(NOW).not_valid_after(END)
      .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
      .add_extension(ku_ca(), critical=True).sign(rk, hashes.SHA256()))
CA_SIG = bytes(ax.Certificate.load(CA.public_bytes(serialization.Encoding.DER))["signature_value"])


def cert(subject, issuer, pub, signing_key, serial, ca, san):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(pub)
         .serial_number(serial).not_valid_before(NOW).not_valid_after(END)
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if ca:
        b = b.add_extension(ku_ca(), critical=True)
    if san:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
    return b.sign(signing_key, hashes.SHA256())


def with_signature_of(c, sig):
    """Same certificate with its signatureValue replaced (not a valid signature of any key here)."""
    a = ax.Certificate.load(c.public_bytes(serialization.Encoding.DER))
    a["signature_value"] = ac.OctetBitString(sig)
    return apem.armor("CERTIFICATE", a.dump())


def write(fn, data):
    with open(os.path.join(OUT, fn), "wb") as f:
        f.write(data)


TARGET = "www.rel.example"
UNRELATED = name("Unrelated Issuer")
FORGED_SUB = name("Forged Sub")

leaf_ok_key = key()
leaf_ok = cert(name(TARGET), CA.subject, leaf_ok_key.public_key(), rk, 2, False, TARGET)
forged_sub_plain = cert(FORGED_SUB, UNRELATED, ak.public_key(), ak, 4, True, None)
forged_sub = with_signature_of(forged_sub_plain, CA_SIG)
forged_single = with_signature_of(cert(name(TARGET), UNRELATED, ak.public_key(), ak, 3, False, TARGET), CA_SIG)
l2_key = key()
l2 = cert(name(TARGET), FORGED_SUB, l2_key.public_key(), ak, 5, False, TARGET)
sub_dnmatch = with_signature_of(cert(FORGED_SUB, CA.subject, ak.public_key(), ak, 6, True, None), CA_SIG)

write("ca.pem", pem(CA))
write("leaf_ok.pem", pem(leaf_ok))
write("leaf_ok.key", pk(leaf_ok_key))
write("forged_single.pem", forged_single)
write("forged_sub.pem", forged_sub)
write("forged_chain.pem", pem(l2) + forged_sub)
write("l2.pem", pem(l2))
write("l2.key", pk(l2_key))
write("attacker.key", pk(ak))
write("ctrl_single_realsig.pem", pem(cert(name(TARGET), UNRELATED, ak.public_key(), ak, 7, False, TARGET)))
write("ctrl_sub_realsig.pem", pem(forged_sub_plain))
write("ctrl_chain_realsig.pem", pem(l2) + pem(forged_sub_plain))
sub_trunc = with_signature_of(forged_sub_plain, CA_SIG[:-1])
write("ctrl_chain_trunc.pem", pem(l2) + sub_trunc)
write("ctrl_sub_trunc.pem", sub_trunc)
write("ctrl_chain_dnmatch.pem", pem(l2) + sub_dnmatch)
write("ctrl_sub_dnmatch.pem", sub_dnmatch)

# ---- annex: IPv6 iPAddress SAN vs an IPv4 expectedName
V6_A = ipaddress.IPv6Address("7f00:1::1234")
V6_B = ipaddress.IPv6Address("2001:db8::1")
V4 = ipaddress.IPv4Address("127.0.0.1")


def leaf6(sans, serial):
    return (x509.CertificateBuilder().subject_name(name(TARGET)).issuer_name(CA.subject)
            .public_key(leaf_ok_key.public_key()).serial_number(serial).not_valid_before(NOW).not_valid_after(END)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(a) for a in sans]), critical=False)
            .sign(rk, hashes.SHA256()))


os.makedirs(os.path.join(OUT, "ip6"), exist_ok=True)
IP6 = {"leaf6_a": [V6_A], "leaf6_b": [V6_B], "leaf6_ab": [V6_B, V6_A], "leaf4": [V4]}
for tag, sans in IP6.items():
    with open(os.path.join(OUT, "ip6", tag + ".pem"), "wb") as f:
        f.write(pem(leaf6(sans, 0x100 + len(tag))))
with open(os.path.join(OUT, "ip6", "leaf_dns.pem"), "wb") as f:
    f.write(pem(cert(name(TARGET), CA.subject, leaf_ok_key.public_key(), rk, 0x110, False, TARGET)))
with open(os.path.join(OUT, "ip6", "ca.pem"), "wb") as f:
    f.write(pem(CA))

print("CA signatureValue: %d bytes, starts %s" % (len(CA_SIG), CA_SIG[:8].hex()))
print("wrote to %s: %s" % (OUT, " ".join(sorted(os.listdir(OUT)))))
