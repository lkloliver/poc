#!/usr/bin/env python3
"""Orchestrator's own material for the MX-DEEP2 review (MatrixSSL CRL cache poisoning through a failed verification).

  R           victim root (trusted by the verifier), subject "O=MX2 Orch, CN=Victim Root"
  I           victim intermediate "Victim SubCA", issued by R, keyCertSign + cRLSign
  leaf_clean  honest server certificate issued by I, serial 0x7001
  A           attacker key (nobody trusts it)
  fake_i      subject DN == I's subject, issuer DN == R's subject, signed by A, CA with keyCertSign + cRLSign
  leaf_x      attacker's server certificate issued by fake_i, with a CRL distribution point
  crl_att     issuer DN == I's subject, lists leaf_clean's serial, signed by A      (the forged CRL)
  crl_real    issued and signed by I, empty                                        (the honest CRL)

Files as expected by the harness: root_r.pem, chain_good.pem, chain_poison.pem, chain_poison_nocs.pem,
chain_poison_other.pem, leaf_x.pem, crl_att.der, crl_real.der  (+ separate PEM files for the TLS replay)

usage: mx2_orch_gen.py <out-dir>
"""
import datetime
import ipaddress
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

OUT = sys.argv[1]
os.makedirs(OUT + "/keys", exist_ok=True)
UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 1, 1, tzinfo=UTC)
END = datetime.datetime(2040, 1, 1, tzinfo=UTC)
CRL_TIME = datetime.datetime(2026, 12, 10, tzinfo=UTC)        # the library checks CRL times against the wall clock
KU_CA = x509.KeyUsage(False, False, False, False, False, True, True, False, False)
KU_NO_CRL = x509.KeyUsage(False, False, False, False, False, True, False, False, False)
KU_EE = x509.KeyUsage(True, False, True, False, False, False, False, False, False)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MX2 Orch"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def pem(c):
    return c.public_bytes(serialization.Encoding.PEM)


def der(c):
    return c.public_bytes(serialization.Encoding.DER)


def save(n, data):
    open(OUT + "/" + n, "wb").write(data)


def keyfile(n, k):
    save("keys/" + n + ".key", k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))


rk, ik, ak, lk, xk = (rsa.generate_private_key(65537, 2048) for _ in range(5))
R = (x509.CertificateBuilder().subject_name(name("Victim Root")).issuer_name(name("Victim Root"))
     .public_key(rk.public_key()).serial_number(1).not_valid_before(NOW).not_valid_after(END)
     .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
     .add_extension(KU_CA, critical=True).sign(rk, hashes.SHA256()))
I = (x509.CertificateBuilder().subject_name(name("Victim SubCA")).issuer_name(R.subject)
     .public_key(ik.public_key()).serial_number(2).not_valid_before(NOW).not_valid_after(END)
     .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
     .add_extension(KU_CA, critical=True).sign(rk, hashes.SHA256()))


def server(subject_cn, key, issuer_name, signer, serial, crldp=None):
    b = (x509.CertificateBuilder().subject_name(name(subject_cn)).issuer_name(issuer_name)
         .public_key(key.public_key()).serial_number(serial).not_valid_before(NOW).not_valid_after(END)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(KU_EE, critical=True)
         .add_extension(x509.SubjectAlternativeName([x509.DNSName(subject_cn), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                        critical=False)                 # the sample client's default expectedName is the server IP
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False))
    if crldp is not None:                                 # fetched by the sample client during the handshake (port 80)
        b = b.add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
            full_name=[x509.UniformResourceIdentifier(crldp)], relative_name=None, reasons=None, crl_issuer=None)]),
            critical=False)
    return b.sign(signer, hashes.SHA256())


LEAF_CLEAN = server("www.clean.example", lk, I.subject, ik, 0x7001, crldp="http://127.0.0.1/real.crl")


def fake(subject, issuer, ku, serial):
    """claims to be issued by `issuer`, really self-signed with the attacker's key"""
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
            .public_key(ak.public_key()).serial_number(serial).not_valid_before(NOW).not_valid_after(END)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(ku, critical=True).sign(ak, hashes.SHA256()))


FAKE_I = fake(I.subject, R.subject, KU_CA, 0x99)
LEAF_X = server("www.att.example", xk, FAKE_I.subject, ak, 0x88, crldp="http://127.0.0.1/att.crl")
FAKE_NOCS = fake(I.subject, R.subject, KU_NO_CRL, 0x97)
LEAF_X2 = server("www.att.example", xk, FAKE_NOCS.subject, ak, 0x87)
FAKE_OTHER = fake(name("Other CA"), R.subject, KU_CA, 0x96)
LEAF_X3 = server("www.att.example", xk, FAKE_OTHER.subject, ak, 0x86)


def crl(signer, issuer_name, revoked_serials):
    b = (x509.CertificateRevocationListBuilder().issuer_name(issuer_name).last_update(CRL_TIME)
         .next_update(datetime.datetime(2027, 6, 1, tzinfo=UTC)).add_extension(x509.CRLNumber(1), critical=False))
    for s in revoked_serials:
        b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(s).revocation_date(CRL_TIME).build())
    return b.sign(signer, hashes.SHA256())


CRL_ATT = crl(ak, I.subject, [0x7001])
CRL_REAL = crl(ik, I.subject, [])

save("root_r.pem", pem(R))
save("chain_good.pem", pem(LEAF_CLEAN) + pem(I))
save("chain_poison.pem", pem(LEAF_X) + pem(FAKE_I))
save("chain_poison_nocs.pem", pem(LEAF_X2) + pem(FAKE_NOCS))
save("chain_poison_other.pem", pem(LEAF_X3) + pem(FAKE_OTHER))
save("leaf_x.pem", pem(LEAF_X))
save("fake_i.pem", pem(FAKE_I))
save("leaf_clean.pem", pem(LEAF_CLEAN))
save("inter_v.pem", pem(I))
save("crl_att.der", der(CRL_ATT))
save("crl_real.der", der(CRL_REAL))
save("leaf_x.key", xk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
save("leaf_clean.key", lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
for n, k in (("root", rk), ("inter", ik), ("attacker", ak)):
    keyfile(n, k)
print("fake_i subject == I subject:", FAKE_I.subject == I.subject, "| fake_i issuer == R subject:", FAKE_I.issuer == R.subject,
      "| crl_att issuer == I subject:", CRL_ATT.issuer == I.subject, "| wrote", sorted(os.listdir(OUT)))
