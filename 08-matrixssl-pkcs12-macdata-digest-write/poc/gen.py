#!/usr/bin/env python3
"""PKCS#12 files whose authSafe is a single plaintext Data-mode ContentInfo with an empty
SafeContents, followed by a MacData.  No password-protected material is present, so the
import password does not matter; the MacData is parsed before the MAC is verified.
  ctl_digest20.p12      digest of 20 bytes, as SHA-1 requires (control)
  ovf_digest40.p12      digest of 40 bytes
  ovf_digest16384.p12   digest of 16384 bytes
argv[1] = output directory."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import tlv, OID

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
DATA = OID("2a864886f70d010701")                       # pkcs7-data
SHA1 = tlv(0x30, OID("2b0e03021a") + b"\x05\x00")      # sha1, absent parameters

def p12(digest, iterations=None):
    safe_contents = tlv(0x30, b"")                      # empty SafeContents
    inner = tlv(0x30, DATA + tlv(0xA0, tlv(0x04, safe_contents)))
    authsafe = tlv(0x30, inner)                         # AuthenticatedSafe
    content_info = tlv(0x30, DATA + tlv(0xA0, tlv(0x04, authsafe)))
    mac_data = tlv(0x30, tlv(0x30, SHA1 + tlv(0x04, digest)) + tlv(0x04, bytes(range(1, 9))) +
                   (b"" if iterations is None else tlv(0x02, iterations.to_bytes(2, "big"))))
    return tlv(0x30, tlv(0x02, b"\x03") + content_info + mac_data)

files = {"ctl_digest20.p12": p12(b"\x11" * 20), "ovf_digest40.p12": p12(b"\x41" * 40),
         "ovf_digest16384.p12": p12(b"\x43" * 16384, iterations=1)}
for name, data in files.items():
    open(out + "/" + name, "wb").write(data)
    print(name, len(data), "bytes")
