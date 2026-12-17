"""Shared helpers of the PoC generators: DER encoding and a few openssl calls."""
import subprocess

def run(*a):
    return subprocess.run(a, check=True, capture_output=True).stdout

def tlv(tag, body):
    """DER TLV with a definite length."""
    n = len(body)
    if n < 0x80:
        l = bytes([n])
    elif n < 0x100:
        l = bytes([0x81, n])
    elif n < 0x10000:
        l = bytes([0x82, n >> 8, n & 0xFF])
    else:
        l = bytes([0x83, n >> 16, (n >> 8) & 0xFF, n & 0xFF])
    return bytes([tag]) + l + body

def parse_tlv(b, off):
    """(tag, header length, content length, end offset) of the definite-length TLV at off."""
    tag = b[off]; i = off + 1; n = b[i]; i += 1
    if n & 0x80:
        k = n & 0x7F; n = int.from_bytes(b[i:i + k], "big"); i += k
    return tag, i - off, n, i + n

OID = lambda dotted: bytes([0x06, len(bytes.fromhex(dotted))]) + bytes.fromhex(dotted)
