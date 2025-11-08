# -*- coding: utf-8 -*-
"""
Created on Tue Sep 16 06:02:45 2025

@author: Yash VasHist
"""

#!/usr/bin/env python3
"""
rsa_sign_verify.py

Single-file RSA keygen + sign + verify (learning/demo).
- Key generation: Miller-Rabin primality test, secrets randomness
- Signing: SHA-256 of message -> integer -> s = m_hash^d mod n
- Verification: m' = s^e mod n -> compare to SHA-256(message) integer

Usage:
  python rsa_sign_verify.py genkey --bits 2048 --out keys.json
  python rsa_sign_verify.py sign --key keys.json --in message.txt --out signature.bin
  python rsa_sign_verify.py verify --key keys.json --in message.txt --sig signature.bin

Key file (JSON): {"n": "<hex>", "e": "<hex>", "d": "<hex>", "p":"<hex>", "q":"<hex>"}
"""

import argparse
import hashlib
import json
import secrets
import sys
from math import gcd

# -------------------------
# Utilities: conversions
# -------------------------
def int_to_bytes(i: int) -> bytes:
    if i == 0:
        return b'\x00'
    length = (i.bit_length() + 7) // 8
    return i.to_bytes(length, 'big')

def bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, 'big')

# -------------------------
# Miller-Rabin primality
# -------------------------
def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin probabilistic primality test."""
    if n < 2:
        return False
    small_primes = [2,3,5,7,11,13,17,19,23,29]
    for p in small_primes:
        if n % p == 0:
            return n == p
    # write n-1 as d*2^s
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    # test rounds
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2  # random in [2, n-2]
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        composite = True
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                composite = False
                break
        if composite:
            return False
    return True

def generate_prime(bits: int) -> int:
    """Generate a prime of specified bit length."""
    if bits < 2:
        raise ValueError("bits must be >= 2")
    while True:
        # ensure high bit set and odd
        p = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(p):
            return p

# -------------------------
# RSA functions
# -------------------------
def generate_rsa_keypair(bits: int = 2048, e: int = 65537):
    """Generate RSA keypair (n, e, d, p, q)."""
    half = bits // 2
    # generate p, q until gcd(e, phi) == 1
    while True:
        p = generate_prime(half)
        q = generate_prime(bits - half)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) == 1:
            # modular inverse d = e^{-1} mod phi
            try:
                # Python 3.8+: pow(e, -1, phi)
                d = pow(e, -1, phi)
            except TypeError:
                # fallback to extended gcd
                d = modinv(e, phi)
            return {'n': n, 'e': e, 'd': d, 'p': p, 'q': q}

# Extended gcd & modular inverse fallback
def egcd(a: int, b: int):
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = egcd(b, a % b)
    x = y1
    y = x1 - (a // b) * y1
    return (g, x, y)

def modinv(a: int, m: int) -> int:
    g, x, y = egcd(a, m)
    if g != 1:
        raise ValueError("modular inverse does not exist")
    return x % m

# -------------------------
# Signing & verification
# -------------------------
def sha256_digest(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()

def sign_message_raw_hash(key: dict, message_bytes: bytes) -> bytes:
    """
    Sign the raw SHA-256 digest (learning/demo).
    Steps:
      H = SHA-256(message)
      m = int(H)
      s = m^d mod n
      return s as bytes (big-endian)
    """
    n = key['n']
    d = key['d']
    H = sha256_digest(message_bytes)
    m = bytes_to_int(H)
    s = pow(m, d, n)
    return int_to_bytes(s)

def verify_message_raw_hash(key: dict, message_bytes: bytes, signature_bytes: bytes) -> bool:
    """
    Verify raw hash signature:
      H = SHA-256(message)
      m = int(H)
      s = int(signature)
      v = s^e mod n
      valid iff v == m
    """
    n = key['n']
    e = key['e']
    H = sha256_digest(message_bytes)
    m = bytes_to_int(H)
    s = bytes_to_int(signature_bytes)
    v = pow(s, e, n)
    return v == m

# -------------------------
# Key file helpers
# -------------------------
def save_key_to_file(key: dict, filename: str):
    out = {k: format(v, 'x') for k, v in key.items()}
    with open(filename, 'w') as f:
        json.dump(out, f)
    print(f"Saved key to {filename}")

def load_key_from_file(filename: str) -> dict:
    with open(filename, 'r') as f:
        data = json.load(f)
    return {k: int(v, 16) for k, v in data.items()}

# -------------------------
# CLI
# -------------------------
def cmd_genkey(args):
    bits = args.bits
    e = args.e
    print(f"Generating RSA keypair ({bits}-bit) with e={e} ... (this may take a moment)")
    key = generate_rsa_keypair(bits=bits, e=e)
    save_key_to_file(key, args.out)

def cmd_sign(args):
    key = load_key_from_file(args.key)
    with open(args.infile, 'rb') as f:
        data = f.read()
    sig = sign_message_raw_hash(key, data)
    with open(args.out, 'wb') as f:
        f.write(sig)
    print(f"Signed {args.infile}, signature written to {args.out} (signature length = {len(sig)} bytes)")

def cmd_verify(args):
    key = load_key_from_file(args.key)
    with open(args.infile, 'rb') as f:
        data = f.read()
    with open(args.sig, 'rb') as f:
        sig = f.read()
    valid = verify_message_raw_hash(key, data, sig)
    if valid:
        print("Signature is VALID.")
    else:
        print("Signature is INVALID.")

def build_parser():
    p = argparse.ArgumentParser(description="RSA sign/verify demo (raw SHA-256 hash signature).")
    sub = p.add_subparsers(dest='cmd', required=True)

    g = sub.add_parser('genkey', help='Generate RSA keypair')
    g.add_argument('--bits', type=int, default=2048, help='Key size in bits (default 2048)')
    g.add_argument('--e', type=int, default=65537, help='Public exponent e (default 65537)')
    g.add_argument('--out', type=str, default='rsa_key.json', help='Output key file (JSON)')

    s = sub.add_parser('sign', help='Sign a file')
    s.add_argument('--key', required=True, help='Key file (JSON) (must contain d)')
    s.add_argument('--in', dest='infile', required=True, help='Input file to sign')
    s.add_argument('--out', required=True, help='Output signature file (binary)')

    v = sub.add_parser('verify', help='Verify a signature')
    v.add_argument('--key', required=True, help='Key file (JSON) (must contain e)')
    v.add_argument('--in', dest='infile', required=True, help='Input file that was signed')
    v.add_argument('--sig', required=True, help='Signature file (binary)')

    return p

# -------------------------
# Main
# -------------------------
def main():
    p = build_parser()
    args = p.parse_args()
    if args.cmd == 'genkey':
        cmd_genkey(args)
    elif args.cmd == 'sign':
        cmd_sign(args)
    elif args.cmd == 'verify':
        cmd_verify(args)
    else:
        p.print_help()

if __name__ == '__main__':
    main()
