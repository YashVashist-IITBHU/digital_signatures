# RSA Sign/Verify

Single-file demonstration of RSA key generation, signing, and verification using:
- Miller–Rabin primality testing
- SHA-256 hashing
- Raw RSA signature (no padding; **not secure for real-world use**)


For real applications, use RSA-PSS / PKCS#1 v1.5 from a trusted cryptographic library.

---

## Usage

### 1. Generate a Keypair
```
python rsa_sign_verify.py genkey --bits 2048 --out keys.json
```

### 2. Sign a Message File
```
python rsa_sign_verify.py sign --key keys.json --in message.txt --out signature.bin
```

### 3. Verify a Signature
```
python rsa_sign_verify.py verify --key keys.json --in message.txt --sig signature.bin
```

---

## Key File Format

The generated `keys.json` looks like:
```json
{
  "n": "hex",
  "e": "hex",
  "d": "hex",
  "p": "hex",
  "q": "hex"
}
```

---

## How It Works

1. Compute SHA-256 digest of the input message.
2. Convert digest to an integer and apply RSA signing:
   `s = m_hash^d mod n`
3. Verification checks:
   `(s^e mod n) == SHA256(message)`

---

## Security Warning

This implementation uses **raw RSA without padding**,

To make it secure, replace raw RSA with RSA-PSS using a proper cryptography library.

---

## Example

```
echo "hello" > msg.txt
python rsa_sign_verify.py genkey --out mykey.json
python rsa_sign_verify.py sign --key mykey.json --in msg.txt --out msg.sig
python rsa_sign_verify.py verify --key mykey.json --in msg.txt --sig msg.sig
```
