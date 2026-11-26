"""Generates tests/vectors/crypto-vectors.json with an implementation that is independent of
src/crypto: Argon2id from argon2-cffi (reference C code) and AES-256-GCM from `cryptography`
(OpenSSL), with the byte formats from docs/cryptography.md re-implemented here from the spec.

Optional developer tool (the generated JSON is committed; nothing runs this in CI):
    python -m venv .venv && .venv/Scripts/pip install argon2-cffi cryptography
    .venv/Scripts/python tests/vectors/generate_vectors.py
"""

import base64
import json
import pathlib
import struct

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
h = bytes.fromhex


def argon2id(password: bytes, salt: bytes, m: int, t: int) -> bytes:
    return hash_secret_raw(password, salt, time_cost=t, memory_cost=m, parallelism=1,
                           hash_len=32, type=Type.ID, version=19)


def lp(b: bytes) -> bytes:
    return struct.pack(">H", len(b)) + b


def record_envelope(key: bytes, nonce: bytes, vault: str, record: str, pt: bytes) -> str:
    aad = bytes([1, 1, 1]) + lp(vault.encode()) + lp(record.encode())
    ct = AESGCM(key).encrypt(nonce, pt, aad)
    return b64u(bytes([1, 1]) + nonce + ct)


def wrapped_key(password: bytes, vault: str, salt: bytes, nonce: bytes, dek: bytes, m: int, t: int) -> str:
    header = (bytes([1, 1, 0x13]) + struct.pack(">II", m, t) + bytes([1]) + salt + bytes([1]) + nonce)
    assert len(header) == 41
    aad = bytes([1, 1, 2]) + lp(vault.encode()) + header
    kek = argon2id(password, salt, m, t)
    return b64u(header + AESGCM(kek).encrypt(nonce, dek, aad))


out = {"argon2id": [], "records": [], "wrappedKeys": []}

for password, salt, m, t in [
    ("correct horse battery staple", "000102030405060708090a0b0c0d0e0f", 19456, 2),
    ("correct horse battery staple", "000102030405060708090a0b0c0d0e0f", 65536, 3),
    ("пароль-密码-🐱", "ffeeddccbbaa99887766554433221100", 19456, 2),
]:
    out["argon2id"].append({
        "passwordUtf8Hex": password.encode().hex(), "saltHex": salt, "memoryKiB": m, "iterations": t,
        "outputHex": argon2id(password.encode(), h(salt), m, t).hex(),
    })

key = bytes(range(32))
nonce = h("a0a1a2a3a4a5a6a7a8a9aaab")
for vault, record, pt in [
    ("3f2b8c1e-0000-4000-8000-000000000001", "9d1e7a52-0000-4000-8000-0000000000aa", b'{"site":"example.com","password":"hunter2"}'),
    ("v", "r", b""),
]:
    out["records"].append({
        "keyHex": key.hex(), "nonceHex": nonce.hex(), "vaultId": vault, "recordId": record,
        "plaintextHex": pt.hex(), "envelope": record_envelope(key, nonce, vault, record, pt),
    })

dek = bytes(range(100, 132))
out["wrappedKeys"].append({
    "password": "correct horse battery staple", "vaultId": "3f2b8c1e-0000-4000-8000-000000000001",
    "saltHex": "000102030405060708090a0b0c0d0e0f", "nonceHex": "b0b1b2b3b4b5b6b7b8b9babb",
    "dekHex": dek.hex(), "memoryKiB": 19456, "iterations": 2,
    "wrappedKey": wrapped_key(b"correct horse battery staple", "3f2b8c1e-0000-4000-8000-000000000001",
                              h("000102030405060708090a0b0c0d0e0f"), h("b0b1b2b3b4b5b6b7b8b9babb"), dek, 19456, 2),
})

path = pathlib.Path(__file__).with_name("crypto-vectors.json")
path.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print("wrote", path)
