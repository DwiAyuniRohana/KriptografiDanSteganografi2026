"""
crypto_xor.py
Kriptografi simetris Stream XOR + HMAC (integritas) + blind index.

1. Turunan kunci : PBKDF2-HMAC-SHA256 (100.000 iterasi) -> 64 byte
                   = kunci enkripsi (32 B) + kunci MAC (32 B).
2. Stream XOR    : keystream_i = SHA256(kunci_enkripsi || nonce || i)
                   ciphertext  = plaintext XOR keystream  (dekripsi = operasi sama)
                   Nonce acak 16 byte per enkripsi; disimpan bersama ciphertext.
3. Integritas    : HMAC-SHA256 atas seluruh kolom satu baris (encrypt-then-MAC).
4. Blind index   : HMAC(kunci_mac, teks) agar data terenkripsi dapat dicari persis.

Untuk keperluan pembelajaran/simulasi tugas kuliah.
"""

import hashlib
import hmac
import os

NONCE_LEN = 16
APP_SALT = b"liveshop-secure-xor-v1"
PBKDF2_ROUNDS = 100_000


class StreamXOR:
    def __init__(self, passphrase: str):
        material = hashlib.pbkdf2_hmac(
            "sha256", passphrase.encode("utf-8"), APP_SALT, PBKDF2_ROUNDS, dklen=64
        )
        self._enc_key, self._mac_key = material[:32], material[32:]

    def _keystream(self, nonce: bytes, length: int) -> bytes:
        out, counter = bytearray(), 0
        while len(out) < length:
            out.extend(hashlib.sha256(
                self._enc_key + nonce + counter.to_bytes(8, "big")).digest())
            counter += 1
        return bytes(out[:length])

    @staticmethod
    def _xor(data: bytes, stream: bytes) -> bytes:
        return bytes(a ^ b for a, b in zip(data, stream))

    def encrypt(self, plaintext: str) -> str:
        nonce = os.urandom(NONCE_LEN)
        data = plaintext.encode("utf-8")
        return (nonce + self._xor(data, self._keystream(nonce, len(data)))).hex()

    def decrypt(self, hex_text: str) -> str:
        raw = bytes.fromhex(hex_text)
        nonce, cipher = raw[:NONCE_LEN], raw[NONCE_LEN:]
        plain = self._xor(cipher, self._keystream(nonce, len(cipher)))
        return plain.decode("utf-8", errors="replace")

    def sign(self, *parts) -> str:
        """HMAC atas beberapa nilai; tiap nilai diberi awalan panjang."""
        buf = b""
        for p in parts:
            b = str(p).encode("utf-8")
            buf += len(b).to_bytes(4, "big") + b
        return hmac.new(self._mac_key, buf, hashlib.sha256).hexdigest()

    def verify(self, tag: str, *parts) -> bool:
        return hmac.compare_digest(tag, self.sign(*parts))

    def blind_index(self, text: str) -> str:
        return hmac.new(self._mac_key, b"idx|" + text.strip().upper().encode("utf-8"),
                        hashlib.sha256).hexdigest()
