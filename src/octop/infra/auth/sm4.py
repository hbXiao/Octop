"""SM4 (GB/T 32905) helpers for the IAM logout callback.

The identity provider sends a ``param`` value built as
``Base64(SM4-ECB-PKCS7(loginName|13-digit-ms-timestamp))``. This module keeps
that format in one place so the route handlers stay declarative.

``cryptography`` already ships SM4, so no extra dependency is introduced.
"""

from __future__ import annotations

import base64
import binascii
from datetime import datetime

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BLOCK_SIZE = 16
_MS_DIGITS = 13


class Sm4Error(ValueError):
    """Raised when a logout ``param`` cannot be decoded or parsed."""


def _key_bytes(key: str | bytes) -> bytes:
    raw = key if isinstance(key, bytes) else key.encode("utf-8")
    if len(raw) != BLOCK_SIZE:
        raise Sm4Error(f"SM4 key must be 16 bytes, got {len(raw)}")
    return raw


def _pkcs7_pad(data: bytes) -> bytes:
    pad = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([pad]) * pad


def _pkcs7_unpad(data: bytes) -> bytes:
    if not data or len(data) % BLOCK_SIZE != 0:
        raise Sm4Error("cipher bytes are not a multiple of 16")
    pad = data[-1]
    if pad < 1 or pad > BLOCK_SIZE:
        raise Sm4Error(f"invalid PKCS7 padding length: {pad}")
    if data[-pad:] != bytes([pad]) * pad:
        raise Sm4Error("invalid PKCS7 padding")
    return data[:-pad]


def encrypt_raw(plain: bytes, key: str | bytes) -> bytes:
    """Encrypt raw bytes with SM4-ECB-PKCS7."""
    cipher = Cipher(algorithms.SM4(_key_bytes(key)), modes.ECB())
    encryptor = cipher.encryptor()
    return encryptor.update(_pkcs7_pad(plain)) + encryptor.finalize()


def decrypt_raw(cipher_bytes: bytes, key: str | bytes) -> bytes:
    """Decrypt raw bytes with SM4-ECB and strip PKCS7 padding."""
    if len(cipher_bytes) % BLOCK_SIZE != 0:
        raise Sm4Error("cipher bytes are not a multiple of 16")
    cipher = Cipher(algorithms.SM4(_key_bytes(key)), modes.ECB())
    decryptor = cipher.decryptor()
    return _pkcs7_unpad(decryptor.update(cipher_bytes) + decryptor.finalize())


def encrypt_param(plain: str, key: str, charset: str = "utf-8") -> str:
    """Encode ``plain`` as Base64(SM4-ECB-PKCS7)."""
    return base64.b64encode(encrypt_raw(plain.encode(charset), key)).decode("ascii")


def decrypt_param(param: str, key: str, charset: str = "utf-8") -> str:
    """Decode a Base64(SM4-ECB-PKCS7) value back to text."""
    try:
        cipher_bytes = base64.b64decode(param, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise Sm4Error("param is not valid Base64") from exc
    try:
        return decrypt_raw(cipher_bytes, key).decode(charset)
    except UnicodeDecodeError as exc:
        raise Sm4Error(f"param is not valid {charset} text") from exc


def now_ms() -> int:
    """Current epoch time in milliseconds."""
    return int(datetime.now().timestamp() * 1000)


def build_logout_param(login_name: str, timestamp_ms: int, key: str, charset: str = "utf-8") -> str:
    """Build the ``loginName|timestamp`` payload used by the IdP callback."""
    return encrypt_param(f"{login_name}|{timestamp_ms}", key, charset)


def parse_logout_param(
    param: str, key: str, charset: str = "utf-8"
) -> tuple[str, int]:
    """Parse ``param`` into ``(login_name, timestamp_ms)``.

    Raises :class:`Sm4Error` for any malformed input: wrong ciphertext length,
    bad padding, undecodable text, missing separator, or a non-13-digit
    millisecond timestamp.
    """
    plain = decrypt_param(param, key, charset)
    login_name, sep, stamp = plain.rpartition("|")
    if not sep or not login_name or not stamp:
        raise Sm4Error("param must be 'loginName|timestamp'")
    if len(stamp) != _MS_DIGITS or not stamp.isdigit():
        raise Sm4Error("timestamp must be 13 digits of milliseconds")
    return login_name, int(stamp)
