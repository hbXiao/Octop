"""Tests for the SM4 helper backing the IAM logout notification."""

from __future__ import annotations

import pytest

from octop.infra.auth.sm4 import (
    Sm4Error,
    build_logout_param,
    decrypt_param,
    decrypt_raw,
    encrypt_param,
    encrypt_raw,
    parse_logout_param,
)

# 16 raw bytes (32 hex chars) — the standard-vector key material.
_KEY_HEX = "0123456789abcdeffedcba9876543210"
_KEY = bytes.fromhex(_KEY_HEX)


def test_encrypt_raw_matches_standard_vector() -> None:
    # GB/T 32907-2016 appendix A, single-block known answer.
    cipher = encrypt_raw(bytes.fromhex(_KEY_HEX), _KEY)
    assert cipher[:16].hex() == "681edf34d206965e86b3e94f536e4246"
    assert len(cipher) == 32  # PKCS#7 pads a whole block when input is 16 bytes


def test_raw_roundtrip() -> None:
    assert decrypt_raw(encrypt_raw(b"hello sm4", _KEY), _KEY) == b"hello sm4"


def test_param_roundtrip_with_multibyte_text() -> None:
    key = "123456789123456q"
    param = encrypt_param("张三|1720682877098", key, charset="gbk")
    assert decrypt_param(param, key, charset="gbk") == "张三|1720682877098"


def test_build_and_parse_logout_param() -> None:
    key = "123456789123456q"
    param = build_logout_param("张三", 1720682877098, key, charset="gbk")
    assert parse_logout_param(param, key, "gbk") == ("张三", 1720682877098)


def test_parse_logout_param_rejects_bad_payload() -> None:
    key = "123456789123456q"
    with pytest.raises(Sm4Error):
        parse_logout_param(encrypt_param("no-separator", key), key, "utf-8")
    with pytest.raises(Sm4Error):
        parse_logout_param(encrypt_param("user|not-a-number", key), key, "utf-8")
    with pytest.raises(Sm4Error):
        parse_logout_param("not-base64!!", key, "utf-8")


def test_key_must_be_16_bytes() -> None:
    with pytest.raises(Sm4Error):
        encrypt_raw(b"x", "short")
