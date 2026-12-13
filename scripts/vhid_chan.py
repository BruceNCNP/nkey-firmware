"""Vendor HID channel crypto: P-256 ECDH, HKDF-SHA256, AES-128-GCM.

Matches src/vendor_hid/chan_crypto.c. ECDH and AES-GCM go through bcrypt.dll.
HKDF uses the HKDF provider: import IKM, set HkdfHashAlgorithm, finalize the
salt, then expand with KDF_HKDF_INFO (20). The Windows raw ECDH secret is
little-endian; mbedtls writes the shared X coordinate big-endian, so the
32-byte secret is reversed before HKDF.
"""

from __future__ import annotations

import ctypes
import os
from ctypes import wintypes

from vhid import CMD1_MAINT, CMD1_SYS, CMD2_CHAN_EXCHANGE, CMD2_DEV_INFO, Session

CHAN_KEY_LEN = 16
CHAN_NONCE_LEN = 12
CHAN_TAG_LEN = 16
CHAN_OVERHEAD = CHAN_NONCE_LEN + CHAN_TAG_LEN
CONFIRM_AAD = b"nkey-chan-confirm"
CIPHER_SUITE = 0x01
EXCHANGE_CONFIRM = 0x02
KDF_HKDF_INFO = 20

_BCRYPT_ECDH_PUBLIC_P256_MAGIC = 0x314B4345


class _Buf(ctypes.Structure):
    _fields_ = [
        ("cbBuffer", wintypes.ULONG),
        ("BufferType", wintypes.ULONG),
        ("pvBuffer", ctypes.c_void_p),
    ]


class _BufDesc(ctypes.Structure):
    _fields_ = [
        ("ulVersion", wintypes.ULONG),
        ("cBuffers", wintypes.ULONG),
        ("pBuffers", ctypes.POINTER(_Buf)),
    ]


class _AuthInfo(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.ULONG),
        ("dwInfoVersion", wintypes.ULONG),
        ("pbNonce", ctypes.c_void_p),
        ("cbNonce", wintypes.ULONG),
        ("pbAuthData", ctypes.c_void_p),
        ("cbAuthData", wintypes.ULONG),
        ("pbTag", ctypes.c_void_p),
        ("cbTag", wintypes.ULONG),
        ("pbMacContext", ctypes.c_void_p),
        ("cbMacContext", wintypes.ULONG),
        ("cbAAD", wintypes.ULONG),
        ("cbData", ctypes.c_ulonglong),
        ("dwFlags", wintypes.ULONG),
    ]


_bcrypt: ctypes.WinDLL | None = None


def _bc() -> ctypes.WinDLL:
    global _bcrypt
    if _bcrypt is not None:
        return _bcrypt
    lib = ctypes.WinDLL("bcrypt", use_last_error=True)
    nt = wintypes.ULONG
    lib.BCryptOpenAlgorithmProvider.argtypes = [
        ctypes.POINTER(ctypes.c_void_p), ctypes.c_wchar_p, ctypes.c_wchar_p, wintypes.ULONG,
    ]
    lib.BCryptOpenAlgorithmProvider.restype = nt
    lib.BCryptCloseAlgorithmProvider.argtypes = [ctypes.c_void_p, wintypes.ULONG]
    lib.BCryptCloseAlgorithmProvider.restype = nt
    lib.BCryptSetProperty.argtypes = [
        ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG,
    ]
    lib.BCryptSetProperty.restype = nt
    lib.BCryptGenerateSymmetricKey.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p,
        wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG,
    ]
    lib.BCryptGenerateSymmetricKey.restype = nt
    lib.BCryptDestroyKey.argtypes = [ctypes.c_void_p]
    lib.BCryptDestroyKey.restype = nt
    lib.BCryptKeyDerivation.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(_BufDesc), ctypes.c_void_p,
        wintypes.ULONG, ctypes.POINTER(wintypes.ULONG), wintypes.ULONG,
    ]
    lib.BCryptKeyDerivation.restype = nt
    lib.BCryptEncrypt.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, wintypes.ULONG, ctypes.POINTER(_AuthInfo),
        ctypes.c_void_p, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG,
        ctypes.POINTER(wintypes.ULONG), wintypes.ULONG,
    ]
    lib.BCryptEncrypt.restype = nt
    lib.BCryptDecrypt.argtypes = lib.BCryptEncrypt.argtypes
    lib.BCryptDecrypt.restype = nt
    lib.BCryptGenerateKeyPair.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), wintypes.ULONG, wintypes.ULONG,
    ]
    lib.BCryptGenerateKeyPair.restype = nt
    lib.BCryptFinalizeKeyPair.argtypes = [ctypes.c_void_p, wintypes.ULONG]
    lib.BCryptFinalizeKeyPair.restype = nt
    lib.BCryptExportKey.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_void_p,
        wintypes.ULONG, ctypes.POINTER(wintypes.ULONG), wintypes.ULONG,
    ]
    lib.BCryptExportKey.restype = nt
    lib.BCryptImportKeyPair.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG,
    ]
    lib.BCryptImportKeyPair.restype = nt
    lib.BCryptSecretAgreement.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), wintypes.ULONG,
    ]
    lib.BCryptSecretAgreement.restype = nt
    lib.BCryptDeriveKey.argtypes = [
        ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_void_p,
        wintypes.ULONG, ctypes.POINTER(wintypes.ULONG), wintypes.ULONG,
    ]
    lib.BCryptDeriveKey.restype = nt
    lib.BCryptDestroySecret.argtypes = [ctypes.c_void_p]
    lib.BCryptDestroySecret.restype = nt
    _bcrypt = lib
    return lib


def _check(status: int, what: str) -> None:
    code = status & 0xFFFFFFFF
    if code != 0:
        raise OSError(f"{what} failed: 0x{code:08x}")


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """HKDF-SHA256. salt is finalized before expand, matching bcrypt's HKDF key."""
    if length < 1 or length > 255 * 32:
        raise ValueError("HKDF length")
    lib = _bc()
    alg = ctypes.c_void_p()
    key = ctypes.c_void_p()
    _check(lib.BCryptOpenAlgorithmProvider(ctypes.byref(alg), "HKDF", None, 0), "HKDF open")
    try:
        ikm_buf = ctypes.create_string_buffer(ikm)
        _check(
            lib.BCryptGenerateSymmetricKey(
                alg, ctypes.byref(key), None, 0,
                ctypes.cast(ikm_buf, ctypes.c_void_p), len(ikm), 0,
            ),
            "HKDF import",
        )
        try:
            hash_name = ctypes.create_unicode_buffer("SHA256")
            _check(
                lib.BCryptSetProperty(
                    key, "HkdfHashAlgorithm",
                    ctypes.cast(hash_name, ctypes.c_void_p), ctypes.sizeof(hash_name), 0,
                ),
                "HKDF hash",
            )
            salt_buf = ctypes.create_string_buffer(salt)
            _check(
                lib.BCryptSetProperty(
                    key, "HkdfSaltAndFinalize",
                    ctypes.cast(salt_buf, ctypes.c_void_p), len(salt), 0,
                ),
                "HKDF salt",
            )
            info_buf = ctypes.create_string_buffer(info)
            params = (_Buf * 1)()
            params[0].cbBuffer = len(info)
            params[0].BufferType = KDF_HKDF_INFO
            params[0].pvBuffer = ctypes.cast(info_buf, ctypes.c_void_p)
            desc = _BufDesc(0, 1, ctypes.cast(params, ctypes.POINTER(_Buf)))
            out = ctypes.create_string_buffer(length)
            got = wintypes.ULONG(0)
            _check(
                lib.BCryptKeyDerivation(
                    key, ctypes.byref(desc), ctypes.cast(out, ctypes.c_void_p),
                    length, ctypes.byref(got), 0,
                ),
                "HKDF expand",
            )
            if got.value != length:
                raise OSError(f"HKDF returned {got.value} bytes")
            return out.raw[:length]
        finally:
            if key.value:
                lib.BCryptDestroyKey(key)
    finally:
        if alg.value:
            lib.BCryptCloseAlgorithmProvider(alg, 0)


def _aes_key(key: bytes):
    if len(key) != CHAN_KEY_LEN:
        raise ValueError("channel key must be 16 bytes")
    lib = _bc()
    alg = ctypes.c_void_p()
    handle = ctypes.c_void_p()
    _check(lib.BCryptOpenAlgorithmProvider(ctypes.byref(alg), "AES", None, 0), "AES open")
    mode = ctypes.create_unicode_buffer("ChainingModeGCM")
    try:
        _check(
            lib.BCryptSetProperty(
                alg, "ChainingMode", ctypes.cast(mode, ctypes.c_void_p), ctypes.sizeof(mode), 0,
            ),
            "AES-GCM mode",
        )
        key_buf = ctypes.create_string_buffer(key)
        _check(
            lib.BCryptGenerateSymmetricKey(
                alg, ctypes.byref(handle), None, 0,
                ctypes.cast(key_buf, ctypes.c_void_p), len(key), 0,
            ),
            "AES key",
        )
    except Exception:
        if handle.value:
            lib.BCryptDestroyKey(handle)
        if alg.value:
            lib.BCryptCloseAlgorithmProvider(alg, 0)
        raise
    return lib, alg, handle


def _auth_info(nonce_buf, nonce_len: int, aad_buf, aad_len: int, tag_buf) -> _AuthInfo:
    # create_string_buffer(bytes) is one byte longer than the input, so lengths
    # come from the original bytes, not from the ctypes buffer.
    info = _AuthInfo()
    info.cbSize = ctypes.sizeof(_AuthInfo)
    info.dwInfoVersion = 1
    info.pbNonce = ctypes.cast(nonce_buf, ctypes.c_void_p)
    info.cbNonce = nonce_len
    if aad_len:
        info.pbAuthData = ctypes.cast(aad_buf, ctypes.c_void_p)
        info.cbAuthData = aad_len
    info.pbTag = ctypes.cast(tag_buf, ctypes.c_void_p)
    info.cbTag = CHAN_TAG_LEN
    return info


def gcm_encrypt(key: bytes, nonce: bytes, aad: bytes, plain: bytes) -> tuple[bytes, bytes]:
    if len(nonce) != CHAN_NONCE_LEN:
        raise ValueError("GCM nonce must be 12 bytes")
    lib, alg, handle = _aes_key(key)
    nonce_buf = ctypes.create_string_buffer(nonce)
    aad_buf = ctypes.create_string_buffer(aad) if aad else None
    tag = ctypes.create_string_buffer(CHAN_TAG_LEN)
    plain_buf = ctypes.create_string_buffer(plain) if plain else None
    ct = ctypes.create_string_buffer(len(plain)) if plain else None
    info = _auth_info(nonce_buf, len(nonce), aad_buf, len(aad), tag)
    got = wintypes.ULONG(0)
    try:
        _check(
            lib.BCryptEncrypt(
                handle,
                ctypes.cast(plain_buf, ctypes.c_void_p) if plain_buf is not None else None,
                len(plain),
                ctypes.byref(info),
                None,
                0,
                ctypes.cast(ct, ctypes.c_void_p) if ct is not None else None,
                len(plain),
                ctypes.byref(got),
                0,
            ),
            "AES-GCM encrypt",
        )
        if got.value != len(plain):
            raise OSError(f"AES-GCM encrypt length {got.value}")
        return (ct.raw[:len(plain)] if ct is not None else b""), tag.raw[:CHAN_TAG_LEN]
    finally:
        lib.BCryptDestroyKey(handle)
        lib.BCryptCloseAlgorithmProvider(alg, 0)


def gcm_decrypt(key: bytes, nonce: bytes, aad: bytes, ct: bytes, tag: bytes) -> bytes:
    if len(nonce) != CHAN_NONCE_LEN or len(tag) != CHAN_TAG_LEN:
        raise ValueError("GCM nonce/tag length")
    lib, alg, handle = _aes_key(key)
    nonce_buf = ctypes.create_string_buffer(nonce)
    aad_buf = ctypes.create_string_buffer(aad) if aad else None
    tag_buf = ctypes.create_string_buffer(tag)
    ct_buf = ctypes.create_string_buffer(ct) if ct else None
    plain_buf = ctypes.create_string_buffer(len(ct)) if ct else None
    info = _auth_info(nonce_buf, len(nonce), aad_buf, len(aad), tag_buf)
    got = wintypes.ULONG(0)
    try:
        _check(
            lib.BCryptDecrypt(
                handle,
                ctypes.cast(ct_buf, ctypes.c_void_p) if ct_buf is not None else None,
                len(ct),
                ctypes.byref(info),
                None,
                0,
                ctypes.cast(plain_buf, ctypes.c_void_p) if plain_buf is not None else None,
                len(ct),
                ctypes.byref(got),
                0,
            ),
            "AES-GCM decrypt",
        )
        return plain_buf.raw[:got.value] if plain_buf is not None else b""
    finally:
        lib.BCryptDestroyKey(handle)
        lib.BCryptCloseAlgorithmProvider(alg, 0)


def confirm_tag(key: bytes) -> bytes:
    """Empty plaintext, zero nonce, AAD nkey-chan-confirm. Same as chan_key_verify_tag."""
    _ct, tag = gcm_encrypt(key, b"\x00" * CHAN_NONCE_LEN, CONFIRM_AAD, b"")
    return tag


def _aad(cid: int, bcnt: int) -> bytes:
    return cid.to_bytes(4, "big") + bcnt.to_bytes(2, "big")


def seal(key: bytes, cid: int, plain: bytes) -> bytes:
    nonce = os.urandom(CHAN_NONCE_LEN)
    bcnt = len(plain) + CHAN_OVERHEAD
    ct, tag = gcm_encrypt(key, nonce, _aad(cid, bcnt), plain)
    return nonce + ct + tag


def open_wire(key: bytes, cid: int, wire: bytes) -> bytes:
    if len(wire) < CHAN_OVERHEAD:
        raise ValueError("short channel frame")
    nonce = wire[:CHAN_NONCE_LEN]
    tag = wire[-CHAN_TAG_LEN:]
    ct = wire[CHAN_NONCE_LEN:-CHAN_TAG_LEN]
    return gcm_decrypt(key, nonce, _aad(cid, len(wire)), ct, tag)


class P256Key:
    def __init__(self, alg, key) -> None:
        self._lib = _bc()
        self._alg = alg
        self._key = key

    @classmethod
    def generate(cls) -> P256Key:
        lib = _bc()
        alg = ctypes.c_void_p()
        key = ctypes.c_void_p()
        _check(lib.BCryptOpenAlgorithmProvider(ctypes.byref(alg), "ECDH_P256", None, 0), "ECDH open")
        try:
            _check(lib.BCryptGenerateKeyPair(alg, ctypes.byref(key), 256, 0), "ECDH generate")
            _check(lib.BCryptFinalizeKeyPair(key, 0), "ECDH finalize")
        except Exception:
            if key.value:
                lib.BCryptDestroyKey(key)
            if alg.value:
                lib.BCryptCloseAlgorithmProvider(alg, 0)
            raise
        return cls(alg, key)

    def close(self) -> None:
        if self._key is not None and self._key.value:
            self._lib.BCryptDestroyKey(self._key)
            self._key = None
        if self._alg is not None and self._alg.value:
            self._lib.BCryptCloseAlgorithmProvider(self._alg, 0)
            self._alg = None

    def public_uncompressed(self) -> bytes:
        blob = self._export_public()
        if len(blob) != 72:
            raise OSError(f"unexpected ECC public blob length {len(blob)}")
        return b"\x04" + blob[8:40] + blob[40:72]

    def shared_be(self, peer_uncompressed: bytes) -> bytes:
        """32-byte big-endian X coordinate, matching mbedtls_mpi_write_binary."""
        if len(peer_uncompressed) != 65 or peer_uncompressed[0] != 0x04:
            raise ValueError("peer public key must be 65-byte uncompressed")
        magic = _BCRYPT_ECDH_PUBLIC_P256_MAGIC.to_bytes(4, "little")
        blob = magic + (32).to_bytes(4, "little") + peer_uncompressed[1:]
        peer = ctypes.c_void_p()
        secret = ctypes.c_void_p()
        blob_buf = ctypes.create_string_buffer(blob)
        _check(
            self._lib.BCryptImportKeyPair(
                self._alg, None, "ECCPUBLICBLOB", ctypes.byref(peer),
                ctypes.cast(blob_buf, ctypes.c_void_p), len(blob), 0,
            ),
            "ECDH import",
        )
        try:
            _check(
                self._lib.BCryptSecretAgreement(self._key, peer, ctypes.byref(secret), 0),
                "ECDH agree",
            )
            try:
                raw = ctypes.create_string_buffer(32)
                got = wintypes.ULONG(0)
                _check(
                    self._lib.BCryptDeriveKey(
                        secret, "TRUNCATE", None, ctypes.cast(raw, ctypes.c_void_p),
                        32, ctypes.byref(got), 0,
                    ),
                    "ECDH raw secret",
                )
                if got.value != 32:
                    raise OSError(f"ECDH secret length {got.value}")
                return raw.raw[:32][::-1]
            finally:
                if secret.value:
                    self._lib.BCryptDestroySecret(secret)
        finally:
            if peer.value:
                self._lib.BCryptDestroyKey(peer)

    def _export_public(self) -> bytes:
        got = wintypes.ULONG(0)
        _check(
            self._lib.BCryptExportKey(self._key, None, "ECCPUBLICBLOB", None, 0, ctypes.byref(got), 0),
            "ECC export size",
        )
        buf = ctypes.create_string_buffer(got.value)
        _check(
            self._lib.BCryptExportKey(
                self._key, None, "ECCPUBLICBLOB", ctypes.cast(buf, ctypes.c_void_p),
                got.value, ctypes.byref(got), 0,
            ),
            "ECC export",
        )
        return buf.raw[:got.value]


def establish(session: Session) -> None:
    """DEV_INFO for the HKDF label, then CHAN_EXCHANGE and the confirm tag."""
    info = session.transact(CMD1_SYS, CMD2_DEV_INFO)
    if len(info.data) < 4:
        raise RuntimeError("short DEV_INFO")
    major = info.data[2]
    minor = info.data[3]
    host = P256Key.generate()
    try:
        host_nonce = os.urandom(16)
        req = bytes((CIPHER_SUITE,)) + host.public_uncompressed() + host_nonce
        resp = session.transact(CMD1_MAINT, CMD2_CHAN_EXCHANGE, req)
        if len(resp.data) != 97:
            raise RuntimeError(f"CHAN_EXCHANGE body is {len(resp.data)} bytes")
        dev_pub = resp.data[:65]
        dev_nonce = resp.data[65:81]
        tag = resp.data[81:97]
        z = host.shared_be(dev_pub)
    finally:
        host.close()
    label = f"nkey-{major}.{minor}".encode("ascii")
    key = hkdf_sha256(z, host_nonce + dev_nonce, label, CHAN_KEY_LEN)
    if confirm_tag(key) != tag:
        raise RuntimeError("channel confirm tag does not match")
    session.transact(CMD1_MAINT, CMD2_CHAN_EXCHANGE, bytes((EXCHANGE_CONFIRM,)) + tag)
    session.key = key
