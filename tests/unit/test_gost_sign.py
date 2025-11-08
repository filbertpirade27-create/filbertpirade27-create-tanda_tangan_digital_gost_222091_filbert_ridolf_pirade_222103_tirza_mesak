import os
import sys
from pathlib import Path

# Ensure the src/ directory is on sys.path for imports
CURRENT_DIR = Path(__file__).parent
PROJECT_ROOT = CURRENT_DIR.parent.parent
SRC_DIR = PROJECT_ROOT / "src"
sys.path.insert(0, str(SRC_DIR))

import pytest

from gost_sign.keys.generate import (
    generate_private_key,
    derive_public_key,
    DEFAULT_CURVE_ID,
)
from gost_sign.signature.signing import sign_message, verify_message
from gost_sign.utils.sigfile import write_signature_file, read_signature_file


def test_key_generation_and_derivation():
    priv = generate_private_key()
    assert isinstance(priv, (bytes, bytearray))
    assert len(priv) == 32  # 256-bit private key

    pub = derive_public_key(priv, curve_id=DEFAULT_CURVE_ID)
    assert isinstance(pub, (bytes, bytearray))
    assert len(pub) > 0


@pytest.mark.parametrize("hash_algo", ["streebog256", "streebog512"])
def test_sign_and_verify_roundtrip(hash_algo):
    priv = generate_private_key()
    pub = derive_public_key(priv, curve_id=DEFAULT_CURVE_ID)

    message = b"hello gost"
    signature = sign_message(priv, message, curve_id=DEFAULT_CURVE_ID, hash_algo=hash_algo)
    assert isinstance(signature, (bytes, bytearray))
    assert len(signature) > 0

    ok = verify_message(pub, message, signature, curve_id=DEFAULT_CURVE_ID, hash_algo=hash_algo)
    assert ok is True


def test_signature_file_write_and_read(tmp_path: Path):
    priv = generate_private_key()
    pub = derive_public_key(priv, curve_id=DEFAULT_CURVE_ID)
    message = b"file io test"
    signature = sign_message(priv, message, curve_id=DEFAULT_CURVE_ID, hash_algo="streebog256")

    sig_path = tmp_path / "sample.sig"
    # Simulasikan digest hex dari message sesuai UI
    # Digest hex akan dihitung oleh pemanggil; di sini cukup gunakan hex dari message sebagai placeholder
    # (fungsi verifikasi tidak memakai digest_hex, ini hanya metadata file)
    digest_hex = message.hex()

    write_signature_file(str(sig_path), signature, curve_id=DEFAULT_CURVE_ID, hash_algo="streebog256", digest_hex=digest_hex, public_key=pub)
    assert sig_path.exists()

    sig_read, meta = read_signature_file(str(sig_path))
    assert isinstance(sig_read, (bytes, bytearray))
    assert sig_read == signature

    # Metadata harus lengkap
    assert meta.get("curve_id") == DEFAULT_CURVE_ID
    assert meta.get("hash_algo") == "streebog256"
    assert meta.get("digest_hex") == digest_hex
    assert "public_key_hex" in meta
    assert "fingerprint_hex" in meta