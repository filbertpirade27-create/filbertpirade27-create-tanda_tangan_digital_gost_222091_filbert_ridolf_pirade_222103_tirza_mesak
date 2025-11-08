import json
import os
from typing import Tuple, Dict, Any

from .files import ensure_dir
from gost_sign.hash.streebog import hexdigest256


SIG_DIR = os.path.join('data', 'sig')


def write_signature_file(path: str, signature: bytes, *, curve_id: str, hash_algo: str, digest_hex: str, public_key: bytes | None = None) -> None:
    """
    Write detached signature file in JSON format containing metadata.
    Fields:
      - signature_hex: hex string of signature
      - curve_id: TC26 curve identifier
      - hash_algo: 'streebog256' or 'streebog512'
      - digest_hex: hex digest of signed data
      - mode: algorithm identifier for signature
      - hash_standard: algorithm identifier for hash
    """
    ensure_dir(os.path.dirname(path))
    payload = {
        'signature_hex': signature.hex(),
        'curve_id': curve_id,
        'hash_algo': hash_algo,
        'digest_hex': digest_hex,
        'mode': 'GOST-34.10-2012-256',
        'hash_standard': 'GOST-34.11-2012',
    }
    if public_key is not None:
        payload['public_key_hex'] = public_key.hex()
        payload['fingerprint_hex'] = hexdigest256(public_key)
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)


def read_signature_file(path: str) -> Tuple[bytes, Dict[str, Any]]:
    """
    Read detached signature JSON and return (signature_bytes, metadata dict).
    """
    with open(path, 'r', encoding='utf-8') as f:
        payload = json.load(f)
    sig_hex = payload.get('signature_hex', '')
    signature = bytes.fromhex(sig_hex)
    return signature, payload