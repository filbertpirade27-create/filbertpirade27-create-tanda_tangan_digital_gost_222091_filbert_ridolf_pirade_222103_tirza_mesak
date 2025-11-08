import gostcrypto
from gost_sign.hash.streebog import digest256, digest512
from gost_sign.keys.generate import get_curve, DEFAULT_CURVE_ID


def sign_message(private_key: bytes, message: bytes, *, curve_id: str = DEFAULT_CURVE_ID, hash_algo: str = 'streebog256') -> bytes:
    """
    Sign message using GOST R 34.10-2012 (256-bit) with selectable Streebog prehash.
    - curve_id: TC26 curve identifier (256-bit sets supported)
    - hash_algo: 'streebog256' or 'streebog512'
    Returns signature bytes.
    """
    dg = digest512(message) if hash_algo == 'streebog512' else digest256(message)
    # Normalize digest for MODE_256: ensure 32 bytes and little-endian ordering
    if len(dg) > 32:
        dg = dg[:32]
    elif len(dg) < 32:
        dg = (b"\x00" * (32 - len(dg))) + dg
    dg_le = dg[::-1]
    curve = get_curve(curve_id)
    signer = gostcrypto.gostsignature.new(gostcrypto.gostsignature.MODE_256, curve)
    signature = signer.sign(bytearray(private_key), bytearray(dg_le))
    return bytes(signature)


def verify_message(public_key: bytes, message: bytes, signature: bytes, *, curve_id: str = DEFAULT_CURVE_ID, hash_algo: str = 'streebog256') -> bool:
    """
    Verify signature using GOST R 34.10-2012 (256-bit) with selectable Streebog prehash.
    Returns True if valid.
    """
    dg = digest512(message) if hash_algo == 'streebog512' else digest256(message)
    if len(dg) > 32:
        dg = dg[:32]
    elif len(dg) < 32:
        dg = (b"\x00" * (32 - len(dg))) + dg
    dg_le = dg[::-1]
    curve = get_curve(curve_id)
    verifier = gostcrypto.gostsignature.new(gostcrypto.gostsignature.MODE_256, curve)
    return verifier.verify(bytearray(public_key), bytearray(dg_le), bytearray(signature))