import os
import gostcrypto

# TC26 registry of curves for GOST R 34.10-2012
CURVES_MAP = gostcrypto.gostsignature.CURVES_R_1323565_1_024_2019
DEFAULT_CURVE_ID = 'id-tc26-gost-3410-2012-256-paramSetB'


def get_curve(curve_id: str = DEFAULT_CURVE_ID):
    """
    Fetch curve params by TC26 identifier.
    Defaults to 256-bit paramSetB.
    """
    return CURVES_MAP[curve_id]


def generate_private_key() -> bytes:
    """
    Generate a 256-bit private key for GOST R 34.10-2012.
    Returns raw 32-byte private key.
    """
    return os.urandom(32)


def derive_public_key(private_key: bytes, curve_id: str = DEFAULT_CURVE_ID) -> bytes:
    """
    Derive public key from private key using selected curve.
    Returns raw public key bytes.
    """
    curve = get_curve(curve_id)
    sign_obj = gostcrypto.gostsignature.new(gostcrypto.gostsignature.MODE_256, curve)
    return sign_obj.public_key_generate(bytearray(private_key))


def list_supported_curves_256() -> list[str]:
    """
    Return a short list of common 256-bit curve IDs for UI selection.
    """
    return [
        'id-tc26-gost-3410-2012-256-paramSetA',
        'id-tc26-gost-3410-2012-256-paramSetB',
    ]