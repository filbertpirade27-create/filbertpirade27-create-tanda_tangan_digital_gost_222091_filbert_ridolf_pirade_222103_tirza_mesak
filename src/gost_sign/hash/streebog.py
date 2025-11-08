import gostcrypto


def digest256(data: bytes) -> bytes:
    """
    Compute GOST R 34.11-2012 (Streebog-256) digest for given data.
    Returns raw digest bytes (32 bytes).
    """
    h = gostcrypto.gosthash.new('streebog256', data=data)
    return h.digest()


def hexdigest256(data: bytes) -> str:
    """
    Convenience wrapper returning hex string of Streebog-256 digest.
    """
    h = gostcrypto.gosthash.new('streebog256', data=data)
    return h.hexdigest()


def digest512(data: bytes) -> bytes:
    """
    Compute GOST R 34.11-2012 (Streebog-512) digest for given data.
    Returns raw digest bytes (64 bytes).
    """
    h = gostcrypto.gosthash.new('streebog512', data=data)
    return h.digest()


def hexdigest512(data: bytes) -> str:
    """
    Convenience wrapper returning hex string of Streebog-512 digest.
    """
    h = gostcrypto.gosthash.new('streebog512', data=data)
    return h.hexdigest()