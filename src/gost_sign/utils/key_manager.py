import os
from typing import Optional, Tuple, List

from .files import ensure_dir, write_hex, read_hex, KEYS_DIR


KEY_PROFILES_DIR = os.path.join(KEYS_DIR, 'profiles')


def _profile_dir(name: str) -> str:
    return os.path.join(KEY_PROFILES_DIR, name)


def save_profile_keys(name: str, private_key: bytes, public_key: bytes) -> str:
    """
    Save key pair under a named profile directory:
    data/keys/profiles/<name>/{private.hex, public.hex}
    Returns the directory path.
    """
    pdir = _profile_dir(name)
    ensure_dir(pdir)
    write_hex(os.path.join(pdir, 'private.hex'), private_key)
    write_hex(os.path.join(pdir, 'public.hex'), public_key)
    return pdir


def load_profile_keys(name: str) -> Optional[Tuple[bytes, bytes]]:
    """
    Load key pair from a named profile directory.
    Returns (private, public) or None if not found.
    """
    pdir = _profile_dir(name)
    priv_path = os.path.join(pdir, 'private.hex')
    pub_path = os.path.join(pdir, 'public.hex')
    if not (os.path.exists(priv_path) and os.path.exists(pub_path)):
        return None
    return read_hex(priv_path), read_hex(pub_path)


def list_profiles() -> List[str]:
    """
    List available profile names in data/keys/profiles.
    """
    if not os.path.exists(KEY_PROFILES_DIR):
        return []
    return sorted([d for d in os.listdir(KEY_PROFILES_DIR) if os.path.isdir(os.path.join(KEY_PROFILES_DIR, d))])