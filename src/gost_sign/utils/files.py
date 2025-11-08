import os


KEYS_DIR = os.path.join('data', 'keys')


def ensure_dir(path: str = KEYS_DIR) -> None:
    os.makedirs(path, exist_ok=True)


def write_hex(path: str, data: bytes) -> None:
    with open(path, 'w', encoding='utf-8') as f:
        f.write(data.hex())


def read_hex(path: str) -> bytes:
    with open(path, 'r', encoding='utf-8') as f:
        return bytes.fromhex(f.read().strip())