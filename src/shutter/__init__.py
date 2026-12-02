"""shutter-py: Python implementation of Shutter threshold encryption (BLS12-381)."""

from .crypto import (  # noqa: F401
    DST,
    VERSION,
    ShutterCryptoError,
    decrypt,
    decrypt_hex,
    encrypt,
    encrypt_hex,
)

__version__ = "0.2.0"
