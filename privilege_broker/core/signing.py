"""The signing key of the broker for leases and grants.

This is the only service module that names the signature algorithm for them.
"""

from __future__ import annotations

from typing import Self

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
)

#: Public half of a :class:`SigningKey`.
VerifyingKey = Ed25519PublicKey


def verify_signature(public_key: VerifyingKey, signature: bytes, data: bytes) -> bool:
    """Return whether *signature* over *data* was made with the matching signing key."""
    try:
        public_key.verify(signature, data)
    except InvalidSignature:
        return False
    return True


class SigningKey:
    """The private key that signs leases and grants."""

    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._private_key = private_key

    @classmethod
    def generate(cls) -> Self:
        """Generate a fresh Ed25519 key pair (for testing or initial setup)."""
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_pem_file(cls, path: str) -> Self:
        """Load a root-only Ed25519 lease key without exposing its contents."""
        try:
            with open(path, "rb") as key_file:
                key = load_pem_private_key(key_file.read(), password=None)
        except (OSError, ValueError, TypeError) as exc:
            raise RuntimeError("unable to load broker lease signing key") from exc
        if not isinstance(key, Ed25519PrivateKey):
            # Preserve the deployment-facing error contract during extraction.
            raise RuntimeError("broker lease signing key must be Ed25519")  # noqa: TRY004
        return cls(key)

    def to_pem(self) -> bytes:
        """Serialize only for root-owned broker key generation workflows."""
        return self._private_key.private_bytes(
            Encoding.PEM,
            PrivateFormat.PKCS8,
            NoEncryption(),
        )

    @property
    def private_key(self) -> Ed25519PrivateKey:
        return self._private_key

    def public_key_openssh(self) -> str:
        pub = self._private_key.public_key()
        return pub.public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode("ascii").strip()

    def sign(self, data: bytes) -> bytes:
        """Return the signature over *data*."""
        return self._private_key.sign(data)
