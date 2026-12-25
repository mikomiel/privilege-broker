"""Algorithms of passkeys: which ones a new passkey can use, and the name of each stored one.

It needs the ``server`` extra. The checks are only for a new key. A stored
passkey continues to work, whatever its key is.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterable
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, SECP384R1, EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PublicKey, MLDSA65PublicKey, MLDSA87PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from webauthn.helpers import decode_credential_public_key, decoded_public_key_to_cryptography
from webauthn.helpers.cose import COSEAlgorithmIdentifier as Algorithm

#: Algorithms offered and accepted at the bootstrap enrollment, most preferred first. The list
#: is explicit because the default of the webauthn package can change between versions. It has
#: no ES384, because release 0.6.2 and earlier cannot verify it.
PASSKEY_ALGORITHMS = (
    Algorithm.ML_DSA_87,
    Algorithm.ML_DSA_65,
    Algorithm.ML_DSA_44,
    Algorithm.RSASSA_PKCS1_v1_5_SHA_256,
    Algorithm.ECDSA_SHA_256,
    Algorithm.EDDSA,
)

#: Offered for an added or invited passkey. Release 0.7.0 is the first one that can verify ES384.
ADDED_PASSKEY_ALGORITHMS = (
    Algorithm.ML_DSA_87,
    Algorithm.ML_DSA_65,
    Algorithm.ML_DSA_44,
    Algorithm.ECDSA_SHA_384,
    Algorithm.RSASSA_PKCS1_v1_5_SHA_256,
)
#: At the end of that list, if the deployment permits them.
LEGACY_ALGORITHMS = (Algorithm.ECDSA_SHA_256, Algorithm.EDDSA)

MIN_RSA_BITS = 2048

#: Names from the COSE registry, for each algorithm that a release can have enrolled.
_NAMES = {
    Algorithm.ECDSA_SHA_256: "ES256",
    Algorithm.EDDSA: "EdDSA",
    Algorithm.ECDSA_SHA_384: "ES384",
    Algorithm.ECDSA_SHA_512: "ES512",
    Algorithm.RSASSA_PSS_SHA_256: "PS256",
    Algorithm.RSASSA_PSS_SHA_384: "PS384",
    Algorithm.RSASSA_PSS_SHA_512: "PS512",
    Algorithm.ML_DSA_44: "ML-DSA-44",
    Algorithm.ML_DSA_65: "ML-DSA-65",
    Algorithm.ML_DSA_87: "ML-DSA-87",
    Algorithm.RSASSA_PKCS1_v1_5_SHA_256: "RS256",
    Algorithm.RSASSA_PKCS1_v1_5_SHA_384: "RS384",
    Algorithm.RSASSA_PKCS1_v1_5_SHA_512: "RS512",
}

#: Names of the algorithms that a new passkey should not use. A present passkey continues to work.
REPLACEMENT_RECOMMENDED = frozenset({"ES256", "EdDSA"})


def _curve(curve: type) -> Callable[[Any], bool]:
    return lambda key: isinstance(key, EllipticCurvePublicKey) and isinstance(key.curve, curve)


#: The key that WebAuthn section 5.8.5 requires for each algorithm. The webauthn package does not check it.
_KEYS: dict[int, Callable[[Any], bool]] = {
    Algorithm.ECDSA_SHA_256: _curve(SECP256R1),
    Algorithm.ECDSA_SHA_384: _curve(SECP384R1),
    Algorithm.EDDSA: lambda key: isinstance(key, Ed25519PublicKey),
    Algorithm.RSASSA_PKCS1_v1_5_SHA_256: lambda key: isinstance(key, RSAPublicKey) and key.key_size >= MIN_RSA_BITS,
    Algorithm.ML_DSA_44: lambda key: isinstance(key, MLDSA44PublicKey),
    Algorithm.ML_DSA_65: lambda key: isinstance(key, MLDSA65PublicKey),
    Algorithm.ML_DSA_87: lambda key: isinstance(key, MLDSA87PublicKey),
}


def algorithm_name(public_key: bytes) -> str:
    """Name the algorithm of a stored key, or return ``unknown``: a damaged key must stay visible."""
    try:
        return _NAMES.get(decode_credential_public_key(public_key).alg, "unknown")
    except Exception:
        return "unknown"


def describe_algorithms(numbers: Iterable[int]) -> str:
    return ", ".join(_NAMES.get(number, "unknown") for number in numbers)


def check_new_key(public_key: bytes, offered: Collection[int]) -> None:
    """Refuse a new key whose algorithm was not offered, or that does not match its algorithm.

    The text of the ``ValueError`` is for the log and not for the person.
    """
    name = algorithm_name(public_key)
    try:
        decoded = decode_credential_public_key(public_key)
        permitted = decoded.alg in offered
        matches = permitted and _KEYS[decoded.alg](decoded_public_key_to_cryptography(decoded))
    except Exception:
        # The packages raise many types for a key that is not valid.
        raise ValueError(f"the {name} key cannot be read") from None
    if not permitted:
        raise ValueError(f"the algorithm {name} was not offered")
    if not matches:
        raise ValueError(f"the key does not match the algorithm {name}")
