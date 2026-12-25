"""Refuse authenticator data that is large or has a CBOR form that is not accepted.

Refused are tags, indefinite lengths, floats, other simple values than false,
true, null and undefined, and heads that are not in the shortest form. These
rules are a part of the CTAP2 canonical CBOR encoding form. The scan reads the
heads of the items and decodes nothing. The check of a registration decodes the
attestation object after the scan. Call the check before the verification of the
credential.
"""

from __future__ import annotations

from typing import Any

from webauthn.helpers import base64url_to_bytes, parse_cbor
from webauthn.helpers.exceptions import InvalidCBORData

#: The largest decoded authenticatorData or attestationObject.
MAX_FIELD_BYTES = 16 * 1024
#: rpIdHash, flags and signCount.
_HEADER_BYTES = 37
#: Flags: the data has a credential, or it has extensions.
_HAS_CREDENTIAL = 0x40
_HAS_EXTENSIONS = 0x80

#: The smallest value for each additional information that says how many bytes follow.
_MINIMUM = {24: 24, 25: 1 << 8, 26: 1 << 16, 27: 1 << 32}
#: false, true, null and undefined.
_SIMPLE_VALUES = range(20, 24)


def check_assertion(credential: Any) -> None:
    """Raise ValueError unless the authenticator data of an assertion is acceptable."""
    _check_authenticator_data(_response_bytes(credential, "authenticatorData"))


def check_registration(credential: Any) -> None:
    """Raise ValueError unless the attestation object of a registration is acceptable."""
    data = _response_bytes(credential, "attestationObject")
    _scan(data)
    try:
        document = parse_cbor(data)
    except InvalidCBORData:
        raise ValueError("attestation object is not CBOR") from None
    auth_data = document.get("authData") if isinstance(document, dict) else None
    if not isinstance(auth_data, bytes):
        raise ValueError("attestation object has no authenticator data")
    _check_authenticator_data(auth_data)


def _response_bytes(credential: Any, name: str) -> bytes:
    """Return the bytes of one response field, decoded as the `webauthn` package does it."""
    response = credential.get("response") if isinstance(credential, dict) else None
    value = response.get(name) if isinstance(response, dict) else None
    if not isinstance(value, str):
        raise ValueError(f"credential has no {name}")
    data = base64url_to_bytes(value)
    if len(data) > MAX_FIELD_BYTES:
        raise ValueError(f"{name} is too large")
    return data


def _check_authenticator_data(data: bytes) -> None:
    """Scan the credential public key and the extensions, if the flags announce one of them."""
    if len(data) < _HEADER_BYTES:
        raise ValueError("authenticator data is too short")
    flags = data[32]
    if not flags & (_HAS_CREDENTIAL | _HAS_EXTENSIONS):
        return
    start = _HEADER_BYTES
    if flags & _HAS_CREDENTIAL:
        # AAGUID (16 bytes), length of the credential ID (2 bytes), credential ID.
        start += 18 + int.from_bytes(data[start + 16 : start + 18], "big")
        if start > len(data):
            raise ValueError("authenticator data is too short")
    _scan(data[start:])


def _scan(data: bytes) -> None:
    """Go from one CBOR head to the next to the end of *data*, without recursion.

    The items of an array or a map are the heads that follow. Only the bytes of
    a string are skipped.
    """
    position = 0
    while position < len(data):
        major, info = data[position] >> 5, data[position] & 0x1F
        position += 1
        if major == 6:
            raise ValueError("CBOR tag")
        if major == 7:
            if info not in _SIMPLE_VALUES:
                raise ValueError("CBOR float or simple value")
            continue
        if info > 27:
            raise ValueError("CBOR indefinite length or reserved head")
        value = info
        if info >= 24:
            end = position + (1 << (info - 24))
            if end > len(data):
                raise ValueError("truncated CBOR head")
            value = int.from_bytes(data[position:end], "big")
            if value < _MINIMUM[info]:
                raise ValueError("CBOR head is not in the shortest form")
            position = end
        if major in (2, 3):
            position += value
            if position > len(data):
                raise ValueError("truncated CBOR string")
