"""Authenticator data must have a limited size and the accepted CBOR form."""

from __future__ import annotations

import hashlib

import cbor2
import pytest
from test_pve_webauthn import ORIGIN, RP_ID, SoftwareAuthenticator
from webauthn.helpers import base64url_to_bytes, parse_authenticator_data

from privilege_broker.core import authenticator_data
from privilege_broker.core.authenticator_data import MAX_FIELD_BYTES, check_assertion, check_registration
from privilege_broker.core.canonical import b64encode
from privilege_broker.core.passkeys import BrokerPasskey
from privilege_broker.pve.service import WebAuthnAssertionVerifier, WebAuthnRegistrationVerifier

#: A known wrong EdDSA key: the head of the map says three pairs and four follow.
WRONG_EDDSA_KEY = bytes.fromhex("a301634f4b500327206745643235353139215820") + bytes(range(32))


def _authenticator_data(flags: int, rest: bytes) -> bytes:
    return hashlib.sha256(RP_ID.encode()).digest() + bytes([flags]) + bytes(4) + rest


def _credential_data(key: bytes, credential_id: bytes = b"demo") -> bytes:
    return bytes(16) + len(credential_id).to_bytes(2, "big") + credential_id + key


def _assertion(data: bytes) -> dict:
    return {"response": {"authenticatorData": b64encode(data)}}


def _registration(document: object) -> dict:
    data = document if isinstance(document, bytes) else cbor2.dumps(document)
    return {"response": {"attestationObject": b64encode(data)}}


def _check_extensions(extensions: bytes) -> None:
    check_assertion(_assertion(_authenticator_data(0x81, extensions)))


def _string(head: str, length: int) -> bytes:
    return bytes.fromhex(head) + bytes(length)


@pytest.mark.parametrize(
    "extensions",
    [
        bytes.fromhex(item)
        for item in (
            "a0",
            "a1616101",
            "00",
            "17",
            "1818",
            "18ff",
            "190100",
            "19ffff",
            "1a00010000",
            "1affffffff",
            "1b0000000100000000",
            "3818",
            "f4",
            "f5",
            "f6",
            "f7",
            "8181818100",
            # The bytes of a string are not heads.
            "43c01cff",
        )
    ]
    + [bytes.fromhex("9818") + bytes(24), bytes.fromhex("b818") + bytes(48)]
    + [
        _string("57", 23),
        _string("5818", 24),
        _string("58ff", 255),
        _string("590100", 256),
    ],
    ids=lambda data: f"{data[:9].hex()}-{len(data)}",
)
def test_canonical_form_is_accepted(extensions) -> None:
    _check_extensions(extensions)


@pytest.mark.parametrize("data", [_string("59ffff", 65535), _string("5a00010000", 65536)], ids=["2", "4"])
def test_scan_skips_a_long_string(data) -> None:
    # These strings are above the size limit of a field, so only the scan reads them.
    authenticator_data._scan(data)


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (item, reason)
        for reason, items in {
            "tag": ["c000", "d9fde800", "a0c000", "81c000"],
            "indefinite length or reserved": [
                "1f", "3f", "5fff", "7fff", "9fff", "bfff", "1c", "3d", "5e", "7c", "9d", "be",
            ],
            "float or simple value": [
                "f90000", "fa00000000", "fb0000000000000000", "e0", "f3", "f820", "f8ff", "ff", "fc",
            ],
            "shortest form": [
                "1817", "1900ff", "1a0000ffff", "1b00000000ffffffff", "3817", "3900ff", "5800", "7800", "980100",
                "b800",
            ],
            "truncated CBOR head": ["18", "1900", "1a000000", "1b00000000000000", "58", "99ff"],
            "truncated CBOR string": ["41", "624f", "5818" + "00" * 23, "590100", "5bffffffffffffffff"],
        }.items()
        for item in items
    ],
)  # fmt: skip
def test_other_form_is_refused(data, reason) -> None:
    with pytest.raises(ValueError, match=reason):
        _check_extensions(bytes.fromhex(data))


@pytest.mark.parametrize("flags", [0x41, 0xC1])
def test_scan_starts_after_the_credential_id(flags) -> None:
    credential_id = bytes.fromhex("c000ffff")
    check_assertion(_assertion(_authenticator_data(flags, _credential_data(b"\xa0", credential_id))))
    # A tag as the first byte of the key, and a tag after the key.
    for key in (bytes.fromhex("c0a0"), bytes.fromhex("a0c000")):
        with pytest.raises(ValueError, match="CBOR tag"):
            check_assertion(_assertion(_authenticator_data(flags, _credential_data(key))))


def test_long_credential_id_is_skipped() -> None:
    # The length needs both of its bytes, and no byte of the ID is a head.
    data = _authenticator_data(0x41, _credential_data(b"\xa0", b"\xff" * 256))
    check_assertion(_assertion(data))
    check_registration(_registration({"authData": data}))


@pytest.mark.parametrize(
    "data",
    [
        b"",
        bytes(36),
        _authenticator_data(0x41, b""),
        _authenticator_data(0x41, bytes(17)),
        _authenticator_data(0x41, bytes(16) + b"\x00\x05demo"),
    ],
    ids=["empty", "no-counter", "no-credential-data", "no-id-length", "short-id"],
)
def test_short_authenticator_data_is_refused(data) -> None:
    with pytest.raises(ValueError, match="too short"):
        check_assertion(_assertion(data))
    with pytest.raises(ValueError, match="too short"):
        check_registration(_registration({"authData": data}))


def test_credential_of_the_software_authenticator_is_accepted() -> None:
    authenticator = SoftwareAuthenticator()
    check_assertion(authenticator.credential("demo"))
    check_registration(authenticator.credential("demo", registration=True))


def test_wrong_eddsa_map_is_accepted() -> None:
    data = _authenticator_data(0x45, _credential_data(WRONG_EDDSA_KEY))
    check_assertion(_assertion(data))
    check_registration(_registration({"authData": data}))
    key = parse_authenticator_data(data).attested_credential_data.credential_public_key
    assert key == b"\xa4" + WRONG_EDDSA_KEY[1:]


@pytest.mark.parametrize(
    ("document", "reason"),
    [
        ({"authData": _authenticator_data(1, b""), "attStmt": cbor2.CBORTag(65000, 1)}, "CBOR tag"),
        (cbor2.dumps({"authData": _authenticator_data(1, b"")}) + bytes.fromhex("c000"), "CBOR tag"),
        (b"", "not CBOR"),
        (b"\xa1", "not CBOR"),
        (b"\xa2\x00\x00\x00\x00", "not CBOR"),
        ([], "no authenticator data"),
        ({}, "no authenticator data"),
        ({"authData": "0" * 37}, "no authenticator data"),
    ],
)
def test_other_attestation_object_is_refused(document, reason) -> None:
    with pytest.raises(ValueError, match=reason):
        check_registration(_registration(document))


def test_attestation_object_is_scanned_before_it_is_decoded(monkeypatch) -> None:
    def fail(data):
        raise AssertionError("decoded before the scan")

    monkeypatch.setattr(authenticator_data, "parse_cbor", fail)
    with pytest.raises(ValueError, match="CBOR tag"):
        check_registration(_registration({"authData": b"", "attStmt": cbor2.CBORTag(65000, 1)}))


def test_field_at_the_size_limit_is_accepted_and_one_byte_more_is_refused() -> None:
    # A byte string with a head of 3 bytes fills the extensions or one more member.
    def assertion(size: int) -> dict:
        extensions = cbor2.dumps(bytes(size - 37 - 3))
        return _assertion(_authenticator_data(0x81, extensions))

    def registration(size: int) -> dict:
        document = {"authData": _authenticator_data(1, b""), "demo": bytes(256)}
        document["demo"] = bytes(size - len(cbor2.dumps(document)) + 256)
        return _registration(document)

    for check, build, name in (
        (check_assertion, assertion, "authenticatorData"),
        (check_registration, registration, "attestationObject"),
    ):
        accepted, refused = build(MAX_FIELD_BYTES), build(MAX_FIELD_BYTES + 1)
        assert len(base64url_to_bytes(accepted["response"][name])) == MAX_FIELD_BYTES
        assert len(base64url_to_bytes(refused["response"][name])) == MAX_FIELD_BYTES + 1
        check(accepted)
        with pytest.raises(ValueError, match=f"{name} is too large"):
            check(refused)


def test_field_is_decoded_by_the_function_of_the_library(monkeypatch) -> None:
    assert authenticator_data.base64url_to_bytes is base64url_to_bytes
    decoded = []

    def record(value):
        decoded.append(value)
        return base64url_to_bytes(value)

    monkeypatch.setattr(authenticator_data, "base64url_to_bytes", record)
    authenticator = SoftwareAuthenticator()
    assertion, registration = authenticator.credential("demo"), authenticator.credential("demo", registration=True)
    check_assertion(assertion)
    check_registration(registration)
    assert decoded == [assertion["response"]["authenticatorData"], registration["response"]["attestationObject"]]


MALFORMED = [None, "text", [], {}, {"response": None}, {"response": "text"}, {"response": {}}] + [
    {"response": {"authenticatorData": value, "attestationObject": value}} for value in (None, 1, [], "ä", "A", "")
]


@pytest.mark.parametrize("credential", MALFORMED)
def test_malformed_credential_gives_the_refusal_of_the_verification(credential) -> None:
    for check in (check_assertion, check_registration):
        with pytest.raises(ValueError):
            check(credential)
    passkey = BrokerPasskey("demo", "operator-demo", b"key", 0)
    with pytest.raises(ValueError) as assertion:
        WebAuthnAssertionVerifier(RP_ID, ORIGIN).verify(credential, b"demo", passkey)
    with pytest.raises(ValueError) as registration:
        WebAuthnRegistrationVerifier(RP_ID, ORIGIN).verify(credential, b"demo")
    assert (type(assertion.value), str(assertion.value)) == (ValueError, "passkey assertion verification failed")
    assert (type(registration.value), str(registration.value)) == (
        ValueError,
        "passkey registration verification failed",
    )


@pytest.mark.parametrize("value", [None, 1, []])
def test_field_that_is_not_text_is_not_decoded(value) -> None:
    credential = {"response": {"authenticatorData": value, "attestationObject": value}}
    for check in (check_assertion, check_registration):
        with pytest.raises(ValueError, match="credential has no"):
            check(credential)
