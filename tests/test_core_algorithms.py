"""A new passkey must have an offered algorithm and the right key; a present one keeps working."""

from __future__ import annotations

import logging

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from test_pve_webauthn import SoftwareAuthenticator, begin_approval, begin_enrollment, service  # noqa: F401
from webauthn.helpers import encode_cbor

from privilege_broker.core.algorithms import PASSKEY_ALGORITHMS, algorithm_name, check_new_key
from privilege_broker.core.canonical import b64encode
from privilege_broker.core.passkeys import BrokerPasskey

UNSUPPORTED = "this authenticator cannot be used; use another authenticator"


def _short_rsa_key() -> rsa.RSAPrivateKey:
    """Return a fixed test key of 2047 bits, one below the limit."""
    p, q = 2**1023 + 1155, 2**1023 + 1493
    d = pow(65537, -1, (p - 1) * (q - 1))
    public = rsa.RSAPublicNumbers(65537, p * q)
    return rsa.RSAPrivateNumbers(p, q, d, d % (p - 1), d % (q - 1), pow(q, -1, p), public).private_key()


KEYS = {
    "ES256": lambda: ec.generate_private_key(ec.SECP256R1()),
    "ES384": lambda: ec.generate_private_key(ec.SECP384R1()),
    "EdDSA": Ed25519PrivateKey.generate,
    "RS256": lambda: rsa.generate_private_key(65537, 2048),
    "RS256-2047": _short_rsa_key,
    "ML-DSA-44": mldsa.MLDSA44PrivateKey.generate,
    "ML-DSA-65": mldsa.MLDSA65PrivateKey.generate,
    "ML-DSA-87": mldsa.MLDSA87PrivateKey.generate,
}
NUMBERS = {
    "ES256": -7,
    "ES384": -35,
    "EdDSA": -8,
    "RS256": -257,
    "RS256-2047": -257,
    "ML-DSA-44": -48,
    "ML-DSA-65": -49,
    "ML-DSA-87": -50,
}
OFFERED = ("ML-DSA-87", "ML-DSA-65", "ML-DSA-44", "RS256", "ES256", "EdDSA")


def _bytes(number: int) -> bytes:
    return number.to_bytes((number.bit_length() + 7) // 8, "big")


class Authenticator(SoftwareAuthenticator):
    """A software authenticator with a real key of any algorithm. *label* changes only the stated algorithm."""

    def __init__(self, name: str, label: int | None = None) -> None:
        super().__init__()
        self.key, self.label = KEYS[name](), label or NUMBERS[name]

    def cose_key(self) -> dict:
        public = self.key.public_key()
        if isinstance(public, ec.EllipticCurvePublicKey):
            numbers, size = public.public_numbers(), public.key_size // 8
            curve = {256: 1, 384: 2}[public.key_size]
            x, y = (number.to_bytes(size, "big") for number in (numbers.x, numbers.y))
            return {1: 2, 3: self.label, -1: curve, -2: x, -3: y}
        if isinstance(public, rsa.RSAPublicKey):
            return {1: 3, 3: self.label, -1: _bytes(public.public_numbers().n), -2: _bytes(65537)}
        if isinstance(self.key, Ed25519PrivateKey):
            return {1: 1, 3: self.label, -1: 6, -2: public.public_bytes_raw()}
        return {1: 7, 3: self.label, -1: public.public_bytes_raw()}

    def sign(self, data: bytes) -> bytes:
        if isinstance(self.key, ec.EllipticCurvePrivateKey):
            digest = hashes.SHA384() if self.key.key_size == 384 else hashes.SHA256()
            return self.key.sign(data, ec.ECDSA(digest))
        if isinstance(self.key, rsa.RSAPrivateKey):
            return self.key.sign(data, PKCS1v15(), hashes.SHA256())
        return self.key.sign(data)


def _register(client, authenticator, **changes):
    enrollment_id, challenge = begin_enrollment(client)
    credential = authenticator.credential(challenge, registration=True, count=0, **changes)
    return client.post(f"/v1/broker/enrollments/{enrollment_id}/complete", json={"credential": credential})


def _approve(client, authenticator) -> None:
    request_id, challenge = begin_approval(client)
    credential = authenticator.credential(challenge)
    approved = client.post(f"/v1/broker/requests/{request_id}/approval", json={"credential": credential})
    assert approved.json() == {"status": "approved"}


def _sign_in(client, authenticator) -> None:
    opened = client.post("/v1/operator/session/options").json()
    credential = authenticator.credential(opened["options"]["challenge"], count=2)
    body = {"challenge_id": opened["challenge_id"], "credential": credential}
    assert client.post("/v1/operator/session", json=body).status_code == 200


@pytest.mark.parametrize("name", OFFERED)
def test_passkey_of_each_offered_algorithm_enrolls_approves_and_signs_in(service, name) -> None:  # noqa: F811
    client, store = service
    authenticator = Authenticator(name)
    assert _register(client, authenticator).json() == {"status": "enrolled", "operator": "operator-demo"}
    assert algorithm_name(store.list_passkeys()[0].public_key) == name
    _approve(client, authenticator)
    _sign_in(client, authenticator)


@pytest.mark.parametrize(
    ("name", "label", "reason"),
    [
        ("ES384", None, "the algorithm ES384 was not offered"),
        ("ES256", -999, "the algorithm unknown was not offered"),
        ("ES384", -7, "the key does not match the algorithm ES256"),
        ("RS256-2047", None, "the key does not match the algorithm RS256"),
        ("RS256", -7, "the key does not match the algorithm ES256"),
        ("ES256", -257, "the key does not match the algorithm RS256"),
        ("ES256", -8, "the key does not match the algorithm EdDSA"),
        ("ES256", -48, "the key does not match the algorithm ML-DSA-44"),
        ("ES256", -49, "the key does not match the algorithm ML-DSA-65"),
        ("ES256", -50, "the key does not match the algorithm ML-DSA-87"),
        ("ML-DSA-65", -50, "the ML-DSA-87 key cannot be read"),
    ],
)
def test_other_key_is_refused_before_anything_is_stored(service, caplog, name, label, reason) -> None:  # noqa: F811
    client, store = service
    with caplog.at_level(logging.WARNING, logger="privilege_broker"):
        refused = _register(client, Authenticator(name, label))
    assert (refused.status_code, refused.json()) == (409, {"detail": UNSUPPORTED, "code": "passkey_refused"})
    assert f"passkey registration refused: {reason}" in caplog.messages
    assert not store.has_passkey()
    assert store.connection.execute("SELECT COUNT(*) FROM broker_passkey_records").fetchone()[0] == 0
    # The enrollment stays open for another authenticator.
    assert _register(client, Authenticator("ES256")).status_code == 200


def test_registration_without_a_readable_key_gets_the_general_text(service) -> None:  # noqa: F811
    client, _ = service
    enrollment_id, _ = begin_enrollment(client)
    for value in (None, "", b64encode(b"\xff"), b64encode(encode_cbor({"fmt": "none"}))):
        challenge = client.get(f"/v1/broker/enrollments/{enrollment_id}/options").json()["challenge"]
        credential = Authenticator("ES256").credential(challenge, registration=True, count=0)
        credential["response"]["attestationObject"] = value
        refused = client.post(f"/v1/broker/enrollments/{enrollment_id}/complete", json={"credential": credential})
        assert (refused.status_code, refused.json()["detail"]) == (409, "passkey registration verification failed")


@pytest.mark.parametrize("name", ["ES384", "RS256-2047"])
def test_present_passkey_that_a_registration_would_refuse_continues_to_work(service, name) -> None:  # noqa: F811
    client, store = service
    authenticator = Authenticator(name)
    key = encode_cbor(authenticator.cose_key())
    with pytest.raises(ValueError):
        check_new_key(key, PASSKEY_ALGORITHMS)
    store.add_passkey(BrokerPasskey(b64encode(authenticator.credential_id), "operator-demo", key, 0))
    _approve(client, authenticator)
    _sign_in(client, authenticator)


def test_check_of_an_algorithm_that_is_not_offered_yet() -> None:
    offered = (*PASSKEY_ALGORITHMS, NUMBERS["ES384"])
    check_new_key(encode_cbor(Authenticator("ES384").cose_key()), offered)
    with pytest.raises(ValueError, match="does not match the algorithm ES384"):
        check_new_key(encode_cbor(Authenticator("ES256", NUMBERS["ES384"]).cose_key()), offered)
    for key in (b"", b"\xff", encode_cbor([1])):
        with pytest.raises(ValueError, match="the unknown key cannot be read"):
            check_new_key(key, offered)
