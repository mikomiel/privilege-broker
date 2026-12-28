#!/usr/bin/env bash
# Trial of an update from the newest public release to this source tree, with real systemd and Podman,
# as root on a DISPOSABLE host:
#   release_trial.sh --this-host-is-disposable
# It changes the host and does not clean up. Use a new host for each trial, also not one of another trial.
# It needs Podman, Python with venv, curl, script (util-linux) and the network.
# PRIVILEGE_BROKER_PREVIOUS_VERSION=X.Y.Z names a public release from 0.14.0 on, without a call to the GitHub API.
set -euo pipefail

# The functions for the host, the substitutes and the updater.
# shellcheck source=scripts/updater_trial.sh
source "$(dirname "$0")/updater_trial.sh"

REPOSITORY=mikomiel/privilege-broker
FILES=$TRIAL/previous

get() { curl --fail --location --silent --show-error --retry 5 --retry-all-errors --max-time 300 "$@"; }

install_cosign() { # As in docs/updater.md.
    local arch hash
    case $(uname -m) in
    x86_64) arch=amd64 hash=51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe ;;
    aarch64) arch=arm64 hash=c84ae4e7cf6e53144927a255cc74f160d737d916332d2e78eec681ec33b90977 ;;
    *) fail "no cosign for $(uname -m)" ;;
    esac
    get --output "$TRIAL/cosign" "https://github.com/sigstore/cosign/releases/download/v3.1.7/cosign-linux-$arch"
    echo "$hash  $TRIAL/cosign" | sha256sum --check --strict -
    install -m 0755 "$TRIAL/cosign" "$COSIGN"
}

get_previous() { # The files of the release, and the digest that its release workflow signed.
    local name
    install -d "$FILES"
    for name in SHA256SUMS "privilege_broker-$PREVIOUS-py3-none-any.whl" "privilege_broker-$PREVIOUS.tar.gz"; do
        get --output "$FILES/$name" "https://github.com/$REPOSITORY/releases/download/v$PREVIOUS/$name"
        [ "$name" = SHA256SUMS ] ||
            (cd "$FILES" && grep -F "  $name" SHA256SUMS | sha256sum --check --strict -)
    done
    tar -xzf "$FILES/privilege_broker-$PREVIOUS.tar.gz" -C "$FILES" --no-same-owner --strip-components=1 \
        "privilege_broker-$PREVIOUS/examples/updater"
    "$COSIGN" verify-attestation --type slsaprovenance1 \
        --certificate-identity "https://github.com/$REPOSITORY/.github/workflows/release.yml@refs/tags/v$PREVIOUS" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com \
        "$IMAGE:$PREVIOUS" >"$FILES/statements"
    python3 - "$FILES/statements" "$IMAGE" >"$TRIAL/digest-$PREVIOUS" <<'PY'
import base64, json, sys

with open(sys.argv[1]) as statements:
    payloads = [json.loads(base64.b64decode(json.loads(line)["payload"])) for line in statements]
subjects = [subject for payload in payloads for subject in payload["subject"]]
(digest,) = {subject["digest"]["sha256"] for subject in subjects if subject["name"] == sys.argv[2]}
print(f"sha256:{digest}")
PY
}

install_updater() { # As in "Install the updater" of docs/updater.md.
    local new="$LIB-releases/$PREVIOUS"
    mkdir -p "$new"
    python3 -m venv --clear "$new"
    "$new/bin/pip" install --quiet --no-deps --no-index "$FILES/privilege_broker-$PREVIOUS-py3-none-any.whl"
    touch "$new/complete"
    ln -sT "$new" "$LIB"
    [ "$("$LIB/bin/privilege-broker-updater" --version)" = "$PREVIOUS" ] || fail "the updater is not $PREVIOUS"
}

substitute_the_candidates() { # Only their exact calls go to the substitute, each other call to the real cosign.
    mv "$COSIGN" "$TRIAL/cosign-real"
    touch "$TRIAL/attested"
    make_substitutes
    mv "$COSIGN" "$TRIAL/cosign-substitute"
    cat >"$COSIGN" <<'SH'
#!/bin/sh
trial=/var/lib/privilege-broker-trial
if grep -Fxq -- "$*" "$trial/attested"; then exec "$trial/cosign-substitute" "$@"; fi
exec "$trial/cosign-real" "$@"
SH
    chmod 0755 "$COSIGN"
    "$COSIGN" version | grep -F v3.1.7 || fail "the real cosign does not answer"
}

write_data() { # A first admin with a passkey of a software authenticator, and a request that its agent cancels.
    podman exec -i privilege-broker python - <<'PY'
import hashlib, json, os, secrets, urllib.request
from base64 import urlsafe_b64encode

import cbor2
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ORIGIN = os.environ["PVE_BROKER_ORIGIN"]
AGENT = {"X-Pve-Broker-Mtls-Identity": "agent-demo", "X-Pve-Broker-Mtls-Source-Ip": "127.0.0.1"}


def call(path, body=None, headers=None):
    data = None if body is None else json.dumps(body).encode()
    headers = {"Content-Type": "application/json", **(headers or {})}
    request = urllib.request.Request(f"http://127.0.0.1:8940/v1/broker/{path}", data, headers)
    with urllib.request.urlopen(request, timeout=30) as reply:
        return json.load(reply)


def encode(data):
    return urlsafe_b64encode(data).rstrip(b"=").decode()


key = {"X-Broker-Enrollment-Key": os.environ["PVE_BROKER_ENROLLMENT_KEY"]}
enrollment = "enrollments/" + call("enrollments", {"operator": "trial-admin"}, key)["enrollment_id"]
challenge = call(f"{enrollment}/options")["challenge"]
client = json.dumps({"type": "webauthn.create", "challenge": challenge, "origin": ORIGIN, "crossOrigin": False})
point = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
cose = {1: 2, 3: -7, -1: 1, -2: point.x.to_bytes(32, "big"), -3: point.y.to_bytes(32, "big")}
ident = secrets.token_bytes(32)
data = hashlib.sha256(os.environ["PVE_BROKER_RP_ID"].encode()).digest() + b"\x45" + bytes(4 + 16)
data += len(ident).to_bytes(2, "big") + ident + cbor2.dumps(cose)
attestation = cbor2.dumps({"fmt": "none", "authData": data, "attStmt": {}})
response = {"clientDataJSON": encode(client.encode()), "attestationObject": encode(attestation)}
credential = {"id": encode(ident), "rawId": encode(ident), "type": "public-key", "response": response}
call(f"{enrollment}/complete", {"credential": credential}, {"Origin": ORIGIN})

public = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
body = {"action": "ct.reboot", "ct_id": 9001, "reason": "release trial", "requester": "trial"}
request = call("requests", body | {"ssh_public_key": public.decode()}, AGENT)["request_id"]
call(f"requests/{request}/cancel", {}, AGENT)
PY
}

records() { # What the running version has of write_data, and its lease key. An empty table is a failure.
    podman exec -i privilege-broker python - <<'PY'
import json, os, sqlite3, urllib.request

AGENT = {"X-Pve-Broker-Mtls-Identity": "agent-demo", "X-Pve-Broker-Mtls-Source-Ip": "127.0.0.1"}
database = sqlite3.connect(f"file:{os.environ['PVE_BROKER_DATABASE']}?mode=ro", uri=True)


def show(name, rows):
    if not rows:
        raise SystemExit(f"no {name}")
    print(name, rows)
    return rows


def get(path):
    request = urllib.request.Request(f"http://127.0.0.1:8940/v1/broker/{path}", headers=AGENT)
    with urllib.request.urlopen(request, timeout=30) as reply:
        return json.load(reply)


# As ACTIVE_PASSKEYS in core/passkeys.py: a passkey without its record or its admin has no authority.
query = """
    SELECT p.credential_id, p.operator, a.admin_id, a.display_name, hex(a.user_handle), hex(p.public_key)
    FROM broker_passkeys p
    JOIN broker_passkey_records r ON r.credential_id = p.credential_id AND r.revoked_at IS NULL
    JOIN broker_admins a ON a.admin_id = r.admin_id AND a.removed_at IS NULL
"""
show("active passkeys", database.execute(query).fetchall())
((request,),) = database.execute("SELECT request_id FROM broker_requests").fetchall()
query = "SELECT created_at, event, summary FROM broker_audit_events WHERE request_id = ? ORDER BY rowid"
show("audit", database.execute(query, (request,)).fetchall())
view = get(f"requests/{request}")
show("request", [view[name] for name in ("request_id", "status", "digest", "ssh_fingerprint")])
show("lease key", sorted(get("lease-public-key").items()))
PY
}

expect_release() { # VERSION SCHEMA. It runs open with this schema and has the data of the previous release.
    echo "$2" >"$TRIAL/schema"
    expect_open "$1"
    records >"$TRIAL/records-now" || fail "$1 does not have the data"
    diff "$TRIAL/records" "$TRIAL/records-now" || fail "$1 has other data"
    echo "ok: $1 has the data and the lease key, schema step $2"
}

if [ "$*" != --this-host-is-disposable ]; then
    fail "read the first lines of this script. It replaces a broker, so it needs --this-host-is-disposable"
fi
refuse_a_used_host
[ ! -e "$LIB-releases" ] || fail "$LIB-releases exists: this is not a new host"
PREVIOUS=${PRIVILEGE_BROKER_PREVIOUS_VERSION:-$(get "https://api.github.com/repos/$REPOSITORY/releases/latest" |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["tag_name"].removeprefix("v"))')}
[[ $PREVIOUS =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "not a version: $PREVIOUS"
cat <<TEXT
This trial updates the public release $PREVIOUS to this source tree. Of $PREVIOUS, all is real: the image,
its attestation, the updater, the sample files and the database.
It replaces only for the candidates, which are not published:
- the releases: local images 90.0.2 and 90.0.4 from this clone, for one platform. 90.0.4 is never ready
- the registry: a file server on 127.0.0.1:5000, from which Podman pulls them
- cosign: a program that accepts only their calls. NO signature of a candidate is checked here
TEXT
podman --version && systemctl --version

step "Install the public release $PREVIOUS as its guide says, and write data with it"
install -d -m 0700 "$TRIAL"
install_cosign
get_previous
podman pull --quiet "$IMAGE@$(cat "$TRIAL/digest-$PREVIOUS")"
write_settings "$IMAGE@$(cat "$TRIAL/digest-$PREVIOUS")"
printf '%s\n' PVE_BROKER_ENROLLMENT_ENABLED=true 'PVE_BROKER_MTLS_CLIENTS_JSON={"agent-demo": "127.0.0.1"}' \
    >>/etc/privilege-broker/broker.env
install_updater
start_service "$IMAGE@$(cat "$TRIAL/digest-$PREVIOUS")" "$FILES/examples/updater"
approve "$PREVIOUS"
"$LIB/bin/privilege-broker-updater" check --pin "$PIN" --container privilege-broker --no-release-notice
write_data
records | tee "$TRIAL/records"
before=$(schema)
expect_release "$PREVIOUS" "$before"

step "Build the candidates from this source tree"
substitute_the_candidates
build_release 90.0.2
build_never_ready 90.0.4
start_registry
candidate=$(podman run --rm --entrypoint python localhost/updater-trial:base -c \
    'from privilege_broker.core.migrations import STEPS; print(len(STEPS))')

step "A setting that the candidate refuses: $PREVIOUS does not stop"
approve 90.0.2
expect_refused_setting "$PREVIOUS"

step "A candidate that changes the schema and is never ready: the return to $PREVIOUS (5 minutes)"
approve 90.0.4
echo "$candidate" >"$TRIAL/schema" # The candidate on trial has one step more.
systemctl start --no-block "$UPDATER"
wait_for 180 new_schema_in_trial
expect_failure "the earlier version runs again with its database"
expect_release "$PREVIOUS" "$before"

step "The update from $PREVIOUS to the candidate with one command"
approve_in_terminal 90.0.2 y || fail "the approved update failed"
expect_message "Updated: 90.0.2 runs."
expect_release 90.0.2 "$candidate"
echo "TRIAL PASSED"
