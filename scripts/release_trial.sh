#!/usr/bin/env bash
# Trial of an update from the newest public release to this source tree, with real systemd and Podman,
# as root on a DISPOSABLE host:
#   release_trial.sh --this-host-is-disposable
# It changes the host and does not clean up. Use a new host for each trial, also not one of another trial.
# It needs Podman, Python with venv, curl, script (util-linux) and the network.
# PRIVILEGE_BROKER_PREVIOUS_VERSION=X.Y.Z names a public release from 0.14.0 on, in place of the newest one.
# It uses the public GitHub API without a login, which has a limit of calls for each address. To avoid these calls,
# also give PRIVILEGE_BROKER_PREVIOUS_ATTESTATIONS=DIRECTORY with the reply of the API for each file as HASH.json.
# cosign checks these replies too, so the directory needs no trust.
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
    local file wheel sdist
    wheel=$FILES/privilege_broker-$PREVIOUS-py3-none-any.whl
    sdist=$FILES/privilege_broker-$PREVIOUS.tar.gz
    install -d "$FILES"
    for file in "$wheel" "$sdist"; do
        get --output "$file" "https://github.com/$REPOSITORY/releases/download/v$PREVIOUS/${file##*/}"
    done
    # Root runs the wheel and the units of the sdist, so both must pass first, with the check of "self-upgrade":
    # cosign must accept a statement from the public GitHub API that has the hash and the name of the file, signed
    # by the release workflow of exactly this tag. A changed file has no statement: the API answers with 404.
    python3 -I -B - "$SOURCE" "$PREVIOUS" "${PRIVILEGE_BROKER_PREVIOUS_ATTESTATIONS:-}" "$wheel" "$sdist" <<'PY' ||
import json, sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from privilege_broker import updater_files

directory = sys.argv[3]


def saved_bundles(digest, path):
    path.write_bytes(Path(directory, f"{digest}.json").read_bytes())  # _verify removes this file.
    return [entry["bundle"] for entry in json.loads(path.read_bytes())["attestations"]]


try:
    for path in sys.argv[4:]:
        get_bundles = saved_bundles if directory else updater_files._downloaded_bundles
        updater_files._verify(Path(path), sys.argv[2], get_bundles, [])
except updater_files.UpdaterError as exc:
    sys.exit(str(exc))
PY
        fail "$PREVIOUS has no verified provenance. After status 403 or 429 (limit of the GitHub API), try later"
    tar -xzf "$sdist" -C "$FILES" --no-same-owner --strip-components=1 "privilege_broker-$PREVIOUS/examples/updater"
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
    # It prints only the ID of the request.
    podman exec -i privilege-broker python - <<'PY'
import hashlib, json, os, secrets, urllib.request, uuid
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
data = hashlib.sha256(os.environ["PVE_BROKER_RP_ID"].encode()).digest() + b"\x45"
data += (7).to_bytes(4, "big") + bytes(16)  # A signature counter that is not 0 shows a reset.
data += len(ident).to_bytes(2, "big") + ident + cbor2.dumps(cose)
attestation = cbor2.dumps({"fmt": "none", "authData": data, "attStmt": {}})
response = {"clientDataJSON": encode(client.encode()), "attestationObject": encode(attestation)}
credential = {"id": encode(ident), "rawId": encode(ident), "type": "public-key", "response": response}
call(f"{enrollment}/complete", {"credential": credential}, {"Origin": ORIGIN})

public = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
body = {"action": "ct.reboot", "ct_id": 9001, "reason": "release trial", "requester": "trial"}
body["self_reported_hostname"] = "trial-host"
body["ssh_public_key"] = public.decode()
request = call("requests", body, AGENT | {"Idempotency-Key": str(uuid.uuid4())})["request_id"]
call(f"requests/{request}/cancel", {}, AGENT)
print(request)
PY
}

records() { # REQUEST. The database of the running version, and what it answers about this request and its lease key.
    podman exec -i privilege-broker python - "$1" <<'PY'
import json, os, sqlite3, sys, urllib.request

AGENT = {"X-Pve-Broker-Mtls-Identity": "agent-demo", "X-Pve-Broker-Mtls-Source-Ip": "127.0.0.1"}
SKIPPED = {
    "broker_readiness",  # Each readiness check writes its time.
    "broker_event_totals",  # The totals grow with each event. The events themselves are compared.
}
database = sqlite3.connect(f"file:{os.environ['PVE_BROKER_DATABASE']}?mode=ro", uri=True)


def get(path):
    request = urllib.request.Request(f"http://127.0.0.1:8940/v1/broker/{path}", headers=AGENT)
    with urllib.request.urlopen(request, timeout=30) as reply:
        return json.load(reply)


def rows(table):  # Each value with its storage type: a BLOB is printed as hex, so it can look like a TEXT.
    columns = [column[0] for column in database.execute(f'SELECT * FROM "{table}" LIMIT 0').description]
    fields = ", ".join(f'typeof("{column}"), "{column}"' for column in columns)
    found = database.execute(f'SELECT {fields} FROM "{table}"')
    return [dict(zip(columns, zip(row[::2], row[1::2]))) for row in found]


# The tables sqlite_* belong to SQLite.
query = "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
names = {name for (name,) in database.execute(query)} - SKIPPED
data = {name: rows(name) for name in sorted(names)}
view = get(f"requests/{sys.argv[1]}")
data["answer: request"] = [{name: view[name] for name in ("request_id", "status", "digest", "ssh_fingerprint")}]
data["answer: lease key"] = [get("lease-public-key")]
print(json.dumps(data, default=bytes.hex))
PY
}

compare() { # OLD NEW. Each old row must be there with each old column. A new table, row or column is no failure.
    # The log of CI is public, so it gets the names of tables and columns, but no value.
    python3 - "$1" "$2" <<'PY'
import json, sys

old, new = (json.load(open(path)) for path in sys.argv[1:])
for name in ("passkeys", "passkey_records", "admins", "requests", "audit_events"):
    if not old.get(f"broker_{name}"):
        sys.exit(f"broker_{name} has no row to compare")
lost = 0
for table, rows in old.items():
    found = [row.items() for row in new.get(table, [])]
    for row in rows:
        if not any(row.items() <= other for other in found):
            lost += 1
            columns = [item[0] for item in row.items() if not any(item in other for other in found)]
            print(f"{table}: a row is lost or changed, columns {columns}")
    if rows:
        print(f"{table}: {len(rows)} rows with {len(rows[0])} columns compared")
sys.exit(lost > 0)
PY
}

expect_release() { # VERSION SCHEMA. It runs open with this schema and has the data of the previous release.
    echo "$2" >"$TRIAL/schema"
    expect_open "$1"
    records "$(cat "$TRIAL/request")" >"$TRIAL/records-now" || fail "$1 does not have the data"
    compare "$TRIAL/records" "$TRIAL/records-now" || fail "$1 has other data"
    echo "ok: $1 has the data and the lease key, schema step $2"
}

if [ "$*" != --this-host-is-disposable ]; then
    fail "read the first lines of this script. It replaces a broker, so it needs --this-host-is-disposable"
fi
refuse_a_used_host
[ ! -e "$LIB-releases" ] || fail "$LIB-releases exists: this is not a new host"
PREVIOUS=${PRIVILEGE_BROKER_PREVIOUS_VERSION:-}
if [ -z "$PREVIOUS" ]; then
    LATEST=$(get "https://api.github.com/repos/$REPOSITORY/releases/latest") ||
        fail "the newest release is not known. With status 403, the calls of this address without a login are used up:" \
            "try again in one hour, or name the release in PRIVILEGE_BROKER_PREVIOUS_VERSION"
    PREVIOUS=$(python3 -c 'import json, sys; print(json.load(sys.stdin)["tag_name"].removeprefix("v"))' <<<"$LATEST")
fi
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
write_data >"$TRIAL/request"
records "$(cat "$TRIAL/request")" >"$TRIAL/records"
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
