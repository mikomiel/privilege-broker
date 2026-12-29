#!/usr/bin/env bash
# Trial of the updater with real systemd and Podman, as root on a DISPOSABLE host:
#   updater_trial.sh --this-host-is-disposable before-reboot    (it restarts the host at the end)
#   updater_trial.sh --this-host-is-disposable after-reboot
#   updater_trial.sh --this-host-is-disposable without-reboot   (both parts, for a host that cannot restart)
# It changes the host and does not clean up. Use a new host for each trial.
# It needs Podman, Python with venv, curl, script (util-linux) and the network.
set -euo pipefail

SOURCE=$(realpath "$(dirname "$0")/..")
IMAGE=ghcr.io/mikomiel/privilege-broker
SERVICE=privilege-broker.service
UPDATER=privilege-broker-updater.service
TIMER=privilege-broker-updater.timer
PIN=/etc/privilege-broker/approved-image
DATA=/var/lib/privilege-broker
STATE=/var/lib/privilege-broker-updater/state.json
LIB=/usr/local/lib/privilege-broker-updater
COSIGN=/usr/local/bin/cosign
TRIAL=/var/lib/privilege-broker-trial
MAPPING=/etc/containers/registries.conf.d/privilege-broker-trial.conf
APPLY=("$LIB/bin/privilege-broker-updater" apply --pin "$PIN" --container privilege-broker
    --service "$SERVICE" --database "$DATA/broker.sqlite3")

fail() { echo "FAIL: $*" >&2; exit 1; }
step() { printf '\n== %s\n' "$*"; }
wait_for() { # SECONDS COMMAND...
    local end=$((SECONDS + $1))
    until "${@:2}"; do
        [ "$SECONDS" -lt "$end" ] || fail "not within $1 seconds: ${*:2}"
        sleep 1
    done
}

refuse_a_used_host() {
    [ "$(id -u)" = 0 ] || fail "it must run as root"
    [ -d /run/systemd/system ] || fail "systemd does not run"
    local path unit
    for path in "${PIN%/*}" "$DATA" "${STATE%/*}" "$LIB" "$COSIGN" "$TRIAL" "$MAPPING" \
        /etc/containers/systemd/privilege-broker.container; do
        if [ -e "$path" ] || [ -L "$path" ]; then fail "$path exists: this is not a new host"; fi
    done
    for unit in "$SERVICE" "$UPDATER" "$TIMER"; do
        [ "$(systemctl show --property LoadState --value "$unit")" = not-found ] || fail "$unit exists"
    done
    podman info >/dev/null || fail "podman does not work"
    if podman container exists privilege-broker; then fail "a container privilege-broker exists"; fi
    if podman image exists localhost/privilege-broker:current; then fail "an image of the service exists"; fi
}

start_registry() {
    systemd-run --quiet --unit=privilege-broker-trial-registry python3 "$TRIAL/registry.py"
    wait_for 30 curl --silent --fail --output /dev/null http://127.0.0.1:5000/v2/
}

make_substitutes() {
    install -d -m 0700 "$TRIAL" "$TRIAL/build"
    # An OCI layout has each manifest and layer under its digest, so a file server is a sufficient registry.
    cat >"$TRIAL/registry.py" <<'PY'
import http.server


class Registry(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path):
        digest = path.rpartition("/")[2].removeprefix("sha256:")
        return f"/var/lib/privilege-broker-trial/images/blobs/sha256/{digest}"

    def guess_type(self, path):
        manifest = "/manifests/" in self.path
        return "application/vnd.oci.image.manifest.v1+json" if manifest else "application/octet-stream"


http.server.ThreadingHTTPServer(("127.0.0.1", 5000), Registry).serve_forever()
PY
    install -d /etc/containers/registries.conf.d
    printf '[[registry]]\nprefix = "%s"\nlocation = "127.0.0.1:5000/privilege-broker"\ninsecure = true\n' \
        "$IMAGE" >"$MAPPING"
    # It accepts only the exact calls that build_release writes down. For a tag, it prints the statement.
    cat >"$COSIGN" <<'SH'
#!/bin/sh
[ "$*" != version ] || exit 0
cd /var/lib/privilege-broker-trial && grep -Fxq -- "$*" attested || exit 1
call=$*
statement=statement-${call##*:}
[ ! -e "$statement" ] || cat "$statement"
SH
    chmod 0755 "$COSIGN"
    podman build --quiet --tag localhost/updater-trial:base "$SOURCE"
}

build_release() { # VERSION [LINES OF A CONTAINERFILE]
    local digest call
    printf 'FROM localhost/updater-trial:base\nLABEL org.opencontainers.image.version=%s\n%s\n' "$1" "${2-}" \
        >"$TRIAL/build/Containerfile"
    podman build --quiet --tag "localhost/updater-trial:$1" "$TRIAL/build"
    podman push --quiet --digestfile "$TRIAL/digest-$1" "localhost/updater-trial:$1" "oci:$TRIAL/images:$1"
    podman rmi "localhost/updater-trial:$1" >/dev/null # The updater must pull it.
    digest=$(cat "$TRIAL/digest-$1")
    echo "verify-attestation --type slsaprovenance1 --certificate-identity https://github.com/mikomiel/privilege-broker/.github/workflows/release.yml@refs/tags/v$1 --certificate-oidc-issuer https://token.actions.githubusercontent.com $IMAGE@$digest" >>"$TRIAL/attested"
    call=$(tail -n 1 "$TRIAL/attested")
    echo "${call%"@$digest"}:$1" >>"$TRIAL/attested"
    printf '{"payload": "%s"}\n' "$(printf '{"subject": [{"name": "%s", "digest": {"sha256": "%s"}}]}' \
        "$IMAGE" "${digest#sha256:}" | base64 --wrap 0)" >"$TRIAL/statement-$1"
}

build_never_ready() { # VERSION
    # It changes the schema at its start. It listens on another port, so it runs but "ready" never succeeds.
    build_release "$1" "$(
        cat <<'LINES'
USER 0
RUN echo 'STEPS = (*STEPS, lambda execute: execute("CREATE TABLE updater_trial (x)"))' >> "$(python -c 'import privilege_broker.core.migrations as m; print(m.__file__)')"
USER 10001:10001
ENTRYPOINT ["uvicorn", "privilege_broker.pve.service:create_broker_app_from_env", "--factory", "--port", "8941"]
LINES
    )"
}

approve_in_terminal() { # VERSION ANSWER
    script --quiet --return --command "$LIB/bin/privilege-broker-updater approve $1" /dev/null <<<"$2" |
        tee "$TRIAL/message"
}
expect_message() { grep -F -- "$1" "$TRIAL/message" >/dev/null || fail "approve did not say '$1'"; }
approve() { # VERSION. The alternative: a person writes the consent.
    printf '%s\n' "$IMAGE:$1@$(cat "$TRIAL/digest-$1")" >"$PIN"
    chmod 0644 "$PIN"
}

write_settings() { # IMAGE
    install -d -o root -g root -m 0755 /etc/privilege-broker
    install -d -o 10001 -g 10001 -m 0700 /var/lib/privilege-broker /etc/privilege-broker/service
    podman run -i --rm --user 0 --volume /etc/privilege-broker/service:/config --entrypoint python \
        "$1" - <<'PY'
import json, os, secrets, subprocess
from privilege_broker.pve.authorization import LeaseSigner

policy = {"version": 2, "grants": {"ct.reboot": [9001]}, "snapshot_retention_days": 7}
files = {"lease.pem": LeaseSigner.generate().to_pem(), "policy.json": json.dumps(policy).encode()}
files["monitoring-token"] = secrets.token_urlsafe(32).encode()
for name, content in files.items():
    with open(f"/config/{name}", "wb", opener=lambda path, flags: os.open(path, flags, 0o600)) as file:
        file.write(content)
    os.chown(f"/config/{name}", 10001, 10001)
# The policy grants a PVE operation, so the service is ready only with this key.
subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/config/ca"], check=True)
os.chown("/config/ca", 10001, 10001)
PY
    (umask 077 && cat >/etc/privilege-broker/broker.env) <<'ENV'
PVE_BROKER_LEASE_KEY_PATH=/config/lease.pem
PVE_BROKER_CA_KEY_PATH=/config/ca
PVE_BROKER_CERT_SOURCE=192.0.2.10/32
PVE_BROKER_POLICY_FILE=/config/policy.json
PVE_BROKER_MONITORING_TOKEN_FILE=/config/monitoring-token
PVE_BROKER_RP_ID=broker.example.test
PVE_BROKER_ORIGIN=https://broker.example.test
PVE_BROKER_ENROLLMENT_KEY=synthetic-enrollment-key-for-the-trial
ENV
}

start_service() { # IMAGE DIRECTORY OF THE SAMPLE FILES. The updater is installed.
    podman pull --quiet "$1"
    podman tag "$1" localhost/privilege-broker:current
    install -D -m 0644 "$2/privilege-broker.container" -t /etc/containers/systemd/
    install -m 0644 "$2/$UPDATER" "$2/$TIMER" /etc/systemd/system/
    systemd-analyze verify "/etc/systemd/system/$UPDATER" "/etc/systemd/system/$TIMER"
    systemctl daemon-reload
    systemctl start "$SERVICE"
    wait_for 60 ready
    schema >"$TRIAL/schema"
}

set_up() {
    write_settings localhost/updater-trial:base
    python3 -m venv "$TRIAL/venv"
    "$TRIAL/venv/bin/pip" wheel --quiet --no-deps --wheel-dir "$TRIAL" "$SOURCE"
    python3 -m venv "$LIB"
    "$LIB/bin/pip" install --quiet --no-deps --no-index "$TRIAL"/privilege_broker-*.whl
    start_service "$IMAGE@$(cat "$TRIAL/digest-90.0.1")" "$SOURCE/examples/updater"
}

ready() { podman exec privilege-broker privilege-broker-state ready 2>/dev/null; }
closed_on_other_port() { curl --silent http://127.0.0.1:8941/health | grep -q service_closed; }
in_phase() { grep -q "\"phase\": \"$1\"" "$STATE" 2>/dev/null; }
version() {
    podman image inspect --format '{{index .Labels "org.opencontainers.image.version"}}' \
        "$(podman container inspect --format '{{.Image}}' privilege-broker)" 2>/dev/null
}
schema() {
    podman exec privilege-broker python -c 'import os, sqlite3
path = os.environ["PVE_BROKER_DATABASE"]
print(sqlite3.connect(f"file:{path}?mode=ro", uri=True).execute("PRAGMA user_version").fetchone()[0])' 2>/dev/null
}
new_schema_in_trial() { in_phase trial && [ "$(schema)" = "$(($(cat "$TRIAL/schema") + 1))" ]; }
runs_open() { # VERSION. Each version that opens in this trial has the first schema.
    [ "$(version)" = "$1" ] && ready && curl --silent --fail --output /dev/null http://127.0.0.1:8940/health &&
        [ ! -e "$DATA/closed-by-updater" ] && ! in_phase open && ! in_phase trial &&
        [ "$(schema)" = "$(cat "$TRIAL/schema")" ]
}
expect_open() { runs_open "$1" || fail "$1 does not run open with its database"; echo "ok: $1 runs open"; }

expect_failure() { # TEXT OF THE MESSAGE. It also waits for a run that already started.
    if systemctl start "$UPDATER" 2>/dev/null; then fail "the updater succeeded"; fi
    journalctl --sync
    journalctl --output cat "_SYSTEMD_INVOCATION_ID=$(systemctl show --property InvocationID --value "$UPDATER")" \
        >"$TRIAL/message"
    grep -F -- "$1" "$TRIAL/message" || fail "another message than '$1': $(cat "$TRIAL/message")"
}

expect_refused_setting() { # RUNNING VERSION. The consent names another one.
    cp -p /etc/privilege-broker/broker.env "$TRIAL/broker.env"
    echo 'PVE_BROKER_NOTIFY_BACKEND=synthetic-value' >>/etc/privilege-broker/broker.env
    container=$(podman container inspect --format '{{.Id}}' privilege-broker)
    expect_failure "settings: the new version refuses PVE_BROKER_NOTIFY_BACKEND;"
    if grep -F synthetic-value "$TRIAL/message"; then fail "the message has the value of a setting"; fi
    expect_open "$1"
    [ "$(podman container inspect --format '{{.Id}}' privilege-broker)" = "$container" ] || fail "the service stopped"
    cp -p "$TRIAL/broker.env" /etc/privilege-broker/broker.env
}

enter_trial() { # Put the version with the new schema on trial again.
    approve 90.0.4
    "${APPLY[@]}" --retry &
    updater=$!
    wait_for 180 new_schema_in_trial
}
stop_updater_hard() { kill -KILL "$updater"; wait "$updater" || true; }

recover() { # IMAGE BACKUP: the commands of "Manual recovery" in docs/updater.md, without the updater.
    local image=$1 backup=$2
    systemctl disable --now privilege-broker-updater.timer
    touch /var/lib/privilege-broker/closed
    systemctl stop privilege-broker.service
    podman container exists privilege-broker || echo "the service is stopped"
    if podman container exists privilege-broker; then fail "the service is not stopped"; fi
    evidence="$(mktemp -d /root/broker-recovery.XXXXXX)"
    if [ -e /var/lib/privilege-broker-updater/state.json ]; then cp /var/lib/privilege-broker-updater/state.json "$evidence/"; fi

    database=/var/lib/privilege-broker/broker.sqlite3
    owner="$(stat -c %u "$database")" group="$(stat -c %g "$database")"
    for file in "$database" "$database-wal" "$database-shm" "$database-journal"; do
        if [ -e "$file" ]; then mv "$file" "$evidence/"; fi
    done
    install -o "$owner" -g "$group" -m 0600 "$backup" "$database"

    podman tag "$image" localhost/privilege-broker:current
    sync
    systemctl reset-failed privilege-broker.service || true
    systemctl start privilege-broker.service
    wait_for 60 podman exec privilege-broker privilege-broker-state ready --closed

    rm -f /var/lib/privilege-broker/closed-by-updater
    rm /var/lib/privilege-broker/closed
    podman exec privilege-broker privilege-broker-state ready
    rm -f /var/lib/privilege-broker-updater/state.json
}

before() {
    cat <<'TEXT'
This trial replaces:
- the releases: local images 90.0.1 to 90.0.5 from this clone, each for one platform
- the registry: a file server on 127.0.0.1:5000, to which Podman sends the calls for ghcr.io
- cosign: a program that accepts only the calls for these images. NO signature is checked here
- the wheel: built from this clone, without an attestation
The updater, its units, systemd and Podman are real.
TEXT
    podman --version && systemctl --version
    step "Build the images and set up the host"
    make_substitutes
    build_release 90.0.1
    build_release 90.0.2
    build_release 90.0.3 'ENTRYPOINT ["false"]'
    build_never_ready 90.0.4
    build_release 90.0.5
    start_registry
    set_up
    approve 90.0.1
    "$LIB/bin/privilege-broker-updater" check --pin "$PIN" --container privilege-broker --no-release-notice

    step "A good update with one command"
    if "$LIB/bin/privilege-broker-updater" approve 90.0.2 </dev/null; then fail "no terminal was necessary"; fi
    if approve_in_terminal 90.0.2 n; then fail "a decline was a success"; fi
    grep -Fq "$IMAGE:90.0.1@" "$PIN" || fail "a decline changed the consent"
    approve_in_terminal 90.0.2 y || fail "the approved update failed"
    expect_message "Updated: 90.0.2 runs."
    expect_open 90.0.2

    step "A version that does not start, and no second attempt"
    approve 90.0.3
    expect_failure "the earlier version runs again with its database"
    expect_open 90.0.2
    container=$(podman container inspect --format '{{.Id}}' privilege-broker)
    expect_failure "had its attempt"
    [ "$(podman container inspect --format '{{.Id}}' privilege-broker)" = "$container" ] || fail "the service stopped"

    step "An invalid setting: the service does not stop, and the attempt stays"
    approve 90.0.5
    expect_refused_setting 90.0.2

    step "A version that changes the schema and is never ready, with a return (5 minutes)"
    if approve_in_terminal 90.0.4 n; then fail "a decline was a success"; fi
    expect_message "NEEDS THE BACKUP"
    approve 90.0.4
    systemctl start --no-block "$UPDATER"
    wait_for 180 new_schema_in_trial
    expect_failure "the earlier version runs again with its database"
    expect_open 90.0.2

    step "A restart in the trial"
    enter_trial
    cat /proc/sys/kernel/random/boot_id >"$TRIAL/boot"
    sync
}

after() { # [WHAT WAS NOT TESTED]
    step "After the restart: the version on trial is closed, and the next run returns"
    mv "$TRIAL/boot" "$TRIAL/boot-before" # This part runs only once.
    wait_for 120 new_schema_in_trial
    wait_for 60 closed_on_other_port
    expect_failure "an earlier run did not complete it; the earlier version runs again with its database"
    expect_open 90.0.2

    step "A return that only a person can complete"
    enter_trial
    stop_updater_hard
    mv "$DATA/update-backup" "$TRIAL/backup-of-a-person"
    expect_failure "the backup is lost"
    in_phase trial || fail "the phase is not trial"
    # The tag moved already. Without this file, the earlier version starts on the newer database.
    mv "$DATA/closed-by-updater" "$TRIAL/"
    expect_failure ""
    expect_failure ""
    if ready; then fail "the service runs"; fi

    step "Manual recovery without the updater"
    recover localhost/privilege-broker:previous "$TRIAL/backup-of-a-person"
    expect_open 90.0.2

    step "A manual return after a good update"
    approve 90.0.5
    systemctl start "$UPDATER"
    expect_open 90.0.5
    recover localhost/privilege-broker:previous "$DATA/update-backup"
    expect_open 90.0.2

    step "The timer again. The consent still names 90.0.5, so it installs this version again"
    systemctl enable --now "$TIMER"
    wait_for 600 runs_open 90.0.5
    systemctl is-active "$TIMER"
    "$LIB/bin/privilege-broker-updater" doctor || fail "doctor found a failure on the good host"
    chmod g+w "$PIN"
    if "$LIB/bin/privilege-broker-updater" doctor >"$TRIAL/message"; then fail "doctor missed the mode"; fi
    expect_message "write $PIN as root with mode 0644"
    chmod g-w "$PIN"
    echo "TRIAL PASSED${1:+ ($1)}"
}

if [ "${BASH_SOURCE[0]}" != "$0" ]; then return; fi # The other trials use only the functions.
if [ "$#" != 2 ] || [ "$1" != --this-host-is-disposable ]; then
    fail "read the first lines of this script. It replaces a broker, so it needs --this-host-is-disposable"
fi
case $2 in
before-reboot | without-reboot)
    refuse_a_used_host
    before
    if [ "$2" = before-reboot ]; then
        echo "The host restarts now. Then run this script with after-reboot."
        systemctl reboot --force --force
        exit
    fi
    stop_updater_hard
    systemctl restart "$SERVICE"
    after "the restart of the host was NOT tested, only a killed updater and a restarted service"
    ;;
after-reboot)
    [ -e "$TRIAL/boot" ] || fail "before-reboot did not complete on this host"
    [ "$(cat "$TRIAL/boot")" != "$(cat /proc/sys/kernel/random/boot_id)" ] || fail "the host did not restart"
    start_registry
    after
    ;;
*) fail "the second word must be before-reboot, after-reboot or without-reboot" ;;
esac
