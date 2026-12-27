#!/usr/bin/env bash
# Trial of "upgrade", "return" and "self-upgrade" with real systemd, as root on a DISPOSABLE host:
#   component_trial.sh --this-host-is-disposable
# It changes the host and does not clean up. Use a new host for each trial, also not one of updater_trial.sh.
# It needs Python with venv, openssl, ssh-keygen, script (util-linux), pgrep and the network.
set -euo pipefail

# fail, step, wait_for and the paths TRIAL, COSIGN and LIB.
# shellcheck source=scripts/updater_trial.sh
source "$(dirname "$0")/updater_trial.sh"

LINK=/usr/local/lib/privilege-broker
WORKER=privilege-broker-worker.service
WRAPPER=/usr/local/libexec/pve-typed-dispatcher
ETC=/etc/privilege-broker
UNIT=/etc/systemd/system/$WORKER
FILES=$TRIAL/files

refuse_a_used_host() {
    [ "$(id -u)" = 0 ] || fail "it must run as root"
    [ -d /run/systemd/system ] || fail "systemd does not run"
    local path account
    for path in "$ETC" /etc/pve "$WRAPPER" "$LINK" "$LINK-releases" "$LIB" "$LIB-releases" "$COSIGN" "$TRIAL" \
        /var/lib/privilege-broker-{agent,dispatcher,updater}; do
        if [ -e "$path" ] || [ -L "$path" ]; then fail "$path exists: this is not a new host"; fi
    done
    [ "$(systemctl show --property LoadState --value "$WORKER")" = not-found ] || fail "$WORKER exists"
    for account in pve-ai-ops privilege-broker-agent; do
        if id "$account" >/dev/null 2>&1; then fail "the account $account exists"; fi
    done
}

make_cosign() {
    # It accepts only the exact call of the updater, for a file that build_release wrote down.
    cat >"$COSIGN" <<'SH'
#!/bin/sh
for path; do :; done
directory=${path%/*} hash=$(sha256sum "$path") || exit 1
version=$(sed -n "s/^${hash%% *} //p" /var/lib/privilege-broker-trial/attested)
[ -n "$version" ] && cmp -s "$directory/trusted-root.json" /etc/privilege-broker/sigstore-root.json &&
    [ "$*" = "verify-blob-attestation --type slsaprovenance1 --certificate-identity https://github.com/mikomiel/privilege-broker/.github/workflows/release.yml@refs/tags/v$version --certificate-oidc-issuer https://token.actions.githubusercontent.com --trusted-root $directory/trusted-root.json --bundle $directory/bundle.json $path" ]
SH
    chmod 0755 "$COSIGN"
}

build_release() { # VERSION [fails]
    local source="$TRIAL/source-$1" arch top
    mkdir "$source"
    cp -r "$SOURCE"/{privilege_broker,pyproject.toml,README.md,LICENSE} "$source"
    sed -i "s/^version = .*/version = \"$1\"/" "$source/pyproject.toml"
    if [ "${2-}" = fails ]; then # Its check passes, and it is active for some seconds.
        sed -i 's/pve\.worker_command:main/pve.failing_worker:main/' "$source/pyproject.toml"
        cat >"$source/privilege_broker/pve/failing_worker.py" <<'PY'
import sys, time
from .worker_command import main as worker


def main():
    if "--check" in sys.argv:
        return worker()
    print("synthetic failure", file=sys.stderr)
    time.sleep(8)
    return 1
PY
    fi
    "$TRIAL/venv/bin/pip" wheel --quiet --no-deps --wheel-dir "$FILES" "$source"
    arch=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
    top="privilege-broker-mcp_$1_linux_$arch"
    mkdir "$source/$top"
    printf '#!/bin/sh\necho %s\n' "$1" >"$source/$top/privilege-broker-mcp"
    tar -czf "$FILES/$top.tar.gz" -C "$source" "$top"
    python3 - "$1" "$arch" "$FILES" "$TRIAL" <<'PY'
import base64, hashlib, json, pathlib, sys, zipfile

version, arch, files, trial = *sys.argv[1:3], *map(pathlib.Path, sys.argv[3:])
wheel = files / f"privilege_broker-{version}-py3-none-any.whl"
archive = files / f"privilege-broker-wheels_{version}_linux_{arch}.zip"
with zipfile.ZipFile(archive, "w") as target:
    for path in [wheel, *(trial / "dependencies").iterdir()]:
        target.write(path, path.name)
for path in (wheel, archive, files / f"privilege-broker-mcp_{version}_linux_{arch}.tar.gz"):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    statement = json.dumps({"subject": [{"name": path.name, "digest": {"sha256": digest}}]})
    envelope = {"payload": base64.b64encode(statement.encode()).decode()}
    bundle = {"mediaType": "synthetic", "verificationMaterial": {}, "dsseEnvelope": envelope}
    (files / f"sha256:{digest}.jsonl").write_text(json.dumps(bundle) + "\n")
    with open(trial / "attested", "a") as attested:
        print(digest, version, file=attested)
PY
}

set_up() {
    install -d -m 0755 "$ETC" /usr/local/libexec /etc/pve/lxc
    install -d -m 0700 "$TRIAL" "$FILES"
    python3 -m venv "$TRIAL/venv"
    "$TRIAL/venv/bin/pip" download --quiet --only-binary=:all: --dest "$TRIAL/dependencies" \
        "$(sed -n 's/^ *"\(cryptography==[0-9.]*\)",$/\1/p' "$SOURCE/pyproject.toml")"
    echo '{"synthetic": "trusted root"}' >"$ETC/sigstore-root.json"
    make_cosign
    local version
    for version in 90.0.1 90.0.2 90.0.3 90.0.5; do build_release "$version"; done
    build_release 90.0.4 fails

    # The worker of docs/first-installation.md and the dispatcher of docs/node-installation.md.
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin privilege-broker-agent
    useradd --system --shell /bin/sh --home-dir / --no-create-home --password '*' pve-ai-ops
    install -d -m 0700 -o pve-ai-ops -g pve-ai-ops /var/lib/privilege-broker-dispatcher
    openssl req -x509 -newkey ed25519 -nodes -subj /CN=synthetic -days 2 -keyout "$ETC/agent-key.pem" \
        -out "$ETC/agent-cert.pem" 2>/dev/null
    cp "$ETC/agent-cert.pem" "$ETC/broker-ca.pem"
    chown privilege-broker-agent: "$ETC"/*.pem
    touch "$ETC/known_hosts"
    ssh-keygen -q -t ed25519 -N '' -C '' -f "$TRIAL/lease"
    install -m 0644 "$TRIAL/lease.pub" "$SOURCE/examples/node/policy.json" "$SOURCE/examples/worker/worker.env" "$ETC"
    install -m 0755 "$SOURCE/examples/node/pve-typed-dispatcher" "$WRAPPER"
    install -m 0644 "$SOURCE/examples/worker/$WORKER" "$UNIT"
    systemctl daemon-reload
}

install_in() { # DIRECTORY VERSION, as the guides do it
    python3 -m venv --clear "$1"
    "$1/bin/pip" install --quiet --no-index --find-links "$TRIAL/dependencies" "$FILES/privilege_broker-$2-py3-none-any.whl"
}
in_terminal() { # STATUS TEXT ARGUMENTS... It answers "y".
    local status=0
    script --quiet --return --command "$LIB/bin/privilege-broker-updater ${*:3}" /dev/null <<<y >"$TRIAL/message" ||
        status=$?
    cat "$TRIAL/message"
    [ "$status" = "$1" ] || fail "${*:3} gave the status $status and not $1"
    grep -F -- "$2" "$TRIAL/message" >/dev/null || fail "${*:3} did not say '$2'"
}
upgrade() { in_terminal "$1" "$2" upgrade "$3" --from "$FILES" "${@:4}"; }
main_pid() { systemctl show --property MainPID --value "$WORKER"; }
expect_link() { [ "$(readlink "$1")" = "$1-releases/$2" ] || fail "$1 names $(readlink "$1") and not $2"; }
worker_is() { grep -Fq "$LINK-releases/$1/bin/" "/proc/$(main_pid)/cmdline" 2>/dev/null; }
expect_worker() { # VERSION [OTHER INSTALLED VERSION]
    expect_link "$LINK" "$1"
    worker_is "$1" || fail "the worker of $1 does not run"
    # A record of a run that is not complete would also be here.
    [ -z "${2-}" ] || [ "$(ls "$LINK-releases")" = "$(printf '%s\n' "$1" "$2" | sort)" ] ||
        fail "$LINK-releases has $(ls "$LINK-releases")"
    echo "ok: the worker of $1 runs, process $(main_pid), account $(stat -c %U "/proc/$(main_pid)")"
}
expect_stopped() { # VERSION
    expect_link "$LINK" "$1"
    [ "$(systemctl is-active "$WORKER")" = inactive ] || fail "the worker is not stopped"
    echo "ok: $1 is current, and the worker is stopped"
}
expect_refusal() { # TEXT ARGUMENTS... The worker is not touched.
    local before
    before="$(main_pid) $(readlink "$LINK" || true)"
    in_terminal 1 "$@"
    [ "$(main_pid) $(readlink "$LINK" || true)" = "$before" ] || fail "the refusal changed the version or the worker"
}
is_on_trial() { [ -e "$LINK-releases/exchange.json" ] && worker_is "$1"; }

if [ "$*" != --this-host-is-disposable ]; then
    fail "read the first lines of this script. It changes the host, so it needs --this-host-is-disposable"
fi
refuse_a_used_host
cat <<'TEXT'
This trial replaces:
- the releases: files of 90.0.1 to 90.0.5 from this clone, used with --from. The worker of 90.0.4 fails
- cosign: a program that accepts only the calls for these files. NO signature is checked here
- the MCP server: a script that prints its version
- the broker and the nodes: none. The worker runs and cannot reach a broker
The updater, the worker, the dispatcher, their sample files and systemd are real.
TEXT
systemctl --version
step "Build the files and set up the host"
set_up

step "self-upgrade: the first use from a real directory"
install_in "$LIB" 90.0.1
in_terminal 1 "$LIB is a directory and not a link to a version" self-upgrade 90.0.2 --from "$FILES"
new="$LIB-releases/90.0.2"
mkdir -p "$new"
install_in "$new" 90.0.2
sync && touch "$new/complete" && sync
mv -T "$LIB" "$LIB-before" && ln -sT "$new" "$LIB"
[ "$("$LIB/bin/privilege-broker-updater" --version)" = 90.0.2 ] || fail "the first use failed"
step "self-upgrade through the link, a return and a second return"
in_terminal 0 "90.0.3 of the updater is current" self-upgrade 90.0.3 --from "$FILES"
for version in 90.0.2 90.0.3; do
    in_terminal 0 "$version of the updater is current" self-upgrade --return
    expect_link "$LIB" "$version"
    [ "$("$LIB/bin/privilege-broker-updater" --version)" = "$version" ] || fail "the updater is not $version"
done

step "The first installation, from a real directory with a worker that runs"
install_in "$LINK" 90.0.1
systemctl start "$WORKER"
expect_refusal "$LINK is a directory and not a link to a version" upgrade 90.0.1 --from "$FILES"
systemctl stop "$WORKER"
mv "$LINK" "$LINK-before"
upgrade 0 "90.0.1 is current; $WORKER was stopped before and stays stopped" 90.0.1 --with-mcp-server
expect_stopped 90.0.1
systemctl start "$WORKER"
step "Two updates. The second one removes the first version"
upgrade 0 "90.0.2 is current, and $WORKER ran for 30 seconds" 90.0.2
expect_worker 90.0.2 90.0.1
upgrade 0 "90.0.3 is current, and $WORKER ran for 30 seconds" 90.0.3
expect_worker 90.0.3 90.0.2
[ "$("$LINK/bin/privilege-broker-mcp" --version)" = 90.0.3 ] || fail "the MCP server is not of 90.0.3"
step "A return, and a second one forward"
in_terminal 0 "90.0.2 is current, and $WORKER ran" return
expect_worker 90.0.2 90.0.3
in_terminal 0 "90.0.3 is current, and $WORKER ran" return
expect_worker 90.0.3 90.0.2

step "A worker that does not stay active"
upgrade 1 "90.0.3 is current, and $WORKER ran for 30 seconds" 90.0.4
journalctl --sync
journalctl --unit "$WORKER" | grep -F "synthetic failure" >/dev/null || fail "the worker of 90.0.4 did not start"
expect_worker 90.0.3 90.0.2

step "A killed updater during the trial of the new worker"
upgrade 0 "" 90.0.5 >/dev/null 2>&1 &
job=$!
wait_for 120 is_on_trial 90.0.5
updater=$(pgrep -f "^$LIB-releases/[^ ]+ [^ ]+/privilege-broker-updater upgrade 90.0.5")
[[ "$updater" =~ ^[0-9]+$ ]] || fail "not exactly one updater runs: $updater"
kill -KILL "$updater"
if wait "$job"; then fail "the killed updater succeeded"; fi
expect_worker 90.0.5
[ -e "$LINK-releases/exchange.json" ] || fail "the kill was too late"
upgrade 1 "this run only went back: 90.0.3 is current, and $WORKER ran" 90.0.5
expect_worker 90.0.3
upgrade 0 "90.0.5 is current, and $WORKER ran" 90.0.5
expect_worker 90.0.5 90.0.3

step "The checks with the accounts, and CollectMode"
other="90.0.3 does not start with the settings of"
chown root: "$ETC/agent-key.pem"
expect_refusal "$other $WORKER: PVE_BROKER_MTLS_KEY_PATH cannot be used: Permission denied" return
chown privilege-broker-agent: "$ETC/agent-key.pem"
chmod 0600 "$ETC/policy.json"
expect_refusal "$other $WRAPPER: policy file" return
chmod 0644 "$ETC/policy.json"
chmod 0744 "$WRAPPER"
expect_refusal "pve-ai-ops cannot read and execute $WRAPPER" return
chmod 0755 "$WRAPPER"
sed -i '/^\[Unit\]$/a CollectMode=inactive-or-failed' "$UNIT"
systemctl daemon-reload
expect_refusal "with CollectMode=inactive-or-failed, a killed $WORKER looks like a clean stop" return
install -m 0644 "$SOURCE/examples/worker/$WORKER" "$UNIT"
systemctl daemon-reload
expect_worker 90.0.5 90.0.3

step "A stopped worker stays stopped"
systemctl stop "$WORKER"
in_terminal 0 "90.0.3 is current; $WORKER was stopped before and stays stopped" return
expect_stopped 90.0.3
upgrade 0 "90.0.5 is current; $WORKER was stopped before and stays stopped" 90.0.5
expect_stopped 90.0.5
echo "TRIAL PASSED"
