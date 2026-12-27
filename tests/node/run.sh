#!/usr/bin/env bash
# Build the wheel, install it in a clean container and check the node files.
# Usage: tests/node/run.sh   (set CONTAINER_ENGINE to use docker)
set -euo pipefail
cd "$(dirname "$0")/../.."
engine="${CONTAINER_ENGINE:-podman}"
context="$(mktemp -d)"
trap 'rm -rf "$context"' EXIT
uv build --quiet --wheel --out-dir "$context/wheels"
uv export --quiet --frozen --no-dev --no-emit-project --output-file "$context/requirements.txt"
uv run --quiet --no-project --python 3.11 --with pip python -m pip download --quiet --only-binary=:all: \
    --require-hashes --requirement "$context/requirements.txt" --dest "$context/wheels"
mkdir "$context/examples" "$context/tests"
cp -r examples/node "$context/examples/node"
cp -r tests/node "$context/tests/node"
"$engine" build --quiet --tag privilege-broker-node-check --file "$context/tests/node/Containerfile" "$context"
if [[ "$(basename "$engine")" != podman ]]; then
    "$engine" run --rm --network none privilege-broker-node-check
    echo "NOT RUN: the change of the version, which needs Podman for systemd in the container"
    exit
fi
run=("$engine" run --rm --network none --http-proxy=false)
"${run[@]}" privilege-broker-node-check
# systemd starts late, so each run shows that the check waits for it.
box="$("${run[@]}" --detach --systemd=always privilege-broker-node-check \
    sh -c 'sleep 1; exec /lib/systemd/systemd')"
trap '"$engine" stop --time 0 "$box" >/dev/null; rm -rf "$context"' EXIT
"$engine" exec "$box" /usr/local/lib/privilege-broker/bin/python -I /check.py return
