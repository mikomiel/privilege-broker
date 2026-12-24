#!/usr/bin/env bash
# Build the release archives of the MCP server: build_mcp_server.sh X.Y.Z OUTPUT_DIRECTORY
# CI and the release workflow use this script. The same commit and toolchain give
# the same bytes, because a repeated release run compares the files.
set -euo pipefail

version=${1:?version} output=$(realpath -m "${2:?output directory}")
if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "the version must be X.Y.Z" >&2
    exit 2
fi
cd "$(dirname "$0")/../mcp-server"
epoch=$(git log -1 --format=%ct)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$output"

for platform in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
    export GOOS=${platform%/*} GOARCH=${platform#*/} CGO_ENABLED=0
    name=privilege-broker-mcp_${version}_${GOOS}_${GOARCH}
    mkdir -p "$work/$name/licenses/go"
    go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$version" \
        -o "$work/$name/privilege-broker-mcp" .
    cp ../LICENSE "$work/$name/LICENSE"
    # The program contains the Go library and these modules; their licenses need the notices.
    cp "$(go env GOROOT)/LICENSE" "$work/$name/licenses/go/"
    modules=$(go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' . | sort -u)
    while read -r module directory; do
        mkdir -p "$work/$name/licenses/$module"
        find "$directory" -maxdepth 1 -type f \( -iname 'LICENSE*' -o -iname 'NOTICE*' -o -iname 'COPYING*' \) \
            -exec install -m 0644 -t "$work/$name/licenses/$module" {} +
        if [ -z "$(ls "$work/$name/licenses/$module")" ]; then
            echo "no license file in $module" >&2
            exit 1
        fi
    done <<<"$modules"
    tar --create --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner --mode=u+w,go-w \
        --directory "$work" "$name" | gzip -n >"$output/$name.tar.gz"
done
