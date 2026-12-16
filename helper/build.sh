#!/bin/sh
# build.sh amd64|arm64 OUTPUT: builds cred-helper.exe, the same bytes for the same code. install.sh and CI both use it.
set -eu
[ $# = 2 ] || { echo "usage: build.sh amd64|arm64 OUTPUT" >&2; exit 2; }
arch=$1
case "$2" in
    /*) out=$2 ;;
    *) out=$PWD/$2 ;;
esac
cd "$(dirname "$0")"

log=$(mktemp)
trap 'rm -f "$log" rsrc_windows_*.syso' EXIT

if ! go tool go-winres simply --arch "$arch" --out rsrc --manifest cli --product-name cred --file-description "cred helper" \
        --original-filename cred-helper.exe --file-version 1.1.0 --product-version 1.1.0 2>"$log"; then
    cat "$log" >&2
    exit 1
fi
GOOS=windows GOARCH="$arch" CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -buildid=" -o "$out" .
