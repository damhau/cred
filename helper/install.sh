#!/bin/sh
# Builds cred-helper.exe for this PC and installs it in %LOCALAPPDATA%\Programs\cred, where cred looks for it.
#
# Chosen to keep Windows Defender's work on each start small:
# * built here, so the file carries no Mark of the Web (no SmartScreen check);
# * kept on NTFS: Defender caches its verdict for a local file, but scans again an exe started from \\wsl.localhost;
# * reproducible (-trimpath, no build id or VCS stamp) and copied only when the bytes differ, so that cached verdict
#   survives a reinstall;
# * plain Go with only x/sys, no packer, and with a version resource and manifest, as ordinary programs have.
set -eu
cd "$(dirname "$0")"

case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) echo "install.sh: unsupported CPU $(uname -m)" >&2; exit 1 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work" rsrc_windows_*.syso' EXIT

if ! go tool go-winres simply --arch "$arch" --out rsrc --manifest cli --product-name cred --file-description "cred DPAPI helper" \
        --original-filename cred-helper.exe --file-version 1.0.0 --product-version 1.0.0 2>"$work/winres.log"; then
    cat "$work/winres.log" >&2
    exit 1
fi
GOOS=windows GOARCH="$arch" CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -buildid=" -o "$work/cred-helper.exe" .

localappdata=$(cd /mnt/c && cmd.exe /d /c "echo %LOCALAPPDATA%" | tr -d '\r')
dest="$(wslpath -u "$localappdata")/Programs/cred"
exe="$dest/cred-helper.exe"
mkdir -p "$dest"

if cmp -s "$work/cred-helper.exe" "$exe"; then
    echo "up to date: $exe"
else
    cp "$work/cred-helper.exe" "$exe.new"
    if ! mv -f "$exe.new" "$exe"; then
        rm -f "$exe.new"
        echo "install.sh: cannot replace $exe while it runs: \`cred lock\`, then run this again" >&2
        exit 1
    fi
    echo "installed: $exe"
fi

case "$exe" in
    /mnt/c/Users/*/AppData/Local/Programs/cred/cred-helper.exe) ;;
    *) echo "cred only looks under C:\\Users\\*\\AppData\\Local: add  export CREDSTORE_HELPER='$exe'  to your shell profile" ;;
esac
echo "check it with: cred doctor"
