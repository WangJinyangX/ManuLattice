#!/bin/sh
set -eu
lock=$1
output=$2
mkdir -p "$output"
test ! -e "$output/expected.sha256"
while IFS="$(printf '\t')" read -r expected size name url; do
    case "$expected" in *[!0-9a-f]*|'') exit 1;; esac
    test "${#expected}" -eq 64
    case "$size" in *[!0-9]*|'') exit 1;; esac
    test "$size" -gt 0
    test "$size" -le 70771336
    case "$name" in /*|*..*|*[!A-Za-z0-9_./@-]*|'') exit 1;; esac
    case "$url" in https://codeload.github.com/tianon/gosu/tar.gz/*|https://dl.google.com/go/*|https://proxy.golang.org/*|https://dl-3.alpinelinux.org/alpine/v3.25/main/x86_64/*) ;; *) exit 1;; esac
    mkdir -p "$output/$(dirname "$name")"
    test ! -e "$output/$name"
    (ulimit -f 145000; wget -q -T 60 -O "$output/$name" "$url")
    test "$(wc -c < "$output/$name")" -eq "$size"
    printf '%s  %s\n' "$expected" "$name" >> "$output/expected.sha256"
done < "$lock"
(cd "$output" && sha256sum -c expected.sha256)
