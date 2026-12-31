#!/bin/sh
# Retry only the verified same-release signed index transport failure; never
# switch identity, weaken signing, permit an unsafe index or repeat unknown errors.
set -eu
release="$(cut -d. -f1,2 /etc/alpine-release)"
arch="$(apk --print-arch)"
if [ "$release" != 3.25 ] || [ "$arch" != x86_64 ]; then
    echo "Review changed pinned Agent Alpine base before updating" >&2
    exit 1
fi
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
attempt=1
while :; do
    if apk --repositories-file /dev/null \
        --repository "https://dl-3.alpinelinux.org/alpine/v${release}/main" \
        --repository "https://dl-3.alpinelinux.org/alpine/v${release}/community" \
        upgrade --no-cache >"$log" 2>&1; then
        cat "$log"
        exit 0
    else
        status=$?
    fi
    cat "$log" >&2
    if [ "$status" != 99 ] || [ "$attempt" -ge 3 ] || \
        ! awk -v release="$release" -v arch="$arch" -f /tmp/apk-retry-classifier.awk "$log"; then
        echo "Signed official APK upgrade failed; attempt $attempt exit $status; no waived validation" >&2
        exit "$status"
    fi
    echo "Same official signed APK index transient I/O; retry $attempt of at most 2 retries" >&2
    sleep "$attempt"
    attempt=$((attempt + 1))
done
