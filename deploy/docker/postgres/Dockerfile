FROM postgres:18.7-alpine3.25@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5 AS fetch
COPY inputs.lock.tsv fetch-inputs.sh /maintenance/
RUN sh /maintenance/fetch-inputs.sh /maintenance/inputs.lock.tsv /inputs

FROM postgres:18.7-alpine3.25@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5 AS compiler
COPY expected-selected.go.sum /maintenance/expected-selected.go.sum
ENV GOTOOLCHAIN=local GOMODCACHE=/go-module-cache GOCACHE=/go-build-cache GOMAXPROCS=2 CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOPROXY=file:///inputs/goproxy GOSUMDB=sum.golang.org GOPRIVATE="" GONOSUMDB="" GONOPROXY=""
ENV PATH=/opt/go/bin:$PATH
WORKDIR /inputs
RUN --mount=type=bind,from=fetch,source=/inputs,target=/inputs,readonly set -eu; \
    sha256sum -c expected.sha256; \
    mkdir -p /opt /work/gosu /work/checksum-probe /out; \
    tar -xzf /inputs/go.tar.gz -C /opt; \
    tar -xzf /inputs/gosu.tar.gz --strip-components=1 -C /work/gosu; \
    go version; test "$(go env GOVERSION)" = 'go1.27.5'
WORKDIR /work/checksum-probe
RUN --mount=type=bind,from=fetch,source=/inputs,target=/inputs,readonly set -eu; \
    printf 'module private-checksum-probe\n\ngo 1.26.0\n\nrequire (\n github.com/moby/sys/user v0.4.1\n golang.org/x/sys v0.51.0\n)\n' > go.mod; \
    test ! -e go.sum; go mod download all; go mod verify; \
    sort go.sum > /out/probe.go.sum; \
    grep -Fxf /maintenance/expected-selected.go.sum /out/probe.go.sum | sort > /out/probe.selected; \
    cmp /maintenance/expected-selected.go.sum /out/probe.selected
WORKDIR /work/gosu
RUN --mount=type=bind,from=fetch,source=/inputs,target=/inputs,readonly set -eu; \
    cp go.mod /out/upstream.go.mod; cp go.sum /out/upstream.go.sum; \
    go mod edit -go=1.26.0 -require=golang.org/x/sys@v0.51.0; \
    go mod tidy; go mod verify; go list -m all; \
    grep -Fxf /maintenance/expected-selected.go.sum go.sum | sort > /out/selected.go.sum; \
    cmp /maintenance/expected-selected.go.sum /out/selected.go.sum; \
    cp go.mod /out/patched.go.mod; cp go.sum /out/patched.go.sum; \
    printf 'Normal official sumdb verification complete with fresh probe\n'; \
    printf 'Module declaration and generated checksum records:\n'; cat /out/patched.go.mod /out/patched.go.sum
RUN --network=none set -eu; \
    go test -p 2 -mod=readonly ./...; \
    go build -p 2 -mod=readonly -trimpath -ldflags '-d -w' -buildvcs=false -o /out/gosu .; \
    go build -p 2 -mod=readonly -trimpath -ldflags '-d -w' -buildvcs=false -o /out/gosu-repeat .; \
    cmp /out/gosu /out/gosu-repeat; \
    go version -m /out/gosu; printf '%s  %s\n' '717e1a993509d74945da4ffd47b91bea39ecd0c8e0015c1caaad182d6d20ff71' /out/gosu | sha256sum -c -
FROM postgres:18.7-alpine3.25@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5
RUN --network=none --mount=type=bind,from=fetch,source=/inputs/apk,target=/verified-apk,readonly set -eu; \
    apk verify /verified-apk/busybox-1.38.0-r13.apk /verified-apk/busybox-binsh-1.38.0-r13.apk /verified-apk/ssl_client-1.38.0-r13.apk /verified-apk/krb5-libs-1.22.5-r0.apk; \
    apk add --no-network --no-cache /verified-apk/busybox-1.38.0-r13.apk /verified-apk/busybox-binsh-1.38.0-r13.apk /verified-apk/ssl_client-1.38.0-r13.apk /verified-apk/krb5-libs-1.22.5-r0.apk; \
    for pkg in busybox-1.38.0-r13 busybox-binsh-1.38.0-r13 ssl_client-1.38.0-r13 krb5-libs-1.22.5-r0; do apk --no-network info -v | grep -Fx "$pkg"; done
COPY --from=compiler --chown=0:0 --chmod=0755 /out/gosu /usr/local/bin/gosu
COPY licenses/ /usr/share/licenses/manulattice-db/
WORKDIR /usr/share/licenses/manulattice-db
RUN --network=none --mount=type=bind,source=licenses.sha256,target=/verified-licenses.sha256,readonly sha256sum -c /verified-licenses.sha256
WORKDIR /
USER postgres
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=6 CMD ["pg_isready", "-q", "-h", "127.0.0.1", "-p", "5432"]
LABEL io.manulattice.database.distribution="local-build-only" io.manulattice.gosu.source="29b939aa5bd4dc588af765b8248f6e39150d2565" io.manulattice.gosu.toolchain="go1.27.5"
