# Local verification tool only; no scanner image is published with the application.
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS scanner-tools
ARG SOURCE_REVISION=development
LABEL org.opencontainers.image.source=https://github.com/aquasecurity/trivy org.opencontainers.image.revision=$SOURCE_REVISION dev.vocschool.scanner.upstream=0.77.0 dev.vocschool.scanner.kind=local-maintenance-build
RUN apk add --no-cache --upgrade 'busybox=1.38.0-r13' 'busybox-binsh=1.38.0-r13' 'ssl_client=1.38.0-r13' 'musl=1.2.6-r9' 'musl-utils=1.2.6-r9' \
    'libcrypto3=3.5.10-r0' 'libssl3=3.5.10-r0' 'zlib=1.4-r0' 'curl=8.24.0-r0' 'ca-certificates=20261020-r0'
ENV PATH="/opt/go/bin:${PATH}" GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOPRIVATE="" GONOPROXY="" GONOSUMDB="" GOMAXPROCS=2 CGO_ENABLED=0 GOOS=linux GOARCH=amd64
COPY build-scanner.sh /usr/local/bin/build-scanner
COPY verify-module.go /usr/local/bin/verify-module.go
COPY collect-public-linked-license-candidates.go /usr/local/bin/collect-public-linked-license-candidates.go
COPY expected-public-linked-modules.json /usr/local/share/dot7/expected-public-linked-modules.json
RUN --mount=type=cache,id=vocschool-trivy-module-v0770-v2,target=/mods,sharing=locked \
    --mount=type=cache,id=vocschool-trivy-build-v0770,target=/go-build-cache,sharing=locked \
    --mount=type=tmpfs,target=/work \
    recipe=$(sha256sum /usr/local/bin/build-scanner /usr/local/bin/verify-module.go | sha256sum | cut -d ' ' -f 1) \
    && GOMODCACHE="/mods/actual-$recipe" GOCACHE=/go-build-cache sh /usr/local/bin/build-scanner \
    && GO111MODULE=off GOPROXY=off GOSUMDB=off GOMODCACHE="/mods/actual-$recipe" GOCACHE=/go-build-cache /opt/go/bin/go run /usr/local/bin/collect-public-linked-license-candidates.go "/mods/actual-$recipe" /opt/scanner/bin/trivy /usr/local/share/dot7/expected-public-linked-modules.json /opt/scanner/provenance/dot7-public-legal-candidates

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS scanner-runtime
ARG SOURCE_REVISION=development
LABEL org.opencontainers.image.source=https://github.com/aquasecurity/trivy org.opencontainers.image.revision=$SOURCE_REVISION dev.vocschool.scanner.upstream=0.77.0 dev.vocschool.scanner.kind=local-maintenance-build
RUN apk add --no-cache --upgrade 'busybox=1.38.0-r13' 'busybox-binsh=1.38.0-r13' 'ssl_client=1.38.0-r13' 'musl=1.2.6-r9' 'musl-utils=1.2.6-r9' \
    'libcrypto3=3.5.10-r0' 'libssl3=3.5.10-r0' 'zlib=1.4-r0' 'ca-certificates=20261020-r0' \
    && addgroup -S -g 10001 scanner && adduser -S -D -H -u 10001 -G scanner -s /sbin/nologin scanner
COPY --from=scanner-tools /opt/scanner/bin/trivy /usr/local/bin/trivy
COPY --from=scanner-tools /opt/scanner/provenance/LICENSE /usr/share/licenses/trivy/LICENSE
USER 10001:10001
# A real scan may run for eight minutes; verify only that the exact scanner CLI
# remains executable. This is not a service readiness or scan-success assertion.
HEALTHCHECK --interval=30s --timeout=10s --retries=2 CMD ["/usr/local/bin/trivy", "--version"]
ENTRYPOINT ["/usr/local/bin/trivy"]
