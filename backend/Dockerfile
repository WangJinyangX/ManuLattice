FROM eclipse-temurin:21.0.13.1_2-jdk-noble@sha256:94b1944cddd1829ecf6adec6f7b0dd9eb8727320d91309cf053ee9429baf5630 AS toolchain
WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends unzip \
    && rm -rf /var/lib/apt/lists/*
COPY .mvn .mvn
COPY pom.xml mvnw ./
RUN sh ./mvnw -B -ntp -v

# Keep the real Maven distribution, plugins and dependency bytes in the exported stages.
# Only the packaged application and health probe enter the runtime image.
FROM toolchain AS build
COPY src/main src/main
COPY docker/HttpHealthProbe.java docker/maven-materials.sh docker/maven-materials.tsv ./
# Only the checked exact public JAR set can be pre-seeded; no shared host Maven repo.
RUN --mount=type=bind,source=.maven-materials,target=/maven-materials,readonly \
    sh ./maven-materials.sh seed /build/maven-materials.tsv /build/pom.xml /maven-materials /root/.m2/repository /build/maven-materials.mode /build/maven-materials.receipt.tsv \
    && sh ./mvnw -B -ntp -DskipTests package \
    && javac HttpHealthProbe.java \
    && sh ./maven-materials.sh verify /build/maven-materials.tsv /build/pom.xml /maven-materials /root/.m2/repository /build/maven-materials.mode /build/maven-materials.receipt.tsv

FROM eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70
RUN release="$(cut -d. -f1,2 /etc/alpine-release)" \
    && apk --repositories-file /dev/null --repository "https://dl-3.alpinelinux.org/alpine/v${release}/main" upgrade --no-cache
RUN --network=none --mount=type=bind,source=.runtime-apk-materials,target=/verified-runtime-apk,readonly \
    set -eu; \
    test "$(cut -d. -f1,2 /etc/alpine-release)" = 3.24; \
    apkfile=/verified-runtime-apk/sqlite-libs-3.54.1-r2.apk; \
    test -f "$apkfile" && test ! -L "$apkfile"; \
    test "$(wc -c < "$apkfile")" -eq 892013; \
    printf '%s  %s\n' '93d16d4a173b7aedc8942e3601a097ecab66968d51ab6b7155e9e5052836f64e' "$apkfile" | sha256sum -c -; \
    apk verify "$apkfile"; \
    installed_sqlite_version() { \
      test -f /lib/apk/db/installed && test "$(wc -c < /lib/apk/db/installed)" -le 8388608 && \
      awk 'BEGIN { RS=""; FS="\n" } { p=0; v=0; is_sqlite=0; ver=""; for (k=1; k<=NF; k++) { if (substr($k,1,2)=="P:") { p++; if ($k=="P:sqlite-libs") is_sqlite=1 } if (substr($k,1,2)=="V:") { v++; ver=substr($k,3) } } if (is_sqlite) { if (p!=1 || v!=1 || ver=="") bad=1; else { matches++; version=ver } } } END { if (bad || matches!=1 || version=="") exit 1; print version }' /lib/apk/db/installed; \
    }; \
    installed="$(installed_sqlite_version)"; \
    case "$installed" in 3.54.1-r1) apk add --no-network --no-cache "$apkfile" ;; 3.54.1-r2) : ;; *) echo "Unexpected SQLite baseline for this maintenance role" >&2; exit 1 ;; esac; \
    test "$(installed_sqlite_version)" = 3.54.1-r2; \
    test "$(readlink /usr/lib/libsqlite3.so.0)" = libsqlite3.so.3.54.1; \
    test "$(wc -c < /usr/lib/libsqlite3.so.3.54.1)" -eq 1664912; \
    printf '%s  %s\n' 'e11d05713874376efe356ff056679d86ef27ed04a527e08e65ec6ff5e0396cae' /usr/lib/libsqlite3.so.3.54.1 | sha256sum -c -
WORKDIR /opt/app
COPY --from=build /build/target/manulattice.jar /build/HttpHealthProbe.class ./
COPY --from=project_legal /LICENSE /THIRD_PARTY.md /usr/share/licenses/manulattice/
COPY docker/api-runtime-sqlite-lock.json docker/api-runtime-sqlite-NOTICE.md docker/api-runtime-sqlite-LICENSE.md /usr/share/licenses/manulattice/sqlite-r2/
LABEL org.opencontainers.image.source="https://github.com/WangJinyangX/ManuLattice" \
      org.opencontainers.image.licenses="MIT"
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/opt/app/manulattice.jar"]
