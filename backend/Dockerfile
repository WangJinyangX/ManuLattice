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
COPY docker/HttpHealthProbe.java ./
RUN sh ./mvnw -B -ntp -DskipTests package \
    && javac HttpHealthProbe.java

FROM eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70
RUN release="$(cut -d. -f1,2 /etc/alpine-release)" \
    && apk --repositories-file /dev/null --repository "https://dl-3.alpinelinux.org/alpine/v${release}/main" upgrade --no-cache
WORKDIR /opt/app
COPY --from=build /build/target/manulattice.jar /build/HttpHealthProbe.class ./
COPY --from=project_legal /LICENSE /THIRD_PARTY.md /usr/share/licenses/manulattice/
LABEL org.opencontainers.image.source="https://github.com/WangJinyangX/ManuLattice" \
      org.opencontainers.image.licenses="MIT"
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/opt/app/manulattice.jar"]
