FROM python:3.13.18-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e AS build
WORKDIR /opt/agent
# Both real stages use the same signed official same-release APK upgrade.
RUN release="$(cut -d. -f1,2 /etc/alpine-release)" \
    && apk --repositories-file /dev/null \
        --repository "https://dl-3.alpinelinux.org/alpine/v${release}/main" \
        --repository "https://dl-3.alpinelinux.org/alpine/v${release}/community" \
        upgrade --no-cache
COPY requirements.txt requirements.in requirements-wheels.json install-locked.py remove-bundled-pip.py ./
# The original --target layout is maintained by the supported, verified PyPA
# installer. Keep the actual raw wheels, tools and installed inventory in build only.
RUN python -B remove-bundled-pip.py && python -B install-locked.py

FROM python:3.13.18-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e
# Use the same release and signed official main/community indexes, independent of
# the originating image's mirror naming convention (cdn vs dl-cdn).
RUN release="$(cut -d. -f1,2 /etc/alpine-release)" \
    && apk --repositories-file /dev/null \
        --repository "https://dl-3.alpinelinux.org/alpine/v${release}/main" \
        --repository "https://dl-3.alpinelinux.org/alpine/v${release}/community" \
        upgrade --no-cache
COPY remove-bundled-pip.py /tmp/remove-bundled-pip.py
RUN python -B /tmp/remove-bundled-pip.py && rm /tmp/remove-bundled-pip.py
WORKDIR /opt/agent
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/opt/requirements
COPY --from=build /opt/requirements /opt/requirements
COPY app.py contracts.py provider.py ./
COPY --from=project_legal /LICENSE /THIRD_PARTY.md /usr/share/licenses/manulattice/
LABEL org.opencontainers.image.source="https://github.com/WangJinyangX/ManuLattice" \
      org.opencontainers.image.licenses="MIT"
USER 10002:10002
EXPOSE 8090
CMD ["python","-m","uvicorn","app:app","--host","0.0.0.0","--port","8090","--no-access-log"]
