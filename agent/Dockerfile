FROM python:3.13.18-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e AS build
# Identical first operations allow BuildKit to reuse one verified upgrade.
COPY upgrade-apk.sh apk-retry-classifier.awk remove-bundled-pip.py /tmp/
RUN sh /tmp/upgrade-apk.sh && python -B /tmp/remove-bundled-pip.py \
    && rm /tmp/upgrade-apk.sh /tmp/apk-retry-classifier.awk /tmp/remove-bundled-pip.py
WORKDIR /opt/agent
COPY requirements.txt requirements.in requirements-wheels.json install-locked.py remove-bundled-pip.py upgrade-apk.sh apk-retry-classifier.awk ./
# Keep actual raw wheels, tools and installed inventory in build only.
RUN --mount=type=bind,from=maintained_native,target=/opt/maintained-native,readonly python -B install-locked.py

FROM python:3.13.18-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e
# Identical first operations allow BuildKit to reuse one verified upgrade.
COPY upgrade-apk.sh apk-retry-classifier.awk remove-bundled-pip.py /tmp/
RUN sh /tmp/upgrade-apk.sh && python -B /tmp/remove-bundled-pip.py \
    && rm /tmp/upgrade-apk.sh /tmp/apk-retry-classifier.awk /tmp/remove-bundled-pip.py
WORKDIR /opt/agent
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/opt/requirements
COPY --from=build /opt/requirements /opt/requirements
COPY app.py contracts.py provider.py ./
COPY --from=project_legal /LICENSE /THIRD_PARTY.md /usr/share/licenses/manulattice/
COPY --from=build /opt/maintained-native-notices /usr/share/licenses/manulattice/maintained-pydantic-core
LABEL org.opencontainers.image.source="https://github.com/WangJinyangX/ManuLattice" \
      org.opencontainers.image.licenses="MIT"
USER 10002:10002
EXPOSE 8090
CMD ["python","-m","uvicorn","app:app","--host","0.0.0.0","--port","8090","--no-access-log"]
