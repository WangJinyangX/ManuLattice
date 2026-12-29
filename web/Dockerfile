FROM node:24.24.0-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS frontend-build
WORKDIR /build
COPY package.json package-lock.json npm-materials.mjs ./
# BuildKit mounts only this ignored, public, individually verified lock archive context.
RUN --mount=type=bind,source=.npm-materials,target=/npm-materials,readonly \
    node npm-materials.mjs seed /npm-materials /build/npm-materials-evidence.json \
    && npm ci --offline --cache=/root/.npm --no-audit --no-fund
COPY tsconfig.json vite.config.ts index.html ./
COPY src src
RUN npm run build

# Keep the actual installed development tree addressable for the candidate-stage scan.
FROM frontend-build AS build
RUN npm prune --offline --cache=/root/.npm --omit=dev --ignore-scripts --no-audit --no-fund \
    && npm pkg delete devDependencies \
    && npm sbom --sbom-format=spdx > /web-production.spdx.json \
    && mkdir -p /third-party \
    && (cd node_modules && find . -type f \( -iname 'LICENSE*' -o -iname 'NOTICE*' -o -iname 'COPYING*' \) \
         -exec cp --parents '{}' /third-party/ ';')

FROM nginx:1.30.9-alpine@sha256:f4d899d80aace5e118306956588eb256be0a1bcac97058d98e4788cd1c9082d5
RUN release="$(cut -d. -f1,2 /etc/alpine-release)" \
    && apk --repositories-file /dev/null --repository "https://dl-3.alpinelinux.org/alpine/v${release}/main" upgrade --no-cache
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /build/dist /usr/share/nginx/html
COPY --from=build /third-party /usr/share/licenses/manulattice/npm
COPY licenses/vue-devtools-api-6.6.4.LICENSE /usr/share/licenses/manulattice/npm/@vue/devtools-api/LICENSE
COPY --from=build /web-production.spdx.json /usr/share/licenses/manulattice/web-production.spdx.json
COPY --from=project_legal /LICENSE /THIRD_PARTY.md /usr/share/licenses/manulattice/
LABEL org.opencontainers.image.source="https://github.com/WangJinyangX/ManuLattice" \
      org.opencontainers.image.licenses="MIT"
EXPOSE 8080
