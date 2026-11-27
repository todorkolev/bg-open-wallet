ARG SOURCE_DATE_EPOCH=0
ARG BUILD_INPUT_SHA256
FROM docker.io/library/node@sha256:6f7b03f7c2c8e2e784dcf9295400527b9b1270fd37b7e9a7285cf83b6951452d AS node
FROM docker.io/library/golang@sha256:b305420a68d0f229d91eb3b3ed9e519fcf2cf5461da4bef997bf927e8c0bfd2b AS go
FROM docker.io/library/swift@sha256:5660a92e47b0ab41a432952c08914998c5efa22eed74bb5025c3ddd9dd7ed9de AS swift
FROM docker.io/library/gradle@sha256:03305b464e024b29cfaad1c4a41fed61d06d15453176d2180f65bd4358b789a6 AS gradle
FROM quay.io/keycloak/keycloak@sha256:f9ba7b2af90db8dc749a57ca9aedca51e840cb9224441ab546a968da941da900 AS keycloak
FROM docker.io/library/swift@sha256:5660a92e47b0ab41a432952c08914998c5efa22eed74bb5025c3ddd9dd7ed9de

ARG BUILD_INPUT_SHA256

USER root

COPY --from=gradle /opt/gradle /opt/gradle
COPY --from=gradle /opt/java/openjdk /opt/java/openjdk
COPY --from=gradle /usr/bin/python3 /usr/bin/python3
COPY --from=gradle /usr/bin/python3.12 /usr/bin/python3.12
COPY --from=gradle /usr/lib/python3 /usr/lib/python3
COPY --from=gradle /usr/lib/python3.12 /usr/lib/python3.12
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
COPY --from=node /usr/local/LICENSE /opt/bgow/licenses/node-LICENSE
COPY --from=go /usr/local/go /usr/local/go
COPY --from=go /usr/local/go/LICENSE /opt/bgow/licenses/go-LICENSE
COPY --from=swift /usr/share/swift/LICENSE.txt /opt/bgow/licenses/swift-LICENSE
# Both extensions compile against the distribution's actual server libraries.
COPY --from=keycloak \
    /opt/keycloak/lib/lib/main/org.keycloak.keycloak-core-*.jar \
    /opt/keycloak/lib/lib/main/org.keycloak.keycloak-common-*.jar \
    /opt/keycloak/lib/lib/main/org.keycloak.keycloak-services-*.jar \
    /opt/keycloak/lib/lib/main/jakarta.ws.rs.jakarta.ws.rs-api-*.jar \
    /opt/keycloak/lib/lib/main/com.fasterxml.jackson.core.jackson-*.jar \
    /opt/keycloak/lib/lib/main/org.postgresql.postgresql-*.jar \
    /opt/keycloak/lib/lib/main/io.grpc.grpc-*.jar \
    /opt/keycloak/lib/lib/main/io.netty.netty-*.jar \
    /opt/keycloak/lib/lib/main/com.google.protobuf.protobuf-java-*.jar \
    /opt/keycloak/lib/lib/main/

RUN mkdir -p /cache /opt/bgow/bin /opt/bgow/licenses \
    && chown 1000:1000 /cache \
    && ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

RUN --mount=type=bind,source=scripts/build/toolchains.lock.json,target=/tmp/bgow-toolchains.lock.json,ro \
    --mount=type=bind,source=scripts/build/container-entrypoint.sh,target=/tmp/bgow-build-entrypoint,ro \
    install -o 0 -g 0 -m 0444 /tmp/bgow-toolchains.lock.json /opt/bgow/toolchains.lock.json \
    && install -o 0 -g 0 -m 0555 /tmp/bgow-build-entrypoint /opt/bgow/bin/build-entrypoint \
    && touch --date=@0 /opt/bgow/toolchains.lock.json /opt/bgow/bin/build-entrypoint /opt/bgow/bin /opt/bgow

ENV GOCACHE=/cache/go-build \
    GOMODCACHE=/cache/go-mod \
    GOPROXY=off \
    GOSUMDB=off \
    GOTOOLCHAIN=local \
    GRADLE_USER_HOME=/cache/gradle \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    NPM_CONFIG_AUDIT=false \
    NPM_CONFIG_CACHE=/cache/npm \
    NPM_CONFIG_ENGINE_STRICT=true \
    NPM_CONFIG_FUND=false \
    NPM_CONFIG_OFFLINE=true \
    PATH=/opt/java/openjdk/bin:/opt/gradle/bin:/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin \
    SOURCE_DATE_EPOCH=0 \
    TZ=UTC

LABEL org.opencontainers.image.source="https://github.com/bg-open-wallet/bg-open-wallet" \
      org.opencontainers.image.title="BG Open Wallet B10 build foundation" \
      org.opencontainers.image.version="1" \
      bgow.build.input-sha256="$BUILD_INPUT_SHA256"

USER 1000:1000
WORKDIR /workspace
ENTRYPOINT ["/opt/bgow/bin/build-entrypoint"]
