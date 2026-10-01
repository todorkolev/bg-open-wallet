FROM docker.io/library/golang@sha256:b305420a68d0f229d91eb3b3ed9e519fcf2cf5461da4bef997bf927e8c0bfd2b AS build
WORKDIR /source
COPY infra/iam/spire-keymanager/go.mod infra/iam/spire-keymanager/go.sum ./
COPY infra/iam/spire-keymanager/main.go ./
ENV CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local GOFLAGS=-mod=readonly
RUN go build -trimpath -ldflags='-s -w -buildid=' -o /out/extension-spire-keymanager .

FROM ghcr.io/spiffe/spire-server@sha256:4082f30d3e0ddc4000a171392c4ea174345ee44d161ee917c70b97b2ecfba141
COPY --from=build /out/extension-spire-keymanager /opt/bgow/bin/extension-spire-keymanager
COPY infra/iam/spire/server.conf /opt/bgow/spire/server.conf
USER 1000:1000
LABEL org.opencontainers.image.title="extension-spire-keymanager-plugin"
ENTRYPOINT ["/opt/spire/bin/spire-server", "run", "-config", "/opt/bgow/spire/server.conf"]
