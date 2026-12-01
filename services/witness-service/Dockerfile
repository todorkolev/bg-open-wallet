# syntax=docker/dockerfile:1
FROM docker.io/library/golang@sha256:b305420a68d0f229d91eb3b3ed9e519fcf2cf5461da4bef997bf927e8c0bfd2b AS build
WORKDIR /src
COPY . .
COPY build-context/transparency-service /transparency-service
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o /out/entrypoint ./cmd/witness-service
RUN mkdir -p /out/data/history /out/data/journal/operational /out/data/journal/security

FROM scratch
USER 65532:65532
WORKDIR /opt/bgow
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build --chown=65532:65532 /out/entrypoint /opt/bgow/bin/entrypoint
COPY --from=build --chown=65532:65532 /out/data /var/lib/bgow/witness
ENTRYPOINT ["/opt/bgow/bin/entrypoint"]
