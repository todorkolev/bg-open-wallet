FROM golang:1.26-alpine AS build
WORKDIR /src
COPY . .
RUN cd transparency-service && CGO_ENABLED=0 go build -trimpath -o /out/transparency ./cmd/transparency-service
RUN cd witness-service && CGO_ENABLED=0 go build -trimpath -o /out/witness ./cmd/witness-service

FROM alpine:3.23
COPY --from=build /out/ /usr/local/bin/
USER 1000:1000
