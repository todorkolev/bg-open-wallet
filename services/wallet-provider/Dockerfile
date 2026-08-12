FROM docker.io/library/gradle@sha256:03305b464e024b29cfaad1c4a41fed61d06d15453176d2180f65bd4358b789a6

USER root
RUN install -d -o 65532 -g 65532 /opt/bgow/wallet-provider
COPY --chown=65532:65532 . /opt/bgow/wallet-provider/

USER 65532:65532
WORKDIR /opt/bgow/wallet-provider
ENTRYPOINT ["/opt/java/openjdk/bin/java"]
CMD ["-version"]
