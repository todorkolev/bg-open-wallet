ARG SOURCE_DATE_EPOCH=0
FROM docker.io/opensecurity/mobile-security-framework-mobsf@sha256:8f58f86f26c3ec0cf1f727d115ce3167254d1afa0fce27a26d028bd2472bfe6a

ARG SOURCE_DATE_EPOCH

USER root
RUN mkdir -p /opt/bgow/bin /opt/bgow/contracts /opt/bgow/source
COPY --chmod=0555 scripts/build/mobile-static-assessment/mobsf-offline-assess.py /opt/bgow/bin/mobsf-offline-assess
COPY --chmod=0444 scripts/build/mobile-static-assessment/mobsf-command-v1.jcs.json /opt/bgow/contracts/mobsf-command-v1.jcs.json
COPY --chmod=0444 packages/contracts/generated/evidence/mobile-static-assessment-request-v1.schema.json /opt/bgow/contracts/mobile-static-assessment-request-v1.schema.json
COPY --chmod=0444 packages/contracts/generated/evidence/mobile-static-assessment-result-v1.schema.json /opt/bgow/contracts/mobile-static-assessment-result-v1.schema.json
COPY --chmod=0444 packages/contracts/generated/implementation-locks/android-qualification-v1.schema.json /opt/bgow/contracts/android-qualification-v1.schema.json
COPY --chmod=0444 packages/contracts/generated/implementation-locks/apple-development-signing-v1.schema.json /opt/bgow/contracts/apple-development-signing-v1.schema.json
COPY --chmod=0444 scripts/build/mobile-static-assessment/source-availability.txt /opt/bgow/source/source-availability.txt

# The stock entrypoint generates model migrations and may start first-run
# download logic. Generate only the deterministic migrations while building
# with a supplied secret and no network; runtime state is created on /work.
RUN mkdir -p /tmp/bgow-mobsf-build-home \
    && chown 9901:9901 /tmp/bgow-mobsf-build-home
USER 9901:9901
RUN MOBSF_HOME_DIR=/tmp/bgow-mobsf-build-home \
    MOBSF_SECRET_KEY=bgow-build-only-not-a-runtime-secret \
    PYTHONDONTWRITEBYTECODE=1 \
    /usr/local/bin/python3 manage.py makemigrations --no-header \
    && MOBSF_HOME_DIR=/tmp/bgow-mobsf-build-home \
    MOBSF_SECRET_KEY=bgow-build-only-not-a-runtime-secret \
    PYTHONDONTWRITEBYTECODE=1 \
    /usr/local/bin/python3 manage.py makemigrations StaticAnalyzer --no-header \
    && rm -rf /tmp/bgow-mobsf-build-home

ENV DJANGO_SUPERUSER_USERNAME="" \
    DJANGO_SUPERUSER_PASSWORD="" \
    MOBSF_API_KEY="" \
    MOBSF_SECRET_KEY="" \
    MOBSF_UPSTREAM_PROXY_ENABLED="" \
    MOBSF_VT_ENABLED="" \
    MOBSF_VT_UPLOAD="" \
    JAVA_HOME=/jdk-22.0.2 \
    PATH=/jdk-22.0.2/bin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=UTC

LABEL org.opencontainers.image.title="BG Open Wallet offline MobSF assessment" \
      org.opencontainers.image.version="4.5.1-bgow.1" \
      org.opencontainers.image.licenses="GPL-3.0-only" \
      org.opencontainers.image.revision="62563ca429a75b3e5d47a13b958e1d2e7d5e2bbf" \
      org.opencontainers.image.source="https://github.com/MobSF/Mobile-Security-Framework-MobSF"

HEALTHCHECK NONE
WORKDIR /home/mobsf/Mobile-Security-Framework-MobSF
ENTRYPOINT ["/opt/bgow/bin/mobsf-offline-assess"]
CMD []
