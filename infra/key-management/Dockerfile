FROM docker.io/library/gradle@sha256:03305b464e024b29cfaad1c4a41fed61d06d15453176d2180f65bd4358b789a6 AS build
WORKDIR /source
COPY infra/key-management/src/main/java ./java
COPY infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/OpaqueKeyOperations.kt ./kotlin/
COPY infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/WorkloadSvid.kt ./kotlin/
COPY infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/WorkloadIdentityVerifier.kt ./kotlin/
COPY infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/Json.kt ./kotlin/
COPY infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/Catalogue.kt ./kotlin/
COPY infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/BrokerRpc.kt ./kotlin/
COPY infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/JoseAgreement.kt ./kotlin/
COPY infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/RunBootstrapJws.kt ./kotlin/
COPY infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/TrustProjectionJws.kt ./kotlin/
COPY infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/ReferenceProof.kt ./kotlin/
COPY infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/TimeAnchorJws.kt ./kotlin/
COPY infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/GenesisJws.kt ./kotlin/
COPY infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/RunCertificatePlan.kt ./kotlin/
COPY infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/TemporalRunState.kt ./kotlin/
COPY infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/Pkcs11KeyBroker.kt ./kotlin/
COPY infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/BrokerMain.kt ./kotlin/
COPY infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/BootstrapCaServer.kt ./kotlin/
COPY infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/NormalCaServer.kt ./kotlin/
RUN mkdir -p /out/java /out/kotlin && \
    javac --add-modules jdk.crypto.cryptoki \
      --add-exports jdk.crypto.cryptoki/sun.security.pkcs11.wrapper=ALL-UNNAMED \
      -d /out/java java/bg/openwallet/infra/keys/BrokerEnvironment.java java/bg/openwallet/infra/keys/SoftHsmToken.java && \
    java -cp '/opt/gradle/lib/*' org.jetbrains.kotlin.cli.jvm.K2JVMCompiler \
      -Werror -no-stdlib -no-reflect \
      -classpath /opt/gradle/lib/kotlin-stdlib-2.3.20.jar:/out/java \
      -jvm-target 25 -d /out/kotlin kotlin/*.kt && \
    test ! -e /out/kotlin/bg/openwallet/infra/keys/TypedKeyBroker.class

# The only networked runtime step: exact-version packages whose module digest is checked.
# Every later step of the final stage is network-off, so the image cannot fetch at build time.
FROM docker.io/library/debian@sha256:f3034a6ec3c1205360777c4aae76234998866ad18806ae62b63a3f84ccad782b AS softhsm
RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends softhsm2=2.6.1-2.1 libsofthsm2=2.6.1-2.1 && \
    rm -rf /var/lib/apt/lists/* && \
    echo '4c1399b423bb2c1461f945b656dc1e0de0612b7b82d9cbf18ba84e2a4c3de842  /usr/bin/softhsm2-util' | sha256sum -c - && \
    echo '10a23f17bc75e66a55c3a7b727ad00b6a5f3573da8841ab799e6da9cc201db7e  /usr/lib/softhsm/libsofthsm2.so' | sha256sum -c -

FROM softhsm
COPY --from=build /opt/java/openjdk /opt/java/openjdk
COPY --from=build /opt/gradle/lib/kotlin-stdlib-2.3.20.jar /opt/bgow/lib/kotlin-stdlib.jar
COPY --from=build /out/java /opt/bgow/classes
COPY --from=build /out/kotlin /opt/bgow/classes
# Both selectable catalogues ship, but the broker loads exactly the one its explicit BGOW_PROFILE_ID selects.
COPY infra/key-management/catalogue.json infra/key-management/catalogue-full-v1.json /opt/bgow/
COPY infra/key-management/softhsm-broker.conf /opt/bgow/softhsm2.conf
RUN --network=none chown 1000:1000 /var/lib/softhsm && chmod 0700 /var/lib/softhsm
USER 1000:1000
WORKDIR /opt/bgow
ENV PATH=/opt/java/openjdk/bin:$PATH
ENV SOFTHSM2_CONF=/opt/bgow/softhsm2.conf
LABEL org.opencontainers.image.title="oci-key-broker"
ENTRYPOINT ["java", "--add-modules=jdk.crypto.cryptoki", "--add-exports=jdk.crypto.cryptoki/sun.security.pkcs11.wrapper=ALL-UNNAMED", "-cp", "/opt/bgow/classes:/opt/bgow/lib/kotlin-stdlib.jar", "bg.openwallet.infra.keys.BrokerMainKt"]
