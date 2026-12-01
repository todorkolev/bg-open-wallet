#!/bin/sh
set -eu
classpath=$(cat /demo/classpath.txt)
if [ "${1:-}" = operator ]; then
  exec java -XX:ActiveProcessorCount=2 -Xmx384m -XX:-UsePerfData -XX:+DisableAttachMechanism \
    -Djava.io.tmpdir=/tmp -Djavax.net.ssl.trustStore=/run/tls/operator-truststore.p12 \
    -Djavax.net.ssl.trustStorePassword=changeit -Dsun.net.httpserver.maxReqTime=15 \
    -Dsun.net.httpserver.maxRspTime=15 -Djdk.httpserver.maxConnections=256 \
    -cp "$classpath" bg.openwallet.apps.operatorportal.OperatorBffServerKt --serve-static=false
fi
if [ "${1:-}" = operator-reads ]; then
  exec java -XX:ActiveProcessorCount=2 -Xmx384m -XX:-UsePerfData -XX:+DisableAttachMechanism -Djava.io.tmpdir=/tmp \
    -Djavax.net.ssl.trustStore=/run/tls/operator-truststore.p12 -Djavax.net.ssl.trustStorePassword=changeit \
    -Dsun.net.httpserver.maxReqTime=15 -Dsun.net.httpserver.maxRspTime=15 -Djdk.httpserver.maxConnections=256 \
    -cp "$classpath" bg.openwallet.demostack.MainKt "$@"
fi
exec java -XX:ActiveProcessorCount=2 -Xmx384m -XX:-UsePerfData -XX:+DisableAttachMechanism \
  -Djava.io.tmpdir=/tmp -Dsun.net.httpserver.maxReqTime=15 -Dsun.net.httpserver.maxRspTime=15 \
  -Djdk.httpserver.maxConnections=256 --enable-native-access=ALL-UNNAMED \
  -cp "$classpath" bg.openwallet.demostack.MainKt "$@"
