#!/bin/sh
set -eu
exec java -XX:ActiveProcessorCount=2 -Xmx384m -XX:-UsePerfData -XX:+DisableAttachMechanism \
  -Djava.io.tmpdir=/tmp --enable-native-access=ALL-UNNAMED \
  -cp "$(cat /demo/classpath.txt)" bg.openwallet.demostack.MainKt pid-provider
