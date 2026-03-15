#!/bin/sh
java \
  -XX:+UseZGC \
  -XX:+ZGenerational \
  -Xms512m -Xmx2g \
  --add-opens java.base/sun.nio.ch=ALL-UNNAMED \
  -XX:+AlwaysPreTouch \
  -XX:+DisableExplicitGC \
  -cp out com.dpi.MultiThreadedMain "$@"
