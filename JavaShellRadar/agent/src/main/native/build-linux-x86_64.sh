#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
JDK_HOME="${JAVA_HOME:-/usr/lib/jvm/java-8-openjdk-amd64}"
OUT_DIR="${SCRIPT_DIR}/../resources/native/linux-x86_64"
mkdir -p "${OUT_DIR}"

gcc -O2 -Wall -Wextra -fPIC -shared -fvisibility=hidden \
  -I"${JDK_HOME}/include" \
  -I"${JDK_HOME}/include/linux" \
  -o "${OUT_DIR}/libjsk_jvmti_probe.so" \
  "${SCRIPT_DIR}/jsk_jvmti_probe.c"

echo "Built ${OUT_DIR}/libjsk_jvmti_probe.so"
