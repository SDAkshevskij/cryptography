#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p out/main out/test
javac --release 17 -encoding UTF-8 -d out/main $(find src/main/java -name '*.java')
javac --release 17 -encoding UTF-8 -cp out/main -d out/test $(find src/test/java -name '*.java')
java -cp out/main:out/test cryptolab4.LabTests
