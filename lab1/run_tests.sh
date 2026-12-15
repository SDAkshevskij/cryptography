#!/usr/bin/env bash
set -e
rm -rf out
mkdir -p out/main out/test
javac -encoding UTF-8 -d out/main $(find src/main/java -name '*.java')
javac -encoding UTF-8 -cp out/main -d out/test $(find src/test/java -name '*.java')
java -cp out/main:out/test cryptolab1.LabTests
