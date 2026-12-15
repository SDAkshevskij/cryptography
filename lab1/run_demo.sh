#!/usr/bin/env bash
set -e
mkdir -p out/main
javac -encoding UTF-8 -d out/main $(find src/main/java -name '*.java')
java -cp out/main cryptolab1.LabMain
