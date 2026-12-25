#!/bin/sh
set -eu
cd "$(dirname "$0")"
javac --release 17 -encoding UTF-8 -d out src/main/java/coursework/*.java
case "${1:-}" in
    server) exec java -cp out coursework.Server "${2:-8080}" ;;
    client) exec java -cp out coursework.Client "${2:-8080}" ;;
    test)
        javac --release 17 -encoding UTF-8 -cp out -d out src/test/java/coursework/*.java
        java -cp out coursework.CipherTest
        java -cp out coursework.StorageTest
        classes="$PWD/out"
        work=$(mktemp -d)
        trap 'rm -rf "$work"' EXIT
        (cd "$work" && java -cp "$classes" coursework.ClientTest)
        ;;
    *) echo "Использование: ./run.sh server|client|test [порт]" ;;
esac
