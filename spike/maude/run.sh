#!/bin/sh
# Запуск Maude-спайка на Go-пакете: AIR JSON -> Maude термы -> taint без/с нормализацией.
# Использование: ./spike/maude/run.sh [package] [function-substring]
set -eu

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
cd "$root"

pkg=${1:-./testdata/01_direct}
fn=${2:-}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

go run ./cmd/sast -air "$pkg" >"$tmp/air.json" 2>/dev/null

if [ -n "$fn" ]; then
    go run ./spike/maude/air2maude -function "$fn" <"$tmp/air.json" >"$tmp/probe.maude"
else
    go run ./spike/maude/air2maude <"$tmp/air.json" >"$tmp/probe.maude"
fi

maude -no-banner spike/maude/air.maude "$tmp/probe.maude"
