#!/bin/bash
# Проверка байт-в-байт равенства Rust и Python версий dns_test.
# Использование: bash rust/parity_dns_test.sh <файл pinged_configs.json>
# ВНИМАНИЕ: для детерминированного результата вход должен содержать только
# литеральные IP (без доменов) — DNS-резолв делает результат недетерминированным.
# Требуется: собранный бинарь rust/target/release/dns_test (cargo build --release --manifest-path rust/Cargo.toml)
set -e
IN="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
TMP=$(mktemp -d)
cp "$IN" "$TMP/pinged_configs.json"
cp "$IN" pinged_configs.json
python3 scripts/dns_test.py > /dev/null
mv dns_checked_configs.json "$TMP/py.json"
rm -f dns_checked_configs.json
./rust/target/release/dns_test "$TMP/pinged_configs.json" "$TMP/rs.json"
if diff -q "$TMP/py.json" "$TMP/rs.json" > /dev/null; then
  echo "✅ ПАРИТЕТ: Rust и Python выдают байт-в-байт одинаковый результат"
  rm -rf "$TMP"
else
  echo "❌ РАЗЛИЧИЯ:"; diff "$TMP/py.json" "$TMP/rs.json" | head -20
  rm -rf "$TMP"; exit 1
fi
