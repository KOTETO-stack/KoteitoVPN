#!/bin/bash
# Проверка байт-в-байт равенства Rust и Python версий xray_mask.
# Использование: bash rust/parity_xray_mask.sh <файл geo_configs.json>
# Требует: собранный бинарь rust/target/release/xray_mask (cargo build --release --manifest-path rust/Cargo.toml)
set -e
IN="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
TMP=$(mktemp -d)
cp "$IN" "$TMP/geo_configs.json"
cp "$IN" geo_configs.json
python3 scripts/xray_mask.py > /dev/null
mv masked_configs.json "$TMP/py.json"
rm -f masked_configs.json
./rust/target/release/xray_mask "$TMP/geo_configs.json" "$TMP/rs.json"
if diff -q "$TMP/py.json" "$TMP/rs.json" > /dev/null; then
  echo "✅ ПАРИТЕТ: Rust и Python выдают байт-в-байт одинаковый результат"
  rm -rf "$TMP"
else
  echo "❌ РАЗЛИЧИЯ:"; diff "$TMP/py.json" "$TMP/rs.json" | head -20
  rm -rf "$TMP"; exit 1
fi
