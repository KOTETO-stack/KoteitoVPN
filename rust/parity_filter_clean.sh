#!/usr/bin/env bash
# parity_filter_clean.sh — байт-в-байт паритет filter_clean: Python-эталон против Rust.
# Использование: bash rust/parity_filter_clean.sh
set -u
cd "$(dirname "$0")/.."   # корень репо
REPO=$(pwd)
WORK=$(mktemp -d)

python3 rust/parity_filter_clean_gen.py > "$WORK/raw_configs.json"
cp "$WORK/raw_configs.json" raw_configs.json   # Python читает/пишет относительно корня репо

# --- Python ---
python3 scripts/filter_clean.py > "$WORK/py.out" 2> "$WORK/py.err"
mv clean_configs.json "$WORK/py.json"

# --- Rust (KOTEITO_ROOT = WORK) ---
KOTEITO_ROOT="$WORK" ./rust/target/release/filter_clean > "$WORK/rs.out" 2> "$WORK/rs.err"
mv "$WORK/clean_configs.json" "$WORK/rs.json"

ok=1
cmp -s "$WORK/py.json" "$WORK/rs.json" || {
  echo "РАСХОЖДЕНИЕ clean_configs.json"
  diff <(python3 -c "import json,sys;print(json.dumps(json.load(open(sys.argv[1])),indent=1,ensure_ascii=False))" "$WORK/py.json") \
       <(python3 -c "import json,sys;print(json.dumps(json.load(open(sys.argv[1])),indent=1,ensure_ascii=False))" "$WORK/rs.json") | head -30
  ok=0
}
diff -q "$WORK/py.out" "$WORK/rs.out" > /dev/null || {
  echo "РАСХОЖДЕНИЕ stdout"; diff "$WORK/py.out" "$WORK/rs.out" | head -10; ok=0;
}

if [ "$ok" = 1 ]; then
  echo "✅ ПАРИТЕТ filter_clean: байт-в-байт ($(python3 -c "import json;print(len(json.load(open('$WORK/py.json'))))") записей)"
  rm -rf "$WORK"
else
  echo "❌ РАЗЛИЧИЯ (WORK=$WORK)"
  exit 1
fi
