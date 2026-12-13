#!/usr/bin/env bash
# parity_raw_to_json.sh — байт-в-байт паритет raw_to_json: Python-эталон против Rust.
set -u
cd "$(dirname "$0")/.."   # корень репо
REPO=$(pwd)
WORK=$(mktemp -d)

# фикстура: пустые строки, пробелы, юникод, кириллица
mkdir -p "$WORK/output"
cat > "$WORK/output/raw_servers.txt" <<'EOF'
vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type=ws&host=cdn.example.com&fp=chrome&sni=cdn.example.com#Сервер «Один»
trojan://pass@h2.example.com:8443?sni=h2.example.com#🇩🇪 German node 2

  hy2://pass@3.4.5.6:8443?sni=h3.example.com&obfs=salamander&obfs-password=pp#Третий  
vless://uid@[2001:db8::10]:443?sni=v6.example.com#IPv6 тест
trojan://pw@h5.example.com:000443#Лидирующие нули в порту
EOF

# --- Python (cwd = WORK, пишет raw_configs.json в cwd) ---
(cd "$WORK" && python3 "$REPO/scripts/raw_to_json.py") > "$WORK/py.out" 2> "$WORK/py.err"
mv "$WORK/raw_configs.json" "$WORK/py.json"

# --- Rust (KOTEITO_ROOT = WORK) ---
KOTEITO_ROOT="$WORK" ./rust/target/release/raw_to_json > "$WORK/rs.out" 2> "$WORK/rs.err"
mv "$WORK/raw_configs.json" "$WORK/rs.json"

ok=1
cmp -s "$WORK/py.json" "$WORK/rs.json" || { echo "РАСХОЖДЕНИЕ raw_configs.json"; diff "$WORK/py.json" "$WORK/rs.json" | head -5; ok=0; }
diff -q "$WORK/py.out" "$WORK/rs.out" > /dev/null || { echo "РАСХОЖДЕНИЕ stdout"; diff "$WORK/py.out" "$WORK/rs.out" | head -5; ok=0; }

if [ "$ok" = 1 ]; then
  echo "✅ ПАРИТЕТ raw_to_json: байт-в-байт"
  rm -rf "$WORK"
else
  echo "❌ РАЗЛИЧИЯ (WORK=$WORK)"
  exit 1
fi
