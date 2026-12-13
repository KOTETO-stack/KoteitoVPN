#!/usr/bin/env bash
# parity_build_raw_list.sh — байт-в-байт паритет build_raw_list: Python против Rust.
set -u
cd "$(dirname "$0")/.."   # корень репо
REPO=$(pwd)
WORK=$(mktemp -d)

# фикстура: dns_checked_configs.json (сырые URI с юникодом и пустыми именами)
cat > "$WORK/dns_checked_configs.json" <<'EOF'
[
 {"raw": "vless://uid@1.2.3.4:443?type=ws&host=cdn.example.com&fp=chrome&sni=cdn.example.com#Сервер «Один»", "proto": "VLESS", "host": "1.2.3.4", "port": 443},
 {"raw": "hy2://pass@h2.example.com:8443?sni=h2.example.com#🇩🇪 German node", "proto": "Hysteria2", "host": "h2.example.com", "port": 8443},
 {"raw": "trojan://pw@h3.example.com:443#без лишних полей", "proto": "Trojan", "host": "h3.example.com", "port": 443},
 {"raw": "vless://uid@[2001:db8::10]:443#IPv6", "proto": "VLESS", "host": "2001:db8::10", "port": 443}
]
EOF

# --- Python (cwd = корень репо: скрипт пишет scripts/../output/raw_servers.txt) ---
cp "$WORK/dns_checked_configs.json" dns_checked_configs.json   # Python читает относительно корня репо
python3 scripts/build_raw_list.py > "$WORK/py.out" 2> "$WORK/py.err"
mv output/raw_servers.txt "$WORK/py.txt"
rm -f dns_checked_configs.json

# --- Rust (KOTEITO_ROOT = корень репо, вход копируется как для Python) ---
cp "$WORK/dns_checked_configs.json" dns_checked_configs.json
KOTEITO_ROOT="$REPO" ./rust/target/release/build_raw_list > "$WORK/rs.out" 2> "$WORK/rs.err"
mv output/raw_servers.txt "$WORK/rs.txt"
rm -f dns_checked_configs.json

ok=1
cmp -s "$WORK/py.txt" "$WORK/rs.txt" || { echo "РАСХОЖДЕНИЕ raw_servers.txt"; diff "$WORK/py.txt" "$WORK/rs.txt" | head -5; ok=0; }
diff -q "$WORK/py.out" "$WORK/rs.out" > /dev/null || { echo "РАСХОЖДЕНИЕ stdout"; diff "$WORK/py.out" "$WORK/rs.out" | head -5; ok=0; }

if [ "$ok" = 1 ]; then
  echo "✅ ПАРИТЕТ build_raw_list: байт-в-байт"
  rm -rf "$WORK"
else
  echo "❌ РАЗЛИЧИЯ (WORK=$WORK)"
  exit 1
fi
