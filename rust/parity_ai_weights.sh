#!/bin/bash
# Проверка байт-в-байт равенства Rust и Python версий ai_weights.
# Использование: bash rust/parity_ai_weights.sh
# Требуется: собранный бинарь rust/target/release/ai_weights
#            (cargo build --release --manifest-path rust/Cargo.toml)
set -e
ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT_DIR"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# ---------- Тестовые URI (по одному на строку) ----------
cat > "$TMP/uris.txt" <<'__URIS__'
vless://uuid@1.2.3.4:443?security=reality&fp=chrome&sni=a.com#🇩🇪 Германия 10
vless://uuid@host.example:8443?security=tls&fp=safari#🇫🇷 Paris
trojan://pass@2.3.4.5:443?security=tls#🇺🇸 US-01
hy2://pass@6.7.8.9:36712?security=tls&sni=b.com#🇳🇱
hysteria2://pass@6.7.8.10:36712?security=reality&sni=c.com#none-flag
ss://base64@3.3.3.3:8388#🇯🇵 Tokyo
vmess://eyJhZGQiOiIxLjIuMy40In0=
VLESS://uuid@4.4.4.4:443?SECURITY=REALITY#Case-Test
Hy2://pass@7.7.7.7:443#hy2-upper
vless://uuid@[2001:db8::1]:8443?security=tls#ipv6
vless://uuid@[::1]:443?security=tls#ipv6-loopback
vless://uuid@host:99999?security=tls#port-out-of-range
vless://uuid@host:abc?security=tls#port-bad
vless://uuid@host:#no-port
vless://uuid@host:0443?security=tls#leading-zero
vless://uuid@host:+443?security=tls#plus-port
vless://uuid@host:-5?security=tls#neg-port
vless://uuid@host:443/path?security=tls#with-path
vless://uuid@host#🇦🇦same-twice
x🇩🇪mid-string
no-flag-here
vless://uuid@host?security=REALITY#upper-value
vless://uuid@host?security=#empty-value
vless://uuid@host?security#no-eq
vless://uuid@host?security=%74ls#encoded-value
vless://uuid@host?security=t+ls#plus-space
vless://uuid@host?security=old&security=new#first-wins
vless://uuid@host?fp=chrome&security=reality#order
vless://uuid@host#frag?not-query
vless://uuid@host?x=1#🇩🇪%D0%A4%D1%80%D0%B0%D0%B3
1.2.3.4:443
no-scheme-at-all
vless://uuid@host:443
vless://
vless://host:

__URIS__
# последние две строки: пустая ("" после strip) и "vless://host:" (порт None)
printf '\n' >> "$TMP/uris.txt"
printf '  spaced uri  \n' >> "$TMP/uris.txt"
printf 'vless://uuid@host?security=reality#trail-spaces  \n' >> "$TMP/uris.txt"

# ---------- Файлы советов ИИ ----------
cat > "$TMP/adv_valid.json" <<'__ADV1__'
{
  "rules": [
    {"field": "protocol", "value": "vless", "weight": 10},
    {"field": "security", "value": "reality", "weight": 8},
    {"field": "port", "value": "443", "weight": 5},
    {"field": "country", "value": "🇩🇪", "weight": 7},
    {"field": "bad_field", "value": "x", "weight": 100},
    {"field": "protocol", "value": "shadowsocks", "weight": 50},
    {"field": "security", "value": "tls", "weight": 3},
    {"field": "port", "value": "notdigits", "weight": 5},
    {"field": "port", "value": "8443", "weight": -4},
    {"field": "country", "value": "DE", "weight": 9},
    {"field": "protocol", "value": "hy2", "weight": 55},
    {"field": "security", "value": "none", "weight": -55},
    {"field": "protocol", "value": "trojan", "weight": "12"},
    {"field": "security", "value": "tls", "weight": 3.9},
    {"field": "protocol", "value": "vless", "weight": true},
    {"field": "port", "value": 443, "weight": 2},
    {"field": "protocol", "value": "hysteria2", "weight": 6}
  ],
  "comment": "тест"
}
__ADV1__
# 14 правил (берутся первые 12)
python3 -c "
import json
rules = [{'field': 'protocol', 'value': 'p' + str(i), 'weight': i} for i in range(14)]
rules[0] = {'field': 'security', 'value': 'reality', 'weight': 9}
json.dump({'rules': rules}, open('$TMP/adv_14.json', 'w'))
"
echo '{"rules": [broken' > "$TMP/adv_broken.json"
echo '{}' > "$TMP/adv_norules.json"
# ПРИМЕЧАНИЕ: случай "rules" не-список НЕ включён — Python-версия падает там
# с KeyError (data.get("rules", [])[:12] на dict); Rust защищённо возвращает [].
rm -f "$TMP/adv_missing.json"

# ---------- Python-эталон ----------
python3 - "$TMP/uris.txt" "$TMP/adv_valid.json" "$TMP/adv_14.json" "$TMP/adv_broken.json" "$TMP/adv_norules.json" "$TMP/adv_missing.json" <<'EOF'
import sys, json
sys.path.insert(0, 'scripts')
import ai_weights

uris = [l.rstrip('\n') for l in open(sys.argv[1], encoding='utf-8')]
advice = sys.argv[2:]
rules_list = [ai_weights.load_rules(p) for p in advice]
lines = []
for u in uris:
    d = ai_weights.describe(u)
    js = json.dumps(d, ensure_ascii=False, separators=(',', ':'))
    ss = ' '.join(str(sum(w for f, v, w in rl if d.get(f) == v)) for rl in rules_list)
    lines.append(js + '|' + ss)
for rl in rules_list:
    lines.append('RULES|' + json.dumps([[f, v, w] for f, v, w in rl], ensure_ascii=False, separators=(',', ':')))
with open(sys.argv[1] + '.py.out', 'w', encoding='utf-8') as f:
    f.write('\n'.join(lines) + '\n')
EOF

# ---------- Rust ----------
./rust/target/release/ai_weights batch "$TMP/uris.txt" \
  "$TMP/adv_valid.json" "$TMP/adv_14.json" "$TMP/adv_broken.json" \
  "$TMP/adv_norules.json" "$TMP/adv_missing.json" \
  > "$TMP/uris.txt.rs.out"

if diff -q "$TMP/uris.txt.py.out" "$TMP/uris.txt.rs.out" > /dev/null; then
  echo "✅ ПАРИТЕТ: Rust и Python выдают байт-в-байт одинаковый результат"
else
  echo "❌ РАЗЛИЧИЯ:"; diff "$TMP/uris.txt.py.out" "$TMP/uris.txt.rs.out" | head -30
  exit 1
fi
