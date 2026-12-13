#!/bin/bash
# Паритет geo_flag: Python-эталон (scripts/geo_flag.py с заглушенным транспортом —
# фиксатуры через rust/parity_geo_driver.py) против Rust (rust/target/release/geo_flag
# с env GEO_HTTPS_FIXTURES / GEO_BATCH_FIXTURES).
#
# Сравниваются байт-в-байт: geo_configs.json, output/asn_info.json (кэш, indent=1) и лог.
# HTTPS-фикстуры — в ПРЕОБРАЗОВАННОМ виде (как возвращает geo_lookup_https);
# batch — как элементы ответа ip-api; null/отсутствие = ошибка сети.
# Требуется: cargo build --release --manifest-path rust/Cargo.toml
set -u
cd "$(dirname "$0")/.."
BIN=./rust/target/release/geo_flag
TMP=$(mktemp -d)
FAIL=0

cleanup () { rm -rf "$TMP"; }
trap cleanup EXIT

# --- фиксaturы и входы сценариям задаём ниже (пишутся в $TMP) ---

run_case () {
  # $1 имя, $2 in.json, $3 https.json|-, $4 batch.json|-, $5 cache.json|-
  local name="$1" in="$2" https="$3" batch="$4" cache="$5" ok=1
  if [ "$cache" = "-" ]; then
    printf '{}' > "$TMP/py_asn.json"; printf '{}' > "$TMP/rs_asn.json"
  else
    cp "$cache" "$TMP/py_asn.json"; cp "$cache" "$TMP/rs_asn.json"
  fi
  python3 rust/parity_geo_driver.py "$in" "$TMP/py_geo.json" "$TMP/py_asn.json" "$https" "$batch" > "$TMP/py.log" 2>&1 || ok=0
  GEO_HTTPS_FIXTURES="$https" GEO_BATCH_FIXTURES="$batch" \
    "$BIN" "$in" "$TMP/rs_geo.json" "$TMP/rs_asn.json" > "$TMP/rs.log" 2>&1 || ok=0
  # нормализуем пути в логах (в логах их нет, но на всякий случай)
  diff "$TMP/py_geo.json" "$TMP/rs_geo.json" > "$TMP/d1" 2>&1 || { ok=0; echo "--- geo $name:"; head -15 "$TMP/d1"; }
  diff "$TMP/py_asn.json" "$TMP/rs_asn.json" > "$TMP/d2" 2>&1 || { ok=0; echo "--- asn $name:"; head -15 "$TMP/d2"; }
  diff "$TMP/py.log" "$TMP/rs.log" > "$TMP/d3" 2>&1 || { ok=0; echo "--- log $name:"; head -15 "$TMP/d3"; }
  if [ "$ok" = 1 ]; then
    echo "✅ $name: geo + asn + лог байт-в-байт"
  else
    echo "❌ $name: ЕСТЬ РАЗЛИЧИЯ"; FAIL=1
  fi
}

# ---------- сценарий 1: основной (кэш пуст, https + batch + отказы) ----------
cat > "$TMP/in1.json" <<'EOF'
[
  {"raw": "vless://a@example.com:443", "host": "45.132.1.1", "port": 443, "proto": "vless", "security_tag": "tls", "ping_ms": 121.5},
  {"raw": "vless://b@example.com:443", "host": "51.15.1.1", "port": 443, "proto": "vless", "security_tag": "reality", "ping_ms": 88},
  {"raw": "vmess://c", "host": "185.10.1.1", "port": 8443, "proto": "vmess", "security_tag": "tls", "ping_ms": 200.25},
  {"raw": "trojan://d", "host": "23.227.1.1", "port": 443, "proto": "trojan", "security_tag": "tls", "ping_ms": 9999},
  {"raw": "ss://e", "host": "91.132.1.1", "port": 8388, "proto": "ss", "security_tag": "plain", "ping_ms": 150},
  {"raw": "hy2://f", "host": "146.70.1.1", "port": 36712, "proto": "hysteria2", "security_tag": "tls", "ping_ms": 77.7}
]
EOF
cat > "$TMP/h1.json" <<'EOF'
{
  "45.132.1.1": {"status": "success", "countryCode": "DE", "country": "Германия", "city": "Frankfurt am Main", "as": "AS24940 Hetzner Online GmbH", "asname": "Hetzner Online GmbH", "isp": "Hetzner Online GmbH"},
  "51.15.1.1": {"status": "success", "countryCode": "FR", "country": "Франция", "city": "Roubaix", "as": "AS16276 OVH SAS", "asname": "OVH SAS", "isp": "OVH SAS"},
  "146.70.1.1": {"status": "success", "countryCode": "CH", "country": "Switzerland", "city": "Zürich", "as": "AS9009 M247", "asname": "", "isp": "M247 Europe"}
}
EOF
cat > "$TMP/b1.json" <<'EOF'
{
  "185.10.1.1": {"status": "success", "countryCode": "HK", "country": "Гонконг", "city": "Hong Kong", "query": "185.10.1.1", "as": "AS132203 Tencent Building", "asname": "Tencent", "isp": "Tencent Cloud", "hosting": "1"},
  "23.227.1.1": {"status": "fail", "message": "reserved range", "query": "23.227.1.1"},
  "91.132.1.1": {"status": "success", "country": "Nowhere"}
}
EOF
run_case "основной" "$TMP/in1.json" "$TMP/h1.json" "$TMP/b1.json" "-"

# ---------- сценарий 2: кэш (попадание, устаревший ip, новый из batch) ----------
cat > "$TMP/in2.json" <<'EOF'
[
  {"raw": "vless://a@example.com:443", "host": "45.132.1.1", "port": 443, "proto": "vless", "ping_ms": 121.5},
  {"raw": "vless://b@example.com:443", "host": "51.15.1.1", "port": 443, "proto": "vless", "ping_ms": 88},
  {"raw": "ss://g", "host": "94.140.1.1", "port": 8388, "proto": "ss", "ping_ms": 130}
]
EOF
cat > "$TMP/cache2.json" <<'EOF'
{
 "45.132.1.1": {"ip": "45.132.1.1", "asn": "AS24940", "name": "Hetzner Online GmbH", "isp": "Hetzner Online GmbH", "hosting": true, "geo": {"countryCode": "DE", "country": "Германия", "city": "Франкфурт-на-Майне", "as": "AS24940 Hetzner Online GmbH", "asname": "Hetzner Online GmbH", "isp": "Hetzner Online GmbH", "hosting": null}},
 "51.15.1.1": {"ip": "10.9.9.9", "asn": "", "name": "", "isp": "", "hosting": false, "geo": {"countryCode": "FR", "country": "Франция", "city": "", "as": "", "asname": "", "isp": "", "hosting": null}}
}
EOF
cat > "$TMP/h2.json" <<'EOF'
{
  "51.15.1.1": {"status": "success", "countryCode": "FR", "country": "Франция", "city": "Roubaix", "as": "AS16276 OVH SAS", "asname": "OVH SAS", "isp": "OVH SAS"}
}
EOF
cat > "$TMP/b2.json" <<'EOF'
{
  "94.140.1.1": {"status": "success", "countryCode": "NL", "country": "Нидерланды", "city": "Amsterdam", "as": "AS60729 AdGuard", "asname": "AdGuard", "isp": "AdGuard", "hosting": false}
}
EOF
run_case "кэш" "$TMP/in2.json" "$TMP/h2.json" "$TMP/b2.json" "$TMP/cache2.json"

# ---------- сценарий 3: крайние случаи ----------
cat > "$TMP/in3.json" <<'EOF'
[
  {"host": "2606:4700::1", "port": 443, "proto": "vless", "ping_ms": 50},
  {"host": "101.1.1.1", "port": 443, "proto": "vless", "ping_ms": 60},
  {"host": "102.1.1.1", "port": 80, "proto": "ss", "ping_ms": 70},
  {"host": "103.1.1.1", "port": 443, "proto": "vmess", "ping_ms": 80},
  {"host": "104.1.1.1", "port": 443, "proto": "vmess", "ping_ms": 90}
]
EOF
cat > "$TMP/h3.json" <<'EOF'
{
  "2606:4700::1": {"status": "success", "countryCode": "US", "country": "United States", "city": "  the dalles  ", "as": "AS15169 Google LLC", "asname": "GOOGLE", "isp": "Google"},
  "101.1.1.1": {"status": "success", "countryCode": "DE", "country": "Germany", "city": "offenbach-am-main", "as": "AS24940 Hetzner", "asname": "Hetzner", "isp": "Hetzner"},
  "102.1.1.1": {"status": "success", "countryCode": "JP", "country": "Japan", "city": "東京", "as": "AS2497 IIJ", "asname": "IIJ", "isp": "IIJ"},
  "104.1.1.1": {}
}
EOF
cat > "$TMP/b3.json" <<'EOF'
{
  "103.1.1.1": {"status": "success", "countryCode": "XX", "country": "Testland", "city": "", "as": "", "asname": "", "isp": "", "hosting": false},
  "104.1.1.1": null
}
EOF
run_case "крайние" "$TMP/in3.json" "$TMP/h3.json" "$TMP/b3.json" "-"

# ---------- сценарий 4: пустой вход ----------
cat > "$TMP/in4.json" <<'EOF'
[]
EOF
run_case "пустой-вход" "$TMP/in4.json" "-" "-" "-"

# ---------- сценарий 5: UA везде (ОЖИДАЕМОЕ ОТЛИЧИЕ — фикс бага Python) ----------
cat > "$TMP/in5.json" <<'EOF'
[
  {"host": "100.1.1.1", "port": 443, "proto": "vless", "ping_ms": 10},
  {"host": "100.1.1.2", "port": 443, "proto": "vless", "ping_ms": 20},
  {"host": "100.1.1.3", "port": 443, "proto": "vless", "ping_ms": 30}
]
EOF
cat > "$TMP/cache5.json" <<'EOF'
{
 "100.1.1.2": {"ip": "100.1.1.2", "asn": "AS15895", "name": "Kyivstar", "isp": "Kyivstar", "hosting": false, "geo": {"countryCode": "UA", "country": "Украина", "city": "Kyiv", "as": "AS15895 Kyivstar", "asname": "Kyivstar", "isp": "Kyivstar", "hosting": null}}
}
EOF
cat > "$TMP/h5.json" <<'EOF'
{
  "100.1.1.1": {"status": "success", "countryCode": "UA", "country": "Ukraine", "city": "Kyiv", "as": "AS15895 Kyivstar", "asname": "Kyivstar", "isp": "Kyivstar"}
}
EOF
cat > "$TMP/b5.json" <<'EOF'
{
  "100.1.1.3": {"status": "success", "countryCode": "UA", "country": "Ukraine", "city": "Kyiv", "as": "AS15895 Kyivstar", "asname": "Kyivstar", "isp": "Kyivstar", "hosting": false}
}
EOF
printf '{}' > "$TMP/rs_asn5.json"; cp "$TMP/cache5.json" "$TMP/rs_asn5.json"
cp "$TMP/cache5.json" "$TMP/py_asn5.json"
GEO_HTTPS_FIXTURES="$TMP/h5.json" GEO_BATCH_FIXTURES="$TMP/b5.json" \
  "$BIN" "$TMP/in5.json" "$TMP/rs_geo5.json" "$TMP/rs_asn5.json" > "$TMP/rs5.log" 2>&1
ua_ok=1
[ "$(cat "$TMP/rs_geo5.json")" = "[]" ] || { ua_ok=0; echo "  Rust: UA попал в результаты!"; }
# Кэш: Rust не должен ДОБАВЛЯТЬ новых UA-записей (предзасеянная просто персистится);
# сравнение по содержимому, без учёта форматирования.
python3 - "$TMP/cache5.json" "$TMP/rs_asn5.json" <<'PYCHK'
import json, sys
a = json.load(open(sys.argv[1]))
b = json.load(open(sys.argv[2]))
sys.exit(0 if a == b else 1)
PYCHK
[ $? -eq 0 ] || { ua_ok=0; echo "  Rust: кэш изменился — добавлена UA-запись!"; }
python3 rust/parity_geo_driver.py "$TMP/in5.json" "$TMP/py_geo5.json" "$TMP/py_asn5.json" "$TMP/h5.json" "$TMP/b5.json" > "$TMP/py5.log" 2>&1
py_n=$(python3 -c "import json;print(len(json.load(open('$TMP/py_geo5.json'))))")
[ "$py_n" = "2" ] || { ua_ok=0; echo "  Проверка эталона: ждали 2 UA-записи (баг Python), получили $py_n"; }
if [ "$ua_ok" = 1 ]; then
  echo "✅ UA-везде: Rust исключает Украину на всех путях (Python-эталон держит 2 — подтверждён баг)"
else
  echo "❌ UA-везде: проверка провалилась"; FAIL=1
fi

# ---------- сценарий 6: вход не читается (устойчивость Rust, Python падает) ----------
rm -f "$TMP/missing.json"
"$BIN" "$TMP/missing.json" "$TMP/rs_missing.json" "$TMP/rs_asn6.json" > /dev/null 2>&1
if [ "$(cat "$TMP/rs_missing.json")" = "[]" ]; then
  echo "✅ нет-входа: Rust печатает и пишет [] (Python упал бы — ожидаемое отличие)"
else
  echo "❌ нет-входа: Rust не написал []"; FAIL=1
fi

if [ "$FAIL" = 0 ]; then
  echo "✅ ПАРИТЕТ geo_flag: все сценарии сошлись"
  exit 0
else
  echo "❌ ЕСТЬ РАЗЛИЧИЯ"
  exit 1
fi
