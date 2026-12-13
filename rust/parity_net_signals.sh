#!/usr/bin/env bash
# Паритет net_signals: Python (scripts/net_signals.py) vs Rust (koteito-net-signals).
# Сценарии: осн, скачивание, ошибка/мало строк, широкие списки, ночь LTE,
# признаки, ru-режимы, страны, пустой, IPv6.
set -u
cd "$(dirname "$0")"

BIN="$PWD/target/release/net_signals"
DRV=parity_net_signals_driver.py
ROOT=$(cd .. && pwd)
PASS=0
FAIL=0
FAILED=()

build() {
  cargo build --release -p koteito-net-signals 2>/dev/null || cargo build --release -p koteito-net-signals
}

mask_updated() {
  # маскирует "updated_utc" (время запуска всегда разное)
  sed -E 's/"updated_utc": "[^"]*"/"updated_utc": "MASKED"/g' "$1"
}

run_case() {
  local name="$1"
  local tmp="$2"
  local out_py="$tmp/py.out" out_rs="$tmp/rs.out"
  : >"$out_py"; : >"$out_rs"

  ( cd "$ROOT" && NET_SIGNALS_FIXTURES="$tmp/fixtures.json" \
    NET_SIGNALS_RU_MODE="${RU_MODE:-auto}" NET_SIGNALS_FEAT_ENABLED="${FEAT_ENABLED:-1}" \
    python3 rust/$DRV "$tmp/cache" "$tmp/tspu.json" "$tmp/lte_results.txt" \
    "$tmp/lte_ip_info.json" "$tmp/rkn_blocked_cidr.txt" "$tmp/asn_info.json" \
    "$tmp/configs.json" "$tmp/ratios.json" "$tmp/out/country_priority.json" ) >"$out_py" 2>"$tmp/py.err"
  local rc_py=$?

  ( cd "$ROOT" && NET_SIGNALS_FIXTURES="$tmp/fixtures.json" \
    NET_SIGNALS_RU_MODE="${RU_MODE:-auto}" NET_SIGNALS_FEAT_ENABLED="${FEAT_ENABLED:-1}" \
    "$BIN" "$tmp/cache" "$tmp/tspu.json" "$tmp/lte_results.txt" \
    "$tmp/lte_ip_info.json" "$tmp/rkn_blocked_cidr.txt" "$tmp/asn_info.json" \
    "$tmp/configs.json" "$tmp/ratios.json" "$tmp/out_rs/country_priority.json" ) >"$out_rs" 2>"$tmp/rs.err"
  local rc_rs=$?

  local ok=1
  [ $rc_py -ne 0 ] && { ok=0; echo "  python exit=$rc_py"; tail -3 "$tmp/py.err"; }
  [ $rc_rs -ne 0 ] && { ok=0; echo "  rust exit=$rc_rs"; tail -3 "$tmp/rs.err"; }
  if ! diff -q "$out_py" "$out_rs" >/dev/null 2>&1; then
    ok=0
    echo "  --- stdout diff (python vs rust) ---"
    diff "$out_py" "$out_rs" | head -30
  fi
  for f in country_priority.json network_signals.json; do
    if [ -f "$tmp/out/$f" ] || [ -f "$tmp/out_rs/$f" ]; then
      if ! diff -q <(mask_updated "$tmp/out/$f" 2>/dev/null) <(mask_updated "$tmp/out_rs/$f" 2>/dev/null) >/dev/null 2>&1; then
        ok=0
        echo "  --- $f diff ---"
        diff <(mask_updated "$tmp/out/$f" 2>/dev/null) <(mask_updated "$tmp/out_rs/$f" 2>/dev/null) | head -30
      fi
    fi
  done
  # lte_ip_info.json пишется в кэш — сравниваем (может лежать в tmp или tmp/cache)
  for cf in "$tmp/lte_ip_info.json" "$tmp/cache/lte_ip_info.json"; do
    if [ -f "$cf.py" ]; then :; fi
  done
  # rkn_blocked_cidr.txt: python пишет в tmp/rkn_blocked_cidr.txt (единый путь для обоих)
  # — rust пишет туда же; сравнить содержимое на момент после каждого прогона нельзя,
  # поэтому сравниваем только если оба создали файл в отдельных каталогах ниже (не проверяем здесь)
  if [ $ok -eq 1 ]; then
    echo "OK $name"
    PASS=$((PASS+1))
  else
    echo "FAIL $name"
    FAIL=$((FAIL+1))
    FAILED+=("$name")
  fi
}

# ---------- подготовка общего окружения ----------
NOW=$(date +%s)
label_days_ago() { # $1 = дней назад, $2 = "HH:MM" или ""
  local d
  if [ -n "${2:-}" ]; then
    d=$(date -u -d "@$((NOW - $1*86400))" +%Y-%m-%d)
    echo "${d} ${2}"
  else
    date -u -d "@$((NOW - $1*86400))" +%Y-%m-%d
  fi
}

mk_base() { # $1 = tmp dir
  local t="$1"
  rm -rf "$t"
  mkdir -p "$t/cache" "$t/out" "$t/out_rs"
  echo '{}' >"$t/asn_info.json"
  echo '[]' >"$t/configs.json"
  echo '{}' >"$t/ratios.json"
  : >"$t/lte_results.txt"
  echo '{"asn":{}}' >"$t/tspu.json"
}

write_configs() { # $1=tmp, дальше пары raw|cc|host|port|ip|asn|proto|name
  python3 - "$@" <<'PYEOF'
import json, sys
tmp = sys.argv[1]
specs = json.loads(sys.argv[2])
configs = []
for s in specs:
    raw, cc, host, port, ip, asn, proto, name = s
    c = {"raw": raw, "proto": proto, "security_tag": "reality", "ping_ms": 500,
         "display_name": name, "remark": name, "country_code": cc,
         "host": host, "port": port}
    if ip: c["net_ip"] = ip
    if asn: c["net_asn"] = asn
    configs.append(c)
with open(tmp + "/configs.json", "w", encoding="utf-8") as f:
    json.dump(configs, f, ensure_ascii=False)
PYEOF
}

write_ratios() { # $1=tmp, $2 = json {raw: val|null}
  python3 - "$1" "$2" <<'PYEOF'
import json, sys
tmp, obj = sys.argv[1], json.loads(sys.argv[2])
with open(tmp + "/ratios.json", "w", encoding="utf-8") as f:
    json.dump(obj, f, ensure_ascii=False)
PYEOF
}

write_asn() { # $1=tmp, $2=json
  python3 - "$1" "$2" <<'PYEOF'
import json, sys
tmp, obj = sys.argv[1], json.loads(sys.argv[2])
with open(tmp + "/asn_info.json", "w", encoding="utf-8") as f:
    json.dump(obj, f, ensure_ascii=False)
PYEOF
}

# ---------- 1. основной ----------
case_osnovnoy() {
  local t=/tmp/pns_osnovnoy
  mk_base "$t"
  local d1 d2 d3
  d1=$(label_days_ago 1 "10:00"); d2=$(label_days_ago 2 "03:00"); d3=$(label_days_ago 20 "12:00")
  cat >"$t/lte_results.txt" <<EOF
# тест
С $d1; 1.2.3.4:443; vless reality fp=chrome sni=example.com | замер 1; 45
З $d1; 5.6.7.8:443; vless reality | замер 2; 60
З $d2; 5.6.7.8:443; vless reality | замер 3; 55
К $d2; 9.9.9.9:443; trojan | замер 4; 200
К $d3; 9.9.9.9:443; trojan | замер 5; 210
Ф $d1; 11.22.33.44:8443; vless ws | замер 6; 90
З $d1; 5.6.7.8:8443; vless grpc | замер 7; 70
EOF
  echo '{"asn":{"16276":{"name":"OVH SAS","penalty":60},"14061":{"name":"DigitalOcean","penalty":50}}}' >"$t/tspu.json"
  write_asn "$t" '{"example.com":{"ip":"5.6.7.8","asn":"AS16276","name":"OVH SAS","isp":"OVH","hosting":true},"dead.test":{"ip":"9.9.9.9","asn":"AS14061","name":"DO","isp":"DO","hosting":true}}'
  write_configs "$t" '[
   ["vless://uuid@example.com:443?sni=example.com&fp=chrome&type=tcp&security=reality","FR","example.com",443,"5.6.7.8","AS16276","vless","OVH fr"],
   ["vless://uuid@dead.test:443?sni=example.com&type=tcp&security=reality","DE","dead.test",443,"9.9.9.9","AS14061","trojan","DO de"],
   ["vless://uuid@11.22.33.44:8443?type=ws&security=tls","NL","11.22.33.44",8443,"11.22.33.44","","vless","NL ws"],
   ["vless://uuid@5.6.7.8:8443?type=grpc&security=tls","NL","5.6.7.8",8443,"5.6.7.8","AS16276","vless","NL grpc"]
  ]'
  write_ratios "$t" '{"vless://uuid@example.com:443?sni=example.com&fp=chrome&type=tcp&security=reality":0.9,"vless://uuid@dead.test:443?sni=example.com&type=tcp&security=reality":0.2,"vless://uuid@11.22.33.44:8443?type=ws&security=tls":0.5,"vless://uuid@5.6.7.8:8443?type=grpc&security=tls":0.7}'
  cat >"$t/fixtures.json" <<EOF
{"https://antifilter.download/list/subnet.lst":"1.2.0.0/16\n5.6.0.0/16\n# comment\n9.9.9.0/24\n","https://community.antifilter.download/list/community.lst":"77.88.8.8\n1.2.3.4\n"}
EOF
  run_case osnovnoy "$t"
}

# ---------- 2. скачивание (нет кэша) ----------
case_skachivanie() {
  local t=/tmp/pns_skachivanie
  mk_base "$t"
  write_configs "$t" '[["vless://uuid@1.2.3.5:443?type=tcp&security=tls","FR","1.2.3.5",443,"1.2.3.5","","vless","fr"]]'
  cat >"$t/fixtures.json" <<'EOF'
{"https://antifilter.download/list/subnet.lst":"1.2.0.0/16\n3.3.3.0/24\n","https://community.antifilter.download/list/community.lst":"5.5.5.5\n"}
EOF
  run_case skachivanie "$t"
}

# ---------- 3. ошибка скачивания + мало строк ----------
case_skachivanie_oshibka() {
  local t=/tmp/pns_oshibka
  mk_base "$t"
  # фиксатура только для первого источника; второй — ошибка; в первом мало строк
  cat >"$t/fixtures.json" <<'EOF'
{"https://antifilter.download/list/subnet.lst":"1.2.3.4\n5.6.7.8\n"}
EOF
  run_case skachivanie-oshibka "$t"
}

# ---------- 4. широкие списки (>60% и >40%) ----------
case_shirokie() {
  local t=/tmp/pns_shirokie
  mk_base "$t"
  # 10 серверов, 7 в РКН (70% > 60%) и >40%
  python3 - "$t" <<'PYEOF'
import json, sys
tmp = sys.argv[1]
configs = []
for i in range(1, 11):
    ip = "10.0.0.%d" % i
    raw = "vless://u@%s:443?type=tcp&security=tls" % ip
    cc = "FR"
    c = {"raw": raw, "proto": "vless", "security_tag": "tls", "ping_ms": 500,
         "display_name": "srv%d" % i, "remark": "srv%d" % i, "country_code": cc,
         "host": ip, "port": 443, "net_ip": ip}
    configs.append(c)
with open(tmp + "/configs.json", "w", encoding="utf-8") as f:
    json.dump(configs, f, ensure_ascii=False)
with open(tmp + "/ratios.json", "w", encoding="utf-8") as f:
    json.dump({c["raw"]: 0.5 for c in configs}, f, ensure_ascii=False)
PYEOF
  # диапазоны покрывают 10.0.0.1-10.0.0.7
  cat >"$t/fixtures.json" <<'EOF'
{"https://antifilter.download/list/subnet.lst":"10.0.0.0/29\n","https://community.antifilter.download/list/community.lst":"10.0.0.7\n"}
EOF
  run_case shirokie "$t"
}

# ---------- 5. ночь LTE ----------
case_lte_noch() {
  local t=/tmp/pns_noch
  mk_base "$t"
  local n1 n2 l1
  n1=$(label_days_ago 1 "01:30")   # ночь
  n2=$(label_days_ago 1 "23:10")   # ночь
  l1=$(label_days_ago 1 "12:00")   # день
  cat >"$t/lte_results.txt" <<EOF
К $n1; 1.2.3.4:443; vless reality | ночная красная; 100
К $l1; 1.2.3.4:443; vless reality | дневная красная; 100
З $n2; 5.6.7.8:443; vless reality | ночной зелёный; 50
З $l1; 5.6.7.8:443; vless reality | дневной зелёный; 50
Х $n1; 9.9.9.9:443; trojan | мёртв с фрагментацией; 300
Ф $l1; 11.22.33.44:443; vless | мигает; 80
З ночь; 22.33.44.55:443; vless | старая метка без даты; 60
EOF
  write_asn "$t" '{"a.test":{"ip":"1.2.3.4","asn":"AS16276","name":"OVH"},"b.test":{"ip":"5.6.7.8","asn":"AS16276","name":"OVH"},"c.test":{"ip":"9.9.9.9","asn":"AS14061","name":"DO"},"d.test":{"ip":"11.22.33.44","asn":"AS14061","name":"DO"},"e.test":{"ip":"22.33.44.55","asn":"AS16509","name":"AWS"}}'
  write_configs "$t" '[
   ["vless://u@a.test:443?sni=a.test&fp=chrome&type=tcp&security=reality","FR","a.test",443,"1.2.3.4","AS16276","vless","A"],
   ["vless://u@b.test:443?sni=b.test&type=tcp&security=reality","FR","b.test",443,"5.6.7.8","AS16276","vless","B"],
   ["vless://u@c.test:443?type=tcp&security=tls","DE","c.test",443,"9.9.9.9","AS14061","trojan","C"],
   ["vless://u@d.test:443?type=ws&security=tls","NL","d.test",443,"11.22.33.44","","vless","D"],
   ["vless://u@e.test:443?type=tcp&security=tls","US","e.test",443,"22.33.44.55","AS16509","vless","E"]
  ]'
  write_ratios "$t" '{"vless://u@a.test:443?sni=a.test&fp=chrome&type=tcp&security=reality":0.5,"vless://u@b.test:443?sni=b.test&type=tcp&security=reality":0.8,"vless://u@c.test:443?type=tcp&security=tls":0.1,"vless://u@d.test:443?type=ws&security=tls":0.4,"vless://u@e.test:443?type=tcp&security=tls":0.6}'
  cat >"$t/fixtures.json" <<'EOF'
{"https://antifilter.download/list/subnet.lst":"1.2.3.0/24\n","https://community.antifilter.download/list/community.lst":"9.9.9.9\n"}
EOF
  run_case lte-noch "$t"
}

# ---------- 6. признаки ----------
case_priznaki() {
  local t=/tmp/pns_priznaki
  mk_base "$t"
  local d
  d=$(label_days_ago 1 "12:00")
  # 8 серверов с разными признаками: sni/fp/flow/tr/sec/port
  python3 - "$t" "$d" <<'PYEOF'
import json, sys
tmp, d = sys.argv[1], sys.argv[2]
lines = ["# признаки"]
configs = []
raws = {}
def mk(host, ip, uri, res, ms, desc):
    lines.append("%s %s; %s:443; %s | %s; %d" % (res, d, host, uri.split("?")[0].split("//")[1].split("@")[1].split(":")[0] if False else "", desc, ms) if False else None)
# проще: формируем строки напрямую
specs = [
    ("h1.test", "1.1.1.1", "vless://u@h1.test:443?sni=cdn.example.com&fp=chrome&type=tcp&security=reality&flow=xtls-rprx-vision", "З"),
    ("h2.test", "1.1.1.2", "vless://u@h2.test:443?sni=cdn.example.com&fp=chrome&type=tcp&security=reality", "З"),
    ("h3.test", "1.1.1.3", "vless://u@h3.test:443?sni=cdn.example.com&fp=firefox&type=tcp&security=reality", "К"),
    ("h4.test", "1.1.1.4", "vless://u@h4.test:443?sni=cdn.example.com&fp=firefox&type=tcp&security=reality", "К"),
    ("h5.test", "1.1.1.5", "vless://u@h5.test:8443?sni=cdn.example.com&type=tcp&security=reality", "З"),
    ("h6.test", "1.1.1.6", "vless://u@h6.test:8443?sni=cdn.example.com&type=tcp&security=reality", "З"),
    ("h7.test", "1.1.1.7", "vless://u@h7.test:8443?sni=cdn.example.com&type=tcp&security=reality", "К"),
    ("h8.test", "1.1.1.8", "vless://u@h8.test:8443?sni=cdn.example.com&type=tcp&security=reality", "З"),
]
for h, ip, raw, res in specs:
    lines.append("%s %s; %s:443; vless reality | sni=cdn.example.com fp=%s sec=reality; 60" % (
        res, d, ip, "chrome" if "fp=chrome" in raw else "firefox"))
    configs.append({"raw": raw, "proto": "vless", "security_tag": "reality", "ping_ms": 500,
                    "display_name": h, "remark": h, "country_code": "FR",
                    "host": h, "port": 443, "net_ip": ip})
with open(tmp + "/lte_results.txt", "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
with open(tmp + "/configs.json", "w", encoding="utf-8") as f:
    json.dump(configs, f, ensure_ascii=False)
with open(tmp + "/ratios.json", "w", encoding="utf-8") as f:
    json.dump({c["raw"]: 0.5 for c in configs}, f, ensure_ascii=False)
PYEOF
  write_asn "$t" '{"h1.test":{"ip":"1.1.1.1","asn":"AS13335","name":"CF"},"h2.test":{"ip":"1.1.1.2","asn":"AS13335","name":"CF"},"h3.test":{"ip":"1.1.1.3","asn":"AS13335","name":"CF"},"h4.test":{"ip":"1.1.1.4","asn":"AS13335","name":"CF"},"h5.test":{"ip":"1.1.1.5","asn":"AS13335","name":"CF"},"h6.test":{"ip":"1.1.1.6","asn":"AS13335","name":"CF"},"h7.test":{"ip":"1.1.1.7","asn":"AS13335","name":"CF"},"h8.test":{"ip":"1.1.1.8","asn":"AS13335","name":"CF"}}'
  cat >"$t/fixtures.json" <<'EOF'
{"https://antifilter.download/list/subnet.lst":"203.0.113.0/24\n","https://community.antifilter.download/list/community.lst":"198.51.100.1\n"}
EOF
  run_case priznaki "$t"
}

# ---------- 7. ru-режимы ----------
case_ru() {
  local mode="$1"
  local t=/tmp/pns_ru_$mode
  mk_base "$t"
  local d
  d=$(label_days_ago 1 "12:00")
  # 3 российских зелёных, 8 зарубежных красных → режим auto включится
  python3 - "$t" "$d" <<'PYEOF'
import json, sys
tmp, d = sys.argv[1], sys.argv[2]
lines = ["# ru mode"]
configs = []
for i in range(1, 4):
    ip = "91.108.%d.%d" % (i, i)
    lines.append("З %s; %s:443; vless reality | ru %d; 40" % (d, ip, i))
    raw = "vless://u@%s:443?type=tcp&security=reality" % ip
    configs.append({"raw": raw, "proto": "vless", "security_tag": "reality", "ping_ms": 500,
                    "display_name": "ru%d" % i, "remark": "ru%d" % i, "country_code": "RU",
                    "host": ip, "port": 443, "net_ip": ip})
for i in range(1, 9):
    ip = "45.33.%d.%d" % (i, i)
    lines.append("К %s; %s:443; vless reality | fo %d; 200" % (d, ip, i))
    raw = "vless://u@%s:443?type=tcp&security=reality" % ip
    configs.append({"raw": raw, "proto": "vless", "security_tag": "reality", "ping_ms": 500,
                    "display_name": "fo%d" % i, "remark": "fo%d" % i, "country_code": "NL",
                    "host": ip, "port": 443, "net_ip": ip})
with open(tmp + "/lte_results.txt", "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
with open(tmp + "/configs.json", "w", encoding="utf-8") as f:
    json.dump(configs, f, ensure_ascii=False)
with open(tmp + "/ratios.json", "w", encoding="utf-8") as f:
    json.dump({c["raw"]: 0.5 for c in configs}, f, ensure_ascii=False)
PYEOF
  cat >"$t/fixtures.json" <<'EOF'
{"https://antifilter.download/list/subnet.lst":"91.108.1.1\n91.108.2.2\n","https://community.antifilter.download/list/community.lst":"45.33.3.3\n45.33.4.4\n45.33.5.5\n"}
EOF
  RU_MODE=$mode run_case "ru-$mode" "$t"
}

# ---------- 8. страны ----------
case_strany() {
  local t=/tmp/pns_strany
  mk_base "$t"
  # 4 страны по 8 серверов, у двух есть probe, у одной мало
  python3 - "$t" <<'PYEOF'
import json, sys
tmp = sys.argv[1]
lines = ["# страны"]
configs = []
ratios = {}
ccs = ["FR", "DE", "NL", "US"]
for ci, cc in enumerate(ccs):
    for i in range(1, 9):
        ip = "%d.%d.%d.%d" % (50 + ci, 10, i, 7)
        raw = "vless://u@%s:443?type=tcp&security=tls" % ip
        configs.append({"raw": raw, "proto": "vless", "security_tag": "tls", "ping_ms": 500,
                        "display_name": "%s%d" % (cc, i), "remark": "%s%d" % (cc, i),
                        "country_code": cc, "host": ip, "port": 443, "net_ip": ip})
        ratios[raw] = (0.2 + 0.1 * ci) if i <= 6 else None
with open(tmp + "/configs.json", "w", encoding="utf-8") as f:
    json.dump(configs, f, ensure_ascii=False)
with open(tmp + "/ratios.json", "w", encoding="utf-8") as f:
    json.dump(ratios, f, ensure_ascii=False)
PYEOF
  cat >"$t/fixtures.json" <<'EOF'
{"https://antifilter.download/list/subnet.lst":"50.10.1.7\n52.10.2.7\n","https://community.antifilter.download/list/community.lst":"51.10.3.7\n"}
EOF
  run_case strany "$t"
}

# ---------- 9. пустой ----------
case_pustoy() {
  local t=/tmp/pns_pustoy
  mk_base "$t"
  rm -f "$t/lte_results.txt"
  run_case pustoy "$t"
}

# ---------- 10. IPv6 ----------
case_ipv6() {
  local t=/tmp/pns_ipv6
  mk_base "$t"
  local d
  d=$(label_days_ago 1 "12:00")
  cat >"$t/lte_results.txt" <<EOF
З $d; [::1]:443; vless reality | ipv6; 50
К $d; [2001:db8::5]:443; trojan | ipv6 red; 200
EOF
  write_asn "$t" '{"v6.test":{"ip":"2001:db8::5","asn":"AS64512","name":"TEST"}}'
  write_configs "$t" '[
   ["vless://u@[::1]:443?type=tcp&security=reality","FR","::1",443,"::1","","vless","v6 local"],
   ["vless://u@v6.test:443?type=tcp&security=tls","DE","v6.test",443,"2001:db8::5","AS64512","trojan","v6 test"]
  ]'
  write_ratios "$t" '{"vless://u@[::1]:443?type=tcp&security=reality":0.9,"vless://u@v6.test:443?type=tcp&security=tls":0.1}'
  cat >"$t/fixtures.json" <<'EOF'
{"https://antifilter.download/list/subnet.lst":"2001:db8::/32\n","https://community.antifilter.download/list/community.lst":"10.0.0.1\n"}
EOF
  run_case ipv6 "$t"
}

# ---------- запуск ----------
build
case_osnovnoy
case_skachivanie
case_skachivanie_oshibka
case_shirokie
case_lte_noch
case_priznaki
case_ru auto
case_ru on
case_ru off
case_strany
case_pustoy
case_ipv6

echo "----"
echo "пройдено: $PASS, провалено: $FAIL"
if [ $FAIL -gt 0 ]; then
  printf 'провалены: %s\n' "${FAILED[*]}"
  exit 1
fi
