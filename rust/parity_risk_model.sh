#!/usr/bin/env bash
# Паритет risk_model: Python (scripts/risk_model.py через драйвер) vs Rust (koteito-risk-model).
# Сценарии: основной, малый пул, fallback на raw_servers, мало после разбора,
# одинаковые метки (0 и все), пустой.
set -u
cd "$(dirname "$0")"

BIN="$PWD/target/release/risk_model"
DRV=parity_risk_model_driver.py
ROOT=$(cd .. && pwd)
PASS=0
FAIL=0
FAILED=()

build() {
  cargo build --release -p koteito-risk-model 2>/dev/null || cargo build --release -p koteito-risk-model
}

mask_file() { # маскирует "updated" в JSON
  python3 - "$1" <<'PYEOF'
import re, sys
try:
    t = open(sys.argv[1], encoding="utf-8").read()
except OSError:
    sys.exit(0)
t = re.sub(r'"updated": "[^"]*"', '"updated": "MASKED"', t)
sys.stdout.write(t)
PYEOF
}

run_case() {
  local name="$1"
  local tmp="$2"
  local out_py="$tmp/py.out" out_rs="$tmp/rs.out"
  : >"$out_py"; : >"$out_rs"

  ( cd "$ROOT" && python3 rust/$DRV "$tmp" "$tmp/out" "$tmp/data" ) >"$out_py" 2>"$tmp/py.err"
  local rc_py=$?
  # снимок результатов Python до запуска Rust (иначе Rust перезапишет файлы)
  for f in "data/risk_weights.json" "out/risk_scores.json"; do
    if [ -f "$tmp/$f" ]; then cp "$tmp/$f" "$tmp/$f.py"; else : >"$tmp/$f.py"; fi
  done
  ( cd "$ROOT" && "$BIN" "$tmp" "$tmp/out" "$tmp/data" ) >"$out_rs" 2>"$tmp/rs.err"
  local rc_rs=$?

  local ok=1
  [ $rc_py -ne 0 ] && { ok=0; echo "  python exit=$rc_py"; tail -3 "$tmp/py.err"; }
  [ $rc_rs -ne 0 ] && { ok=0; echo "  rust exit=$rc_rs"; tail -3 "$tmp/rs.err"; }
  if ! diff -q <(python3 -c "import re,sys; sys.stdout.write(re.sub(r'Готово за \d+ сек\.', 'Готово за N сек.', open(sys.argv[1], encoding='utf-8').read()))" "$out_py") \
               <(python3 -c "import re,sys; sys.stdout.write(re.sub(r'Готово за \d+ сек\.', 'Готово за N сек.', open(sys.argv[1], encoding='utf-8').read()))" "$out_rs") >/dev/null 2>&1; then
    ok=0
    echo "  --- stdout diff (python vs rust) ---"
    diff <(python3 -c "import re,sys; sys.stdout.write(re.sub(r'Готово за \d+ сек\.', 'Готово за N сек.', open(sys.argv[1], encoding='utf-8').read()))" "$out_py") \
         <(python3 -c "import re,sys; sys.stdout.write(re.sub(r'Готово за \d+ сек\.', 'Готово за N сек.', open(sys.argv[1], encoding='utf-8').read()))" "$out_rs") | head -30
  fi
  for f in "data/risk_weights.json" "out/risk_scores.json"; do
    if [ -f "$tmp/$f" ]; then
      if ! diff -q <(mask_file "$tmp/$f.py") <(mask_file "$tmp/$f") >/dev/null 2>&1; then
        ok=0
        echo "  --- $f diff ---"
        diff <(mask_file "$tmp/$f.py") <(mask_file "$tmp/$f") | head -30
      fi
    fi
  done
  if [ $ok -eq 1 ]; then
    PASS=$((PASS+1)); echo "OK $name"
  else
    FAIL=$((FAIL+1)); FAILED+=("$name"); echo "FAIL $name"; echo "----"
  fi
}

mk_case() { # $1 = tmp dir
  local t="$1"
  rm -rf "$t"
  mkdir -p "$t/out" "$t/data"
  echo '{}' >"$t/out/asn_info.json"
  echo '{}' >"$t/out/network_signals.json"
}

write_masked() { # $1=tmp, $2=JSON список raw-конфигов (python heredoc строит полные dict)
  python3 - "$1" "$2" <<'PYEOF'
import json, sys
tmp, specs = sys.argv[1], json.loads(sys.argv[2])
out = []
for raw in specs:
    out.append({"raw": raw, "proto": "", "security_tag": "", "ping_ms": 500,
                "display_name": raw[:24], "remark": raw[:24]})
with open(tmp + "/masked_configs.json", "w", encoding="utf-8") as f:
    json.dump(out, f, ensure_ascii=False)
PYEOF
}

# ---------- 1. основной ----------
case_osnovnoy() {
  local t=/tmp/prm_osnovnoy
  mk_case "$t"
  cat >"$t/out/asn_info.json" <<'EOF'
{"h1.example":{"asn":"AS16276","name":"OVH","hosting":true},"h2.example":{"asn":"AS14061","name":"DO","hosting":true},"h3.example":{"asn":"AS9009","name":"M247","hosting":true},"h4.example":{"asn":"AS24940","name":"Hetzner","hosting":false}}
EOF
  cat >"$t/out/network_signals.json" <<'EOF'
{"tspu":{"asn":{"16276":{"name":"OVH","penalty":60.0},"14061":{"name":"DO","penalty":50.0}}}}
EOF
  cat >"$t/data/rkn_seen.json" <<'EOF'
{"5.6.7.8":{"asn":"AS16276","first":1,"last":2},"9.9.9.9":{"asn":"AS14061"},"11.22.33.44":{"asn":""}}
EOF
  cat >"$t/data/lte_results_archive.txt" <<'EOF'
К 2026-12-10 12:00;R;h7.example:443; vless; 200
К 2026-12-11 03:00;X;h8.example:8443; trojan; 210
З 2026-12-11 03:00;G;h9.example:443; vless; 60
EOF
  cat >"$t/out/ru_probe.json" <<'EOF'
{"h10.example:443":{"ok":0,"total":3,"t":1},"h11.example:443":{"ok":1,"total":2,"t":1},"h12.example:443":{"ok":0,"total":1,"t":1}}
EOF
  write_masked "$t" '[
   "vless://u@h1.example:443?sni=youtube.com&type=tcp&security=reality",
   "vless://u@h2.example:443?type=tcp&security=tls",
   "vless://u@h3.example:80?type=ws&security=none",
   "vless://u@h4.example:8080?type=grpc&security=tls&allowInsecure=1",
   "vless://u@5.6.7.8:443?sni=peer.example&peer=x&type=tcp&security=reality",
   "vless://u@9.9.9.9:443?servername=Y.com&type=tcp&security=tls",
   "vless://u@h7.example:443?type=tcp&security=reality",
   "vless://u@h8.example:8443?type=tcp&security=reality",
   "vless://u@h9.example:443?type=tcp&security=tls",
   "vless://u@h10.example:443?type=tcp&security=tls",
   "vless://u@h11.example:443?type=tcp&security=tls",
   "vless://u@h12.example:443?type=tcp&security=tls",
   "vless://u@11.22.33.44:9999?type=tcp&security=none",
   "vless://u@h13.example:443?type=tcp&security=tls",
   "vless://u@h14.example:2053?type=xhttp&security=reality",
   "hysteria2://pass@h15.example:443/?insecure=1",
   "hy2://pass@h16.example:9999",
   "tuic://u@h17.example:8443",
   "vless://u@h18.example:80?type=ws&security=tls",
   "vless://u@h19.example:2095?type=ws&security=none",
   "vless://u@h20.example:2087?type=grpc&security=tls",
   "vless://u@h21.example:443?type=tcp&security=tls",
   "vless://u@h21.example:443?type=tcp&security=tls",
   "vless://U@h22.example:443?type=tcp&security=TLS",
   "vless://u@[::1]:443?type=tcp&security=tls",
   "vless://u@h23.example:80?type=tcp&security=none",
   "vless://u@h24.example:443?type=tcp&security=tls"
  ]'
  run_case osnovnoy "$t"
}

# ---------- 2. малый пул ----------
case_malyi() {
  local t=/tmp/prm_malyi
  mk_case "$t"
  write_masked "$t" '[
   "vless://u@h1.example:443?type=tcp&security=tls",
   "vless://u@h2.example:443?type=tcp&security=tls",
   "vless://u@h3.example:443?type=tcp&security=tls",
   "vless://u@h4.example:443?type=tcp&security=tls",
   "vless://u@h5.example:443?type=tcp&security=tls"
  ]'
  run_case malyi "$t"
}

# ---------- 3. fallback на raw_servers.txt ----------
case_raw_fallback() {
  local t=/tmp/prm_raw
  mk_case "$t"
  : >"$t/out/raw_servers.txt"
  for i in $(seq 1 24); do
    echo "vless://u@r$i.example:443?type=tcp&security=tls" >>"$t/out/raw_servers.txt"
  done
  echo "   vless://u@r25.example:443?type=tcp&security=tls   " >>"$t/out/raw_servers.txt"
  cat >"$t/data/rkn_seen.json" <<'EOF'
{"7.7.7.7":{"asn":"AS14061"}}
EOF
  run_case raw_fallback "$t"
}

# ---------- 4. мало данных после разбора (дубли адресов) ----------
case_malo_posle() {
  local t=/tmp/prm_malo
  mk_case "$t"
  local specs='['
  for i in $(seq 1 15); do
    [ $i -gt 1 ] && specs="$specs,"
    specs="$specs\"vless://u@m$i.example:443?type=tcp&security=tls\""
  done
  for i in $(seq 1 10); do
    specs="$specs,\"vless://u@m1.example:443?type=tcp&security=tls\""
  done
  specs="$specs]"
  write_masked "$t" "$specs"
  run_case malo_posle "$t"
}

# ---------- 5. все метки нулевые / все положительные ----------
case_odinakove() {
  local t=/tmp/prm_odinakove
  mk_case "$t"
  local specs='['
  for i in $(seq 1 24); do
    [ $i -gt 1 ] && specs="$specs,"
    specs="$specs\"vless://u@o$i.example:443?type=tcp&security=tls\""
  done
  specs="$specs]"
  write_masked "$t" "$specs"
  run_case odinakove "$t"
}

case_vse_zablokirovany() {
  local t=/tmp/prm_vse
  mk_case "$t"
  local specs='['
  for i in $(seq 1 24); do
    [ $i -gt 1 ] && specs="$specs,"
    specs="$specs\"vless://u@10.$((i / 256)).$((i % 256)).7:443?type=tcp&security=tls\""
  done
  specs="$specs]"
  write_masked "$t" "$specs"
  python3 - "$t" <<'PYEOF'
import json, sys
tmp = sys.argv[1]
seen = {}
for i in range(1, 25):
    seen["10.%d.%d.7" % (i // 256, i % 256)] = {"asn": "AS14061"}
with open(tmp + "/data/rkn_seen.json", "w", encoding="utf-8") as f:
    json.dump(seen, f)
PYEOF
  run_case vse_zablokirovany "$t"
}

# ---------- 6. пустой ----------
case_pustoy() {
  local t=/tmp/prm_pustoy
  mk_case "$t"
  run_case pustoy "$t"
}

build
case_osnovnoy
case_malyi
case_raw_fallback
case_malo_posle
case_odinakove
case_vse_zablokirovany
case_pustoy

echo "----"
echo "пройдено: $PASS, провалено: $FAIL"
[ $FAIL -gt 0 ] && echo "провалены: ${FAILED[*]}"
exit 0
