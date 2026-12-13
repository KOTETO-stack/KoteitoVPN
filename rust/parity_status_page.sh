#!/bin/bash
# Проверка байт-в-байт равенства Rust и Python версий build_status_page.
# Использование: bash rust/parity_status_page.sh
# ВНИМАНИЕ: временно подменяет output/subscription_readable.txt и docs/history.json
# (оригиналы бэкапируются ОДИН раз в начале и восстанавливаются), timestamps
# в выводе маскируются (реальное время может попасть на границу минут).
# Требуется: собранный бинарь rust/target/release/build_status_page
set -e
ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT_DIR"
TMP=$(mktemp -d)

SUB=output/subscription_readable.txt
HIST=docs/history.json
IDX=docs/index.html

# ОДИН бэкап оригиналов
[ -f "$SUB" ] && cp "$SUB" "$TMP/orig_sub" && touch "$TMP/have_sub"
[ -f "$HIST" ] && cp "$HIST" "$TMP/orig_hist" && touch "$TMP/have_hist"
[ -f "$IDX" ] && cp "$IDX" "$TMP/orig_idx" && touch "$TMP/have_idx"

restore() {
  if [ -f "$TMP/have_sub" ]; then cp "$TMP/orig_sub" "$SUB"; else rm -f "$SUB"; fi
  if [ -f "$TMP/have_hist" ]; then cp "$TMP/orig_hist" "$HIST"; else rm -f "$HIST"; fi
  if [ -f "$TMP/have_idx" ]; then cp "$TMP/orig_idx" "$IDX"; else rm -f "$IDX"; fi
}
trap 'restore; rm -rf "$TMP"' EXIT

mask() { sed -E 's/[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2} UTC/TIME/g' "$1"; }

run_case() {
  local name="$1"
  # вход для Python (фиксированные пути в корне репо); для Rust — всегда в TMP
  if [ -f "$TMP/case_sub" ]; then cp "$TMP/case_sub" "$SUB"; else rm -f "$SUB"; fi
  [ -f "$TMP/case_hist" ] && cp "$TMP/case_hist" "$HIST"
  python3 scripts/build_status_page.py > /dev/null 2>&1
  cp "$HIST" "$TMP/${name}_py_hist.json"
  cp "$IDX" "$TMP/${name}_py_idx.html"
  restore

  # тот же вход для Rust: [in] [docs_dir]; отсутствие входа → несуществующий путь
  local rin="$TMP/case_sub_rs.txt"
  if [ -f "$TMP/case_sub" ]; then cp "$TMP/case_sub" "$rin"; else rm -f "$rin"; fi
  local rdocs="$TMP/${name}_rs_docs"
  mkdir -p "$rdocs"
  [ -f "$TMP/case_hist" ] && cp "$TMP/case_hist" "$rdocs/history.json"
  ./rust/target/release/build_status_page "$rin" "$rdocs" > /dev/null

  if diff <(mask "$TMP/${name}_py_hist.json") <(mask "$rdocs/history.json") > /dev/null \
     && diff <(mask "$TMP/${name}_py_idx.html") <(mask "$rdocs/index.html") > /dev/null; then
    echo "OK ${name}: байт-в-байт паритет"
  else
    echo "FAIL ${name}: РАЗЛИЧИЯ"
    diff <(mask "$TMP/${name}_py_hist.json") <(mask "$rdocs/history.json") | head -10
    diff <(mask "$TMP/${name}_py_idx.html") <(mask "$rdocs/index.html") | head -20
    exit 1
  fi
}

# ---------- Сценарий 1: файла подписки нет, история 26 точек (обрезка до 24) ----------
python3 -c "
import json
hist = [{'time': '2026-12-10 %02d:00 UTC' % i, 'total': 100 + i} for i in range(26)]
json.dump(hist, open('$TMP/case_hist', 'w'), ensure_ascii=False, indent=2)
"
rm -f "$TMP/case_sub"
run_case "нет_файла_26_точек"

# ---------- Сценарий 2: насыщенная подписка (протоколы, страны, ties, most_common(8)) ----------
python3 - "$TMP/case_sub" "$TMP/case_hist" <<'PYGEN'
import os, sys, json
sub_path, hist_path = sys.argv[1], sys.argv[2]
DE, FR, NL, JP, US, KR = ('\U0001F1E9\U0001F1EA', '\U0001F1EB\U0001F1F7',
                          '\U0001F1F3\U0001F1F1', '\U0001F1EF\U0001F1F5',
                          '\U0001F1FA\U0001F1F8', '\U0001F1F0\U0001F1F7')
sub = '\n'.join([
 f'vless://uuid@1.2.3.4:443?security=reality#{DE} Германия 1',
 f'vless://uuid@2.2.2.2:443?security=tls#{DE} Германия 2',
 f'trojan://pass@3.3.3.3:443?security=tls#{FR} Франция',
 'VLESS://uuid@4.4.4.4:8443#NL',
 f'hy2://pass@5.5.5.5:36712#{JP} Токио',
 'hysteria2://pass@6.6.6.6:443#JP plain',
 f'ss://b64@7.7.7.7:8388#%F0%9F%87%B8%F0%9F%87%B2 Сан-Марино',
 f'vmess://eyJhZGQiOiIxIn0=#{US} США',
 f'vless://uuid@8.8.8.8:443?x=1#{US} Техас',
 f'vless://uuid@9.9.9.9:443#{KR} Сеул',
 f'vmess://zzz@10.0.0.1:443#{KR} Пусан',
 'vless://uuid@11.0.0.1:443#TW',
 'vless://uuid@12.0.0.1:443#SG',
 'vless://uuid@13.0.0.1:443#HK',
 'vless://uuid@14.0.0.1:443#GB',
 f'vless://uuid@15.0.0.1:443#{DE} Мюнхен',
 'trojan://pass@16.0.0.1:443#only-hash',
 'vless://uuid@17.0.0.1:443#',
 'vless://uuid@18.0.0.1:443#%D0%A4%D1%80%D0%B0%D0%B3%D0%BC%D0%B5%D0%BD%D1%82',
 'weird-line-without-scheme#x',
 f'vless://uuid@[2001:db8::1]:443#{DE} IPv6-Германия',
 'vless://uuid@19.0.0.1:443#x#AT второй-решётка',
 '',
])
open(sub_path, 'w', encoding='utf-8').write(sub)
json.dump([], open(hist_path, 'w'), ensure_ascii=False, indent=2)
PYGEN
run_case "насыщенная_подписка"

# ---------- Сценарий 3: все нули (vmax or 1) ----------
cp "$TMP/case_sub" "$TMP/keep_sub"
python3 -c "
import json
json.dump([{'time': '2026-12-12 08:00 UTC', 'total': 0}, {'time': '2026-12-12 09:00 UTC', 'total': 0}], open('$TMP/case_hist', 'w'), ensure_ascii=False, indent=2)
"
run_case "все_нули"

# ---------- Сценарий 4: одна точка истории ----------
python3 -c "
import json
json.dump([{'time': '2026-12-12 08:00 UTC', 'total': 5}], open('$TMP/case_hist', 'w'), ensure_ascii=False, indent=2)
"
run_case "одна_точка"

# ---------- Сценарий 5: битая история (обе версии сбрасывают в []) ----------
echo 'NOT JSON AT ALL' > "$TMP/case_hist"
run_case "битая_история"

echo "ВСЕ СЦЕНАРИИ: байт-в-байт паритет"
