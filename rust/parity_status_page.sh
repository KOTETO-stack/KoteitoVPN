#!/bin/bash
# Проверка байт-в-байт равенства Rust и Python версий build_status_page.
# Использование: bash rust/parity_status_page.sh
# ВНИМАНИЕ: временно подменяет output/subscription_readable.txt и docs/history.json
# (бэкап/восстановление), timestamps в выводе маскируются (реальное время у Python и Rust
# может попасть на границу минут).
# Требуется: собранный бинарь rust/target/release/build_status_page
set -e
ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT_DIR"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"; restore' EXIT

SUB=output/subscription_readable.txt
HIST=docs/history.json
IDX=docs/index.html

restore() {
  if [ -f "$TMP/bak_sub" ]; then cp "$TMP/bak_sub" "$SUB"; elif [ -f "$TMP/no_sub" ]; then rm -f "$SUB"; fi
  if [ -f "$TMP/bak_hist" ]; then cp "$TMP/bak_hist" "$HIST"; else rm -f "$HIST"; fi
  if [ -f "$TMP/bak_idx" ]; then cp "$TMP/bak_idx" "$IDX"; else rm -f "$IDX"; fi
}

mask() { sed -E 's/[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2} UTC/TIME/g' "$1"; }

run_case() {
  local name="$1"
  # бэкап реальных файлов
  if [ -f "$SUB" ]; then cp "$SUB" "$TMP/bak_sub"; else touch "$TMP/no_sub"; fi
  [ -f "$HIST" ] && cp "$HIST" "$TMP/bak_hist"
  [ -f "$IDX" ] && cp "$IDX" "$TMP/bak_idx"

  [ -f "$TMP/case_hist" ] && cp "$TMP/case_hist" "$HIST"
  if [ -f "$TMP/case_sub" ]; then cp "$TMP/case_sub" "$SUB"; else rm -f "$SUB"; fi
  python3 scripts/build_status_page.py > /dev/null
  cp "$HIST" "$TMP/${name}_py_hist.json"
  cp "$IDX" "$TMP/${name}_py_idx.html"
  restore

  # тот же вход для Rust: [in] [docs_dir]
  local rdocs="$TMP/${name}_rs_docs"
  mkdir -p "$rdocs"
  [ -f "$TMP/case_hist" ] && cp "$TMP/case_hist" "$rdocs/history.json"
  [ -f "$TMP/case_sub" ] && cp "$TMP/case_sub" "$TMP/${name}_rs_sub.txt"
  ./rust/target/release/build_status_page "$TMP/${name}_rs_sub.txt" "$rdocs" > /dev/null

  if diff <(mask "$TMP/${name}_py_hist.json") <(mask "$rdocs/history.json") > /dev/null \
     && diff <(mask "$TMP/${name}_py_idx.html") <(mask "$rdocs/index.html") > /dev/null; then
    echo "✅ ${name}: байт-в-байт паритет"
  else
    echo "❌ ${name}: РАЗЛИЧИЯ"
    diff <(mask "$TMP/${name}_py_hist.json") <(mask "$rdocs/history.json") | head -10
    diff <(mask "$TMP/${name}_py_idx.html") <(mask "$rdocs/index.html") | head -20
    exit 1
  fi
}

# ---------- Сценарий 1: файла подписки нет, история 26 точек (обрезка до 24) ----------
python3 -c "
import json
hist = [{'time': f'2026-12-{10 + i // 24:02d} {i:02d}:00 UTC', 'total': 100 + i} for i in range(26)]
json.dump(hist, open('$TMP/case_hist', 'w'), ensure_ascii=False, indent=2)
"
rm -f "$SUB"
run_case "нет_файла_26_точек"

# ---------- Сценарий 2: насыщенная подписка (протоколы, страны, ties, most_common(8)) ----------
cat > "$TMP/case_sub" <<'__SUB__'
vless://uuid@1.2.3.4:443?security=reality#🇩🇪 Германия 1
vless://uuid@2.2.2.2:443?security=tls#🇩🇪 Германия 2
trojan://pass@3.3.3.3:443?security=tls#🇫🇷 Франция
VLESS://uuid@4.4.4.4:8443#🇳🇱 Нидерланды
hy2://pass@5.5.5.5:36712#🇯🇵 Япония
hysteria2://pass@6.6.6.6:443#🇯🇵 Токио
ss://b64@7.7.7.7:8388#%F0%9F%87%B8%F0%9F%87%B2 Сан-Марино
vmess://eyJhZGQiOiIxIn0=#🇺🇸 США
vless://uuid@8.8.8.8:443?x=1#🇺🇸 Техас
vless://uuid@9.9.9.9:443#🇰🇷 Сеул
vmess://zzz@10.0.0.1:443#🇰🇷 Пусан
vless://uuid@11.0.0.1:443#🇹🇼 Тайбэй
vless://uuid@12.0.0.1:443#🇸🇬 Сингапур
vless://uuid@13.0.0.1:443#🇭🇰 Гонконг
vless://uuid@14.0.0.1:443#🇬🇧 Лондон
vless://uuid@15.0.0.1:443#🇩🇪 Мюнхен
trojan://pass@16.0.0.1:443#only-hash
vless://uuid@17.0.0.1:443#
vless://uuid@18.0.0.1:443#%D0%A4%D1%80%D0%B0%D0%B3мент
weird-line-without-scheme#🇩🇪 снова Германия
vless://uuid@[2001:db8::1]:443#🇩🇪 IPv6-Германия
vless://uuid@19.0.0.1:443#x#🇦🇹 второй-решётка

__SUB__
python3 -c "import json; json.dump([], open('$TMP/case_hist', 'w'))"
run_case "насыщенная_подписка"

# ---------- Сценарий 3: все нули (vmax or 1) и одна точка ----------
cat > "$TMP/case_sub" <<'__SUB2__'
vless://uuid@1.1.1.1:443#🇩🇪 X
__SUB2__
python3 -c "
import json
json.dump([{'time': '2026-12-12 08:00 UTC', 'total': 0}, {'time': '2026-12-12 09:00 UTC', 'total': 0}], open('$TMP/case_hist', 'w'), ensure_ascii=False, indent=2)
"
run_case "все_нули"

python3 -c "
import json
json.dump([{'time': '2026-12-12 08:00 UTC', 'total': 5}], open('$TMP/case_hist', 'w'), ensure_ascii=False, indent=2)
"
run_case "одна_точка"

# ---------- Сценарий 4: битая история (обе версии сбрасывают в []) ----------
echo 'NOT JSON AT ALL' > "$TMP/case_hist"
run_case "битая_история"

echo "✅ ВСЕ СЦЕНАРИИ: байт-в-байт паритет"
