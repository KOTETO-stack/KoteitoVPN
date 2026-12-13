#!/usr/bin/env bash
# parity_ping_test.sh — байт-в-байт паритет ping_test: эталон (Python 3.12 + фейковая сеть
# из фикстур) против Rust-крейта koteito-ping-test. Сравниваются: stdout,
# pinged_configs.json, server_history.json и артефакты конфигов sing-box.
set -u
cd "$(dirname "$0")"

WORK=/tmp/pt_parity
rm -rf "$WORK"
mkdir -p "$WORK"
export PYTHONUTF8=1
export PYTHONIOENCODING=utf-8
export LC_ALL=C.UTF-8

SB_OK=/bin/true
SB_MISSING=/nonexistent/sing-box-xyz

SCENARIOS="osnovnoy vyborka realny bez_real net_singbox singbox_error pustoy tolko_hy2"

passed=0
failed=0

for name in $SCENARIOS; do
  in_f="$WORK/in_$name.json"
  hist_f="$WORK/hist_$name.json"
  fx_f="$WORK/fx_$name.json"
  python3 parity_ping_test_gen.py "$name" "$in_f" "$hist_f" "$fx_f" || {
    echo "СЦЕНАРИЙ $name: генерация упала"; failed=$((failed+1)); continue;
  }

  # выбор бинаря sing-box для сценария
  case "$name" in
    net_singbox) SB="$SB_MISSING" ;;
    *) SB="$SB_OK" ;;
  esac
  case "$name" in
    bez_real) RT="0" ;;
    *) RT="1" ;;
  esac

  # --- эталон (Python) ---
  out_py="$WORK/out_py_$name.json"
  hist_py="$WORK/hist_py_$name.json"
  art_py="$WORK/art_py_$name"
  mkdir -p "$art_py"
  PING_TEST_FIXTURES="$fx_f" PING_TEST_ARTIFACTS="$art_py" REAL_TEST="$RT" \
    python3 parity_ping_test_driver.py "$in_f" "$out_py" "$hist_py" "$SB" \
    > "$WORK/stdout_py_$name.txt" 2> "$WORK/stderr_py_$name.txt"
  cp "$hist_f" "$hist_py"

  # --- Rust ---
  out_rs="$WORK/out_rs_$name.json"
  hist_rs="$WORK/hist_rs_$name.json"
  art_rs="$WORK/art_rs_$name"
  mkdir -p "$art_rs"
  PING_TEST_FIXTURES="$fx_f" PING_TEST_ARTIFACTS="$art_rs" REAL_TEST="$RT" \
    ./target/release/ping_test "$in_f" "$out_rs" "$hist_rs" "$SB" \
    > "$WORK/stdout_rs_$name.txt" 2> "$WORK/stderr_rs_$name.txt"
  cp "$hist_f" "$hist_rs"

  ok=1
  diff -q "$WORK/stdout_py_$name.txt" "$WORK/stdout_rs_$name.txt" > /dev/null 2>&1 || {
    echo "СЦЕНАРИЙ $name: РАСХОЖДЕНИЕ stdout"; ok=0;
    diff "$WORK/stdout_py_$name.txt" "$WORK/stdout_rs_$name.txt" | head -20;
  }
  cmp -s "$out_py" "$out_rs" || {
    echo "СЦЕНАРИЙ $name: РАСХОЖДЕНИЕ out_file"; ok=0;
    diff "$out_py" "$out_rs" | head -10;
  }
  cmp -s "$hist_py" "$hist_rs" || {
    echo "СЦЕНАРИЙ $name: РАСХОЖДЕНИЕ history"; ok=0;
    diff <(python3 -c "import json,sys;print(json.dumps(json.load(open(sys.argv[1])),indent=1,ensure_ascii=False))" "$hist_py") \
         <(python3 -c "import json,sys;print(json.dumps(json.load(open(sys.argv[1])),indent=1,ensure_ascii=False))" "$hist_rs") | head -20;
  }
  # артефакты sing-box: набор и байты
  (cd "$art_py" && ls) > "$WORK/ls_py.txt" 2>/dev/null
  (cd "$art_rs" && ls) > "$WORK/ls_rs.txt" 2>/dev/null
  diff -q "$WORK/ls_py.txt" "$WORK/ls_rs.txt" > /dev/null 2>&1 || {
    echo "СЦЕНАРИЙ $name: РАСХОЖДЕНИЕ списка артефактов"; ok=0;
  }
  if [ "$ok" = 1 ]; then
    for f in $(cd "$art_py" && ls); do
      cmp -s "$art_py/$f" "$art_rs/$f" || {
        echo "СЦЕНАРИЙ $name: РАСХОЖДЕНИЕ артефакта $f"; ok=0;
        diff "$art_py/$f" "$art_rs/$f" | head -6;
      }
    done
  fi

  if [ "$ok" = 1 ]; then
    echo "СЦЕНАРИЙ $name: OK"
    passed=$((passed+1))
  else
    failed=$((failed+1))
  fi
done

echo "пройдено: $passed, провалено: $failed"
[ "$failed" = 0 ]
