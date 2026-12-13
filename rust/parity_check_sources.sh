#!/usr/bin/env bash
# Harness паритета check_sources: настоящий scripts/check_sources.py (через
# эталон-драйвер с фикстурами) против Rust-бинаря check_sources.
# Всё в TMP, cleanup по EXIT. Сравнение: stdout, stderr, оба отчёта
# (timestamp маскируется). Самодостаточен: входы пишет в TMP сам.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/rust/target/release/check_sources"
DRIVER="$ROOT/rust/parity_check_sources_driver.py"
PY="${PYTHON:-python3}"
export PATH="$HOME/.cargo/bin:$PATH"
command -v cargo >/dev/null 2>&1 && cargo build --release -p koteito-check-sources --manifest-path "$ROOT/rust/Cargo.toml" >/dev/null 2>&1

TMP="$(mktemp -d /tmp/check_sources_parity.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT
FAIL=0

# --- построитель входов/фикстур (python, чтобы тела совпадали до байта) ---
build_case() { # $1=case_dir $2=scenario
  "$PY" - "$1" "$2" <<'__BUILDER__'
import base64, json, os, sys

case_dir, scenario = sys.argv[1], sys.argv[2]
os.makedirs(os.path.join(case_dir, "output"), exist_ok=True)

def w_sources(lines):
    with open(os.path.join(case_dir, "sources.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

def w_fix(fix):
    # всегда пишем (даже {}) — без файла бинарь уйдёт в реальный режим (exit 1)
    with open(os.path.join(case_dir, "fixtures.json"), "w", encoding="utf-8") as f:
        json.dump(fix, f, ensure_ascii=False)

B64 = lambda s: base64.b64encode(s.encode("utf-8")).decode("ascii")

if scenario == "osnovnoy":
    urls = [
        "https://plain.example.com/list.txt",       # ok: обычный текст
        "https://b64.example.com/sub",              # ok: целое тело base64
        "https://few.example.com/sub",              # weak: 2 конфига
        "https://empty.example.com/sub",            # weak 0: ответил, конфигов нет
        "https://gone.example.com/sub",             # dead: HTTP 404
        "https://timeout.example.com/sub",          # dead: сетевая ошибка
    ]
    w_sources(["# комментарий", "", *urls, "   "])
    fix = {}
    fix[urls[0]] = "\n".join(
        ["vless://uuid@a%d.example.com:443#S%d" % (i, i) for i in range(8)])
    fix[urls[1]] = B64("\n".join(
        ["trojan://pass@b%d.example.com:443#T%d" % (i, i) for i in range(7)]))
    fix[urls[2]] = "vless://uuid@few1.example.com:443#F1\nvless://uuid@few2.example.com:443#F2"
    fix[urls[3]] = "просто текст без конфигов, 12345678901234567890"
    fix[urls[4]] = {"__http_error__": {"code": 404, "msg": "Not Found"}}
    fix[urls[5]] = {"__error__": "connect timeout"}
    w_fix(fix)

elif scenario == "kraynie":
    urls = [
        "https://mixcase.example.com/a",            # регистр схем + ss внутри vless
        "https://quotes.example.com/b",             # кавычки/скобки режут матч
        "https://lines.example.com/c",              # base64 построчно
        "https://urlsafe.example.com/d",            # url-safe base64 (- _)
        "https://crlf.example.com/e",               # \r\n и пустые строки
        "https://unicode.example.com/f",            # юникод и юникод-пробелы
        "https://b64plus.example.com/g",            # base64 с мусором и паддингами
    ]
    w_sources(urls)
    fix = {}
    fix[urls[0]] = ("VLESS://u@mix1.example.com:443#A\n"
                    "Hy2://u@mix2.example.com:443#B ss://u@mix3.example.com:443#C\n"
                    "vlessx://notaconfig@x.example.com:1\n"
                    "SS://u@mix4.example.com:8443#D")
    fix[urls[1]] = 'vless://u@q1.example.com:443#"in quotes"\nvless://u@q2.example.com:443<t>\ntrojan://u@q3.example.com:443\'s\''
    # целое тело не декодируется (пробелы), но 2-я строка — base64
    fix[urls[2]] = "hello world, no configs here\n" + B64(
        "vless://uuid@l1.example.com:443#L1\nvless://uuid@l2.example.com:443#L2\nvless://uuid@l3.example.com:443#L3") + "\nхвост"
    fix[urls[3]] = B64("vmess://u@us1.example.com:443#U").replace("+", "-").replace("/", "_")
    fix[urls[4]] = "vless://u@c1.example.com:443#C1\r\n\r\nvless://u@c2.example.com:443#C2\r\n"
    fix[urls[5]] = "vless://u@юникод.example.com:443#Ю\nhysteria2://u@h2.example.com:443#H\u00a0x"
    fix[urls[6]] = "QUJD==REVgQQ=="
    w_fix(fix)

elif scenario == "dubli":
    # дубли URL: в словаре одна запись, в счётчиках — каждая строка
    urls = [
        "https://dup.example.com/a",
        "https://dup.example.com/a",
        "https://dup.example.com/a",
        "https://other.example.com/b",
    ]
    w_sources(urls)
    fix = {
        "https://dup.example.com/a": "vless://u@d1.example.com:443#D\nvless://u@d2.example.com:443#D2",
        "https://other.example.com/b": {"__http_error__": {"code": 500, "msg": "Server Error"}},
    }
    w_fix(fix)

elif scenario == "pustoy":
    w_sources(["# только комментарии", "", "#   ещё комментарий"])
    w_fix({})

elif scenario == "odin":
    # граница WEAK_CONFIGS=5: 5 → ok, 4 → weak
    urls = ["https://five.example.com/a", "https://four.example.com/b"]
    w_sources(urls)
    fix = {
        "https://five.example.com/a": "\n".join("vless://u@e%d.example.com:443#E%d" % (i, i) for i in range(5)),
        "https://four.example.com/b": "\n".join("vless://u@f%d.example.com:443#F%d" % (i, i) for i in range(4)),
    }
    w_fix(fix)

__BUILDER__
}

run_case() { # $1=scenario
  local scenario="$1"
  for side in py rs; do
    local dir="$TMP/${scenario}_$side"
    mkdir -p "$dir"
    build_case "$dir" "$scenario"
  done
  local dpy="$TMP/${scenario}_py" drs="$TMP/${scenario}_rs"

  # Python-эталон: настоящий scripts/check_sources.py через драйвер
  $PY "$DRIVER" "$dpy" \
    "$([ -f "$dpy/fixtures.json" ] && echo "$dpy/fixtures.json" || echo '-')" \
    > "$dpy/log.txt" 2> "$dpy/err.txt"
  echo "exit=$?" >> "$dpy/log.txt"

  # Rust
  if [ -f "$drs/fixtures.json" ]; then
    env KOTEITO_ROOT="$drs" CHECK_SOURCES_FIXTURES="$drs/fixtures.json" \
      "$BIN" > "$drs/log.txt" 2> "$drs/err.txt"
  else
    env KOTEITO_ROOT="$drs" "$BIN" > "$drs/log.txt" 2> "$drs/err.txt"
  fi
  echo "exit=$?" >> "$drs/log.txt"

  if ! "$PY" - "$dpy" "$drs" <<'__CMP__'
import re, sys
dpy, drs = sys.argv[1], sys.argv[2]

TS = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC")

def masked(path, d, other):
    try:
        text = open(path, encoding="utf-8").read()
    except FileNotFoundError:
        return None
    text = TS.sub("TS", text)
    # каталог кейса (_py/_rs) в строке «Отчёт: ...» — нормализуем
    return text.replace(d, "DIR").replace(other, "DIR")

ok = True
for name in ("log.txt", "err.txt"):
    lp, lr = masked(dpy + "/" + name, dpy, drs), masked(drs + "/" + name, drs, dpy)
    if lp != lr:
        ok = False
        print("  %s DIFF:" % name)
        print("  --- py ---"); print("".join("  | " + l + "\n" for l in (lp or "").splitlines(True)), end="")
        print("  --- rs ---"); print("".join("  | " + l + "\n" for l in (lr or "").splitlines(True)), end="")

for name in ("source_health.json", "source_health.txt"):
    jp, jr = masked(dpy + "/output/" + name, dpy, drs), masked(drs + "/output/" + name, drs, dpy)
    if jp != jr:
        ok = False
        print("  %s DIFF:" % name)
        print("  --- py ---"); print("  | " + (jp or "нет файла").replace("\n", "\n  | "))
        print("  --- rs ---"); print("  | " + (jr or "нет файла").replace("\n", "\n  | "))

sys.exit(0 if ok else 1)
__CMP__
  then
    echo "FAIL: $scenario"
    FAIL=1
  else
    echo "OK:   $scenario"
  fi
}

echo "=== parity check_sources ==="
run_case "osnovnoy"
run_case "kraynie"
run_case "dubli"
run_case "pustoy"
run_case "odin"

echo "=== итог ==="
if [ "$FAIL" -eq 0 ]; then echo "ВСЕ СЦЕНАРИИ ПРОЙДЕНЫ"; else echo "ЕСТЬ РАСХОЖДЕНИЯ"; fi
exit "$FAIL"
