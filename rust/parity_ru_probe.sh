#!/usr/bin/env bash
# Harness паритета ru_probe: настоящий scripts/ru_probe.py (через эталон-драйвер
# с фиксатурами) против Rust-бинаря ru_probe. Всё в TMP, cleanup по EXIT.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/rust/target/release/ru_probe"
DRIVER="$ROOT/rust/parity_ru_probe_driver.py"
PY="${PYTHON:-python3}"
export PATH="$HOME/.cargo/bin:$PATH"
command -v cargo >/dev/null 2>&1 && cargo build --release -p koteito-ru-probe --manifest-path "$ROOT/rust/Cargo.toml" >/dev/null 2>&1

TMP="$(mktemp -d /tmp/ru_probe_parity.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT
FAIL=0

# --- построитель входов/фикстур (python, чтобы URL совпадали до байта) ---
build_case() { # $1=case_dir $2=scenario
  "$PY" - "$1" "$2" <<'__BUILDER__'
import base64, json, os, sys, time
from urllib.parse import quote

case_dir, scenario = sys.argv[1], sys.argv[2]
out = os.path.join(case_dir, "output")
os.makedirs(out, exist_ok=True)
API = "https://check-host.net"
NODES = ["ru-moscow-1.node.check-host.net", "ru-spb-2.node.check-host.net"]
now = int(time.time())
fix = {}

def w(name, text):
    with open(os.path.join(out, name), "w", encoding="utf-8") as f:
        f.write(text)

def seed(d):
    with open(os.path.join(out, "ru_probe.json"), "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=0, sort_keys=True)

def tcp(host, port, nodes):
    return API + "/check-tcp?host=%s&%s" % (
        quote("%s:%s" % (host, port)), "&".join("node=" + n for n in nodes))

def res_ok(ms):  # успешный узел
    return [{"time": ms, "address": "1.2.3.4"}]

def res_err(msg):
    return [{"error": msg}]

def rid(i):
    return "req-%s-%d" % (scenario, i)

if scenario == "osnovnoy":
    w("subscription_readable.txt",
      "vless://uuid@a.example.com:443?security=reality#Server%20A\n"
      "trojan://pass@b.example.com:8443#B\n"
      "ss://meth@x.example.com:443#SS\n"
      "vless://uuid@c.example.com:2053#C\n"
      "vless://uuid@bad.example:99999#X\n")
    w("subscription_cellular_readable.txt",
      "vless://uuid@d.example.com:443#D\n")
    w("raw_servers.txt",
      "vless://uuid@e.example.com:80#E\n"
      "vless://uuid@c.example.com:2053#C-dup\n"
      "trojan://pass@f.example.com:443#F\n")
    seed({
        "a.example.com:443": {"ok": 1, "total": 2, "t": now - 3600 * 2},
        "b.example.com:8443": {"ok": 0, "total": 2, "t": now - 3600 * 30},
        "gone.example.com:443": {"ok": 1, "total": 1, "t": now - 3600},
        "old.example.com:443": {"ok": 1, "total": 1, "t": now - 3600 * 80},
    })
    fix[API + "/nodes/hosts"] = {"nodes": {
        "ru-moscow-1.node.check-host.net": {"location": ["RU", "Москва"]},
        "de-fra-1.node.check-host.net": {"location": ["DE", "Франкфурт"]},
        "ru-spb-2.node.check-host.net": {"location": "RU"},
    }}
    i = 0
    for host, port, r in [
        ("b.example.com", "8443", {"ru-moscow-1.node.check-host.net": res_ok(0.12), "ru-spb-2.node.check-host.net": res_ok(0.34)}),
        ("c.example.com", "2053", {"ru-moscow-1.node.check-host.net": res_ok(0.05), "ru-spb-2.node.check-host.net": res_err("timeout")}),
        ("d.example.com", "443", {"ru-moscow-1.node.check-host.net": res_err("refused"), "ru-spb-2.node.check-host.net": res_err("refused")}),
        ("e.example.com", "80", {"ru-moscow-1.node.check-host.net": res_ok(0.2), "ru-spb-2.node.check-host.net": res_ok(0.1)}),
        ("f.example.com", "443", {"ru-moscow-1.node.check-host.net": res_ok(0.3), "ru-spb-2.node.check-host.net": res_err("timeout")}),
        ("a.example.com", "443", {"ru-moscow-1.node.check-host.net": res_ok(0.11), "ru-spb-2.node.check-host.net": res_ok(0.22)}),
    ]:
        fix[tcp(host, port, NODES)] = {"request_id": rid(i), "permanent_link": "x"}
        fix[API + "/check-result/" + rid(i)] = r
        i += 1

elif scenario == "kesh":
    w("subscription_readable.txt",
      "vless://uuid@k1.example.com:443#K1\n"
      "vless://uuid@k2.example.com:443#K2\n"
      "vless://uuid@k3.example.com:443#K3\n")
    w("raw_servers.txt", "vless://uuid@k2.example.com:443#K2raw\n")
    # k1: stale, prio 0; k2: stale, prio 1 (raw); k3: свежий
    seed({
        "k1.example.com:443": {"ok": 1, "total": 2, "t": now - 3600 * 30},
        "k2.example.com:443": {"ok": 0, "total": 1, "t": now - 3600 * 50},
        "k3.example.com:443": {"ok": 1, "total": 2, "t": now - 3600 * 1},
        "unknown.example.com:443": {"ok": 0, "total": 1, "t": now - 3600},
    })
    fix[API + "/nodes/hosts"] = {"ru-moscow-1.node.check-host.net": {"location": ["RU"]}}
    i = 0
    for host, port in [("k1.example.com", "443"), ("k2.example.com", "443")]:
        fix[tcp(host, port, NODES[:1])] = {"request_id": rid(i)}
        fix[API + "/check-result/" + rid(i)] = {"ru-moscow-1.node.check-host.net": res_ok(0.1)}
        i += 1

elif scenario == "kraynie":
    w("subscription_readable.txt",
      "VLESS://uuid@Mixed.EXAMPLE.com:443#Upper\n"
      "vless://uuid@[2001:db8::1]:443#IPv6\n"
      "trojan://user:pass@withuser.example.com:443#WithUser\n"
      "vless://uuid@pct.example.com:443#%D0%A2%D0%B5%D1%81%D1%82\n"
      "vless://uuid@zero.example.com:0#Zero\n"
      "vless://uuid@empty.example.com:443#\n"
      "vless://uuid@nofrag.example.com:443\n"
      "junk line without scheme\n")
    # raw как base64 (путь read_links b64)
    raw = "\n".join([
        "vless://uuid@b64raw.example.com:443#B64",
        "vless://uuid@nopercent.example.com:443",
    ])
    w("raw_servers.txt", base64.b64encode(raw.encode()).decode())
    fix[API + "/nodes/hosts"] = {"ru-spb-2.node.check-host.net": {"location": "ru"}}
    i = 0
    for host, port in [
        ("mixed.example.com", "443"),
        ("2001:db8::1", "443"),
        ("withuser.example.com", "443"),
        ("pct.example.com", "443"),
        ("empty.example.com", "443"),
        ("nofrag.example.com", "443"),
        ("b64raw.example.com", "443"),
        ("nopercent.example.com", "443"),
    ]:
        fix[tcp(host, port, NODES[:1])] = {"request_id": rid(i)}
        fix[API + "/check-result/" + rid(i)] = {"ru-spb-2.node.check-host.net": res_ok(0.07)}
        i += 1

elif scenario == "chetyre-429":
    w("subscription_readable.txt",
      "vless://uuid@ok.example.com:443#OK\n"
      "vless://uuid@limited.example.com:443#LTD\n"
      "vless://uuid@never.example.com:443#NEV\n")
    fix[API + "/nodes/hosts"] = {"ru-moscow-1.node.check-host.net": {"location": ["RU"]}}
    fix[tcp("ok.example.com", "443", NODES[:1])] = {"request_id": rid(0)}
    fix[API + "/check-result/" + rid(0)] = {"ru-moscow-1.node.check-host.net": res_ok(0.1)}
    fix[tcp("limited.example.com", "443", NODES[:1])] = {"__status__": 429}
    # never.example.com не достигается: после Стабильный 429 цикл прерывается

elif scenario == "timeout":
    w("subscription_readable.txt", "vless://uuid@slow.example.com:443#SLOW\n")
    fix[API + "/nodes/hosts"] = {"ru-moscow-1.node.check-host.net": {"location": ["RU"]}}
    fix[tcp("slow.example.com", "443", NODES[:1])] = {"request_id": rid(0)}
    # все узлы ещё None → цикл до дедлайна 30с → total=0 → res None
    fix[API + "/check-result/" + rid(0)] = {
        "ru-moscow-1.node.check-host.net": None,
    }

elif scenario == "net-uzlov":
    w("subscription_readable.txt", "vless://uuid@x.example.com:443#X\n")
    fix[API + "/nodes/hosts"] = {"nodes": {}}

elif scenario == "oshibka-uzlov":
    w("subscription_readable.txt", "vless://uuid@x.example.com:443#X\n")
    fix[API + "/nodes/hosts"] = {"__error__": "connect timeout"}

elif scenario == "net-request-id":
    w("subscription_readable.txt",
      "vless://uuid@a.example.com:443#A\n"
      "vless://uuid@b.example.com:443#B\n")
    fix[API + "/nodes/hosts"] = {"ru-moscow-1.node.check-host.net": {"location": ["RU"]}}
    fix[tcp("a.example.com", "443", NODES[:1])] = {}
    fix[tcp("b.example.com", "443", NODES[:1])] = {"request_id": rid(1)}
    fix[API + "/check-result/" + rid(1)] = {"ru-moscow-1.node.check-host.net": res_ok(0.1)}

else:  # pustoy / vyklyuchen — без входов
    pass

if fix:
    with open(os.path.join(case_dir, "fixtures.json"), "w", encoding="utf-8") as f:
        json.dump(fix, f, ensure_ascii=False)
__BUILDER__
}

run_case() { # $1=scenario $2=extra_env(PROBE_BATCH=.. PROBE_NODES=..) $3=always_report(true|false)
  local scenario="$1" extra="$2" report="${3:-false}"
  for side in py rs; do
    local dir="$TMP/${scenario}_$side"
    mkdir -p "$dir"
    build_case "$dir" "$scenario"
  done
  local dpy="$TMP/${scenario}_py" drs="$TMP/${scenario}_rs"

  # Python-эталон: настоящий scripts/ru_probe.py через драйвер
  env $extra ALWAYS_REPORT="$report" RU_PROBE_ENABLED="${RU_PROBE_ENABLED_V:-1}" \
    $PY "$DRIVER" "$dpy/output/ru_probe.json" "$dpy/output" \
    "$([ -f "$dpy/fixtures.json" ] && echo "$dpy/fixtures.json" || echo '-')" \
    > "$dpy/log.txt" 2> "$dpy/err.txt"

  # Rust
  if [ -f "$drs/fixtures.json" ]; then
    env $extra ALWAYS_REPORT="$report" RU_PROBE_ENABLED="${RU_PROBE_ENABLED_V:-1}" \
      KOTEITO_ROOT="$drs" RU_PROBE_FIXTURES="$drs/fixtures.json" \
      "$BIN" > "$drs/log.txt" 2> "$drs/err.txt"
  else
    env $extra ALWAYS_REPORT="$report" RU_PROBE_ENABLED="${RU_PROBE_ENABLED_V:-1}" \
      KOTEITO_ROOT="$drs" "$BIN" > "$drs/log.txt" 2> "$drs/err.txt"
  fi

  if ! "$PY" - "$dpy" "$drs" <<'__CMP__'
import re, sys
dpy, drs = sys.argv[1], sys.argv[2]

def masked(path):
    try:
        text = open(path, encoding="utf-8").read()
    except FileNotFoundError:
        return None
    return re.sub(r'"t": \d+', '"t": T', text)

ok = True
lp = open(dpy + "/log.txt", encoding="utf-8").read()
lr = open(drs + "/log.txt", encoding="utf-8").read()
if lp != lr:
    ok = False
    print("  LOG DIFF:")
    print("  --- py ---"); print("".join("  | " + l + "\n" for l in lp.splitlines(True)), end="")
    print("  --- rs ---"); print("".join("  | " + l + "\n" for l in lr.splitlines(True)), end="")

jp = masked(dpy + "/output/ru_probe.json")
jr = masked(drs + "/output/ru_probe.json")
if jp != jr:
    ok = False
    print("  JSON DIFF:")
    print("  --- py ---"); print("  | " + (jp or "нет файла").replace("\n", "\n  | "))
    print("  --- rs ---"); print("  | " + (jr or "нет файла").replace("\n", "\n  | "))

ep = open(dpy + "/err.txt", encoding="utf-8").read()
er = open(drs + "/err.txt", encoding="utf-8").read()
if ep.strip() != er.strip():
    ok = False
    print("  STDERR DIFF: py=%r rs=%r" % (ep[:200], er[:200]))

sys.exit(0 if ok else 1)
__CMP__
  then
    echo "FAIL: $scenario"
    FAIL=1
  else
    echo "OK:   $scenario"
  fi
}

echo "=== parity ru_probe ==="
run_case "osnovnoy"       "PROBE_BATCH=3 PROBE_NODES=3" true
run_case "kesh"           "PROBE_BATCH=2 PROBE_NODES=1" false
run_case "kraynie"        "PROBE_BATCH=10 PROBE_NODES=1" false
run_case "chetyre-429"    "PROBE_BATCH=10 PROBE_NODES=1" false
run_case "timeout"        "PROBE_BATCH=10 PROBE_NODES=1" false
run_case "net-uzlov"      "PROBE_BATCH=10 PROBE_NODES=1" false
run_case "oshibka-uzlov"  "PROBE_BATCH=10 PROBE_NODES=1" false
run_case "net-request-id" "PROBE_BATCH=10 PROBE_NODES=1" false
run_case "pustoy"         "PROBE_BATCH=10 PROBE_NODES=1" false
RU_PROBE_ENABLED_V=0 run_case "vyklyuchen" "PROBE_BATCH=10 PROBE_NODES=1" false

echo "=== итог ==="
if [ "$FAIL" -eq 0 ]; then echo "ВСЕ СЦЕНАРИИ ПРОЙДЕНЫ"; else echo "ЕСТЬ РАСХОЖДЕНИЯ"; fi
exit "$FAIL"
