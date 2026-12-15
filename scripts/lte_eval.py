#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
lte_eval.py
Проверяет, угадывает ли каждый наш сигнал зелёные серверы на LTE по ВСЕМ прошлым замерам.
Только читает файлы и печатает отчёт в лог (плюс data/lte_eval.json). Ничего не меняет.

Читает (всё необязательное, чего нет, пропускается):
  lte_results.txt            замеры (строки с датой)
  output/ru_probe.json       ответ российских точек (последний снимок)
  output/asn_info.json       сеть сервера (ASN, датацентр)
  data/rkn_blocked_cidr.txt  список IP из РКН
  data/tspu_asn.json         сети с ограничением ТСПУ

Как читать отчёт:
  AUC: 0.5 = сигнал угадывает как монетка, 1.0 = идеально, меньше 0.5 = наоборот.
  «с сигналом» и «без» = доли зелёных среди замеренных серверов.
Периоды: всё время, до даты LTE_EVAL_SPLIT (по умолчанию 20 ноя 2026) и после неё.
Для каждого сервера в периоде берётся его последний замер.
Важно: ответ российских точек, РКН и ТСПУ взяты на сегодня, а замеры старые;
это приближение, особенно для давних замеров.
"""
import bisect
import ipaddress
import json
import os
import re
import socket
import time
import urllib.request
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LTE_FILE = os.path.join(ROOT, "lte_results.txt")
PROBE_FILE = os.path.join(ROOT, "output", "ru_probe.json")
ASN_FILE = os.path.join(ROOT, "output", "asn_info.json")
RKN_FILE = os.path.join(ROOT, "data", "rkn_blocked_cidr.txt")
TSPU_FILE = os.path.join(ROOT, "data", "tspu_asn.json")
OUT_FILE = os.path.join(ROOT, "data", "lte_eval.json")

SPLIT_DAY = os.environ.get("LTE_EVAL_SPLIT", "2026-11-20")
MIN_GROUP = 4          # группы признаков меньше этого не показываем
MIN_VERDICT = 8        # для вердикта по сигналу нужно не меньше замеров с ним и без него
PRIOR = 3.0            # сглаживание долей
PROTOS = ("vless", "vmess", "trojan", "hysteria2", "hy2")
TS = re.compile(r"^(\d{4}-\d{2}-\d{2}) (\d{2}):(\d{2});")
IP_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+$")


def find_file(default, name):
    """Путь по умолчанию, а если там нет файла, то поиск файла с таким именем по всему репозиторию."""
    if os.path.exists(default):
        return default
    for root, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules")]
        if name in files:
            return os.path.join(root, name)
    return default


def load_json(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def load_measurements():
    rows = []
    try:
        fh = open(LTE_FILE, "r", encoding="utf-8")
    except OSError:
        return rows
    with fh:
        for line in fh:
            line = line.strip()
            m = TS.match(line)
            if not m:
                continue
            parts = line.split(";", 4)
            if len(parts) < 3 or parts[1].strip().upper() not in ("G", "R") or ":" not in parts[2]:
                continue
            rows.append({"day": m.group(1), "ok": parts[1].strip().upper() == "G",
                         "addr": parts[2].strip().lower(), "desc": parts[3] if len(parts) > 3 else ""})
    return rows


def load_rkn_ranges(path=RKN_FILE):
    ranges = []
    try:
        fh = open(path, "r", encoding="utf-8")
    except OSError:
        return None
    with fh:
        for line in fh:
            s = line.strip().split("#", 1)[0].strip()
            if not s:
                continue
            try:
                net = ipaddress.ip_network(s.split()[0], strict=False)
            except ValueError:
                continue
            if net.version == 4:
                ranges.append((int(net.network_address), int(net.broadcast_address)))
    ranges.sort()
    merged = []
    for a, b in ranges:
        if merged and a <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    return merged or None


def in_ranges(merged, ip):
    try:
        x = int(ipaddress.ip_address(ip))
    except ValueError:
        return None
    starts = [r[0] for r in merged]
    i = bisect.bisect_right(starts, x) - 1
    return i >= 0 and merged[i][0] <= x <= merged[i][1]


def load_tspu_asns(path=TSPU_FILE):
    data = load_json(path)
    if data is None:
        return None
    nums = set(re.findall(r"(?<!\d)(\d{3,7})(?!\d)", json.dumps(data)))
    return nums or None


def fetch_asn_info(hosts):
    """Если output/asn_info.json нет, берём сеть и признак датацентра в ip-api.com (пакетами по 100)."""
    socket.setdefaulttimeout(3)
    ips = {}
    for h in hosts:
        if IP_RE.match(h):
            ips[h] = h
        else:
            try:
                ips[h] = socket.gethostbyname(h)
            except OSError:
                pass
    uniq = sorted(set(ips.values()))
    res = {}
    for i in range(0, len(uniq), 100):
        chunk = uniq[i:i + 100]
        body = json.dumps([{"query": ip, "fields": "status,query,as,hosting"} for ip in chunk]).encode("utf-8")
        req = urllib.request.Request("http://ip-api.com/batch", data=body,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                data = json.loads(r.read().decode("utf-8"))
        except Exception as e:
            print("ip-api.com недоступен: %s" % e)
            break
        for d in data:
            if d.get("status") == "success":
                res[d.get("query")] = {"asn": (d.get("as") or "").split(" ")[0], "hosting": bool(d.get("hosting"))}
        time.sleep(4)          # лимит бесплатного тарифа: 15 запросов в минуту
    return {h: res[ip] for h, ip in ips.items() if ip in res}


def asn_number(info):
    m = re.search(r"(\d+)", str((info or {}).get("asn", "")))
    return m.group(1) if m else None


def build_features(r, ctx):
    host, port = r["addr"].rsplit(":", 1)
    base, _, extra = r["desc"].partition(" | ")
    kv = {}
    for tok in extra.replace(";", " ").split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            kv[k] = v
    low = base.lower()
    proto = next((p for p in PROTOS if p in low), "?")
    proto = "hysteria2" if proto == "hy2" else proto
    toks = base.split()
    country = toks[0] if toks and toks[0].lower() not in PROTOS + ("reality", "tls", "ws") else "?"
    is_ip = IP_RE.match(host) is not None
    info = ctx["asn"].get(host) or {}
    asn = asn_number(info)
    probe = ctx["probe"].get(r["addr"]) or {}
    ratio = None
    try:
        if int(probe.get("total", 0)) > 0:
            ratio = int(probe.get("ok", 0)) / float(probe["total"])
    except (TypeError, ValueError):
        ratio = None
    rkn = in_ranges(ctx["rkn"], host) if (ctx["rkn"] and is_ip) else None
    tspu = (asn in ctx["tspu"]) if (ctx["tspu"] and asn) else None
    hosting = bool(info.get("hosting")) if info else None
    return {
        "ok": r["ok"], "addr": r["addr"],
        "cat": {"протокол": proto, "порт": port, "страна": country,
                "сеть (ASN)": ("AS" + asn) if asn else None,
                "защита": kv.get("sec"), "транспорт": kv.get("tr")},
        "rkn": rkn, "tspu": tspu, "dc": hosting, "ratio": ratio,
    }


def auc(pos, neg):
    """Вероятность, что у зелёного оценка выше, чем у красного (ничья = 0.5)."""
    if not pos or not neg:
        return None
    total = 0.0
    for p in pos:
        for n in neg:
            total += 1.0 if p > n else (0.5 if p == n else 0.0)
    return total / (len(pos) * len(neg))


def pct(g, n):
    return "%d%%" % round(100.0 * g / n) if n else "-"


def eval_binary(feats, key, name, lines, out):
    w = [f for f in feats if f[key] is True]
    wo = [f for f in feats if f[key] is False]
    if not w and not wo:
        lines.append("%s: нет данных" % name)
        return
    gw, gwo = sum(f["ok"] for f in w), sum(f["ok"] for f in wo)
    a = auc([0 if f[key] else 1 for f in feats if f[key] is not None and f["ok"]],
            [0 if f[key] else 1 for f in feats if f[key] is not None and not f["ok"]])
    if len(w) < MIN_VERDICT or len(wo) < MIN_VERDICT:
        verdict = "мало данных"
    else:
        rw, rwo = gw / len(w), gwo / len(wo)
        if rw >= rwo:
            verdict = "НЕ подтверждается (с сигналом зелёных не меньше): штраф лучше ослабить"
        elif rwo - rw >= 0.10:
            verdict = "подтверждается: штраф оправдан"
        else:
            verdict = "слабо"
    lines.append("%s: с сигналом %d/%d (%s), без %d/%d (%s), AUC %s -> %s" % (
        name, gw, len(w), pct(gw, len(w)), gwo, len(wo), pct(gwo, len(wo)),
        "%.2f" % a if a is not None else "-", verdict))
    out[name] = {"with": [gw, len(w)], "without": [gwo, len(wo)], "auc": a, "verdict": verdict}


def eval_ratio(feats, lines, out):
    have = [f for f in feats if f["ratio"] is not None]
    name = "ответ российских точек (ru_probe)"
    if not have:
        lines.append("%s: нет данных" % name)
        return
    a = auc([f["ratio"] for f in have if f["ok"]], [f["ratio"] for f in have if not f["ok"]])
    hi = [f for f in have if f["ratio"] >= 0.5]
    lo = [f for f in have if f["ratio"] < 0.5]
    if len(have) < 15 or a is None:
        verdict = "мало данных"
    elif a >= 0.65:
        verdict = "ПОЛЕЗЕН: можно опираться, пока нет замеров"
    elif a <= 0.55:
        verdict = "не помогает"
    else:
        verdict = "слабо"
    lines.append("%s: данные у %d серверов; ответили >=50%%: %d/%d (%s), меньше: %d/%d (%s); AUC %s -> %s" % (
        name, len(have), sum(f["ok"] for f in hi), len(hi), pct(sum(f["ok"] for f in hi), len(hi)),
        sum(f["ok"] for f in lo), len(lo), pct(sum(f["ok"] for f in lo), len(lo)),
        "%.2f" % a if a is not None else "-", verdict))
    out[name] = {"n": len(have), "auc": a, "verdict": verdict}


def eval_categories(feats, p0, lines):
    for key in ("протокол", "порт", "защита", "транспорт", "страна", "сеть (ASN)"):
        groups = defaultdict(lambda: [0, 0])
        for f in feats:
            v = f["cat"].get(key)
            if v:
                groups[v][0] += 1
                groups[v][1] += f["ok"]
        rows = [(v, n, g) for v, (n, g) in groups.items() if n >= MIN_GROUP]
        if not rows:
            continue
        lines.append("[%s]" % key)
        for v, n, g in sorted(rows, key=lambda t: -t[1])[:10]:
            lines.append("  %s: %d/%d (%s, сглаж. %.0f%%)" % (v, g, n, pct(g, n), 100 * (g + PRIOR * p0) / (n + PRIOR)))


def period_report(name, rows, ctx, summary):
    last = {}
    for r in rows:
        last[r["addr"]] = r          # rows идут по времени: остаётся последний замер
    feats = [build_features(r, ctx) for r in last.values()]
    if not feats:
        print("\n== %s: замеров нет ==" % name)
        return
    g = sum(f["ok"] for f in feats)
    p0 = g / len(feats)
    print("\n== %s: серверов %d, зелёных %d (%s) ==" % (name, len(feats), g, pct(g, len(feats))))
    lines, out = [], {}
    eval_binary(feats, "rkn", "в списках РКН (только IP)", lines, out)
    eval_binary(feats, "tspu", "в сетях ТСПУ", lines, out)
    eval_binary(feats, "dc", "датацентр (DC)", lines, out)
    eval_ratio(feats, lines, out)
    for ln in lines:
        print(ln)
    eval_cat_lines = []
    eval_categories(feats, p0, eval_cat_lines)
    for ln in eval_cat_lines:
        print(ln)
    summary[name] = {"servers": len(feats), "green": g, "signals": out}


def main():
    rows = load_measurements()
    if not rows:
        print("Нет строк с датой в lte_results.txt")
        return
    rows.sort(key=lambda r: r["day"])      # стабильная сортировка: порядок внутри дня сохраняется
    paths = {"asn": find_file(ASN_FILE, "asn_info.json"), "probe": find_file(PROBE_FILE, "ru_probe.json"),
             "rkn": find_file(RKN_FILE, "rkn_blocked_cidr.txt"), "tspu": find_file(TSPU_FILE, "tspu_asn.json")}
    ctx = {"asn": load_json(paths["asn"]) or {}, "probe": load_json(paths["probe"]) or {},
           "rkn": load_rkn_ranges(paths["rkn"]), "tspu": load_tspu_asns(paths["tspu"])}
    for k, label in (("asn", "сети серверов (asn_info.json)"), ("probe", "ответ российских точек (ru_probe.json)"),
                     ("rkn", "список РКН (rkn_blocked_cidr.txt)"), ("tspu", "сети ТСПУ (tspu_asn.json)")):
        if ctx[k]:
            print("Источник %s: есть (%s, записей %d)" % (label, os.path.relpath(paths[k], ROOT), len(ctx[k])))
        else:
            print("Источник %s: НЕТ, сигнал пропущен (искали: %s, существует: %s)" % (
                label, os.path.relpath(paths[k], ROOT), "да" if os.path.exists(paths[k]) else "нет"))
    if not isinstance(ctx["probe"], dict):
        ctx["probe"] = {}
    before = [r for r in rows if r["day"] < SPLIT_DAY]
    after = [r for r in rows if r["day"] >= SPLIT_DAY]
    summary = {}
    period_report("Всё время", rows, ctx, summary)
    period_report("До %s" % SPLIT_DAY, before, ctx, summary)
    period_report("С %s (режим «почти всё закрыто»)" % SPLIT_DAY, after, ctx, summary)
    try:
        os.makedirs(os.path.dirname(OUT_FILE), exist_ok=True)
        with open(OUT_FILE, "w", encoding="utf-8") as f:
            json.dump(summary, f, ensure_ascii=False, indent=1, default=str)
        print("\nСохранено: data/lte_eval.json")
    except OSError as e:
        print("\nФайл data/lte_eval.json не записан: %s" % e)


if __name__ == "__main__":
    main()
