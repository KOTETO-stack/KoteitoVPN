#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Проверка живости источников (sources.txt).

Зачем: сборщик (collect_sources.py) молча пропускает мёртвые ссылки — это
правильно для сборки, но никто не видит, что источник умер. Из-за этого в
sources.txt могли бы месяцами висеть ссылки, которые не дают ни одного
сервера, и пул неявно сжимался бы.

Что делает:
  - качает каждый источник с коротким таймаутом (те же правила, что у сборщика);
  - считает, сколько валидных конфигов (vless/trojan/hysteria2/vmess/ss) отдаёт;
  - пишет отчёт output/source_health.json и человекочитаемый output/source_health.txt;
  - печатает в лог список мёртвых/пустых источников (их видно прямо в Actions);
  - ВСЕГДА выходит с кодом 0: проверка не должна ломать сборку.

Формат source_health.json:
  {
    "updated": "2026-12-11 12:00 UTC",
    "total": 217,
    "alive": 200,          # отдали хотя бы MIN_CONFIGS конфигов
    "weak": 5,             # ответили, но конфигов меньше MIN_CONFIGS
    "dead": 12,            # не ответили (ошибка сети / 404) или ответили без единого конфига
    "sources": { url: {"status": "ok|weak|dead", "configs": N, "error": "..."} }
  }
"""

import base64
import concurrent.futures as cf
import io
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCES_FILE = os.path.join(BASE_DIR, "sources.txt")
OUT_DIR = os.path.join(BASE_DIR, "output")
OUT_JSON = os.path.join(OUT_DIR, "source_health.json")
OUT_TXT = os.path.join(OUT_DIR, "source_health.txt")

TIMEOUT = 12                       # как в collect_sources.py
UA = "Mozilla/5.0 (KoteitoVPN-source-health)"
MAX_WORKERS = 20
MIN_CONFIGS = 1                    # меньше — считаем источник "слабым"
REPORT_MAX_DEAD = 60               # сколько мёртвых печатать в лог (не раздувать лог)
MAX_BYTES = 2_000_000               # больше этого источник не читаем


def mask_url(url):
    """URL без учётных данных и query (там могут быть токены) — для отчёта и лога."""
    try:
        u = urllib.parse.urlsplit(url)
        return urllib.parse.urlunsplit((u.scheme, u.netloc.rsplit("@", 1)[-1], u.path, "", ""))
    except Exception:
        return "<url>"

# Те же схемы, что понимает сборщик (сверялись с collect_sources.py).
PROTO_RE = re.compile(
    r"(?:vless|vmess|trojan|hysteria2|hy2|ss)://[^\s\"'<>]+", re.IGNORECASE
)

# Источник считаем "уставшим", если он валиден, но отдаёт мало конфигов —
# его держат в списке, но о нём видно в отчёте.
WEAK_CONFIGS = 5


def load_sources():
    urls = []
    with io.open(SOURCES_FILE, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            urls.append(line)
    return urls


def try_base64_decode(text):
    """Тот же подход, что в collect_sources.py: одна большая base64-строка
    (частый формат подписок) разворачивается в список ссылок."""
    stripped = text.strip().replace("\n", "").replace("\r", "")
    if len(stripped) < 20:
        return None
    if re.fullmatch(r"[A-Za-z0-9+/=_-]+", stripped):
        for pad in range(0, 4):
            try:
                candidate = (stripped + ("=" * pad)).replace("-", "+").replace("_", "/")
                decoded = base64.b64decode(candidate, validate=False)
                decoded = decoded.decode("utf-8", errors="ignore")
                if "://" in decoded:
                    return decoded
            except Exception:
                continue
    return None


def count_configs(raw):
    """Сколько валидных конфигов в тексте (с учётом base64-подписок)."""
    configs = PROTO_RE.findall(raw)
    decoded = try_base64_decode(raw)
    if decoded:
        configs += PROTO_RE.findall(decoded)
    if not configs:
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            dec = try_base64_decode(line)
            if dec:
                configs += PROTO_RE.findall(dec)
    return len(configs)


def check_one(url):
    """(url, status, configs, error). status: ok | weak | dead."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            raw_bytes = resp.read(MAX_BYTES + 1)
    except Exception as e:
        return (url, "dead", 0, str(e)[:200])
    if len(raw_bytes) > MAX_BYTES:
        return (url, "dead", 0, "источник слишком большой")
    raw = raw_bytes.decode("utf-8", errors="ignore")
    n = count_configs(raw)
    if n >= WEAK_CONFIGS:
        return (url, "ok", n, "")
    if n >= MIN_CONFIGS:
        return (url, "weak", n, "мало конфигов")
    # ответили, но ни одного конфига — источник фактически мёртв
    return (url, "dead", 0, "ответил, но конфигов нет")


def main():
    urls = load_sources()
    print(f"Проверяю живость источников: {len(urls)}")
    results = []
    with cf.ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        for r in ex.map(check_one, urls):
            results.append(r)

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    sources = {}
    dead, weak, ok = [], [], 0
    for url, status, n, err in results:
        sources[url] = {"status": status, "configs": n}
        if err:
            sources[url]["error"] = err
        if status == "dead":
            dead.append(url)
        elif status == "weak":
            weak.append(url)
        else:
            ok += 1

    report = {
        "updated": now,
        "total": len(urls),
        "alive": ok,
        "weak": len(weak),
        "dead": len(dead),
        "sources": sources,
    }
    os.makedirs(OUT_DIR, exist_ok=True)
    with io.open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=1)

    # Человекочитаемый отчёт
    lines = [f"Источник: health-check, обновлён {now}",
             f"Всего {len(urls)}: живых {ok}, слабых {len(weak)}, мёртвых {len(dead)}", ""]
    if weak:
        lines.append(f"== Слабые ({len(weak)}) ==")
        for url in weak:
            n = sources[url]["configs"]
            lines.append(f"  [{n} конф.] {mask_url(url)}")
        lines.append("")
    if dead:
        lines.append(f"== Мёртвые ({len(dead)}) ==")
        for url in dead:
            lines.append(f"  [{sources[url].get('error', '')}] {mask_url(url)}")
    with io.open(OUT_TXT, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"Итог: живых {ok}, слабых {len(weak)}, мёртвых {len(dead)} (из {len(urls)})")
    if dead:
        shown = dead[:REPORT_MAX_DEAD]
        print("МЁРТВЫЕ ИСТОЧНИКИ (нужно удалить или заменить в sources.txt):")
        for url in shown:
            print(f"  [x] {mask_url(url)}")
        if len(dead) > len(shown):
            print(f"  ... и ещё {len(dead) - len(shown)} (полный список в output/source_health.txt)")
    print(f"Отчёт: {OUT_JSON}")

    # Никогда не роняем сборку — это только диагностика.
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        # Контракт: проверка источников никогда не должна ломать сборку.
        print(f"check_sources: непредвиденная ошибка ({e}) — выхожу с кодом 0.")
        sys.exit(0)
