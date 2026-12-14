#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
discover_sources.py
Автопоиск источников конфигов через GitHub Code Search API.

Зачем: список sources.txt нужно пополнять руками (публичные агрегаторы постоянно
закрываются/переезжают), а новые конфиги ежедневно появляются в свежих файлах на
GitHub. Этот скрипт раз в сутки ищет файлы с vless://, trojan://, hysteria2://
через поиск по коду, скачивает находки и подмешивает их в общий пул
raw_configs.json (рядом с результатами collect_sources.py).

Как работает:
 1. Берёт токен из GITHUB_TOKEN или GH_TOKEN (в Actions это github.token).
    Токена нет — тихо завершается, сборка не падает.
 2. Делает несколько поисковых запросов к /search/code (лимит поиска — 10 в
    минуту, между запросами пауза SEARCH_DELAY секунд).
 3. Для каждой находки строит raw-ссылку (github.com/owner/repo/blob/... ->
    raw.githubusercontent.com/owner/repo/...), скачивает файл, вытаскивает
    конфиги (тот же PROTO_RE и понимание base64, что у collect_sources.py).
 4. Подмешивает находки в raw_configs.json без дублей: уникальность по
    (host, port), существующие записи никогда не заменяются.
 5. Пишет краткий отчёт в output/discover_report.txt (его коммитит workflow).

Ограничения объёма — защита пула от "заливания", по духе те же, что в
collect_sources.py: MAX_PER_FILE на файл, MAX_DISCOVERED на всё найденное,
существующий пул всегда больше приоритетен, чем находки.
"""
import base64
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request

import collect_sources as cs

ROOT = os.path.join(os.path.dirname(__file__), "..")
RAW_FILE = os.path.join(ROOT, "raw_configs.json")
REPORT_FILE = os.path.join(ROOT, "output", "discover_report.txt")

UA = "Mozilla/5.0 (KoteitoVPN-discoverer)"
TIMEOUT = 15
SEARCH_DELAY = 8          # секунд между поисковыми запросами (лимит поиска 10/мин)
FILES_PER_QUERY = 30      # сколько файлов максимум скачиваем на запрос
MAX_PER_FILE = 500        # конфигов максимум из одного файла
MAX_DISCOVERED = 3000     # конфигов максимум от всего автопоиска за прогон

QUERIES = [
    '"vless://" "security=reality"',
    '"hysteria2://"',
    '"trojan://" "allowInsecure"',
]


def gh_token():
    return (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()


def gh_get(url, token):
    req = urllib.request.Request(url, headers={
        "User-Agent": UA,
        "Authorization": "Bearer %s" % token,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return json.load(resp)


def fetch_text(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def raw_url_from_html(html_url):
    """github.com/owner/repo/blob/branch/path -> raw.githubusercontent.com/owner/repo/branch/path"""
    return html_url.replace("https://github.com/", "https://raw.githubusercontent.com/", 1).replace("/blob/", "/", 1)


def extract_configs(text):
    found = cs.PROTO_RE.findall(text)
    decoded = cs.try_base64_decode(text)
    if decoded:
        found += cs.PROTO_RE.findall(decoded)
    if not found:
        # per-line base64: файл, где каждая строка — отдельная base64-подписка
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            dec = cs.try_base64_decode(line)
            if dec:
                found += cs.PROTO_RE.findall(dec)
    return found


def main():
    token = gh_token()
    if not token:
        print("GITHUB_TOKEN/GH_TOKEN не задан — автопоиск источников пропущен (сборка работает и без него).")
        return

    report_lines = ["# Автопоиск источников (GitHub Code Search)", ""]
    discovered = []
    seen_keys = set()

    try:
        for query in QUERIES:
            api_url = ("https://api.github.com/search/code?q=%s&per_page=%d&sort=indexed&order=desc"
                       % (urllib.parse.quote(query), FILES_PER_QUERY))
            try:
                data = gh_get(api_url, token)
            except Exception as e:
                report_lines.append("- запрос %r: ошибка (%s)" % (query, e))
                print("[skip] поиск %r -> %s" % (query, e), file=sys.stderr)
                time.sleep(SEARCH_DELAY)
                continue

            items = data.get("items", [])[:FILES_PER_QUERY]
            report_lines.append("- запрос %r: найдено файлов %d" % (query, data.get("total_count", len(items))))
            files_done = 0
            for item in items:
                if len(discovered) >= MAX_DISCOVERED:
                    break
                raw_url = raw_url_from_html(item.get("html_url", ""))
                if not raw_url.startswith("https://raw.githubusercontent.com/"):
                    continue
                try:
                    text = fetch_text(raw_url)
                except Exception:
                    continue
                files_done += 1
                found = extract_configs(text)[:MAX_PER_FILE]
                for raw in found:
                    key = cs.host_port_key(raw)
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    discovered.append(raw)
                time.sleep(0.3)
            report_lines[-1] += ", скачано файлов %d, конфигов %d" % (files_done, len(discovered))
            print("[ok]   %r -> файлов %d, конфигов %d" % (query, files_done, len(discovered)))
            if len(discovered) >= MAX_DISCOVERED:
                break
            time.sleep(SEARCH_DELAY)
    except Exception as e:
        print("[skip] автопоиск прерван: %s" % e, file=sys.stderr)
        report_lines.append("- прерван: %s" % e)

    if not discovered:
        report_lines.append("- новых конфигов не найдено")
        print("Автопоиск: новых конфигов не найдено.")
        _write_report(report_lines)
        return

    if len(discovered) > MAX_DISCOVERED:
        discovered = discovered[:MAX_DISCOVERED]

    existing = []
    pool_corrupt = False
    if os.path.exists(RAW_FILE):
        try:
            with open(RAW_FILE, "r", encoding="utf-8") as f:
                existing = json.load(f)
            if not isinstance(existing, list):
                existing = []
                pool_corrupt = True
        except Exception:
            existing = []
            pool_corrupt = True
    if pool_corrupt:
        print("raw_configs.json повреждён/неожиданного типа — НЕ перезаписываю пул, только отчёт.")

    existing_keys = set()
    for raw in existing:
        existing_keys.add(cs.host_port_key(raw))

    added = []
    for raw in discovered:
        key = cs.host_port_key(raw)
        if key in existing_keys:
            continue
        existing_keys.add(key)
        added.append(raw)

    merged = existing + added
    limit = getattr(cs, "MAX_TOTAL_CANDIDATES", 25000)
    if len(merged) > limit:
        merged = merged[:limit]
        print("Пул обрезан до %d (предохранитель MAX_TOTAL_CANDIDATES)" % limit)

    if pool_corrupt:
        # Не затирать битый пул малым списком найденных: иначе потеряем накопленное.
        report_lines.append("- raw_configs.json повреждён — пул НЕ перезаписан (найдено %d, не влито)" % len(discovered))
        _write_report(report_lines)
        return
    try:
        # Атомарная запись: сначала tmp, затем rename — обрыв не оставит битый JSON
        tmp = RAW_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(merged, f, ensure_ascii=False, indent=0)
        os.replace(tmp, RAW_FILE)
    except Exception as e:
        print("[skip] не удалось записать пул: %s" % e, file=sys.stderr)
        report_lines.append("- ошибка записи пула: %s" % e)
        _write_report(report_lines)
        return

    print("Автопоиск: найдено %d конфигов, добавлено новых %d, пул стал %d." % (len(discovered), len(added), len(merged)))
    report_lines.append("- найдено конфигов %d, добавлено новых %d, пул стал %d" % (len(discovered), len(added), len(merged)))
    _write_report(report_lines)


def _write_report(lines):
    try:
        os.makedirs(os.path.dirname(REPORT_FILE), exist_ok=True)
        with open(REPORT_FILE, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    except Exception as e:
        print("[skip] отчёт не записан: %s" % e, file=sys.stderr)


if __name__ == "__main__":
    main()
