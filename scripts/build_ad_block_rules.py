#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_ad_block_rules.py — Версия 2: блокировка рекламы ВЕЗДЕ, где это технически возможно.

Версия 1 качала ОДИН сырой список AdGuard и сохраняла как есть. Проблема: в нём чужой
синтаксис (комментарии «!», модификаторы «$third-party», исключения «@@»), который
клиенты вроде Karing читают плохо — часть правил молча терялась, реклама прорывалась.

Версия 2 собирает правило из ТРЁХ источников и выдаёт ЧИСТЫЕ файлы:
  1. OISD small (https://small.oisd.nl) — ~65 000 доменов, философия «Block. Don't
     break»: блокирует рекламу и трекеры, не ломая сайты и приложения. Основной источник.
  2. AdGuard Base (adservers) — обратная совместимость с Версией 1.
  3. AdGuard Mobile (adservers) — мобильная реклама (встроенные баннеры приложений).

Что получается:
  output/ad_block_rules.txt  — текстовый рулсет со строками «+.домен» (домен и все
                               поддомены). Понятен Karing и большинству клиентов.
  output/ad_block_rules.srs — родной бинарный рулсет sing-box (компилируется утилитой
                               sing-box, если она установлена; в Actions — установлена).
                               Это самый быстрый вариант для sing-box-совместимых клиентов.

Чистка: дедуп по родительским доменам (ads.doubleclick.net не нужен, если уже заблокирован
doubleclick.net), вычитание исключений «@@||домен^», белый список важных доменов
(GitHub, Telegram, Apple, сам OISD/AdGuard/sing-box) — их блокировать нельзя.

ЧЕСТНО ПРО YOUTUBE: ролики и реклама внутри приложения YouTube грузятся с ОДНИХ серверов
(googlevideo.com) — на уровне DNS их не отличить, иначе сломается само видео. Этот рулсет
режет рекламу на отдельных доменах: браузеры, игры, приложения, встроенные баннеры.
Для рекламы ВНУТРИ приложения YouTube нужен локальный фильтратор (например, AdGuard).

Страховки: если источников суммарно мало (MIN_DOMAINS) — старые файлы не трогаем;
потолок MAX_DOMAINS; код возврата всегда 0 — блокировщик не должен ронять сборку.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request

BASE = os.path.join(os.path.dirname(__file__), "..", "output")
OUT_TXT = os.path.join(BASE, "ad_block_rules.txt")
OUT_SRS = os.path.join(BASE, "ad_block_rules.srs")
TIMEOUT = 60
MIN_DOMAINS = 500
MAX_DOMAINS = 120000

SOURCES = [
    ("OISD small", "https://small.oisd.nl/"),
    ("AdGuard Base", "https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/BaseFilter/sections/adservers.txt"),
    ("AdGuard Mobile", "https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/MobileFilter/sections/adservers.txt"),
]

# Домены, которые нельзя блокировать даже если какой-то источник их занёс.
WHITELIST = (
    "github.com", "githubusercontent.com", "github.io",
    "telegram.org", "t.me", "telegram.me",
    "apple.com", "icloud.com",
    "adguard.com", "oisd.nl", "sing-box.org",
)

RE_ADGUARD_BLOCK = re.compile(r"^\|\|([a-z0-9.*-]+)\^")
RE_ADGUARD_EXC = re.compile(r"^@@\|\|([a-z0-9.-]+)\^")
RE_HOSTS = re.compile(r"^(?:0\.0\.0\.0|127\.0\.0\.1)\s+\*?\.?([a-z0-9.-]+)")
RE_DOMAIN = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


MAX_FETCH_BYTES = 20_000_000  # страховка от гигантского или битого источника


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "KoteitoVPN-adblock"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        data = resp.read(MAX_FETCH_BYTES + 1)
    if len(data) > MAX_FETCH_BYTES:
        raise ValueError("список больше 20 МБ — источник отброшен")
    return data.decode("utf-8", errors="ignore")


def valid_domain(d):
    return bool(d) and len(d) <= 253 and bool(RE_DOMAIN.match(d))


def parse_lines(text, blocked, exceptions, src_name):
    """Разбирает правила AdGuard/hosts; мусор и сложные правила молча пропускает."""
    n = 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "!#[" :
            continue
        # СНАЧАЛА исключения: строка вида @@||domain^$important содержит "$",
        # но это исключение — терять его нельзя, иначе домен останется заблокирован.
        m = RE_ADGUARD_EXC.match(line)
        if m:
            d = m.group(1)
            if valid_domain(d):
                exceptions.add(d)
            continue
        if "$" in line or "/" in line:
            continue  # модификаторы и path-правила клиенты читают плохо — пропускаем
        m = RE_ADGUARD_BLOCK.match(line)
        if m:
            d = m.group(1)
            if "*" in d:
                continue
            if valid_domain(d):
                blocked.add(d)
                n += 1
            continue
        m = RE_HOSTS.match(line)
        if m:
            d = m.group(1)
            if valid_domain(d):
                blocked.add(d)
                n += 1
    print(f"[adblock] {src_name}: добавлено доменов {n}")


def parents(d):
    """Родительские домены: a.b.c.com -> b.c.com -> c.com -> com."""
    parts = d.split(".")
    for i in range(1, len(parts)):
        yield ".".join(parts[i:])


def in_whitelist(d):
    return d in WHITELIST or any(d.endswith("." + w) for w in WHITELIST)


def prune_domains(blocked, exceptions):
    """Убирает поддомены заблокированных родителей, исключения и белый список."""
    result = set()
    for d in blocked:
        if in_whitelist(d):
            continue
        if d in exceptions or any(d.endswith("." + e) for e in exceptions):
            continue
        if any(p in blocked and p not in exceptions for p in parents(d)):
            continue  # родитель уже заблокирован — поддомен лишний
        result.add(d)
    return result


def write_txt(domains):
    lines = [
        "# KoteitoVPN — рулсет блокировки рекламы (обновляется каждый час)",
        "# Источники: OISD small + AdGuard Base + AdGuard Mobile.",
        "# Формат: +.домен — блокирует домен и все его поддомены.",
        "# ЧЕСТНО: реклама внутри приложения YouTube (googlevideo.com) не отличима",
        "# от самих роликов на уровне DNS — для неё нужен локальный фильтратор (AdGuard).",
        f"# Доменов: {len(domains)}",
        "",
    ]
    lines += [f"+.{d}" for d in domains]
    tmp = OUT_TXT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, OUT_TXT)
    print(f"[adblock] {OUT_TXT}: {len(domains)} правил")


def write_srs(domains):
    """Компилирует родной рулсет sing-box, если утилита доступна (в Actions — да)."""
    sb = shutil.which("sing-box")
    if not sb:
        print("[adblock] sing-box не найден — .srs пропущен (текстовый рулсет готов)")
        return
    payload = {"version": 1, "rules": [{"domain_suffix": list(domains)}]}
    fd, path = tempfile.mkstemp(suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        # Компилируем во временный файл: старый .srs заменяем только при успехе,
        # иначе txt и srs разойдутся (txt новый, srs вчерашний).
        tmp_srs = OUT_SRS + ".tmp"
        try:
            proc = subprocess.run([sb, "rule-set", "compile", path, "-o", tmp_srs],
                                  timeout=180, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.PIPE, text=True)
            if proc.returncode != 0:
                print(f"[adblock] sing-box compile ошибка: {(proc.stderr or '').strip()[:200]} — .srs не трогаем")
                return
            os.replace(tmp_srs, OUT_SRS)
        finally:
            try:
                os.unlink(tmp_srs)
            except OSError:
                pass
        print(f"[adblock] {OUT_SRS}: скомпилирован ({os.path.getsize(OUT_SRS)} байт)")
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def main():
    os.makedirs(BASE, exist_ok=True)
    blocked, exceptions = set(), set()
    for name, url in SOURCES:
        try:
            parse_lines(fetch(url), blocked, exceptions, name)
        except Exception as e:
            print(f"[adblock] {name}: недоступен ({e}) — пропущен")
    domains = sorted(prune_domains(blocked, exceptions))[:MAX_DOMAINS]
    print(f"[adblock] итог: {len(domains)} доменов")
    if len(domains) < MIN_DOMAINS:
        print("[adblock] слишком мало доменов — старые файлы не трогаем")
        return
    write_txt(domains)
    write_srs(domains)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"[adblock] непредвиденная ошибка (сборка не падает): {e}")
    sys.exit(0)
