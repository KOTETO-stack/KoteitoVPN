#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
filter_clean.py
Чистит raw_configs.json:
 - оставляет только vless / trojan / hysteria2 (hy2)
 - выкидывает WARP, Tor/onion, явный мусор и "сомнительные" ноды (bns и т.п.)
 - дедуплицирует по host:port (а не по всей строке — так убираем клонов с разным именем)
Результат: clean_configs.json — список dict{proto, host, port, raw, remark}

Версия 2:
 - адрес берётся после ПОСЛЕДНЕГО "@" (раньше после первого: у ссылок вида
   proto://логин@пароль@хост:порт в "хост" попадал кусок "пароль@хост", и такие сервера
   выбрасывались как мусор). "@" в параметрах после "?" больше не мешает;
 - короткие слова-стоп (tor, test, bns, demo, fake, sample) ищутся как отдельные слова,
   а не как кусок слова: раньше "tor" убирал Toronto, Victoria, Doctor..., а "test" — fastest;
 - IP 1.1.1.1 ищется как целый адрес, раньше это был кусок любого адреса вида x1.1.1.1x;
 - в лог выводится, сколько адресов исправлено и сколько убрано по слову-стопу.

Версия 4:
 - WARP/WireGuard/Tor/onion/1.1.1.1 и ноды с отключённой проверкой сертификата
   (allowInsecure=1) больше не выбрасываются: они помечаются полем ai_only=True
   и попадают только в отдельную подписку output/subscription_ai.txt (для доступа
   к ИИ-сервисам). Основные подписки их не содержат;
 - из слов-стоп убраны "test" (резал валидные узлы) и "tor" (теперь это тег, а не мусор);
 - добавлены протоколы wireguard и warp: парсятся и уходят только в ИИ-подписку.
"""
import json
import os
import re
import sys
import urllib.parse

IN_FILE = os.path.join(os.path.dirname(__file__), "..", "raw_configs.json")
OUT_FILE = os.path.join(os.path.dirname(__file__), "..", "clean_configs.json")

# слова-стоп, которые безопасно искать как кусок текста
# мусор, который выбрасывается сразу
HARD_SUBSTRINGS = ["expired", "invalid", "истек", "не работает"]
# то, что бесполезно в основной подписке, но нужно для доступа к ИИ-сервисам:
# WARP (1.1.1.1), WireGuard, onion — такие конфиги помечаются ai_only
AI_SUBSTRINGS = ["warp", "wireguard", "onion", "cloudflare-warp"]
# короткие слова-стоп: ищем только как отдельное слово (чтобы не убирать Toronto, fastest и т.п.)
HARD_WORDS = ["bns", "demo", "fake", "sample"]
AI_WORDS = ["tor"]
# протоколы, которые годятся только для ИИ-подписки
AI_PROTOS = {"wireguard", "warp"}

# адреса, которые не могут быть VPN-сервером (мусорные записи в источниках)
BAD_HOSTS = ("github.com", "githubusercontent.com")

_WORD_RE = re.compile(r"(?<![a-z0-9])(?:%s)(?![a-z0-9])" % "|".join(map(re.escape, HARD_WORDS)))
_AI_WORD_RE = re.compile(r"(?<![a-z0-9])(?:%s)(?![a-z0-9])" % "|".join(map(re.escape, AI_WORDS)))
_IP_RE = re.compile(r"(?<![\d.])1\.1\.1\.1(?!\d)")

ALLOWED_PROTO = {"vless", "trojan", "hysteria2", "hy2", "wireguard", "warp"}

STATS = {"fixed_at": 0, "bad": 0, "ai": 0}


def parse_config(raw):
    try:
        proto = raw.split("://", 1)[0].lower()
        if proto not in ALLOWED_PROTO:
            return None

        rest = raw.split("://", 1)[1]
        remark = ""
        if "#" in rest:
            rest, frag = rest.split("#", 1)
            remark = urllib.parse.unquote(frag)

        # сначала отделяем параметры: "@" внутри них не должен влиять на поиск адреса
        query_part = ""
        if "?" in rest:
            rest, query_part = rest.split("?", 1)

        hostport_part = rest
        if "@" in rest:
            if rest.count("@") > 1:
                STATS["fixed_at"] += 1
            hostport_part = rest.rsplit("@", 1)[1]
        hostport_part = hostport_part.split("/", 1)[0]

        m = re.match(r"^\[([0-9a-fA-F:.]+)\]:(\d+)$", hostport_part)
        if not m:
            m = re.match(r"^\[?([^\]/:]+)\]?:(\d+)$", hostport_part)
        if not m:
            return None
        host, port = m.group(1), int(m.group(2))
        if not 1 <= port <= 65535:
            return None

        # ключи query нормализуем в lowercase: allowInsecure/ALLOWINSECURE/allowinsecure
        params = {k.lower(): v for k, v in urllib.parse.parse_qsl(query_part)}
        is_reality = params.get("security", "").lower() == "reality"
        insecure = params.get("allowinsecure", params.get("insecure", "")).lower() in ("1", "true")

        return {
            "proto": "hysteria2" if proto == "hy2" else proto,
            "security_tag": "reality" if is_reality else params.get("security", ""),
            "host": host,
            "port": port,
            "insecure": insecure,
            "remark": remark,
            "raw": raw,
        }
    except Exception:
        return None


def classify(entry):
    """None = обычный сервер, "ai" = только для ИИ-подписки, "hard" = мусор."""
    host = entry["host"].lower().strip(".")
    if any(host == h or host.endswith("." + h) for h in BAD_HOSTS):
        return "hard"
    haystack = f"{entry['remark']} {entry['host']}".lower()
    if any(s in haystack for s in HARD_SUBSTRINGS):
        return "hard"
    if _WORD_RE.search(haystack):
        return "hard"
    if entry.get("insecure"):
        return "ai"
    if entry["proto"] in AI_PROTOS:
        return "ai"
    if any(s in haystack for s in AI_SUBSTRINGS):
        return "ai"
    if _AI_WORD_RE.search(haystack) or _IP_RE.search(haystack):
        return "ai"
    return None


def main():
    try:
        with open(IN_FILE, "r", encoding="utf-8") as f:
            raw_list = json.load(f)
    except Exception as e:
        print(f"raw_configs.json повреждён или не читается ({e}) — НЕ перезаписываю clean_configs.json, выхожу.")
        sys.exit(1)
    if not isinstance(raw_list, list):
        print("raw_configs.json неожиданного типа (не список) — НЕ перезаписываю clean_configs.json, выхожу.")
        sys.exit(1)

    parsed = []
    for raw in raw_list:
        entry = parse_config(raw)
        if entry is None:
            continue
        verdict = classify(entry)
        if verdict == "hard":
            STATS["bad"] += 1
            continue
        if verdict == "ai":
            entry["ai_only"] = True
            STATS["ai"] += 1
        parsed.append(entry)

    seen = set()
    unique = []
    for e in parsed:
        key = (e["host"].lower().strip("."), e["port"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(e)

    reality_count = sum(1 for e in unique if e.get("security_tag") == "reality")
    ai_count = sum(1 for e in unique if e.get("ai_only"))
    print(f"Было: {len(raw_list)} -> валидных: {len(parsed)} -> уникальных host:port: {len(unique)}")
    print(f"Из них с Reality (security=reality): {reality_count}")
    print(f"Для ИИ-подписки (WARP/Tor/onion/1.1.1.1/insecure): {ai_count}")
    print(f"Исправлено адресов с несколькими «@»: {STATS['fixed_at']}; убрано как мусор: {STATS['bad']}")

    # Атомарная запись: сначала tmp, затем rename — обрыв не оставит битый JSON.
    tmp = OUT_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(unique, f, ensure_ascii=False, indent=2)
    os.replace(tmp, OUT_FILE)


if __name__ == "__main__":
    main()
