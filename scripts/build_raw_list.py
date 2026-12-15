#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_raw_list.py
Собирает output/raw_servers.txt из dns_checked_configs.json (список dict'ов с полем raw).
Контракт пайплайна: код возврата всегда 0. Если вход битый или пустой — старый файл
НЕ трогаем: один неудачный прогон не должен уничтожать пул серверов.
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
IN_FILE = os.path.join(HERE, "..", "dns_checked_configs.json")
OUT_DIR = os.path.join(HERE, "..", "output")
OUT_FILE = os.path.join(OUT_DIR, "raw_servers.txt")


def old_line_count():
    try:
        with open(OUT_FILE, "r", encoding="utf-8") as f:
            return sum(1 for ln in f if ln.strip())
    except OSError:
        return 0


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    try:
        with open(IN_FILE, "r", encoding="utf-8") as f:
            configs = json.load(f)
    except Exception as e:
        print(f"build_raw_list: вход {IN_FILE} не читается ({e}) — старый raw_servers.txt не трогаю.")
        return
    if not isinstance(configs, list) or not all(
            isinstance(c, dict) and isinstance(c.get("raw"), str) and c["raw"] for c in configs):
        print("build_raw_list: вход неожиданного формата — старый raw_servers.txt не трогаю.")
        return
    old_count = old_line_count()
    if not configs and old_count:
        print(f"build_raw_list: вход пустой, а в старом файле {old_count} серверов — НЕ затираю.")
        return
    tmp = OUT_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        for c in configs:
            f.write(c["raw"].replace("\r", "").replace("\n", "").strip() + "\n")
    os.replace(tmp, OUT_FILE)
    print(f"Записано {len(configs)} рабочих серверов в {OUT_FILE}")
    if old_count > 20 and len(configs) < old_count // 2:
        print(f"build_raw_list: ВНИМАНИЕ: пул резко уменьшился ({old_count} -> {len(configs)}).")


if __name__ == "__main__":
    main()
