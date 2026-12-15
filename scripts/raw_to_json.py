#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
raw_to_json.py
Промежуточный шаг для workflow №2: превращает output/raw_servers.txt обратно
в raw_configs.json, чтобы прогнать тот же пайплайн ещё раз.
Пути считаются от папки скрипта, а не от текущего каталога.
"""
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IN_FILE = os.path.join(ROOT, "output", "raw_servers.txt")
OUT_FILE = os.path.join(ROOT, "raw_configs.json")


def main():
    try:
        with open(IN_FILE, "r", encoding="utf-8") as f:
            lines = [l.strip() for l in f if l.strip()]
    except OSError as e:
        print(f"raw_to_json: {IN_FILE} не читается ({e}) — ничего не делаю.")
        return
    tmp = OUT_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(lines, f, ensure_ascii=False)
    os.replace(tmp, OUT_FILE)
    print(f"Перенесено {len(lines)} строк из {IN_FILE} в {OUT_FILE}")


if __name__ == "__main__":
    main()
