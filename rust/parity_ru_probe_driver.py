#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Эталон-драйвер для parity-проверки ru_probe: запускает НАСТОЯЩИЙ
scripts/ru_probe.py с подменённым транспортом (фикстуры вместо check-host.net),
заглушённым time.sleep и перенаправленными путями.

argv:
  1) путь к ru_probe.json (PROBE_FILE)
  2) путь к каталогу output (OUT)
  3) путь к фиксатурам JSON ({url: ответ}) или '-'
"""
import json
import sys
import os

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts"))

import ru_probe as rp  # noqa: E402


class FakeHTTPError(Exception):
    def __init__(self, code):
        super().__init__("HTTP %d" % code)
        self.code = code


def main():
    probe_file, out_dir, fixtures_path = sys.argv[1], sys.argv[2], sys.argv[3]
    rp.PROBE_FILE = probe_file
    rp.OUT = out_dir
    rp.time.sleep = lambda *_a, **_k: None  # глушим паузы (как в geo-драйвере)

    if fixtures_path != "-":
        with open(fixtures_path, "r", encoding="utf-8") as f:
            FIX = json.load(f)

        def fake_get_json(url, timeout=30):
            if url not in FIX:
                raise RuntimeError("нет фиксатуры: %s" % url)
            v = FIX[url]
            if isinstance(v, dict) and "__status__" in v:
                if v["__status__"] == 429:
                    raise rp.RateLimited()
                raise RuntimeError("HTTP %s" % v["__status__"])
            if isinstance(v, dict) and "__error__" in v:
                raise RuntimeError(v["__error__"])
            return v

        rp.get_json = fake_get_json

    rp.main()


if __name__ == "__main__":
    main()
