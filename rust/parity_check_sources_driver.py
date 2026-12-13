#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Эталон-драйвер для parity-проверки check_sources: запускает НАСТОЯЩИЙ
scripts/check_sources.py с подменённым транспортом (фикстуры вместо сети),
перенаправленными путями и замаскированным временем.

argv:
  1) каталог кейса (sources.txt лежит там же, output пишется туда)
  2) путь к фикстурам JSON ({url: ответ}) или '-'
"""
import io
import json
import os
import sys
import urllib.error
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts"))

import check_sources as cs  # noqa: E402


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def main():
    case_dir, fixtures_path = sys.argv[1], sys.argv[2]
    out_dir = os.path.join(case_dir, "output")
    cs.SOURCES_FILE = os.path.join(case_dir, "sources.txt")
    cs.OUT_DIR = out_dir
    cs.OUT_JSON = os.path.join(out_dir, "source_health.json")
    cs.OUT_TXT = os.path.join(out_dir, "source_health.txt")

    if fixtures_path != "-":
        with open(fixtures_path, "r", encoding="utf-8") as f:
            FIX = json.load(f)

        def fake_urlopen(req, timeout=None):
            url = req.full_url
            if url not in FIX:
                raise RuntimeError("нет фикстуры: %s" % url)
            v = FIX[url]
            if isinstance(v, dict) and "__http_error__" in v:
                raise urllib.error.HTTPError(
                    url,
                    v["__http_error__"].get("code", 0),
                    v["__http_error__"].get("msg", ""),
                    {}, io.BytesIO(b""))
            if isinstance(v, dict) and "__error__" in v:
                raise RuntimeError(v["__error__"])
            if isinstance(v, str):
                body = v
            else:
                body = json.dumps(v, ensure_ascii=False)
            return FakeResp(body.encode("utf-8"))

        cs.urllib.request.urlopen = fake_urlopen

    cs.main()


if __name__ == "__main__":
    main()
