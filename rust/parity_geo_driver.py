#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Драйвер паритета geo_flag: запускает эталонный scripts/geo_flag.py с заглушенным
сетевым транспортом (фикстуры), чтобы сравнить логику с Rust-версией офлайн.

Использование:
  parity_geo_driver.py <in> <out_geo> <out_asn> <https_fixtures.json|-> <batch_fixtures.json|->

Фикстуры HTTPS — в ПРЕОБРАЗОВАННОМ виде (как возвращает geo_lookup_https:
status/countryCode/country/city/as/asname/isp); null или отсутствие ключа = ошибка
сети. Фикстуры batch — элементы ответа ip-api (или null). Задержки sleep убраны.
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
import geo_flag as gf  # noqa: E402


def main():
    in_path, out_path, asn_path = sys.argv[1], sys.argv[2], sys.argv[3]
    https_fix, batch_fix = {}, {}
    if sys.argv[4] != "-":
        with open(sys.argv[4], "r", encoding="utf-8") as f:
            https_fix = json.load(f)
    if sys.argv[5] != "-":
        with open(sys.argv[5], "r", encoding="utf-8") as f:
            batch_fix = json.load(f)
    gf.IN_FILE = in_path
    gf.OUT_FILE = out_path
    gf.ASN_FILE = asn_path
    gf.time.sleep = lambda s: None
    gf.geo_lookup_https = lambda ip: https_fix.get(ip)
    gf.geo_lookup_batch = lambda ips: [batch_fix.get(ip) for ip in ips]
    gf.main()


if __name__ == "__main__":
    main()
