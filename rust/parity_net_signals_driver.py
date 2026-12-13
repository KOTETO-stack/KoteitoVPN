#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Драйвер паритета для net_signals (Rust koteito-net-signals).
Патчит пути модуля, сеть (фикстуры) и глобальные RU_MODE/FEAT_ENABLED,
затем повторяет поток build_signals + печатает строки EVAL/ADJ/FLAGS/DROP.
Использование:
  parity_net_signals_driver.py <cache_dir> <tspu_file> <lte_file> <lte_cache> \
      <rkn_list_file> <asn_info.json> <configs.json> <ratios.json> <out_country.json>
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))

import net_signals as ns  # noqa: E402
import lte_table  # noqa: E402

IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def main():
    a = sys.argv[1:10]
    if len(a) < 9:
        print("мало аргументов", file=sys.stderr)
        sys.exit(2)
    (cache_dir, tspu_file, lte_file, lte_cache, rkn_list_file,
     asn_info_file, configs_file, ratios_file, out_country) = a

    fixtures_path = os.environ.get("NET_SIGNALS_FIXTURES")
    fixtures = {}
    if fixtures_path and os.path.exists(fixtures_path):
        with open(fixtures_path, "r", encoding="utf-8") as f:
            fixtures = json.load(f)

    ns.CACHE_DIR = cache_dir
    ns.TSPU_FILE = tspu_file
    ns.LTE_FILE = lte_file
    ns.LTE_CACHE = lte_cache
    ns.RKN_LIST_FILE = rkn_list_file

    mode = os.environ.get("NET_SIGNALS_RU_MODE")
    if mode is not None:
        ns.RU_MODE = mode
    feat = os.environ.get("NET_SIGNALS_FEAT_ENABLED")
    if feat is not None:
        ns.FEAT_ENABLED = feat != "0"

    def fake_download(url, timeout=60):
        if url in fixtures:
            return fixtures[url]
        raise RuntimeError("нет фиксатуры: %s" % url)

    ns._download = fake_download

    def fake_resolve(host):
        # как lte_table.resolve: IP-литерал -> сам, иначе DNS (в фикстурах — карта)
        try:
            import ipaddress
            ipaddress.ip_address(host)
            return host
        except ValueError:
            pass
        dns = fixtures.get("__dns__")
        if dns is None:
            return None
        return dns.get(host)

    lte_table.resolve = fake_resolve

    def fake_lookup(ips):
        table = fixtures.get("__lookup__")
        if table is None:
            return {}
        out = {}
        for ip in sorted(set(ips)):
            if ip in table:
                out[ip] = table[ip]
        return out

    lte_table.lookup = fake_lookup

    ns.refresh_rkn()
    with open(asn_info_file, "r", encoding="utf-8") as f:
        asn_info = json.load(f)
    sig = ns.Signals(asn_info)
    with open(configs_file, "r", encoding="utf-8") as f:
        configs = json.load(f)
    with open(ratios_file, "r", encoding="utf-8") as f:
        ratios = json.load(f)

    sig.prepare(configs, lambda c: ratios.get(c.get("raw")))
    sig.print_summary()

    for i, c in enumerate(configs):
        e = sig.evaluate(c)
        print("EVAL|%d|ip=%s|asn=%s|rkn=%s|tspu=%s|tspu_name=%s"
              % (i, e["ip"], e["asn"], e["rkn"], repr(e["tspu"]), e["tspu_name"]))
        pen = sig.penalty_ms(c)
        lms = sig.lte_ms(c)
        rms = sig.ru_ms(c)
        cb = sig.country_bonus_ms(c)
        adj = pen + lms + rms - cb
        print("ADJ|%d|adjust=%s|penalty=%s|lte=%s|ru=%s|cb=%s"
              % (i, repr(adj), repr(pen), repr(lms), repr(rms), repr(cb)))
        dead = sig.lte.is_dead(c, e["ip"])
        print("FLAGS|%d|rkn=%s|blocked=%s|pinned=%s|night=%s|dead=%s"
              % (i, e["rkn"], sig.blocked(c), sig.is_lte_pinned(c),
                 sig.is_night_survivor(c), dead))

    keep, dropped = sig.drop_blocked(configs)
    keep2, dropped2 = sig.drop_lte_dead(keep)
    print("DROP|keep=%d|dropped=%d|keep_lte=%d|dropped_lte=%d"
          % (len(keep), len(dropped), len(keep2), len(dropped2)))

    sig.write_country_report(out_country)


if __name__ == "__main__":
    main()
