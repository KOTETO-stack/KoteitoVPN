#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
xray_mask.py
uTLS fingerprint (fp=chrome) для vless/trojan с TLS или Reality, если fp не задан.
Ничего больше в ссылке не меняется: SNI, path, host и остальные параметры задаёт
сервер, подмена ломает рабочие серверы.
Результат: masked_configs.json
"""
import json
import os
import urllib.parse

IN_FILE = os.path.join(os.path.dirname(__file__), "..", "geo_configs.json")
OUT_FILE = os.path.join(os.path.dirname(__file__), "..", "masked_configs.json")


def mask_uri(raw: str) -> str:
    proto, rest = raw.split("://", 1)
    remark = ""
    if "#" in rest:
        rest, remark = rest.split("#", 1)

    if "?" in rest:
        head, query_str = rest.split("?", 1)
    else:
        head, query_str = rest, ""

    params = dict(urllib.parse.parse_qsl(query_str, keep_blank_values=True))

    proto_l = proto.lower()
    security = params.get("security", "").lower()
    has_utls = proto_l != "hysteria2" and proto_l != "hy2" and (
        security in ("tls", "reality") or proto_l == "trojan"
    )

    if has_utls and "fp" not in params:
        params["fp"] = "chrome"

    new_query = urllib.parse.urlencode(params, safe=":/")
    new_rest = head + ("?" + new_query if new_query else "")
    return f"{proto}://{new_rest}#{remark}" if remark else f"{proto}://{new_rest}"


def main():
    try:
        with open(IN_FILE, "r", encoding="utf-8") as f:
            configs = json.load(f)
    except Exception as e:
        # вход отсутствует или битый: не роняем сборку, отдаём пустой список дальше по цепочке
        print(f"geo_configs.json не читается ({e}), маскировка пропущена, на выходе пустой список")
        configs = []
        with open(OUT_FILE, "w", encoding="utf-8") as f:
            json.dump(configs, f, ensure_ascii=False, indent=2)
        return

    for c in configs:
        try:
            c["raw"] = mask_uri(c["raw"])
        except Exception:
            pass

    with open(OUT_FILE, "w", encoding="utf-8") as f:
        json.dump(configs, f, ensure_ascii=False, indent=2)

    print(f"Замаскировано конфигов: {len(configs)}")


if __name__ == "__main__":
    main()
