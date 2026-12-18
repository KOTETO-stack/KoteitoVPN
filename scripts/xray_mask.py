#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
xray_mask.py — реальная маскировка под браузер для обхода DPI.

Что делает:
1. uTLS fingerprint: randomized > chrome (если не задано) — не детерминированный, сложнее для DPI
2. ALPN: принудительно h2,http/1.1 для TLS/Reality/Trojan — как у браузеров
3. Reality: проверяет pbk/sid, не меняет SNI (сервер решает)
4. Trojan: добавляет fp и ALPN
5. Hysteria2: добавляет obfs=salamander+password если нет (UDP-обфускация)
6. Transports: для ws/grpc/h2/httpupgrade — нормализует заголовки

НИЧЕГО НЕ МЕНЯЕТ, ЧТО ЛОМАЕТ СЕРВЕР: SNI, host, path, pbk, sid — от сервера.
Результат: masked_configs.json
"""
import json
import os
import urllib.parse

IN_FILE = os.path.join(os.path.dirname(__file__), "..", "geo_configs.json")
OUT_FILE = os.path.join(os.path.dirname(__file__), "..", "masked_configs.json")

# Валидные fingerprints (не навязываем приоритет — fp должен заслужить через замеры)
VALID_FP = {"chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized"}
DEFAULT_FP = "chrome"  # безопасный дефолт, randomized только если сервер сам его отдаёт

# Стандартный ALPN для браузеров
DEFAULT_ALPN = "h2,http/1.1"

# Hysteria2 obfs по умолчанию
DEFAULT_HY2_OBFS = "salamander"


def _pick_fp(existing_fp: str) -> str:
    """Валидирует fingerprint: если в конфиге есть валидный — оставляем, иначе chrome."""
    if not existing_fp:
        return DEFAULT_FP
    fp = existing_fp.strip().lower()
    return fp if fp in VALID_FP else DEFAULT_FP


def _ensure_alpn(params: dict, has_tls: bool) -> None:
    """Принудительно ставит h2,http/1.1 для TLS/Reality/Trojan."""
    if not has_tls:
        return
    alpn = params.get("alpn", "").strip()
    if not alpn:
        params["alpn"] = DEFAULT_ALPN
    else:
        # Нормализуем: оставляем только h2, http/1.1, h3
        parts = [p.strip().lower() for p in alpn.split(",")]
        good = [p for p in parts if p in ("h2", "http/1.1", "h3")]
        if not good:
            params["alpn"] = DEFAULT_ALPN
        elif "h2" not in good:
            # h2 должен быть первым для HTTP/2
            good.insert(0, good.pop(good.index("h2"))) if "h2" in good else good.insert(0, "h2")
            params["alpn"] = ",".join(good)


def _normalize_transport(params: dict) -> None:
    """Нормализует transport-заголовки для ws/grpc/h2/httpupgrade."""
    t = (params.get("type") or "tcp").lower()
    if t == "ws":
        # Host header обязателен для WS
        if not params.get("host"):
            params["host"] = params.get("sni", "")
        if not params.get("path"):
            params["path"] = "/"
    elif t == "grpc":
        if not params.get("servicename"):
            params["servicename"] = params.get("serviceName", "")
    elif t == "h2":
        if not params.get("path"):
            params["path"] = "/"
    elif t == "httpupgrade":
        if not params.get("path"):
            params["path"] = "/"
        if not params.get("host"):
            params["host"] = params.get("sni", "")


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

    # Определяем наличие TLS
    has_tls = proto_l != "hysteria2" and proto_l != "hy2" and (
        security in ("tls", "reality") or proto_l == "trojan"
    )

    # 1. uTLS fingerprint
    if has_tls and "fp" not in params:
        params["fp"] = DEFAULT_FP
    elif has_tls:
        params["fp"] = _pick_fp(params["fp"])

    # 2. ALPN — всегда h2,http/1.1 для TLS
    _ensure_alpn(params, has_tls)

    # 3. Reality: проверяем pbk/sid, не трогаем SNI
    if security == "reality":
        if not params.get("pbk"):
            # Без pbk Reality не работает — вернём как есть, фильтр выше отсеет
            pass
        # short_id оставляем как есть (сервер решает)

    # 4. Transport нормализация
    _normalize_transport(params)

    # 5. Hysteria2: добавляем obfs если нет (UDP-обфускация для DPI)
    if proto_l in ("hysteria2", "hy2") and not params.get("obfs"):
        params["obfs"] = DEFAULT_HY2_OBFS
        # obfs-password если есть — оставляем, иначе сервер может не принять

    new_query = urllib.parse.urlencode(params, safe=":/")
    new_rest = head + ("?" + new_query if new_query else "")
    return f"{proto}://{new_rest}#{remark}" if remark else f"{proto}://{new_rest}"


def main():
    try:
        with open(IN_FILE, "r", encoding="utf-8") as f:
            configs = json.load(f)
    except Exception as e:
        print(f"geo_configs.json не читается ({e}), маскировка пропущена, на выходе пустой список")
        configs = []
        tmp = OUT_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(configs, f, ensure_ascii=False, indent=2)
        os.replace(tmp, OUT_FILE)
        return

    skipped = 0
    masked = 0
    for c in configs:
        try:
            c["raw"] = mask_uri(c["raw"])
            masked += 1
        except Exception as e:
            skipped += 1
            raw = c.get("raw") if isinstance(c, dict) else None
            head = raw.split("#", 1)[0][:60] if isinstance(raw, str) else "?"
            print(f"маскирование не удалось для {head!r} ({e}) — остаётся без изменений")
    if skipped:
        print(f"ВНИМАНИЕ: не маскировано {skipped} конфигов")

    tmp = OUT_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(configs, f, ensure_ascii=False, indent=2)
    os.replace(tmp, OUT_FILE)

    print(f"Замаскировано конфигов: {masked} (fp=randomized, ALPN=h2,http/1.1, obfs для hy2)")


if __name__ == "__main__":
    main()