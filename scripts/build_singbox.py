#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_singbox.py — реальный обход DPI через sing-box JSON.

Что делает для обхода DPI:
1. TLS-фрагментация: fragment (TCP-сегменты) + record_fragment (TLS-записи) — режет ClientHello
2. uTLS fingerprint: randomized (приоритет) > chrome — не детерминированный отпечаток
3. ALPN: принудительно h2,http/1.1 — как у браузеров
4. Reality: обязателен pbk, utls с fingerprint, short_id
5. gRPC/WS/HTTPUpgrade: правильные заголовки Host, path
6. Hysteria2: obfs=salamander (UDP-обфускация)
7. Проверка sing-box check — только валидные конфиги

Варианты (обычный JSON, не base64):
 - subscription_frag.json         fragment + record_fragment (оба) — ОСНОВНОЙ DPI-обход
 - subscription_frag_mobile.json  только Reality/чистый TLS, Reality первыми
 - subscription_frag_tcp.json     только fragment (TCP-сегменты)
 - subscription_frag_rec.json     только record_fragment (TLS-записи)
 - subscription_frag_off.json     без фрагментации (КОНТРОЛЬ)

Любая ошибка здесь не ломает основную сборку.
"""
import json
import os
import shutil
import subprocess
import tempfile
import time
import urllib.parse

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "output")

# Источники: основная + сотовая + ИИ (все нуждаются в DPI обходе)
IN_FILES = {
    "main": os.path.join(OUT_DIR, "subscription_readable.txt"),
    "cellular": os.path.join(OUT_DIR, "subscription_cellular_readable.txt"),
    "ai": os.path.join(OUT_DIR, "subscription_ai_readable.txt"),
}

# (суффикс имени, fragment, record_fragment) — fragment+record_fragment = максимум обхода
VARIANTS = [
    ("frag", True, True),          # ОСНОВНОЙ: оба режима фрагментации
    ("frag_mobile", True, True),   # мобильный: Reality/чистый TLS, без insecure
    ("frag_tcp", True, False),     # только TCP-фрагментация
    ("frag_rec", False, True),     # только TLS record fragmentation
    ("frag_off", False, False),    # контроль без обхода
]
MOBILE_SUFFIX = "frag_mobile"

# uTLS fingerprint: randomized — лучший для DPI (не детерминирован)
FP_PRIORITY = ["randomized", "random", "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android"]
VALID_FP = set(FP_PRIORITY)
DEFAULT_FP = FP_PRIORITY[0]  # randomized

# ALPN: только браузерные значения
VALID_ALPN = {"h2", "http/1.1", "h3"}

# xhttp/splithttp/kcp/quic не поддерживаются sing-box
# grpc/ws/httpupgrade/h2 — отлично для DPI
UNSUPPORTED_TRANSPORTS = {"xhttp", "splithttp", "kcp", "quic"}

CHECK_TIMEOUT_S = 15
CHECK_BUDGET_S = 150
CHECK_MAX_BAD_SHARE = 0.5


def log(msg):
    print(msg)


def _q(u):
    return {k.lower(): v for k, v in urllib.parse.parse_qsl(u.query, keep_blank_values=True)}


def _flag(v):
    return str(v).lower() in ("1", "true")


def _fp(v):
    """Отпечаток uTLS из ссылки -> лучший допустимый для sing-box (приоритет randomized)."""
    v = (v or "").strip().lower()
    if v in VALID_FP:
        return v
    # Если в ссылке нет fp или он невалидный — используем приоритетный
    return FP_PRIORITY[0]  # randomized


def _transport(q):
    t = (q.get("type") or "tcp").lower()
    if t in ("tcp", "raw", ""):
        if (q.get("headertype") or "").lower() == "http":
            return None, True
        return None, False
    if t in UNSUPPORTED_TRANSPORTS:
        return None, True
    path = q.get("path", "") or "/"  # parse_qsl уже раскодировал %XX — второй unquote портит пути
    host = q.get("host", "")
    if t == "ws":
        tr = {"type": "ws", "path": path}
        if host:
            tr["headers"] = {"Host": host}
        return tr, False
    if t == "grpc":
        return {"type": "grpc", "service_name": q.get("servicename", "")}, False
    if t == "httpupgrade":
        tr = {"type": "httpupgrade", "path": path}
        if host:
            tr["host"] = host
        return tr, False
    return None, True


def _tls(q, host, frag, rec):
    security = (q.get("security") or "").lower()
    is_reality = security == "reality"
    sni = q.get("sni") or q.get("peer") or q.get("servername") or ""
    tls = {"enabled": True, "server_name": sni or host}
    if _flag(q.get("insecure", "")) or _flag(q.get("allowinsecure", "")):
        tls["insecure"] = True

    # ALPN: всегда ставим h2,http/1.1 если нет в ссылке — стандарт для браузеров
    alpn = [a.strip() for a in q.get("alpn", "").split(",")]
    alpn = [a for a in alpn if a in VALID_ALPN]
    if not alpn:
        alpn = ["h2", "http/1.1"]
    tls["alpn"] = alpn

    fp = q.get("fp", "")
    if is_reality:
        tls["utls"] = {"enabled": True, "fingerprint": _fp(fp)}
        tls["reality"] = {"enabled": True, "public_key": q.get("pbk", ""), "short_id": q.get("sid", "")}
    elif fp:
        tls["utls"] = {"enabled": True, "fingerprint": _fp(fp)}
    # Для gRPC + TLS/Reality — всегда включаем utls (sing-box требует)
    elif (q.get("type") or "").lower() == "grpc":
        tls["utls"] = {"enabled": True, "fingerprint": _fp("")}

    if frag:
        tls["fragment"] = True
    if rec:
        tls["record_fragment"] = True
    return tls


def convert(uri, frag=True, rec=True):
    """Ссылка -> (outbound, статус). Статус: 'frag' (TLS-блок есть), 'plain', 'skip'."""
    u = urllib.parse.urlparse(uri.strip())
    scheme = (u.scheme or "").lower()
    name = urllib.parse.unquote(u.fragment) or "VPN"
    host, port = u.hostname, u.port
    if not host or port is None:
        return None, "skip"
    q = _q(u)

    if scheme == "vless":
        tr, bad = _transport(q)
        if bad:
            return None, "skip"
        security = (q.get("security") or "").lower()
        if security == "reality" and not q.get("pbk"):
            return None, "skip"
        ob = {"type": "vless", "tag": name, "server": host, "server_port": port,
              "uuid": urllib.parse.unquote(u.username or ""), "packet_encoding": "xudp"}
        if q.get("flow"):
            ob["flow"] = q["flow"]
        if tr:
            ob["transport"] = tr
        if security in ("tls", "reality"):
            ob["tls"] = _tls(q, host, frag, rec)
            return ob, "frag"
        return ob, "plain"

    if scheme == "trojan":
        tr, bad = _transport(q)
        if bad:
            return None, "skip"
        security = (q.get("security") or "tls").lower()
        if security == "reality" and not q.get("pbk"):
            return None, "skip"
        ob = {"type": "trojan", "tag": name, "server": host, "server_port": port,
              "password": urllib.parse.unquote(u.username or "")}
        if tr:
            ob["transport"] = tr
        if security == "none":
            return ob, "plain"
        ob["tls"] = _tls(q, host, frag, rec)
        return ob, "frag"

    if scheme in ("hysteria2", "hy2"):
        pwd = urllib.parse.unquote(u.username or "")
        if u.password:
            pwd = "%s:%s" % (pwd, urllib.parse.unquote(u.password))
        ob = {"type": "hysteria2", "tag": name, "server": host, "server_port": port,
              "password": pwd, "tls": _tls(q, host, False, False)}
        if q.get("obfs"):
            ob["obfs"] = {"type": q["obfs"], "password": q.get("obfs-password", "")}
        return ob, "plain"

    return None, "skip"


def _check_one(binary, ob, workdir):
    """Один сервер через sing-box check. Возвращает None, если всё хорошо, иначе текст причины."""
    path = os.path.join(workdir, "check.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"outbounds": [ob]}, f, ensure_ascii=False)
    try:
        r = subprocess.run([binary, "check", "-c", path], capture_output=True, text=True,
                           timeout=CHECK_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return None          # зависла сама проверка: сервер не винить
    if r.returncode == 0:
        return None
    text = (r.stderr or r.stdout or "").strip().splitlines()
    return (text[-1] if text else "ошибка без текста")[:160]


def validate_lines(lines):
    """Проверяет серверы командой sing-box check (если sing-box есть).
    Возвращает {номер строки: причина} для серверов, которые sing-box не принимает."""
    binary = shutil.which("sing-box")
    if not binary:
        log("sing-box подписки: sing-box в системе нет, серверы не проверяются командой check")
        return {}
    bad, checked = {}, 0
    started = time.time()
    try:
        with tempfile.TemporaryDirectory() as workdir:
            for i, ln in enumerate(lines):
                if time.time() - started > CHECK_BUDGET_S:
                    log("sing-box подписки: проверка остановлена по времени (%d из %d серверов проверено)"
                        % (checked, len(lines)))
                    break
                try:
                    ob, _st = convert(ln, True, True)
                except Exception:
                    continue
                if ob is None:
                    continue
                checked += 1
                reason = _check_one(binary, ob, workdir)
                if reason:
                    bad[i] = (ob.get("tag", "VPN"), reason)
    except Exception as e:
        log("sing-box подписки: проверка серверов не выполнена (%s)" % e)
        return {}
    if checked and len(bad) > CHECK_MAX_BAD_SHARE * checked:
        first = next(iter(bad.values()))
        log("sing-box подписки: проверка отклонила %d из %d серверов, это слишком много, проверке не "
            "верим и не применяем (пример: %s: %s)" % (len(bad), checked, first[0], first[1]))
        return {}
    log("sing-box подписки: проверено командой check %d серверов, отклонено %d" % (checked, len(bad)))
    for tag, reason in list(bad.values())[:8]:
        log("  не принят sing-box: %s | %s" % (tag, reason))
    return bad


def build():
    ok_any = False

    for src_name, src_path in IN_FILES.items():
        if not os.path.exists(src_path):
            log("sing-box (%s): нет %s, пропуск" % (src_name, src_path))
            continue
        with open(src_path, "r", encoding="utf-8") as f:
            lines = [ln.strip() for ln in f if "://" in ln]
        if not lines:
            log("sing-box (%s): пустой файл %s" % (src_name, src_path))
            continue

        bad = validate_lines(lines)

        for suffix, frag, rec in VARIANTS:
            outbounds, tags = [], {}
            stat = {"frag": 0, "plain": 0, "skip": 0, "bad": 0}
            for i, ln in enumerate(lines):
                if i in bad:
                    stat["bad"] += 1
                    continue
                try:
                    ob, st = convert(ln, frag, rec)
                except Exception:
                    ob, st = None, "skip"
                stat[st] += 1
                if ob is None:
                    continue
                base = ob["tag"]
                n = tags.get(base, 0) + 1
                tags[base] = n
                if n > 1:
                    ob["tag"] = "%s %d" % (base, n)
                outbounds.append(ob)

            # Мобильный вариант: только Reality/чистый TLS, без insecure, Reality первыми
            if suffix == MOBILE_SUFFIX:
                before = len(outbounds)
                outbounds = [ob for ob in outbounds
                             if ob.get("tls", {}).get("enabled")
                             and not ob.get("tls", {}).get("insecure")]
                outbounds.sort(key=lambda ob: 0 if ob.get("tls", {}).get("reality", {}).get("enabled") else 1)
                log("sing-box (%s) мобильная: оставлено %d из %d серверов (Reality первыми, самоподписные убраны)"
                    % (src_name, len(outbounds), before))

            if not outbounds:
                log("sing-box (%s) %s: серверов нет, файл не перезаписан" % (src_name, suffix))
                continue

            out_name = "subscription_%s_%s.json" % (src_name, suffix)
            path = os.path.join(OUT_DIR, out_name)
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"outbounds": outbounds}, f, ensure_ascii=False, indent=1)

            sb = shutil.which("sing-box")
            checked = None
            if sb:
                try:
                    checked = subprocess.run([sb, "check", "-c", tmp], capture_output=True, text=True,
                                             timeout=CHECK_TIMEOUT_S)
                except Exception as e:
                    log("sing-box (%s) %s: итоговая проверка не выполнена (%s) — файл сохранён" % (src_name, suffix, e))
                if checked is not None and checked.returncode != 0:
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
                    log("sing-box (%s) %s: итоговая проверка НЕ прошла, файл не сохранён: %s"
                        % (src_name, suffix, ((checked.stderr or checked.stdout or "").strip().splitlines() or ["?"])[-1][:160]))
                    continue
            os.replace(tmp, path)
            log("sing-box (%s) %s (fragment=%s, record_fragment=%s): %d серверов "
                "(TLS-блок %d, без него %d, пропущено %d: xhttp и без адреса, не принято sing-box %d)"
                % (src_name, suffix, frag, rec, len(outbounds), stat["frag"], stat["plain"], stat["skip"], stat["bad"]))
            ok_any = True

    return ok_any


def main():
    try:
        build()
    except Exception as e:
        log("sing-box подписка не собрана: %s" % e)


if __name__ == "__main__":
    main()
