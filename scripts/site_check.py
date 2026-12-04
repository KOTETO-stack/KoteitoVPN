#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
site_check.py

Версия 1 — проверка, какие сайты РЕАЛЬНО открываются ЧЕРЕЗ серверы готовых подписок.

Зачем: подписки собираются по пингу и доступности из РФ, но ping_test проверяет
только generate_204 (сайт-заглушку). Здесь каждый сервер финальных подписок
проверяется настоящими HTTPS-запросами к claude.com/claude.ai, chatgpt.com и
youtube.com через его локальный SOCKS-порт.

Как работает (по образцу этапа 2 в ping_test.py):
 - серверы берутся из output/subscription_readable.txt, subscription_cellular_readable.txt
   и subscription_ai_readable.txt (в этом порядке, без повторов адресов);
 - каждый URI превращается в outbound sing-box (ping_test.build_outbound — то же ядро,
   что у Karing/Hiddify); неподдерживаемые (xhttp и т.п.) пропускаются;
 - sing-box запускается пачками по BATCH_SIZE серверов, у каждого свой SOCKS-порт;
 - через каждый порт делается HTTPS-запрос к каждому сайту; ответ 200/204/301/302 —
   «сайт открывается», 403 и ошибки соединения — «нет» (403 от Cloudflare означает,
   что датацентровый IP заблокирован сайтом, для ИИ это тоже «не работает»);
 - результат пишется в output/site_reach.json
     {"updated": ..., "sites": [...], "results": {"host:port": {"claude": true, ...}}}
   и читаемую сводку output/site_reach_readable.txt;
 - build_subscription.py на СЛЕДУЮЩЕМ запуске читает site_reach.json и поднимает
   серверы, через которые открывается claude/chatgpt, вверху ИИ-подписки.

Ограничения и страховки:
 - любая ошибка сайт/сервер не роняет сборку: скрипт всегда завершается с кодом 0;
 - максимум серверов SITE_CAP, таймаут запроса SITE_TIMEOUT секунд;
 - sing-box должен быть установлен (в build_subscription.yml он ставится шагом выше);
   если его нет, скрипт пишет, что проверка пропущена, и не перезаписывает старый файл.
"""
import concurrent.futures as cf
import json
import os
import sys
import time
import urllib.parse
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ping_test  # noqa: E402  (build_outbound, start_singbox, stop_singbox, fetch_via_socks)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.path.join(BASE_DIR, "..", "output")
OUT_JSON = os.path.join(OUT_DIR, "site_reach.json")
OUT_READABLE = os.path.join(OUT_DIR, "site_reach_readable.txt")

INPUT_FILES = [
    ("основная", os.path.join(OUT_DIR, "subscription_readable.txt")),
    ("сотовая", os.path.join(OUT_DIR, "subscription_cellular_readable.txt")),
    ("ИИ", os.path.join(OUT_DIR, "subscription_ai_readable.txt")),
]

# (ключ в json, хост, путь). claude считается открывшимся, если ответил хотя бы один домен.
SITES = [
    ("claude", "claude.com", "/"),
    ("claude", "claude.ai", "/"),
    ("chatgpt", "chatgpt.com", "/"),
    ("youtube", "www.youtube.com", "/"),
]
SITE_KEYS = ("claude", "chatgpt", "youtube")
OK_STATUSES = (200, 204, 301, 302)

SITE_CAP = 220             # максимум серверов за один запуск
BATCH_SIZE = 80            # серверов в одном запуске sing-box
WORKERS = 16               # параллельных проверок внутри пачки
SITE_TIMEOUT = 8.0         # таймаут одного запроса, сек
BASE_PORT = 26000          # локальные SOCKS-порты (в ping_test заняты 21000+)


def read_uris(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return [l.strip() for l in f if "://" in l]
    except OSError:
        return []


def addr_key(raw):
    try:
        u = urllib.parse.urlparse(raw)
        if not u.hostname or not u.port:
            return None
        return "%s:%d" % (u.hostname.lower(), u.port)
    except ValueError:
        return None


def uri_name(raw):
    try:
        u = urllib.parse.urlparse(raw)
        return urllib.parse.unquote(u.fragment or "").strip()
    except ValueError:
        return ""


def load_servers():
    """[(ключ host:port, raw, метка списка)] без повторов адресов, с потолком SITE_CAP."""
    seen, out = set(), []
    for label, path in INPUT_FILES:
        for raw in read_uris(path):
            key = addr_key(raw)
            if not key or key in seen:
                continue
            seen.add(key)
            out.append((key, raw, label))
            if len(out) >= SITE_CAP:
                return out
    return out


def check_site(port, host, path):
    try:
        r = ping_test.fetch_via_socks(port, host, path, SITE_TIMEOUT)
        return r.get("status") in OK_STATUSES
    except Exception:
        return False


def check_server(port):
    """-> {ключ_сайта: bool} для одного сервера (его SOCKS-порт)."""
    res = {k: False for k in SITE_KEYS}
    for key, host, path in SITES:
        if check_site(port, host, path):
            res[key] = True
    return res


def process_batch(batch, base_port, results, labels, names):
    """batch: [(key, raw, label)]. Итоги пишутся в results/labels/names. -> сколько проверено."""
    entries = []
    for key, raw, _label in batch:
        try:
            u = urllib.parse.urlparse(raw)
            host, port_srv = (u.hostname or "").lower(), u.port
        except ValueError:
            continue
        if not host or not port_srv:
            continue
        entry = {"raw": raw, "host": host, "port": port_srv}
        ob = ping_test.build_outbound(entry)
        if ob:
            entries.append((key, ob))
    if not entries:
        return 0
    proc, files, err = ping_test.start_singbox(entries, base_port)
    if proc is None:
        print("  sing-box не запустился для пачки из %d серверов: %s" % (len(entries), (err or "")[:200]))
        return 0
    try:
        def worker(i):
            key, _ob = entries[i]      # порты в start_singbox назначаются по порядку: in-i -> out-i
            return key, check_server(base_port + i)

        with cf.ThreadPoolExecutor(max_workers=WORKERS) as ex:
            for key, res in ex.map(worker, range(len(entries))):
                results[key] = res
                raw = next(b[1] for b in batch if b[0] == key)
                labels[key] = next(b[2] for b in batch if b[0] == key)
                names[key] = uri_name(raw)
        return len(entries)
    finally:
        ping_test.stop_singbox(proc, files)


def write_outputs(results, labels, names):
    os.makedirs(OUT_DIR, exist_ok=True)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    data = {"updated": now, "sites": list(SITE_KEYS), "results": results}
    with open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)

    lines = ["# Проверка сайтов через серверы подписок, обновлено %s" % now,
             "# Формат: claude | chatgpt | youtube | список | название | host:port",
             "# + = открывается, - = нет", ""]
    for key, res in sorted(results.items()):
        mark = lambda k: "+" if res.get(k) else "-"
        lines.append("%s %s %s | %s | %s | %s" % (
            mark("claude"), mark("chatgpt"), mark("youtube"),
            labels.get(key, ""), names.get(key, ""), key))
    with open(OUT_READABLE, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("Результат записан: %s (%d серверов)" % (OUT_JSON, len(results)))


def main():
    if not os.path.exists(ping_test.SINGBOX_BIN):
        print("sing-box не найден (%s) — проверка сайтов пропущена." % ping_test.SINGBOX_BIN)
        return
    servers = load_servers()
    if not servers:
        print("Подписки пусты — проверять нечего.")
        return
    print("Проверка сайтов (%s) через %d серверов..." % (", ".join(SITE_KEYS), len(servers)))
    results, labels, names = {}, {}, {}
    total = 0
    started = time.time()
    for i in range(0, len(servers), BATCH_SIZE):
        batch = servers[i:i + BATCH_SIZE]
        done = process_batch(batch, BASE_PORT, results, labels, names)
        total += done
        print("  пачка %d-%d: проверено %d (прошло %.0f сек)" % (i, i + len(batch), done, time.time() - started))
    if not total:
        print("Ни один сервер не удалось проверить, старый site_reach.json не перезаписан.")
        return
    ok_claude = sum(1 for r in results.values() if r.get("claude"))
    ok_yt = sum(1 for r in results.values() if r.get("youtube"))
    print("Итог: claude/chatgpt открывается через %d из %d серверов, youtube через %d." % (
        ok_claude, total, ok_yt))
    write_outputs(results, labels, names)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("site_check: непредвиденная ошибка (%s), сборка не падает." % e)
