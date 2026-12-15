#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
lte_bot.py
Телеграм-бот для замеров на мобильной сети. Ты пишешь боту, какие серверы зелёные и какие
красные, он сам дописывает lte_results.txt и чистит старое. Бот не висит на сервере:
workflow lte_bot.yml раз в 5 минут забирает новые сообщения (getUpdates), правит файлы,
коммитит их и только после этого отвечает.

Два режима запуска:
  python scripts/lte_bot.py process   забрать сообщения, обновить файлы, подготовить ответы
  python scripts/lte_bot.py send      отправить подготовленные ответы (после успешного коммита)

Секреты: LTE_BOT_TOKEN (токен нового бота от @BotFather) и TELEGRAM_CHAT_ID (твой id, уже есть;
можно задать отдельный LTE_BOT_ALLOWED со списком id через запятую). Сообщения от других людей
игнорируются, кроме команды /start или /id: на неё бот отвечает id отправителя.

Откуда берутся сообщения:
  Режим Worker (основной). Cloudflare Worker принимает webhook Telegram и сразу запускает workflow,
  передавая сообщение в переменной окружения LTE_UPDATE (JSON одного update). Ответ приходит
  в конце запуска, обычно за минуту. Повторно пришедший update (по update_id) пропускается.
  Режим опроса (основной с 09.12.2026). Без LTE_UPDATE бот сам забирает сообщения через
  getUpdates каждые 5 минут (cron в lte_bot.yml). Worker не нужен: если на боте остался
  его webhook, Telegram отвечает 409 — бот снимает webhook (deleteWebhook) и повторяет
  getUpdates автоматически. Чтобы вернуть режим Worker — закомментируй schedule в lte_bot.yml.

Что понимает (одна строка = один сервер, можно присылать несколько строк в одном сообщении):
  з 45.145.43.151:443 86        зелёный сервер по адресу, число = мс (необязательно)
  к 94.183.206.83:2087          красный сервер по адресу
  з Германия Оффенбах 86        то же по названию из Karing (бот ищет его в подписках)
  к США Чикаго #2               #1 или #2 ограничивает поиск первой или второй подпиской
  остальные красные #1          все серверы подписки 1, которых нет среди зелёных в этом сообщении
Буквы цвета: з, g, + для зелёного; к, r, - для красного.

JSON из Karing (скопированный сервер целиком, поля server, server_port, tag, type, latency):
  з                             одинокое слово з или к в строке перед JSON задаёт цвет
  { "server": "...", "server_port": 443, "latency": "106", ... }
  Метка действует на все JSON ниже, пока не встретится другая. Без метки цвет берётся по latency:
  есть число больше нуля = зелёный, пусто или 0 = красный (бот скажет об этом в ответе).

Что попадает в файл. Всегда: адрес, порт, название, тип, мс. Дополнительно, в конце описания после
« | », неприватные признаки сервера в виде ключ=значение: sni, fp (отпечаток), flow, sec (защита:
reality, tls или none), tr (транспорт: tcp, ws, grpc и т. д.), host (заголовок Host для ws и подобных),
alpn, ins=1 (insecure), obfs (тип обфускации hy2). Признаки берутся из JSON Karing, а если JSON нет
(строка «з адрес:порт», «з название», «остальные красные»), из ссылки этого сервера в текущих
подписках. Uuid, пароли, ключи Reality, short_id, имя сервиса grpc и пути в файл НЕ попадают.
Команды: /help, /last [N], /stats, /undo (убрать записи последнего сообщения), /clean.

Чистка: у каждого сервера хранятся только последние KEEP_PER_SERVER замеров, записи старше
MAX_AGE_DAYS дней (если дату можно прочитать из метки) удаляются. Удалённое не пропадает, а
дописывается в data/lte_results_archive.txt.
"""
import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RESULTS = os.path.join(ROOT, "lte_results.txt")
ARCHIVE = os.path.join(ROOT, "data", "lte_results_archive.txt")
STATE_FILE = os.path.join(ROOT, "data", "lte_bot_state.json")
OUTBOX = os.path.join(ROOT, ".cache", "lte_bot_outbox.json")
OUT_DIR = os.path.join(ROOT, "output")
REPORTS_FILE = os.path.join(OUT_DIR, "server_reports.json")  # общая база подтверждений (тот же формат, что у основного бота)
DASHES = "-\u2013\u2014\u2212"          # виды дефисов для «-название = не работает»
WORKS_RE = re.compile(r"работает", re.IGNORECASE)

KEEP_PER_SERVER = 3          # сколько последних замеров хранить у каждого сервера
MAX_AGE_DAYS = 30            # записи старше удаляются (если в метке есть читаемая дата)
ARCHIVE_MAX_LINES = 5000     # архив длиннее этого обрезается с начала
TZ = timezone(timedelta(hours=3))   # время в метках: Москва
MAX_AMBIGUOUS_SHOWN = 6
RECENT_GREEN_HOURS = 12      # «остальные красные» не трогает серверы, зелёные за последние столько часов
SAVE_FEATURES = True         # писать признаки сервера (sni, fp, flow, sec, tr ...) в описание; False = как раньше
FEATURE_SEP = " | "          # отделяет признаки от названия в описании

# порядок, в котором признаки пишутся в файл (только неприватные)
FEATURE_ORDER = ("sni", "fp", "flow", "sec", "tr", "host", "alpn", "ins", "obfs")

GREEN_WORDS = {"з", "g", "+", "зел", "зелёный", "зеленый", "green", "ok", "ок"}
RED_WORDS = {"к", "r", "-", "кр", "красный", "red"}
FRAG_GREEN_WORDS = {"ф", "f", "фрагм", "фрагмент", "frag"}   # зелёный с фрагментацией
FRAG_RED_WORDS = {"х", "x", "хфрагм", "хфрагмент", "xfrag"}  # красный с фрагментацией

HELP_SHORT = (
    "\u0428\u043f\u0430\u0440\u0433\u0430\u043b\u043a\u0430 \u0437\u0430\u043c\u0435\u0440\u043e\u0432:\n\n"
    "\u0437 \u0430\u0434\u0440\u0435\u0441:\u043f\u043e\u0440\u0442 \u2014 \u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442 (\u0437\u0435\u043b\u0451\u043d\u044b\u0439)\n"
    "\u043a \u0430\u0434\u0440\u0435\u0441:\u043f\u043e\u0440\u0442 \u2014 \u043d\u0435 \u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442 (\u043a\u0440\u0430\u0441\u043d\u044b\u0439)\n"
    "\u0444 / \u0445 \u2014 \u0442\u043e \u0436\u0435 \u0441\u0430\u043c\u043e\u0435, \u043d\u043e \u0441 \u0444\u0440\u0430\u0433\u043c\u0435\u043d\u0442\u0430\u0446\u0438\u0435\u0439 (\u0438\u0437 frag-\u043f\u043e\u0434\u043f\u0438\u0441\u043a\u0438)\n\n"
    "JSON \u0441\u0435\u0440\u0432\u0435\u0440\u0430 \u0438\u0437 Karing \u043c\u043e\u0436\u043d\u043e \u043f\u0440\u043e\u0441\u0442\u043e \u0432\u0441\u0442\u0430\u0432\u0438\u0442\u044c \u0431\u0435\u0437 \u043c\u0435\u0442\u043a\u0438 \u2014 \u0446\u0432\u0435\u0442 \u044f \u043e\u043f\u0440\u0435\u0434\u0435\u043b\u044e \u0441\u0430\u043c: "
    "\u0435\u0441\u0442\u044c \u0447\u0438\u0441\u043b\u043e (\u043f\u0438\u043d\u0433) \u2014 \u0437\u0435\u043b\u0451\u043d\u044b\u0439, \u043f\u0443\u0441\u0442\u043e \u0438\u043b\u0438 0 \u2014 \u043a\u0440\u0430\u0441\u043d\u044b\u0439.\n\n"
    "\u041c\u043e\u0436\u043d\u043e \u043f\u043e \u043d\u0430\u0437\u0432\u0430\u043d\u0438\u044e: \u00ab\u0437 \u0413\u0435\u0440\u043c\u0430\u043d\u0438\u044f \u0424\u0440\u0430\u043d\u043a\u0444\u0443\u0440\u0442\u00bb, \u00ab\u043a \u0421\u0428\u0410 \u0427\u0438\u043a\u0430\u0433\u043e #2\u00bb.\n"
    "\u041a\u043e\u043c\u0430\u043d\u0434\u044b: /stats \u0441\u0432\u043e\u0434\u043a\u0430, /last \u043f\u043e\u0441\u043b\u0435\u0434\u043d\u0438\u0435, /undo \u043e\u0442\u043c\u0435\u043d\u0438\u0442\u044c, /clean \u043f\u043e\u0447\u0438\u0441\u0442\u0438\u0442\u044c.\n"
    "\u041f\u043e\u043b\u043d\u044b\u0439 \u0444\u043e\u0440\u043c\u0430\u0442: \u00ab/help \u0432\u0441\u0451\u00bb. \u041e\u0442\u0432\u0435\u0442 \u2014 \u0432 \u0442\u0435\u0447\u0435\u043d\u0438\u0435 5-15 \u043c\u0438\u043d\u0443\u0442.\n"
)

HELP = (
    "Пиши замеры строками, одна строка = один сервер:\n\n"
    "з 45.145.43.151:443 86   (зелёный, адрес, мс по желанию)\n"
    "к 94.183.206.83:2087      (красный)\n"
    "ф 45.145.43.151:443 86    (зелёный С ФРАГМЕНТАЦИЕЙ, из frag-подписки)\n"
    "х 94.183.206.83:2087      (красный с фрагментацией)\n"
    "з Германия Оффенбах 86   (по названию из Karing)\n"
    "к США Чикаго #2           (#1 или #2 = только первая или вторая подписка)\n"
    "остальные красные #1      (все остальные серверы подписки 1 красные; те, что были зелёными "
    "за последние 12 часов, не трогаю)\n\n"
    "Можно слать JSON сервера из Karing. В строке перед ним поставь з (рабочий) или к (нерабочий). "
    "Метка действует на все JSON ниже, пока не встретится другая. Без метки цвет беру по latency: "
    "число = зелёный, пусто или 0 = красный. Из JSON сохраняю адрес, порт, название и неприватные "
    "признаки (SNI, отпечаток, flow, защита, транспорт). Ключи, uuid и short_id в файл не пишу.\n\n"
    "Цвет: з, g, + = зелёный; к, r, - = красный; ф = зелёный с фрагментацией; х = красный с фрагментацией.\n"
    "Замеры ф/х идут в файл как F/X — lte_learn их читает отдельно от обычных G/R.\n"
    "Серверы для ИИ (WARP/Tor) теперь в конце основных подписок — ищутся по названию как обычные.\n"
    "Команды: /last [N] последние записи, /stats сводка, /undo убрать записи последнего "
    "сообщения, /clean почистить старое сейчас.\n"
    "Время записей считаю по Москве. Ответ приходит в течение 5-15 минут."
)


# =====================================================================
#                          Telegram
# =====================================================================
def api(token, method, params=None, timeout=30):
    url = "https://api.telegram.org/bot%s/%s" % (token, method)
    body = json.dumps(params or {}).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.loads(r.read().decode("utf-8"))
    if not data.get("ok"):
        raise RuntimeError("Telegram: %s" % data.get("description", data))
    return data.get("result")


# =====================================================================
#                          файлы
# =====================================================================
def read_lines(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().splitlines()
    except OSError:
        return []


def write_lines(path, lines):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))


def load_state():
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(state):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=1)


# =====================================================================
#                          признаки сервера (только неприватные)
# =====================================================================
def _is_ip(text):
    try:
        ipaddress.ip_address(str(text).strip().strip("[]"))
        return True
    except ValueError:
        return False


def _clean_val(value, limit=60):
    """Значение признака: нижний регистр, без пробелов и разделителей файла."""
    s = str(value if value is not None else "").strip().lower()
    s = re.sub(r"[\s;|]+", "", s).replace(",", "/")
    return s[:limit]


def _sni_value(sni):
    s = _clean_val(sni)
    if not s:
        return ""
    return "ip" if _is_ip(s) else s


def _flow_value(flow):
    s = _clean_val(flow)
    return s.replace("xtls-rprx-", "")


def json_features(obj):
    """Признаки из JSON сервера Karing (формат sing-box). Секреты не читаются совсем."""
    feat = {}
    if not isinstance(obj, dict):
        return feat
    tls = obj.get("tls") if isinstance(obj.get("tls"), dict) else {}
    kind = str(obj.get("type", "")).lower()
    if tls:
        feat["sni"] = _sni_value(tls.get("server_name"))
        utls = tls.get("utls") if isinstance(tls.get("utls"), dict) else {}
        feat["fp"] = _clean_val(utls.get("fingerprint"))
        reality = tls.get("reality") if isinstance(tls.get("reality"), dict) else {}
        if tls.get("enabled"):
            feat["sec"] = "reality" if reality.get("enabled") else "tls"
        else:
            feat["sec"] = "none"
        if tls.get("insecure"):
            feat["ins"] = "1"
        alpn = tls.get("alpn")
        if isinstance(alpn, list) and alpn:
            feat["alpn"] = _clean_val("/".join(str(a) for a in alpn))
        elif isinstance(alpn, str):
            feat["alpn"] = _clean_val(alpn)
    elif kind in ("vless", "vmess", "trojan"):
        feat["sec"] = "none"
    feat["flow"] = _flow_value(obj.get("flow"))
    transport = obj.get("transport") if isinstance(obj.get("transport"), dict) else {}
    if transport.get("type"):
        feat["tr"] = _clean_val(transport.get("type"))
    elif kind in ("vless", "vmess", "trojan"):
        feat["tr"] = "tcp"
    host = transport.get("host")
    if not host and isinstance(transport.get("headers"), dict):
        host = transport["headers"].get("Host") or transport["headers"].get("host")
    if isinstance(host, list):
        host = host[0] if host else ""
    feat["host"] = _clean_val(host)
    obfs = obj.get("obfs")
    if isinstance(obfs, dict) and obfs.get("type"):
        feat["obfs"] = _clean_val(obfs.get("type"))
    elif obfs:
        feat["obfs"] = "1"
    return {k: v for k, v in feat.items() if v}


def uri_features(line):
    """Признаки из ссылки подписки (vless://, trojan://, hysteria2://). Секреты не читаются."""
    feat = {}
    try:
        u = urllib.parse.urlparse(line.strip())
        q = {k.lower(): v for k, v in urllib.parse.parse_qsl(u.query, keep_blank_values=True)}
    except ValueError:
        return feat
    scheme = (u.scheme or "").lower()
    is_hy2 = scheme in ("hysteria2", "hy2")
    security = q.get("security", "").lower()
    if not security:
        security = "tls" if (scheme == "trojan" or is_hy2) else "none"
    feat["sec"] = security
    feat["sni"] = _sni_value(q.get("sni") or q.get("peer") or q.get("servername"))
    feat["fp"] = _clean_val(q.get("fp"))
    feat["flow"] = _flow_value(q.get("flow"))
    if not is_hy2:
        feat["tr"] = _clean_val(q.get("type")) or "tcp"
    feat["host"] = _clean_val(q.get("host"))
    feat["alpn"] = _clean_val(q.get("alpn"))
    if q.get("insecure", "").lower() in ("1", "true") or q.get("allowinsecure", "").lower() in ("1", "true"):
        feat["ins"] = "1"
    if is_hy2 and q.get("obfs"):
        feat["obfs"] = _clean_val(q.get("obfs"))
    return {k: v for k, v in feat.items() if v}


def features_text(feat):
    if not SAVE_FEATURES or not feat:
        return ""
    return " ".join("%s=%s" % (k, feat[k]) for k in FEATURE_ORDER if feat.get(k))


def with_features(base, feat):
    """Описание для файла: название и тип, затем « | » и признаки."""
    base = (base or "").strip()
    ft = features_text(feat)
    if not ft:
        return base
    return (base + FEATURE_SEP + ft) if base else ft


# =====================================================================
#                          подписки: название -> адрес
# =====================================================================
def subscription_files():
    """[(номер группы, путь)] для output/subscription_readable.txt и ..._cellular_readable.txt."""
    out = [(1, os.path.join(OUT_DIR, "subscription_readable.txt")),
           (2, os.path.join(OUT_DIR, "subscription_cellular_readable.txt"))]
    n = 3
    while os.path.exists(os.path.join(OUT_DIR, "subscription_%d_readable.txt" % n)):
        out.append((n, os.path.join(OUT_DIR, "subscription_%d_readable.txt" % n)))
        n += 1
    # ИИ-серверы слились в основные подписки — отдельного номера в списке больше нет
    return out


def norm_name(text):
    t = (text or "").lower().replace("ё", "е")
    t = re.sub(r"[^\w\s\-]", " ", t, flags=re.UNICODE)
    t = t.replace("_", " ")
    return re.sub(r"\s+", " ", t).strip()


def load_servers():
    """Серверы из текущих подписок: [{group, name, norm, addr, proto, feat}]."""
    servers = []
    for group, path in subscription_files():
        for line in read_lines(path):
            if "://" not in line:
                continue
            try:
                u = urllib.parse.urlparse(line.strip())
                host, port = (u.hostname or "").lower(), u.port
            except ValueError:
                continue
            if not host or not port:
                continue
            name = urllib.parse.unquote(u.fragment).replace("\u2705", "").strip() or host
            servers.append({"group": group, "name": name, "norm": norm_name(name),
                            "addr": "%s:%d" % (host, port), "proto": (u.scheme or "").lower(),
                            "feat": uri_features(line)})
    return servers


def find_servers(query, servers, group=None):
    """Серверы по названию: точное совпадение, затем начало названия, затем все слова."""
    q = norm_name(query)
    if not q:
        return []
    pool = [s for s in servers if group is None or s["group"] == group]
    for test in (lambda n: n == q, lambda n: n.startswith(q),
                 lambda n: all(w in n.split() or w in n for w in q.split())):
        hit = [s for s in pool if test(s["norm"])]
        if hit:
            seen, out = set(), []
            for s in hit:
                if s["addr"] not in seen:
                    seen.add(s["addr"])
                    out.append(s)
            return out
    return []


# =====================================================================
#                подтверждения серверов (тот же формат, что у основного бота)
# =====================================================================
NEG_WORKS_RE = re.compile(r"не\s+работает", re.IGNORECASE)
TRAILING_MARK_RE = re.compile(r"(?:^|\s)[=:：]\s*$")


def parse_confirmation(text):
    """Пытается разобрать сообщение как подтверждение сервера.
    Возвращает (neg, name_text, confident) или None, если это не подтверждение:
      neg       — True, если «не работает» (минус перед названием или слова «не работает»);
      name_text — текст названия для поиска;
      confident — True, если формат явный (минус или слово «работает»);
                  False — просто название целиком (тогда принимаем только точное совпадение)."""
    t = (text or "").strip()
    if not t or t.startswith("/") or "://" in t:
        return None
    if t.count("\n") or t.count("{") or t.count("\"server\""):
        return None  # многострочные сообщения и JSON — это замеры, не подтверждения
    neg = False
    confident = False
    if t[0] in DASHES:
        neg = True
        confident = True
        t = t[1:].strip()
    if not t:
        return None
    if NEG_WORKS_RE.search(t):
        neg = True
        confident = True
        t = NEG_WORKS_RE.sub(" ", t)
    elif WORKS_RE.search(t):
        neg = False
        confident = True
        t = WORKS_RE.sub(" ", t)
    t = t.strip(" =-–—−:;!.?").strip()
    if not t or len(t) > 120:
        return None
    return (neg, t, confident)


def try_report(text, servers):
    """Если сообщение — подтверждение сервера, пишет его в output/server_reports.json
    (тот же формат, что у основного бота: {ok_count, last_ok, last_fail})
    и возвращает текст ответа. Иначе None — сообщение пойдёт в замеры."""
    parsed = parse_confirmation(text)
    if not parsed:
        return None
    neg, name_text, confident = parsed
    q = norm_name(name_text)
    if confident:
        hits = find_servers(name_text, servers)
    else:
        # неявный формат (просто название) — только точное совпадение,
        # чтобы не путать с замерами («з Германия Оффенбах 86» и т.п.)
        hits = [s for s in servers if s["norm"] == q]
    if not hits:
        if confident:
            return ("🤔 Не нашёл сервера «%s». Скопируй название из Karing целиком "
                    "(вместе с флажком и эмодзи)." % name_text[:100])
        return None
    name = hits[0]["name"]
    try:
        with open(REPORTS_FILE, encoding="utf-8") as f:
            reports = json.load(f)
        if not isinstance(reports, dict):
            reports = {}
    except (OSError, ValueError):
        reports = {}
    now_iso = datetime.now(TZ).isoformat()
    entry = reports.setdefault(name, {"ok_count": 0, "last_ok": None, "last_fail": None})
    if neg:
        entry["last_fail"] = now_iso
        reply_text = "⚠️ Записал: не работает\n" + name
    else:
        entry["ok_count"] = int(entry.get("ok_count") or 0) + 1
        entry["last_ok"] = now_iso
        reply_text = "✅ Записал: работает\n" + name
    try:
        os.makedirs(os.path.dirname(REPORTS_FILE), exist_ok=True)
        tmp = REPORTS_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(reports, f, ensure_ascii=False, indent=2)
        os.replace(tmp, REPORTS_FILE)
    except OSError as e:
        return "Не смог записать отметку (%s)." % e
    return reply_text


# =====================================================================
#                          разбор сообщения
# =====================================================================
ADDR_RE = re.compile(r"^(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9._\-]+):(\d{1,5})$")
GROUP_RE = re.compile(r"#(\d+)")
REST_RE = re.compile(r"^(остальн\w*|rest)\s+(красн\w*|red|r|к)\b", re.IGNORECASE)
FLAG_RE = re.compile("[\U0001F1E6-\U0001F1FF\uFE0F\u200d]+")
JSON_DEC = json.JSONDecoder()
# Красивые кавычки -> прямые (замена 1:1 по длине строки, индексы не едут):
SMART_QUOTES = {0xAB: '"', 0xBB: '"', 0x201C: '"', 0x201D: '"', 0x2018: "'", 0x2019: "'"}


def marker_of(line):
    """Строка из одного слова з/к/ф/х (и их синонимов) -> G/R/F/X, иначе None."""
    tok = (line or "").strip().lower().rstrip(":.,")
    if tok in GREEN_WORDS:
        return "G"
    if tok in RED_WORDS:
        return "R"
    if tok in FRAG_GREEN_WORDS:
        return "F"
    if tok in FRAG_RED_WORDS:
        return "X"
    return None


def extract_json_servers(text):
    """Достаёт из текста JSON-конфиги Karing (есть поля server и server_port).
    Цвет задаёт одинокое слово з или к в строке перед JSON и действует на все JSON ниже,
    пока не встретится другая метка.
    -> ([(цвет или None, словарь)], остаток текста без этих JSON и без меток)."""
    items, rest, i, cur = [], [], 0, None
    while True:
        j = text.find("{", i)
        if j < 0:
            rest.append(text[i:])
            break
        try:
            obj, end = JSON_DEC.raw_decode(text, j)
        except ValueError:
            # вторая попытка: телефоны и клавиатуры подставляют «ёлочки» и другие
            # красивые кавычки вместо прямых — нормализуем и разбираем снова
            # (замена 1:1 по длине, поэтому индексы остаются верными)
            try:
                norm = text.translate(SMART_QUOTES)
                obj, end = JSON_DEC.raw_decode(norm, j)
            except ValueError:
                rest.append(text[i:j + 1])
                i = j + 1
                continue
        lines_b = [l for l in text[i:j].splitlines() if l.strip()]
        if lines_b:
            mk = marker_of(lines_b[-1])
            if mk:
                cur = mk
                lines_b = lines_b[:-1]
        rest.append("\n".join(lines_b))
        if isinstance(obj, dict) and obj.get("server") and obj.get("server_port"):
            items.append((cur, obj))
        else:
            rest.append(text[j:end])
        i = end
    return items, "\n".join(x for x in rest if x.strip())


def json_record(obj, color, fallback_feat=None):
    """JSON сервера из Karing -> (G/R, адрес, описание, мс, цвет_угадан) или None.
    Из JSON берутся только server, server_port, tag, type, latency и неприватные признаки
    (json_features). Если признаков в JSON нет совсем, берутся из ссылки подписки (fallback_feat)."""
    host = str(obj.get("server", "")).strip().lower().strip("[]")
    try:
        port = int(obj.get("server_port"))
    except (TypeError, ValueError):
        return None
    if not host or not (0 < port < 65536):
        return None
    if ":" in host:
        host = "[%s]" % host
    lat = str(obj.get("latency", "")).strip()
    ms = lat if re.fullmatch(r"\d{1,5}", lat) and int(lat) > 0 else ""
    guessed = color is None
    res = color or ("G" if ms else "R")
    tag = FLAG_RE.sub("", str(obj.get("tag", ""))).strip()
    base = ("%s %s" % (tag, obj.get("type", ""))).strip()
    feat = json_features(obj)
    if not feat and fallback_feat:
        feat = fallback_feat
    desc = with_features(base, feat)
    return res, "%s:%d" % (host, port), desc, (ms if res == "G" else ""), guessed


def parse_line(line):
    """-> dict(kind=..., ...) или None. kind: result | rest | unknown."""
    raw = line.strip()
    if not raw:
        return None
    group = None
    m = GROUP_RE.search(raw)
    if m:
        group = int(m.group(1))
        raw = (raw[:m.start()] + " " + raw[m.end():]).strip()
    if REST_RE.match(raw):
        return {"kind": "rest", "group": group}
    parts = raw.split(None, 1)
    first = parts[0].lower().rstrip(":.,")
    if first in GREEN_WORDS:
        res = "G"
    elif first in RED_WORDS:
        res = "R"
    elif first in FRAG_GREEN_WORDS:
        res = "F"
    elif first in FRAG_RED_WORDS:
        res = "X"
    else:
        return {"kind": "unknown", "text": line.strip()}
    rest = parts[1].strip() if len(parts) > 1 else ""
    if not rest:
        return {"kind": "unknown", "text": line.strip()}
    ms = ""
    m2 = re.match(r"^(.*\S)\s+(\d{2,5})\s*(?:мс|ms)?$", rest, re.IGNORECASE)
    if m2:
        rest, ms = m2.group(1), m2.group(2)
    tokens = rest.split()
    if tokens and ADDR_RE.match(tokens[0]):
        return {"kind": "result", "res": res, "addr": tokens[0].lower(), "ms": ms,
                "note": " ".join(tokens[1:]), "group": group}
    return {"kind": "result", "res": res, "query": rest, "ms": ms, "group": group}


def result_line(label, res, addr, desc, ms):
    clean = (desc or "").replace(";", ",").strip()
    return "%s;%s;%s;%s;%s" % (label, res, addr, clean, ms or "")


def handle_text(text, when, state, lines, servers):
    """Разбирает сообщение. Меняет lines. Возвращает текст ответа."""
    label = when.strftime("%Y-%m-%d %H:%M")
    stripped = text.strip()
    low = stripped.lower()

    if low.startswith("/start") or low.startswith("/help"):
        if any(w in low for w in ("всё", "все", "full", "полный", "подроб")):
            return HELP
        return HELP_SHORT
    if low.startswith("/last"):
        m = re.search(r"\d+", stripped)
        n = min(int(m.group(0)), 40) if m else 10
        data = [l for l in lines if l.strip() and not l.startswith("#")]
        shown = data[-n:]
        if not shown:
            return "В lte_results.txt пока нет замеров."
        return "Последние записи (%d):\n" % len(shown) + "\n".join(
            "%s %s %s" % (l.split(";")[1] if l.count(";") >= 1 else "?",
                          l.split(";")[2] if l.count(";") >= 2 else "?", l.split(";")[0]) for l in shown)
    if low.startswith("/stats"):
        return stats_text(lines)
    if low.startswith("/undo"):
        batch = state.get("last_batch") or []
        if not batch:
            return "Нечего отменять: нет записей от последнего сообщения."
        removed = 0
        for b in batch:
            # удаляем ПОСЛЕДНЕЕ вхождение (записи добавляются в конец);
            # lines.remove() берёт первое и при дублях отменял бы не то
            for i in range(len(lines) - 1, -1, -1):
                if lines[i] == b:
                    del lines[i]
                    removed += 1
                    break
        state["last_batch"] = []
        return "Отменено записей: %d." % removed
    if low.startswith("/clean"):
        new, removed = prune(lines, when)
        lines[:] = new
        state["archive_add"] = state.get("archive_add", []) + removed
        return "Чистка выполнена: убрано записей %d (они в data/lte_results_archive.txt)." % len(removed)
    if low.startswith("/"):
        return "Не знаю такой команды. /help покажет, что я умею."

    # адрес -> сервер из текущих подписок (для признаков и типа, если в сообщении их нет)
    by_addr = {}
    for s in servers:
        by_addr.setdefault(s["addr"], s)

    json_items, text_rest = extract_json_servers(stripped)
    parsed = [(ln, parse_line(ln)) for ln in text_rest.splitlines() if ln.strip()]
    added, skipped, ambiguous, rest_cmds = [], [], [], []
    green_addrs, mentioned = set(), set()
    guessed_n = 0
    for color, obj in json_items:
        try:
            probe_addr = "%s:%d" % (str(obj.get("server", "")).strip().lower().strip("[]"),
                                    int(obj.get("server_port")))
        except (TypeError, ValueError):
            probe_addr = ""
        fb = (by_addr.get(probe_addr) or {}).get("feat")
        rec = json_record(obj, color, fb)
        if rec is None:
            skipped.append("JSON без адреса или порта сервера")
            continue
        res, addr, desc, ms, guessed = rec
        new_line = result_line(label, res, addr, desc, ms)
        if new_line not in lines and new_line not in added:
            added.append(new_line)
        mentioned.add(addr)
        if res == "G":
            green_addrs.add(addr)
        if guessed:
            guessed_n += 1
    for ln, p in parsed:
        if p is None:
            continue
        if p["kind"] == "unknown":
            skipped.append(ln.strip())
        elif p["kind"] == "rest":
            rest_cmds.append(p)
        else:
            if "addr" in p:
                known = by_addr.get(p["addr"]) or {}
                targets = [{"addr": p["addr"], "name": p.get("note") or known.get("name") or "",
                            "proto": known.get("proto", ""), "feat": known.get("feat")}]
            else:
                found = find_servers(p["query"], servers, p.get("group"))
                if not found:
                    skipped.append("%s (не нашёл в подписках)" % ln.strip())
                    continue
                if len(found) > 1:
                    ambiguous.append((ln.strip(), found))
                    continue
                targets = [found[0]]
            for t in targets:
                base = (t["name"] + (" " + t["proto"] if t.get("proto") else "")).strip()
                desc = with_features(base, t.get("feat"))
                new_line = result_line(label, p["res"], t["addr"], desc, p["ms"])
                if new_line not in lines and new_line not in added:
                    added.append(new_line)
                mentioned.add(t["addr"])
                if p["res"] == "G":
                    green_addrs.add(t["addr"])
    rest_count = 0
    protected = recent_green(lines + added, when) if rest_cmds else set()
    for cmd in rest_cmds:
        for s in servers:
            if cmd["group"] is not None and s["group"] != cmd["group"]:
                continue
            if s["addr"] in mentioned or s["addr"] in protected:
                continue
            base = ("остальные красные: %s %s" % (s["name"], s["proto"])).strip()
            desc = with_features(base, s.get("feat"))
            new_line = result_line(label, "R", s["addr"], desc, "")
            if new_line not in lines and new_line not in added:
                added.append(new_line)
                rest_count += 1
            mentioned.add(s["addr"])

    if added:
        lines.extend(added)
        state["last_batch"] = added
    g = sum(1 for a in added if a.split(";")[1] == "G")
    r = len(added) - g
    reply = []
    if added:
        reply.append("Записано: зелёных %d, красных %d%s." % (
            g, r, " (из них по «остальные красные»: %d)" % rest_count if rest_count else ""))
        if SAVE_FEATURES:
            no_feat = sum(1 for a in added if "=" not in (a.split(";")[3] if a.count(";") >= 3 else ""))
            if no_feat:
                reply.append("У %d записей нет признаков (SNI, отпечаток и т. д.): сервера нет в JSON "
                             "и в текущих подписках." % no_feat)
        if guessed_n:
            reply.append("У %d JSON не было метки з/к, цвет определил по latency (число = зелёный, "
                         "пусто или 0 = красный). Если ошибся, /undo и пришли заново с меткой." % guessed_n)
        if len(lines) > 0:
            new, removed = prune(lines, when)
            if removed:
                lines[:] = new
                state["archive_add"] = state.get("archive_add", []) + removed
                reply.append("Старое почистил: убрано записей %d." % len(removed))
    for ln, found in ambiguous:
        opts = "; ".join("%s (подписка %d, %s)" % (s["addr"], s["group"], s["proto"])
                         for s in found[:MAX_AMBIGUOUS_SHOWN])
        reply.append("Под «%s» подходит несколько серверов: %s. Пришли строку с адресом или добавь #1 / #2." % (ln, opts))
    if skipped:
        reply.append("Не понял: " + "; ".join(skipped[:8]))
    if not reply:
        reply.append("Ничего не записал (возможно, такие записи уже есть). /help покажет форматы.")
    return "\n".join(reply)


# =====================================================================
#                          чистка и сводка
# =====================================================================
LABEL_ISO = re.compile(r"(\d{4})-(\d{2})-(\d{2})")
LABEL_DMY = re.compile(r"(?<!\d)(\d{1,2})\.(\d{1,2})(?:\.(\d{2,4}))?(?!\d)")


def label_date(label, today):
    m = LABEL_ISO.search(label)
    try:
        if m:
            return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), tzinfo=TZ)
        m = LABEL_DMY.search(label)
        if m:
            day, mon = int(m.group(1)), int(m.group(2))
            year = int(m.group(3)) if m.group(3) else today.year
            if year < 100:
                year += 2000
            d = datetime(year, mon, day, tzinfo=TZ)
            if not m.group(3) and d > today + timedelta(days=1):
                d = datetime(year - 1, mon, day, tzinfo=TZ)
            return d
    except ValueError:
        return None
    return None


def parse_data_line(line):
    """-> (метка, G/R, адрес) или None (комментарий, пустая или битая строка)."""
    if not line.strip() or line.lstrip().startswith("#"):
        return None
    p = [x.strip() for x in line.split(";")]
    if len(p) < 3 or p[1].upper() not in ("G", "R", "F", "X"):
        return None
    host, _, port = p[2].rpartition(":")
    if not host or not port.isdigit():
        return None
    return p[0], p[1].upper(), "%s:%s" % (host.lower(), port)


def prune(lines, today):
    """-> (новые строки, убранные строки). Порядок строк сохраняется, комментарии и непонятные строки остаются."""
    parsed = [parse_data_line(l) for l in lines]
    by_addr = {}
    for i, p in enumerate(parsed):
        if p:
            by_addr.setdefault(p[2], []).append(i)
    drop = set()
    for addr, idx in by_addr.items():
        for i in idx[:-KEEP_PER_SERVER]:
            drop.add(i)
        dated = [(i, label_date(parsed[i][0], today)) for i in idx]
        newest = dated[-1][1]
        if newest is not None and (today - newest) > timedelta(days=MAX_AGE_DAYS):
            drop.update(i for i, _d in dated)
        else:
            for i, d in dated:
                if d is not None and (today - d) > timedelta(days=MAX_AGE_DAYS):
                    drop.add(i)
    keep = [l for i, l in enumerate(lines) if i not in drop]
    removed = [lines[i] for i in sorted(drop)]
    return keep, removed


LABEL_DT = re.compile(r"(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2}))?")


def recent_green(lines, when, hours=RECENT_GREEN_HOURS):
    """Адреса, чей последний замер зелёный и сделан не раньше чем hours часов назад.
    «Остальные красные» таких серверов не трогает."""
    last = {}
    for l in lines:
        p = parse_data_line(l)
        if p:
            last[p[2]] = (p[0], p[1])
    out = set()
    for addr, (label, res) in last.items():
        if res != "G":
            continue
        m = LABEL_DT.search(label)
        if not m:
            continue
        try:
            d = datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)),
                         int(m.group(4) or 23), int(m.group(5) or 59), tzinfo=TZ)
        except ValueError:
            continue
        if timedelta(0) <= (when - d) <= timedelta(hours=hours) or (d - when) > timedelta(0):
            out.add(addr)
    return out


def stats_text(lines):
    last = {}
    labels = []
    for l in lines:
        p = parse_data_line(l)
        if p:
            last.setdefault(p[2], []).append(p[1])
            labels.append(p[0])
    if not last:
        return "В lte_results.txt пока нет замеров."
    g = r = flaky = 0
    for results in last.values():
        if "G" in results and "R" in results:
            flaky += 1
        elif results[-1] == "G":
            g += 1
        else:
            r += 1
    return ("Замеров в файле: %d, серверов: %d.\nЗелёных %d, красных %d, мигающих %d.\nПоследний замер: %s."
            % (sum(len(v) for v in last.values()), len(last), g, r, flaky, labels[-1]))


# =====================================================================
#                          режимы
# =====================================================================
def allowed_ids():
    raw = os.environ.get("LTE_BOT_ALLOWED") or os.environ.get("TELEGRAM_CHAT_ID") or ""
    return {x.strip() for x in raw.split(",") if x.strip()}


def process(token=None):
    token = token or os.environ.get("LTE_BOT_TOKEN", "")
    if not token:
        print("lte_bot: секрет LTE_BOT_TOKEN не задан, пропускаю.")
        return
    state = load_state()
    raw_update = os.environ.get("LTE_UPDATE", "").strip()
    from_webhook = bool(raw_update)
    if from_webhook:
        try:
            one = json.loads(raw_update)
        except ValueError as e:
            print("lte_bot: сообщение от Worker не разобрано (%s)" % e)
            return
        updates = [one] if isinstance(one, dict) else []
    else:
        # Режим опроса. Если на боте до сих пор висит webhook, Telegram
        # отвечает 409. Если это webhook НАШЕГО Worker (workers.dev) — он сам
        # забирает сообщения мгновенно: не мешаем и не снимаем его.
        # Снимаем только «молчащий» чужой/забытый webhook (воркер удалён).
        params = {"offset": state.get("offset", 0), "timeout": 0,
                  "allowed_updates": ["message"]}
        try:
            try:
                updates = api(token, "getUpdates", params)
            except Exception as e:
                if "409" not in str(e) and "webhook" not in str(e).lower():
                    raise
                try:
                    info = api(token, "getWebhookInfo", {}) or {}
                except Exception:
                    info = {}
                hook_url = info.get("url") or ""
                if "workers.dev" in hook_url:
                    print("lte_bot: активен webhook Worker (%s) — сообщения забирает он мгновенно, опрос не нужен." % hook_url)
                    return
                try:
                    api(token, "deleteWebhook", {})
                    print("lte_bot: снял молчащий webhook, забираю сообщения повторно.")
                    updates = api(token, "getUpdates", params)
                except Exception as e2:
                    print("lte_bot: не удалось забрать сообщения после снятия webhook (%s)" % e2)
                    return
        except Exception as e:
            print("lte_bot: не удалось получить сообщения (%s)" % e)
            return
    if not updates:
        print("lte_bot: новых сообщений нет.")
        return

    allowed = allowed_ids()
    lines = read_lines(RESULTS)
    original = list(lines)
    servers = load_servers()
    outbox = []
    state["archive_add"] = []
    try:
        max_id = int(state.get("offset", 0)) - 1
    except (TypeError, ValueError):
        max_id = -1
    for u in updates:
        if not isinstance(u, dict):
            print("lte_bot: пропущен update неожиданного типа (не dict).")
            continue
        try:
            _uid_int = int(u.get("update_id", 0) or 0)
        except (TypeError, ValueError):
            _uid_int = 0
        max_id = max(max_id, _uid_int)
        uid = u.get("update_id")
        if from_webhook and uid is not None:
            try:
                seen = [int(x) for x in state.setdefault("seen_updates", [])]
            except (TypeError, ValueError):
                seen = []
            state["seen_updates"] = seen
            if uid in seen:
                print("lte_bot: сообщение %s уже обработано, пропускаю." % uid)
                continue
            seen.append(uid)
            del seen[:-100]
        msg = u.get("message") or {}
        if not isinstance(msg, dict):
            msg = {}
        frm = str((msg.get("from") or {}).get("id", ""))
        chat = (msg.get("chat") or {}).get("id")
        text = msg.get("text") or msg.get("caption") or ""
        if frm not in allowed and str(chat) not in allowed:
            if text.strip().lower().startswith(("/start", "/id")) and chat is not None:
                outbox.append({"chat_id": chat, "text": "Доступ закрыт. Твой id: %s. Чтобы дать доступ, "
                               "добавь его в секрет LTE_BOT_ALLOWED в настройках репозитория." % frm})
            continue
        if chat is None:
            continue
        # изменяющие команды (/undo, /clean) — только для владельца (id из списка):
        # если бот живёт в групповом чате, его участники не должны трогать данные
        if str(chat) in allowed and frm not in allowed and text.strip().lower().startswith(("/undo", "/clean")):
            outbox.append({"chat_id": chat, "text": "Команды отмены и чистки доступны только владельцу (добавь свой id в секрет LTE_BOT_ALLOWED)."})
            continue
        if not text:
            outbox.append({"chat_id": chat, "text": "Пока понимаю только текст. Скриншоты не разбираю: "
                           "пришли строки вида «з Германия Оффенбах 86» или JSON сервера из Karing."})
            continue
        # подтверждения серверов («название», «-название», «название = работает») —
        # пишутся в общую базу server_reports.json, дальше идут как замеры
        try:
            rep_reply = try_report(text, servers)
        except Exception as e:
            rep_reply = None
            print("lte_bot: ошибка разбора подтверждения (%s)" % e)
        if rep_reply:
            outbox.append({"chat_id": chat, "text": rep_reply})
            continue
        try:
            when = datetime.fromtimestamp(int(msg.get("date", 0)) or datetime.now(TZ).timestamp(), TZ)
        except (TypeError, ValueError, OSError, OverflowError):
            when = datetime.now(TZ)
        # дата из сообщения может быть подделана клиентом: будущие даты ломают чистку по возрасту
        when = min(when, datetime.now(TZ))
        try:
            reply = handle_text(text, when, state, lines, servers)
        except Exception as e:
            reply = "Ошибка при разборе сообщения (%s). Записи не менял." % e
        outbox.append({"chat_id": chat, "text": reply[:3500]})

    if not from_webhook:
        state["offset"] = max_id + 1
    if lines != original:
        write_lines(RESULTS, lines)
    archive_add = state.pop("archive_add", [])
    if archive_add:
        arch = read_lines(ARCHIVE) + archive_add
        write_lines(ARCHIVE, arch[-ARCHIVE_MAX_LINES:])
    save_state(state)
    os.makedirs(os.path.dirname(OUTBOX), exist_ok=True)
    with open(OUTBOX, "w", encoding="utf-8") as f:
        json.dump(outbox, f, ensure_ascii=False)
    print("lte_bot: сообщений обработано %d, ответов подготовлено %d, строк в lte_results.txt %d."
          % (len(updates), len(outbox), len(lines)))


def send(token=None):
    token = token or os.environ.get("LTE_BOT_TOKEN", "")
    if not token or not os.path.exists(OUTBOX):
        print("lte_bot: отправлять нечего.")
        return
    try:
        with open(OUTBOX, "r", encoding="utf-8") as f:
            outbox = json.load(f)
    except (OSError, ValueError):
        outbox = []
    sent = 0
    for item in outbox:
        try:
            api(token, "sendMessage", {"chat_id": item["chat_id"], "text": item["text"]})
            sent += 1
        except Exception as e:
            print("lte_bot: ответ не отправлен (%s)" % e)
    try:
        os.remove(OUTBOX)
    except OSError:
        pass
    print("lte_bot: отправлено ответов %d из %d." % (sent, len(outbox)))


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "process"
    try:
        if mode == "send":
            send()
        else:
            process()
    except Exception as e:
        print("lte_bot: непредвиденная ошибка (%s)" % e)
