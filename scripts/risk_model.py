#!/usr/bin/env python3
"""risk_model.py — Версия 2: ИИ-оценка риска блокировки сервера.

Версия 2: ИИ-отчёт через Cloudflare Workers AI (секреты CF_ACCOUNT_ID и CF_API_TOKEN,
они же уже используются ai_advisor/ai_watchdog); GROQ_API_KEY остаётся запасным вариантом.

Идея: РКН сам использует алгоритмы для поиска VPN-серверов. Мы строим зеркальную
модель — она учится на накопленной истории репозитория и предсказывает, какие
серверы заблокируют следующими, чтобы понижать их в подписках заранее.

Как работает:
 - признаки сервера: протокол, транспорт, порт, TLS/Reality, insecure, ASN
   (репутация по спискам РКН и ТСПУ-штрафы), SNI заблокированных сайтов;
 - метка «заблокирован»: IP в списках РКН (data/rkn_seen.json), сервер не
   отвечает из РФ (output/ru_probe.json), красный замер на LTE
   (data/lte_results_archive.txt);
 - модель: логистическая регрессия, обучается прямо здесь (чистый stdlib,
   градиентный спуск), без внешних библиотек;
 - выход: data/risk_weights.json (веса) и output/risk_scores.json
   (риск 0-100 для каждого сервера пула);
 - build_subscription.py читает risk_scores.json и понижает рискованные
   серверы (штраф в sort_key);
 - опционально (секреты CF_ACCOUNT_ID + CF_API_TOKEN, или GROQ_API_KEY): ИИ пишет
   короткий отчёт «какие паттерны РКН ловит» в output/risk_ai_report.txt и Telegram.

Скрипт НИКОГДА не роняет сборку: при любой ошибке — сообщение и код 0.
"""

import json
import math
import os
import re
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

import build_subscription as bs

ROOT = os.path.join(os.path.dirname(__file__), "..")
DATA_DIR = os.path.join(ROOT, "data")
OUT_DIR = bs.OUT_DIR

RKN_SEEN_FILE = os.path.join(DATA_DIR, "rkn_seen.json")
PROBE_FILE = os.path.join(OUT_DIR, "ru_probe.json")
LTE_ARCHIVE_FILE = os.path.join(DATA_DIR, "lte_results_archive.txt")
ASN_FILE = os.path.join(OUT_DIR, "asn_info.json")
SIGNALS_FILE = os.path.join(OUT_DIR, "network_signals.json")
WEIGHTS_FILE = os.path.join(DATA_DIR, "risk_weights.json")
SCORES_FILE = os.path.join(OUT_DIR, "risk_scores.json")
REPORT_FILE = os.path.join(OUT_DIR, "risk_ai_report.txt")
ALERT_STATE_FILE = os.path.join(DATA_DIR, "risk_alert_state.json")

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
GROQ_MODEL = "llama-3.3-70b-versatile"
CF_RUN_URL = "https://api.cloudflare.com/client/v4/accounts/%s/ai/run/%s"
CF_MODELS = (
    "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
    "@cf/meta/llama-3.1-8b-instruct",
)

EPOCHS = 400
LR = 0.2
HIGH_RISK = 70          # риск >= этого — «приговорённый»
ALERT_SHARE = 0.15      # доля серверов с высоким риском в пуле для тревоги «волна блокировок»

FEATURES = (
    "reality", "tls", "plain", "ws", "grpc", "xhttp", "hy2", "insecure",
    "port_http", "port_exotic", "asn_rkn", "tspu", "sni_blocked", "hosting",
)

TLS_PORTS = {443, 8443, 2053, 2083, 2087, 2096}
HTTP_PORTS = {80, 8080, 2052, 2082, 2086, 2095, 8880}

SEC_RE = re.compile(r"security=([a-z0-9]+)")
TYPE_RE = re.compile(r"[?&]type=([a-z0-9]+)")
INSECURE_RE = re.compile(r"allowInsecure=1")
SCHEME_RE = re.compile(r"^([a-z0-9]+)://")


def read_json(path):
    """dict/список из JSON или None, если файла нет."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def addr_key(raw):
    """host:port из ссылки (как в build_subscription.addr_key_of)."""
    try:
        u = urllib.parse.urlparse(raw)
        if not u.hostname or not u.port:
            return None
        return "%s:%d" % (u.hostname.lower(), u.port)
    except ValueError:
        return None


def ip_of(raw):
    """IP-адрес из ссылки (если хост — IP)."""
    try:
        u = urllib.parse.urlparse(raw)
        host = (u.hostname or "").lower()
    except ValueError:
        return ""
    return host if re.fullmatch(r"[0-9.]+", host) else ""


def load_pool():
    """Пул серверов: masked_configs.json (от filter_clean/xray_mask), иначе raw_servers.txt."""
    pool = read_json(os.path.join(ROOT, "masked_configs.json"))
    if isinstance(pool, list) and pool:
        return pool
    print("masked_configs.json нет (риск-модель запущена до маскировки?) — читаю output/raw_servers.txt.")
    try:
        with open(os.path.join(OUT_DIR, "raw_servers.txt"), "r", encoding="utf-8") as f:
            return [{"raw": line.strip()} for line in f if line.strip()]
    except OSError:
        return []


def load_labels():
    """Метки «заблокирован»: РКН-списки, мёртвый probe, красный замер LTE."""
    rkn_ips, asn_hist = set(), {}
    seen = read_json(RKN_SEEN_FILE) or {}
    if isinstance(seen, dict):
        for ip, info in seen.items():
            rkn_ips.add(str(ip).lower())
            asn = str((info or {}).get("asn", "") or "").upper()
            if asn:
                asn_hist[asn] = asn_hist.get(asn, 0) + 1
    dead = set()
    probe = read_json(PROBE_FILE) or {}
    if isinstance(probe, dict):
        for key, r in probe.items():
            r = r or {}
            if int(r.get("total", 0) or 0) >= 2 and int(r.get("ok", 0) or 0) == 0:
                dead.add(str(key).lower())
    lte_red = set()
    try:
        with open(LTE_ARCHIVE_FILE, "r", encoding="utf-8") as f:
            for line in f:
                parts = line.strip().split(";")
                if len(parts) >= 3 and parts[1] in ("R", "X") and ":" in parts[2]:
                    lte_red.add(parts[2].strip().lower())
    except OSError:
        pass
    return rkn_ips, asn_hist, dead, lte_red


def load_context():
    """ASN-карта (host -> asn/hosting) и ТСПУ-штрафы (asn -> penalty)."""
    asn_map = read_json(ASN_FILE) or {}
    tspu = {}
    sig = read_json(SIGNALS_FILE) or {}
    for asn, info in ((sig.get("tspu") or {}).get("asn") or {}).items():
        try:
            tspu[str(asn)] = float((info or {}).get("penalty", 0) or 0)
        except (TypeError, ValueError):
            continue
    return asn_map or {}, tspu


def sni_of(raw):
    try:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(raw).query)
        return (q.get("sni") or q.get("peer") or q.get("servername") or [""])[0].strip().lower()
    except ValueError:
        return ""


def features_of(c, asn_hist, tspu, asn_map):
    """Вектор признаков сервера (см. FEATURES)."""
    raw = c.get("raw", "")
    scheme = (SCHEME_RE.match(raw) or [None, ""])[1]
    sec = (SEC_RE.search(raw) or [None, ""])[1].lower()
    tr = (TYPE_RE.search(raw) or [None, ""])[1].lower()
    host = ""
    port = None
    try:
        u = urllib.parse.urlparse(raw)
        host = (u.hostname or "").lower()
        port = u.port
    except ValueError:
        pass
    info = asn_map.get(host) or {}
    asn = str(info.get("asn", "") or "").upper()
    v = [0.0] * len(FEATURES)
    v[0] = 1.0 if sec == "reality" else 0.0
    v[1] = 1.0 if sec == "tls" else 0.0
    v[2] = 1.0 if sec not in ("tls", "reality") else 0.0
    v[3] = 1.0 if tr == "ws" else 0.0
    v[4] = 1.0 if tr == "grpc" else 0.0
    v[5] = 1.0 if tr == "xhttp" else 0.0
    v[6] = 1.0 if scheme in ("hysteria2", "hy2", "tuic") else 0.0
    v[7] = 1.0 if INSECURE_RE.search(raw) else 0.0
    if port is not None:
        if port in HTTP_PORTS:
            v[8] = 1.0
        elif port not in TLS_PORTS:
            v[9] = 1.0
    v[10] = min(1.0, asn_hist.get(asn, 0) / 10.0)
    a = asn[2:] if asn.upper().startswith("AS") else asn
    v[11] = min(1.0, tspu.get(a, tspu.get(asn, 0)) / 100.0)
    v[12] = 1.0 if sni_of(raw) in bs.BLOCKED_SNI_HOSTS else 0.0
    v[13] = 1.0 if info.get("hosting") else 0.0
    return v


def label_of(c, rkn_ips, dead, lte_red):
    key = addr_key(c.get("raw", ""))
    ip = ip_of(c.get("raw", ""))
    return 1 if (ip in rkn_ips or (key and key in dead) or (key and key in lte_red)) else 0


def fit(x, y):
    """Логистическая регрессия (GD). Возвращает (mean, std, w, b)."""
    n, m = len(x), len(x[0])
    mean = [sum(r[j] for r in x) / n for j in range(m)]
    std = []
    for j in range(m):
        var = sum((r[j] - mean[j]) ** 2 for r in x) / n
        std.append(math.sqrt(var) or 1.0)
    xs = [[(r[j] - mean[j]) / std[j] for j in range(m)] for r in x]
    pos = sum(y) or 1
    neg = n - pos
    pw = min(5.0, max(1.0, neg / pos))
    w = [0.0] * m
    b = 0.0
    for _ in range(EPOCHS):
        gw = [0.0] * m
        gb = 0.0
        for i in range(n):
            z = b + sum(w[j] * xs[i][j] for j in range(m))
            p = 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))
            g = (y[i] - p) * (pw if y[i] else 1.0)
            for j in range(m):
                gw[j] += g * xs[i][j]
            gb += g
        for j in range(m):
            w[j] += LR * gw[j] / n
        b += LR * gb / n
    return mean, std, w, b


def predict(mean, std, w, b, v):
    z = b + sum(w[j] * ((v[j] - mean[j]) / std[j]) for j in range(len(w)))
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))


def auc(y, p):
    """Площадь под ROC-кривой (на обучении; 0.5 = угадывание, 1.0 = идеал)."""
    pos = [pi for pi, yi in zip(p, y) if yi]
    neg = [pi for pi, yi in zip(p, y) if not yi]
    if not pos or not neg:
        return 0.5
    wins = sum(1 for a in pos for bq in neg if a > bq) + 0.5 * sum(
        1 for a in pos for bq in neg if a == bq)
    return wins / (len(pos) * len(neg))


def _ai_messages(ranked, n, pos, top):
    """Общий текст запроса для любого ИИ-провайдера."""
    lines = ["Признаки и веса модели (мс-эквивалент важности):"]
    lines += ["- %s: %+.2f" % (k, v) for k, v in ranked]
    lines.append("Обучено на %d серверах, заблокированных %d (%.0f%%)." % (n, pos, 100.0 * pos / max(n, 1)))
    lines.append("Топ серверов с высоким риском:")
    lines += ["- %s риск %d" % (k, v["risk"]) for k, v in top]
    return [
        {"role": "system", "content": "Ты аналитик по блокировкам VPN в России. Отвечай кратко по-русски."},
        {"role": "user", "content": "\n".join(lines) +
         "\n\nНапиши короткий отчёт (до 600 знаков): какие паттерны серверов РКН ловит активнее всего "
         "и какие типы серверов сейчас безопаснее. Без воды."},
    ]


def _ask_cloudflare(messages):
    """Cloudflare Workers AI (тот же аккаунт и токен, что у ai_advisor/ai_watchdog)."""
    account = os.environ.get("CF_ACCOUNT_ID", "").strip()
    token = os.environ.get("CF_API_TOKEN", "").strip()
    for model in CF_MODELS:
        body = {"messages": messages, "max_tokens": 400, "temperature": 0.3}
        req = urllib.request.Request(CF_RUN_URL % (account, model),
                                     data=json.dumps(body).encode("utf-8"),
                                     headers={"Authorization": "Bearer " + token,
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            text = (data.get("result") or {}).get("response") or ""
            if text.strip():
                return text.strip()
        except Exception as e:
            print("Cloudflare Workers AI (%s): ошибка (%s)." % (model.split("/")[-1], e))
    return None


def _ask_groq(messages):
    """Запасной провайдер Groq (если когда-нибудь появится GROQ_API_KEY)."""
    key = os.environ.get("GROQ_API_KEY", "").strip()
    body = {"model": GROQ_MODEL, "messages": messages, "temperature": 0.3, "max_tokens": 400}
    req = urllib.request.Request(GROQ_URL, data=json.dumps(body).encode("utf-8"), headers={
        "Authorization": "Bearer " + key, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=45) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return (data["choices"][0]["message"]["content"] or "").strip()
    except Exception as e:
        print("Groq: ошибка запроса (%s), отчёт пропущен." % e)
        return None


def ai_report(feat_names, w, mean, std, pool, scores, n, pos):
    """Короткий ИИ-отчёт о паттернах блокировок. Cloudflare приоритетнее, Groq запасной."""
    if not (os.environ.get("CF_ACCOUNT_ID", "").strip() and os.environ.get("CF_API_TOKEN", "").strip()) \
            and not os.environ.get("GROQ_API_KEY", "").strip():
        print("CF_ACCOUNT_ID/CF_API_TOKEN (или GROQ_API_KEY) не заданы — ИИ-комментарий пропущен "
              "(модель работает и без него).")
        return None
    top = sorted(scores.items(), key=lambda kv: -kv[1]["risk"])[:15]
    ranked = sorted(zip(feat_names, w), key=lambda t: -abs(t[1]))[:8]
    messages = _ai_messages(ranked, n, pos, top)
    text = None
    if os.environ.get("CF_ACCOUNT_ID", "").strip() and os.environ.get("CF_API_TOKEN", "").strip():
        text = _ask_cloudflare(messages)
    if text is None and os.environ.get("GROQ_API_KEY", "").strip():
        text = _ask_groq(messages)
    return text or None


def send_telegram(text):
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        return
    data = urllib.parse.urlencode({"chat_id": chat_id, "text": text[:4000]}).encode("utf-8")
    try:
        req = urllib.request.Request("https://api.telegram.org/bot%s/sendMessage" % token, data=data)
        with urllib.request.urlopen(req, timeout=30) as resp:
            resp.read()
    except Exception as e:
        print("Telegram: не отправлено (%s)." % e)


def maybe_alert(scores, pool_n):
    """Тревога «похоже на волну блокировок», если серверов с высоким риском много. Раз в сутки."""
    high = sum(1 for r in scores.values() if r["risk"] >= HIGH_RISK)
    share = high / max(pool_n, 1)
    if share < ALERT_SHARE or pool_n < 30:
        return
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    state = read_json(ALERT_STATE_FILE) or {}
    if state.get("last_alert") == today:
        return
    print("ВНИМАНИЕ: %.0f%% пула (%d из %d) с риском >= %d — похоже на волну блокировок."
          % (100 * share, high, pool_n, HIGH_RISK))
    send_telegram("⚠️ KoteitoVPN: %.0f%% пула (%d из %d серверов) с высоким риском блокировки "
                  "(>= %d/100). Похоже на волну блокировок. Подробности: output/risk_scores.json"
                  % (100 * share, high, pool_n, HIGH_RISK))
    try:
        with open(ALERT_STATE_FILE, "w", encoding="utf-8") as f:
            json.dump({"last_alert": today}, f, ensure_ascii=False)
    except OSError as e:
        print("Состояние тревоги не записано: %s" % e)


def main():
    started = time.time()
    pool = load_pool()
    if len(pool) < 20:
        print("Пул слишком мал (%d серверов) — риск-модель не обучается." % len(pool))
        return
    rkn_ips, asn_hist, dead, lte_red = load_labels()
    asn_map, tspu = load_context()

    x, y, keys = [], [], []
    for c in pool:
        key = addr_key(c.get("raw", ""))
        if not key or key in keys:
            continue
        keys.append(key)
        x.append(features_of(c, asn_hist, tspu, asn_map))
        y.append(label_of(c, rkn_ips, dead, lte_red))

    n, pos = len(x), sum(y)
    print("Риск-модель: серверов %d, заблокированных %d (%.0f%%), признаков %d."
          % (n, pos, 100.0 * pos / max(n, 1), len(FEATURES)))
    if n < 20:
        print("После разбора ссылок осталось мало данных — обучение пропущено.")
        return
    if pos == 0 or pos == n:
        print("Все метки одинаковые (%d из %d) — обучение пропущено, риски не выданы." % (pos, n))
        return

    mean, std, w, b = fit(x, y)
    p = [predict(mean, std, w, b, v) for v in x]
    q = auc(y, p)
    print("Качество на обучении (train_auc): %.2f (0.5 = угадывание, 1.0 = идеал)." % q)

    scores = {k: {"risk": int(round(100 * pi)), "y": yi} for k, yi, pi in zip(keys, y, p)}
    high = sum(1 for r in scores.values() if r["risk"] >= HIGH_RISK)
    print("Высокий риск (>= %d): %d серверов." % (HIGH_RISK, high))
    for k, r in sorted(scores.items(), key=lambda kv: -kv[1]["risk"])[:10]:
        print("  риск %3d  %s%s" % (r["risk"], k, "  [уже заблокирован]" if r["y"] else ""))

    try:
        with open(WEIGHTS_FILE, "w", encoding="utf-8") as f:
            json.dump({"version": 1, "updated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                       "features": list(FEATURES), "mean": mean, "std": std, "w": w, "b": b,
                       "trained_on": n, "positives": pos, "train_auc": round(q, 3)}, f, ensure_ascii=False, indent=1)
    except OSError as e:
        print("Веса не записаны: %s" % e)
    try:
        with open(SCORES_FILE, "w", encoding="utf-8") as f:
            json.dump({"updated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                       "model": "logreg-v1", "trained_on": n, "positives": pos,
                       "train_auc": round(q, 3), "scores": scores}, f, ensure_ascii=False)
    except OSError as e:
        print("Оценки не записаны: %s" % e)

    report = ai_report(list(FEATURES), w, mean, std, pool, scores, n, pos)
    if report:
        try:
            with open(REPORT_FILE, "w", encoding="utf-8") as f:
                f.write("Обновлено: %s\n\n%s\n" % (
                    datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), report))
        except OSError as e:
            print("Отчёт ИИ не записан: %s" % e)
        print("AI-отчёт:\n%s" % report)
        send_telegram("🤖 KoteitoVPN, отчёт риск-модели (AUC %.2f):\n\n%s" % (q, report))

    maybe_alert(scores, n)
    print("Готово за %.0f сек." % (time.time() - started))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("risk_model: непредвиденная ошибка (%s), сборка не падает." % e)
