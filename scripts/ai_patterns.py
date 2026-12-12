"""ИИ-аналитика блокировок: ищем закономерности среди серверов, недоступных из РФ.

Как это работает:
  1. Собираем локальную статистику: какие проверенные серверы недоступны из России
     (output/ru_probe.json), к каким сетям (ASN), портам и протоколам они относятся
     (output/asn_info.json, output/raw_servers.txt).
  2. «Плохие» сети/порты/протоколы считаем СВОИМ кодом по доле заблокированных —
     это данные, а не мнение языковой модели, фантазировать тут нечему.
  3. Если задан секрет GROQ_API_KEY, отправляем в Groq только агрегаты (без ссылок,
     паролей и имён пользователей) и получаем объяснение закономерностей.
  4. Пишем output/ai_patterns.json. Его читает build_subscription.py и слегка
     штрафует серверы из «плохих» сетей — но ТОЛЬКО при confidence=high.

Без GROQ_API_KEY скрипт всё равно считает и сохраняет статистику (просто без
ИИ-комментария) — данные копятся с первого же запуска. Скрипт НИКОГДА не падает
с ошибкой: конвейер не должен ломаться из-за аналитики.
"""
import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(ROOT, "output")
PROBE_FILE = os.path.join(OUT_DIR, "ru_probe.json")
ASN_FILE = os.path.join(OUT_DIR, "asn_info.json")
RAW_FILE = os.path.join(OUT_DIR, "raw_servers.txt")
PATTERNS_FILE = os.path.join(OUT_DIR, "ai_patterns.json")
MEMORY_FILE = os.path.join(OUT_DIR, "ai_memory.md")  # постоянная память ИИ: накопленные выводы

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
# llama-3.3-70b-versatile деприирован Groq для Free/Developer-тарифа (shutdown 16.08.2026),
# поэтому основная модель — openai/gpt-oss-120b (рекомендация самого Groq, JSON mode, reasoning).
GROQ_MODEL = "openai/gpt-oss-120b"
# Запасные модели: пробуются по порядку, если основная недоступна (404/410/деприкация).
GROQ_FALLBACKS = ("openai/gpt-oss-20b", "qwen/qwen3.6-27b")

KEEP_HOURS = 72            # свежесть проб из ru_probe.json (как в самом ru_probe)
MIN_CHECKED_ASN = 8        # минимум проверенных серверов в сети, чтобы судить о сети
MIN_BLOCKED_ASN = 5        # минимум заблокированных, чтобы назвать сеть «плохой»
ASN_BAD_SHARE = 0.6        # доля заблокированных в сети, при которой сеть «плохая»
MIN_CHECKED_PORT = 10
MIN_BLOCKED_PORT = 5
PORT_BAD_SHARE = 0.5
MIN_CHECKED_PROTO = 10
PROTO_BAD_SHARE = 0.5
AI_REFRESH_HOURS = 1       # ИИ делает выводы каждый час (владелец просил постоянную работу)
MAX_TOKENS = 900
MAX_MEMORY_CHARS = 12000   # сколько символов памяти даём ИИ в промпт (хвост, от старых к новым)
MEMORY_FILE_LIMIT = 40000  # предел размера файла памяти (лишнее с начала отрезаем)

PROTO_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]+)://")


def load_json(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}


def read_links(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            text = f.read().strip()
    except OSError:
        return []
    if text and "://" not in text:
        import base64
        try:
            text = base64.b64decode(text + "=" * (-len(text) % 4)).decode("utf-8", "ignore")
        except Exception:
            return []
    return [line.strip() for line in text.splitlines() if "://" in line]


def servers_index():
    """host:port -> {host, port, proto} из raw_servers.txt."""
    index = {}
    for line in read_links(RAW_FILE):
        try:
            m = PROTO_RE.match(line)
            u = urllib.parse.urlparse(line)
            if not m or not u.hostname or not u.port:
                continue
            key = "%s:%d" % (u.hostname.lower(), u.port)
            index.setdefault(key, {
                "host": u.hostname.lower(),
                "port": u.port,
                "proto": m.group(1).lower(),
            })
        except (ValueError, IndexError):
            continue
    return index


def bump(counter, key, blocked):
    pair = counter.setdefault(key, [0, 0])  # [blocked, checked]
    pair[1] += 1
    if blocked:
        pair[0] += 1


def to_bad(counter, min_checked, min_blocked, bad_share, name_of=None):
    """counter: key -> [blocked, checked] -> список «плохих» ключей."""
    bad = []
    for key, (blocked, checked) in counter.items():
        if checked < min_checked or blocked < min_blocked:
            continue
        share = blocked / float(checked)
        if share >= bad_share:
            item = {"key": key, "blocked": blocked, "checked": checked,
                    "share": round(share, 2)}
            if name_of:
                item["name"] = name_of(key)
            bad.append(item)
    bad.sort(key=lambda x: (-x["blocked"], -x["share"]))
    return bad


def collect_stats():
    probe = load_json(PROBE_FILE)
    if not probe:
        return None
    now = time.time()
    fresh = {}
    for key, entry in probe.items():
        try:
            if now - float(entry.get("t", 0)) < KEEP_HOURS * 3600:
                fresh[key] = entry
        except (TypeError, ValueError):
            continue
    if not fresh:
        return None

    asn = load_json(ASN_FILE)
    servers = servers_index()

    by_asn, by_port, by_proto = {}, {}, {}
    asn_names = {}
    blocked_total = 0
    for key, entry in fresh.items():
        total = int(entry.get("total", 0) or 0)
        ok = int(entry.get("ok", 0) or 0)
        if total <= 0:
            continue
        blocked = ok == 0
        blocked_total += 1 if blocked else 0
        info = servers.get(key) or {}
        host = info.get("host") or key.rsplit(":", 1)[0]
        port = info.get("port") or key.rsplit(":", 1)[-1]
        proto = info.get("proto") or "?"
        net = asn.get(host) or {}
        asn_label = str(net.get("asn") or "").upper() or "неизвестно"
        if asn_label != "неизвестно" and asn_label not in asn_names:
            asn_names[asn_label] = str(net.get("name") or "")[:60]
        bump(by_asn, asn_label, blocked)
        bump(by_port, str(port), blocked)
        bump(by_proto, proto, blocked)

    return {
        "checked": len(fresh),
        "blocked": blocked_total,
        "bad_asns": to_bad(by_asn, MIN_CHECKED_ASN, MIN_BLOCKED_ASN, ASN_BAD_SHARE,
                           lambda k: asn_names.get(k, "")),
        "bad_ports": to_bad(by_port, MIN_CHECKED_PORT, MIN_BLOCKED_PORT, PORT_BAD_SHARE),
        "bad_protos": to_bad(by_proto, MIN_CHECKED_PROTO, 3, PROTO_BAD_SHARE),
    }


def stats_fingerprint(stats):
    blob = json.dumps({k: stats[k] for k in ("bad_asns", "bad_ports", "bad_protos")},
                      sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def load_memory_tail():
    """Хвост файла памяти (накопленный опыт прошлых анализов) — отдаём ИИ в промпт."""
    try:
        with open(MEMORY_FILE, encoding="utf-8") as f:
            return f.read()[-MAX_MEMORY_CHARS:]
    except OSError:
        return ""


def append_memory(stats, used_model, summary, advice, confidence):
    """Дописывает вывод ИИ в постоянную память output/ai_memory.md (с урезкой до лимита)."""
    stamp = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    def names(lst):
        return ", ".join("%s(%d/%d)" % (x["key"], x["blocked"], x["checked"])
                         for x in lst[:8]) or "-"
    entry = (
        "\n## %s — модель %s (уверенность: %s)\n"
        "Проверено %d, заблокировано %d.\n"
        "Плохие сети: %s\nПлохие порты: %s\nПлохие протоколы: %s\n"
        "Вывод: %s\n"
        "Совет: %s\n"
    ) % (stamp, used_model, confidence, stats["checked"], stats["blocked"],
         names(stats["bad_asns"]), names(stats["bad_ports"]), names(stats["bad_protos"]),
         summary, advice)
    old = ""
    try:
        with open(MEMORY_FILE, encoding="utf-8") as f:
            old = f.read()
    except OSError:
        pass  # файла ещё нет — начинаем память с чистого листа
    try:
        blob = (old + entry)[-MEMORY_FILE_LIMIT:]
        tmp = MEMORY_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(blob)
        os.replace(tmp, MEMORY_FILE)
    except OSError as e:
        print("ИИ-аналитика: не смог дописать память (%s)" % e)


def build_trend(doc, stats):
    """Сравнивает статистику с прошлым запуском: динамика проверок/блокировок,
    новые и «отболевшие» плохие сети. Нужна ИИ, чтобы видеть тренд, а не срез."""
    try:
        prev_checked = int(doc.get("checked", 0))
        prev_blocked = int(doc.get("blocked", 0))
        prev_asns = set(str(x.get("key", "")) for x in doc.get("bad_asns", []))
    except (TypeError, ValueError):
        prev_checked, prev_blocked, prev_asns = 0, 0, set()
    cur_asns = set(x["key"] for x in stats["bad_asns"])
    parts = ["проверено: %d (%+d), заблокировано: %d (%+d)"
             % (stats["checked"], stats["checked"] - prev_checked,
                stats["blocked"], stats["blocked"] - prev_blocked)]
    new = cur_asns - prev_asns
    gone = prev_asns - cur_asns
    if new:
        parts.append("новые плохие сети: " + ", ".join(sorted(new)))
    if gone:
        parts.append("прекратили блокироваться: " + ", ".join(sorted(gone)))
    if not new and not gone:
        parts.append("список плохих сетей не изменился")
    return "; ".join(parts)


def groq_review(stats, memory, trend):
    """Спрашивает Groq. Возвращает (summary, advice, confidence, model) или бросает исключение.
    Перебирает модели: GROQ_MODEL, затем GROQ_FALLBACKS (если модель деприирована/недоступна)."""
    key = os.environ.get("GROQ_API_KEY", "").strip()
    if not key:
        raise RuntimeError("нет GROQ_API_KEY")
    payload = {
        "checked_total": stats["checked"],
        "blocked_total": stats["blocked"],
        "bad_asns": stats["bad_asns"][:12],
        "bad_ports": stats["bad_ports"][:8],
        "bad_protos": stats["bad_protos"][:6],
        "trend": trend,
    }
    system = (
        "Ты аналитик по интернет-цензуре в России. Тебе дают агрегированную статистику "
        "проверок VPN-серверов: какие сети (ASN), порты и протоколы массово недоступны "
        "из РФ. Ответь СТРОГО одним JSON-объектом без markdown: "
        '{"summary": "2-4 предложения о закономерностях", '
        '"advice": "1-2 предложения: какие серверы выбирать", '
        '"confidence": "low|medium|high"}. '
        "confidence=high только если выборка большая (blocked_total >= 20) и картина "
        "однозначная. Не выдумывай ASN и факты, которых нет в данных."
    )
    if memory:
        system += (
            "\n\nТвои прошлые выводы (накопленный опыт, от старых к свежим):\n"
            + memory
            + "\nУчитывай его: если свежие данные подтверждают прошлые выводы — отметь "
              "устойчивость закономерности; если противоречат — скажи, что изменилось. "
              "Поле trend показывает динамику с прошлого анализа."
        )
    last_err = None
    for model in (GROQ_MODEL,) + GROQ_FALLBACKS:
        body = json.dumps({
            "model": model,
            "temperature": 0.2,
            "max_tokens": MAX_TOKENS,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
            ],
        }).encode("utf-8")
        req = urllib.request.Request(GROQ_URL, data=body, headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer %s" % key,
        })
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                answer = json.loads(resp.read().decode("utf-8", "replace"))
            text = answer["choices"][0]["message"]["content"]
            parsed = json.loads(text)
            confidence = str(parsed.get("confidence", "")).lower()
            if confidence not in ("low", "medium", "high"):
                confidence = "low"
            return (str(parsed.get("summary", ""))[:1000],
                    str(parsed.get("advice", ""))[:600],
                    confidence,
                    model)
        except Exception as e:
            last_err = e
            print("ИИ-аналитика: модель %s недоступна (%s) — пробую следующую" % (model, e))
    raise last_err if last_err else RuntimeError("ни одна модель Groq не ответила")


def telegram(text):
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    chat = os.environ.get("TELEGRAM_CHAT_ID")
    if not token or not chat:
        return
    body = json.dumps({"chat_id": chat, "text": text[:3500]}).encode()
    req = urllib.request.Request(
        "https://api.telegram.org/bot%s/sendMessage" % token,
        data=body, headers={"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, timeout=30).read()
    except Exception as e:
        print("Telegram: ошибка", e)


def save_patterns(doc):
    os.makedirs(OUT_DIR, exist_ok=True)
    tmp = PATTERNS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=1)
    os.replace(tmp, PATTERNS_FILE)


def main():
    stats = collect_stats()
    if not stats:
        print("ИИ-аналитика: нет свежих данных проб из РФ (output/ru_probe.json)")
        return
    doc = load_json(PATTERNS_FILE)
    fingerprint = stats_fingerprint(stats)

    ai_age = None
    try:
        ai_age = time.time() - float(doc.get("ai_updated", 0))
    except (TypeError, ValueError):
        ai_age = None
    need_ai = (doc.get("fingerprint") != fingerprint
               or ai_age is None or ai_age > AI_REFRESH_HOURS * 3600
               or not doc.get("summary"))

    memory = load_memory_tail()
    trend = build_trend(doc, stats)

    doc = {
        "updated": int(time.time()),
        "fingerprint": fingerprint,
        "trend": trend,
        "checked": stats["checked"],
        "blocked": stats["blocked"],
        "bad_asns": stats["bad_asns"],
        "bad_ports": stats["bad_ports"],
        "bad_protos": stats["bad_protos"],
        "summary": doc.get("summary", ""),
        "advice": doc.get("advice", ""),
        "confidence": doc.get("confidence", ""),
        "model": doc.get("model", ""),
    }

    if need_ai:
        try:
            summary, advice, confidence, used_model = groq_review(stats, memory, trend)
            doc.update({"summary": summary, "advice": advice,
                        "confidence": confidence, "model": used_model,
                        "ai_updated": int(time.time())})
            append_memory(stats, used_model, summary, advice, confidence)
            print("ИИ-аналитика: Groq ответил (модель %s, confidence=%s)" % (used_model, confidence))
            if summary:
                telegram("🤖 ИИ-аналитика блокировок (уверенность: %s):\n%s\n\n💡 %s"
                         % (confidence, summary, advice))
        except RuntimeError:
            print("ИИ-аналитика: GROQ_API_KEY не задан — сохраняю только статистику. "
                  "Добавьте секрет в Settings -> Secrets and variables -> Actions.")
        except Exception as e:
            print("ИИ-аналитика: Groq недоступен (%s) — сохраняю только статистику" % e)
    else:
        print("ИИ-аналитика: данные не изменились, переиспользую прошлый ответ ИИ")

    save_patterns(doc)
    print("ИИ-аналитика: проверено %d, заблокировано %d, плохих сетей %d, "
          "портов %d, протоколов %d"
          % (stats["checked"], stats["blocked"], len(stats["bad_asns"]),
             len(stats["bad_ports"]), len(stats["bad_protos"])))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("ИИ-аналитика: непредвиденная ошибка (%s), конвейер продолжается" % e)
