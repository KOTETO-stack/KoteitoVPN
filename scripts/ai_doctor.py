#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ai_doctor.py — «ИИ-доктор»: самолечение конвейера по безопасной схеме.

Что делает:
 1. Через GitHub API ищет УПАВШИЕ запуски collect_and_test.yml и build_subscription.yml
    за последние MAX_AGE_HOURS часов.
 2. Для каждого ещё не разобранного запуска скачивает лог упавших job'ов и вырезает
    кусок вокруг ошибок (##[error], Traceback, error: и т.п.).
 3. Отправляет этот кусок ИИ (Groq -> GitHub Models -> Cloudflare -> AI_BASE_URL/APInex)
    и просит: диагноз простыми словами + конкретное предложение по исправлению.
 4. Сохраняет отчёт в output/ai_doctor/<workflow>_<run>.md и output/ai_doctor/latest.json,
    шлёт краткий диагноз в Telegram (первый бот — отчёты).
 5. Отмечает запуск разобранным в output/ai_doctor/state.json (коммитится, чтобы
    не разбирать один и тот же сбой по нескольку раз).

ВАЖНО (безопасность):
 - Скрипт НИКОГДА не меняет код репозитория. Только читает логи и пишет отчёты.
   Применение предложений — за человеком/ассистентом после локальной проверки.
 - ИИ отправляется ТОЛЬКО кусок лога упавшего шага. GitHub маскирует секреты в логах,
   а дополнительные строки с токенами/ключами вырезаются на всякий случай.
 - Любая ошибка не роняет конвейер: main обёрнут в try/except, exit 0 всегда.
"""
import json
import os
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

ROOT = os.path.join(os.path.dirname(__file__), "..")
OUT_DOCTOR = os.path.join(ROOT, "output", "ai_doctor")

REPO = os.environ.get("GITHUB_REPOSITORY", "")
TOKEN = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""

MAX_AGE_HOURS = 6        # разбираем только свежие сбои
MAX_RUNS_PER_CYCLE = 2   # не больше разобранных сбоев за один прогон (лимиты ИИ)
MAX_LOG_CHARS = 3500     # сколько символов лога максимум уходит к ИИ
MAX_LOG_BYTES = 2_000_000  # не читаем лог job целиком (защита от гигантских логов)
MAX_TOKENS = 900

# Те же каналы, что у ai_patterns.py (единая цепочка на весь проект).
GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
GROQ_MODEL = "openai/gpt-oss-120b"
GROQ_FALLBACKS = ("openai/gpt-oss-20b", "qwen/qwen3.6-27b")
GHM_URL = "https://models.github.ai/inference/chat/completions"
GHM_MODELS = ("openai/gpt-4o-mini", "meta/Llama-3.3-70B-Instruct")
CF_URL_TMPL = "https://api.cloudflare.com/client/v4/accounts/%s/ai/v1/chat/completions"
CF_MODELS = ("@cf/meta/llama-3.3-70b-instruct-fp8-fast",)

# Универсальный слот (4-й в цепочке): настраивается через секреты AI_BASE_URL, AI_API_KEY, AI_MODEL.
# РЕКОМЕНДУЕМО: OpenRouter — стабильный бесплатный тир, лучшая бесплатная модель.
#   AI_BASE_URL=https://openrouter.ai/api/v1/chat/completions
#   AI_API_KEY=sk-or-v1-... (бесплатный ключ с openrouter.ai/keys)
#   AI_MODEL=nvidia/nemotron-3-ultra
# Nemotron 3 Ultra (NVIDIA) — равна/ближе всего к Claude Sonnet по рассуждениям и коду.

WORKFLOWS = ("collect_and_test.yml", "build_subscription.yml")

ERROR_MARKERS = (
    "##[error]", "error:", "Error:", "ERROR:", "Traceback",
    "FAILED", "failed with exit code", "Process completed with exit code",
    "fatal:", "panic", "Unexpected", "not found in crate",
)

# Строки, которые нельзя отправлять ИИ даже случайно (маскируем значения).
REDACT_PATTERNS = (
    re.compile(r"(ghp_|github_pat_|cf_|sk-|xoxb-)[A-Za-z0-9_\-]{8,}"),
    re.compile(r"(token|password|secret|key)\s*[:=]\s*\S+", re.IGNORECASE),
    re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b"),                       # Groq
    re.compile(r"\b\d{6,12}:[A-Za-z0-9_-]{25,}\b"),                # Telegram bot token
    re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{20,}\b", re.IGNORECASE),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"),                    # Google
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),              # Slack
)


def http_json(url, token=None, expect=200, timeout=30):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "KoteitoVPN-ai-doctor"}
    if token:
        headers["Authorization"] = "Bearer %s" % token
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def http_text(url, token, timeout=60):
    req = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "KoteitoVPN-ai-doctor",
        "Authorization": "Bearer %s" % token,
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read(MAX_LOG_BYTES + 1).decode("utf-8", "replace")


def load_state():
    try:
        with open(os.path.join(OUT_DOCTOR, "state.json"), "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("done"), dict):
            return data
    except Exception:
        pass
    return {"done": {}}


def save_state(state):
    try:
        os.makedirs(OUT_DOCTOR, exist_ok=True)
        # храним не больше 200 последних разобранных запусков
        done = state.get("done", {})
        if len(done) > 200:
            for k in sorted(done, key=lambda k: done[k])[: len(done) - 200]:
                done.pop(k, None)
        tmp = os.path.join(OUT_DOCTOR, "state.json.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=1)
        os.replace(tmp, os.path.join(OUT_DOCTOR, "state.json"))
    except Exception as e:
        print("ИИ-доктор: state.json не сохранён (%s)" % e)


def redact(text):
    for pat in REDACT_PATTERNS:
        text = pat.sub("[REDACTED]", text)
    return text


def failed_runs(workflow):
    """Свежие упавшие запуски workflow: [(run_id, created_iso, url)] по возрасту."""
    url = ("https://api.github.com/repos/%s/actions/workflows/%s/runs"
           "?status=completed&per_page=20" % (REPO, workflow))
    try:
        data = http_json(url, TOKEN)
    except Exception as e:
        print("ИИ-доктор: список запусков %s недоступен (%s)" % (workflow, e))
        return []
    now = datetime.now(timezone.utc)
    out = []
    for r in data.get("workflow_runs", []):
        # cancelled/action_required НЕ считаем сбоем: heartbeat с concurrency-группой
        # регулярно отменяет старые циклы — это штатно, а не поломка.
        if (r.get("conclusion") or "") not in ("failure", "timed_out", "startup_failure"):
            continue
        try:
            dt = datetime.fromisoformat((r.get("created_at") or "").replace("Z", "+00:00"))
        except ValueError:
            continue
        if (now - dt).total_seconds() > MAX_AGE_HOURS * 3600:
            continue
        out.append((r["id"], r.get("created_at", ""), r.get("html_url", "")))
    return out


def error_snippet(log_text):
    """Кусок лога вокруг ошибок, не длиннее MAX_LOG_CHARS."""
    lines = log_text.splitlines()
    hits = [i for i, ln in enumerate(lines) if any(m in ln for m in ERROR_MARKERS)]
    picked = []
    if hits:
        for i in hits:
            picked.extend(range(max(0, i - 2), min(len(lines), i + 6)))
    if not picked:
        picked = range(max(0, len(lines) - 50), len(lines))
    seen, out = set(), []
    for i in picked:
        if i in seen:
            continue
        seen.add(i)
        ln = lines[i].rstrip()
        if ln.strip():
            out.append(ln)
    text = redact("\n".join(out))
    if len(text) > MAX_LOG_CHARS:
        # оставляем хвост — там обычно финальная ошибка
        text = "…(начало обрезано)…\n" + text[-MAX_LOG_CHARS:]
    return text


def run_log_snippet(run_id):
    """Кусок лога упавших job'ов запуска или пустая строка."""
    jobs = http_json("https://api.github.com/repos/%s/actions/runs/%s/jobs" % (REPO, run_id), TOKEN)
    parts = []
    for job in jobs.get("jobs", []):
        if (job.get("conclusion") or "") != "failure":
            continue
        try:
            log = http_text(job["log_url"] if "log_url" in job else
                            "https://api.github.com/repos/%s/actions/jobs/%s/logs" % (REPO, job["id"]),
                            TOKEN)
        except urllib.error.HTTPError as e:
            print("ИИ-доктор: лог job %s недоступен (HTTP %s)" % (job["id"], e.code))
            continue
        except Exception as e:
            print("ИИ-доктор: лог job %s не скачался (%s)" % (job["id"], e))
            continue
        snippet = error_snippet(log)
        if snippet:
            parts.append("--- job: %s ---\n%s" % (job.get("name", "?"), snippet))
    return "\n\n".join(parts)[:MAX_LOG_CHARS + 1500]


def ai_candidates():
    gkey = os.environ.get("GROQ_API_KEY", "").strip()
    mkey = os.environ.get("MODELS_TOKEN", "").strip()
    cf_acc = os.environ.get("CF_ACCOUNT_ID", "").strip()
    cf_tok = os.environ.get("CF_API_TOKEN", "").strip()
    base = os.environ.get("AI_BASE_URL", "").strip()
    akey = os.environ.get("AI_API_KEY", "").strip()
    models = tuple(m.strip() for m in os.environ.get("AI_MODEL", "").split(",") if m.strip())
    cand = []
    if gkey:
        cand += [(GROQ_URL, gkey, m) for m in (GROQ_MODEL,) + GROQ_FALLBACKS]
    if mkey:
        cand += [(GHM_URL, mkey, m) for m in GHM_MODELS]
    if cf_acc and cf_tok:
        cand += [(CF_URL_TMPL % cf_acc, cf_tok, m) for m in CF_MODELS]
    if base and akey and models:
        cand += [(base, akey, m) for m in models]
    return cand


SYSTEM = (
    "Ты «ИИ-доктор» конвейера GitHub Actions проекта KoteitoVPN (сбор VPN-подписок). "
    "Тебе дают кусок лога упавшего запуска. Отвечай СТРОГО одним JSON без markdown: "
    '{"diagnosis": "что сломалось, простыми словами, 2-5 предложений по-русски", '
    '"fix": "конкретное предложение исправления: какой файл и что поменять; если по логу '
    'неясно — напиши «требуется ручной разбор» и чего не хватило", '
    '"confidence": "low|medium|high"}. '
    "Не выдумывай файлы и факты, которых нет в логе. Не предлагай менять секреты и права доступа. "
    "Пиши на русском БЕЗ опечаток: 'Наблюдается', не 'Nаблюдается' (латинская N). "
    "temperature=0.1, top_p=0.9."
)


def ask_ai(snippet):
    last_err = None
    for url, key, model in ai_candidates():
        body = json.dumps({
            "model": model,
            "temperature": 0.1,
            "max_tokens": MAX_TOKENS,
            "messages": [
                {"role": "system", "content": SYSTEM},
                {"role": "user", "content": snippet},
            ],
        }).encode("utf-8")
        req = urllib.request.Request(url, data=body, headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer %s" % key,
        })
        try:
            with urllib.request.urlopen(req, timeout=90) as resp:
                answer = json.loads(resp.read().decode("utf-8", "replace"))
            text = answer["choices"][0]["message"]["content"]
            if text.startswith("```"):
                text = text.strip("`").lstrip("json").strip()
            parsed = json.loads(text)
            conf = str(parsed.get("confidence", "")).lower()
            return {
                "diagnosis": str(parsed.get("diagnosis", ""))[:1500],
                "fix": str(parsed.get("fix", ""))[:1500],
                "confidence": conf if conf in ("low", "medium", "high") else "low",
                "model": model,
            }
        except Exception as e:
            last_err = e
            print("ИИ-доктор: модель %s не ответила (%s) — пробую следующую" % (model, e))
    if last_err:
        print("ИИ-доктор: ни одна модель не ответила (%s)" % last_err)
    return None


def mechanical_diagnosis(snippet):
    """Запасной диагноз без ИИ: просто покажем ключевые строки ошибки."""
    lines = [ln for ln in snippet.splitlines() if any(m in ln for m in ERROR_MARKERS)]
    return {
        "diagnosis": "ИИ недоступен; ключевые строки ошибки из лога ниже.",
        "fix": "требуется ручной разбор",
        "confidence": "low",
        "model": "none",
        "error_lines": lines[-8:],
    }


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


def diagnose(run_id, workflow, created, url):
    print("ИИ-доктор: разбираю %s #%s (%s)" % (workflow, run_id, created[:16]))
    try:
        snippet = run_log_snippet(run_id)
    except Exception as e:
        print("ИИ-доктор: лог run %s не получен (%s), попробую в следующем цикле" % (run_id, e))
        return None
    if not snippet:
        print("ИИ-доктор: лог пуст/недоступен, пропускаю")
        return None
    result = ask_ai(snippet) or mechanical_diagnosis(snippet)
    result.update({"run_id": run_id, "workflow": workflow, "created": created, "url": url,
                   "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})

    os.makedirs(OUT_DOCTOR, exist_ok=True)
    report = (
        "# ИИ-доктор: %s #%s\n\n"
        "- Запуск: %s UTC\n"
        "- Workflow: `%s`\n"
        "- Ссылка: %s\n"
        "- Модель: %s (уверенность: %s)\n\n"
        "## Что сломалось\n\n%s\n\n"
        "## Предложение по исправлению\n\n%s\n\n"
        "## Кусок лога с ошибкой\n\n```\n%s\n```\n"
        % (workflow, run_id, created[:16].replace("T", " "), workflow, url or "—",
           result.get("model", "?"), result.get("confidence", "?"),
           result.get("diagnosis", ""), result.get("fix", ""),
           "\n".join(result.get("error_lines", [])) or snippet[-1200:])
    )
    fname = "%s_%s.md" % (workflow.replace(".yml", ""), run_id)
    with open(os.path.join(OUT_DOCTOR, fname), "w", encoding="utf-8") as f:
        f.write(report)
    with open(os.path.join(OUT_DOCTOR, "latest.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=1)

    msg = ("🩺 ИИ-доктор: упал %s (%s UTC)\n\n%s\n\n"
           "Как чинить: %s\n\nРазобранный запуск никем не исправлен автоматически — "
           "предложение сохранено в output/ai_doctor/." % (
               workflow, created[:16].replace("T", " "),
               result.get("diagnosis", ""), result.get("fix", "")))
    if url:
        msg += "\n\nЗапуск: %s" % url
    telegram(msg)
    print("ИИ-доктор: диагноз сохранён (%s), модель %s" % (fname, result.get("model")))
    return result


def main():
    if not REPO or not TOKEN:
        print("ИИ-доктор: нет GITHUB_REPOSITORY или токена — пропуск (конвейер не тронут)")
        return
    if not ai_candidates():
        print("ИИ-доктор: нет ИИ-ключей — будет только механический разбор")
    state = load_state()
    done = state.setdefault("done", {})
    fixed = 0
    for wf in WORKFLOWS:
        for run_id, created, url in failed_runs(wf):
            key = str(run_id)
            if key in done:
                continue
            res = diagnose(run_id, wf, created, url)
            if res is None:
                continue  # лог пуст/недоступен — НЕ помечаем done, ретрай в следующем цикле
            done[key] = int(time.time())
            save_state(state)
            fixed += 1
            if res and res.get("confidence") == "low" and res.get("model") not in ("none",):
                print("ИИ-доктор: низкая уверенность — предложение проверить руками")
            if fixed >= MAX_RUNS_PER_CYCLE:
                print("ИИ-доктор: лимит разборов за прогон достигнут (%d)" % fixed)
                return
    if not fixed:
        print("ИИ-доктор: свежих необработанных сбоев нет")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("ИИ-доктор: непредвиденная ошибка (%s), конвейер продолжается" % e)
