#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
rescue_schedule.py — самолечение пропусков планировщика GitHub.

GitHub иногда ТИХО пропускает scheduled-запуски (крон «каждый час» может
реально сработать 2–4 раза в сутки). Из-за этого сбор серверов устаревает,
а сторож (ai_watchdog.py) присылает отчёт «проблемы со сборкой».

Этот скрипт запускается из collect_reports.yml (каждые 2 часа) и:
 1. Считает возраст output/raw_servers.txt (по истории git — так же, как сторож).
 2. Через GitHub API проверяет, нет ли сейчас активного (in_progress/queued)
    запуска collect_and_test.yml.
 3. Если файл старше порога и активного запуска нет — принудительно запускает
    collect_and_test.yml (workflow_dispatch через GITHUB_TOKEN разрешён и
    НЕ вызывает рекурсии) и пишет заметку в Telegram, если секреты заданы.

Любая ошибка — тихий пропуск, код 0: скрипт не должен ронять workflow.
Порог можно менять env-переменной RESCUE_MAX_AGE_HOURS (по умолчанию 3.5).
"""
import json
import os
import subprocess
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

ROOT = os.path.join(os.path.dirname(__file__), "..")
WORKFLOW = "collect_and_test.yml"
RAW_FILE = "output/raw_servers.txt"
BRANCH = "main"
USER_AGENT = "KoteitoVPN-rescue"


def max_age_hours():
    try:
        return float(os.environ.get("RESCUE_MAX_AGE_HOURS", "3.5"))
    except ValueError:
        return 3.5


def raw_age_hours():
    """Часов с последнего коммита, менявшего raw_servers.txt, или None."""
    try:
        res = subprocess.run(
            ["git", "log", "-1", "--format=%ct", "--", RAW_FILE],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )
        out = res.stdout.strip()
        if out:
            return (time.time() - int(out)) / 3600.0
    except Exception:
        pass
    # Fallback: shallow clone (fetch-depth: 1) не даёт git log — берём mtime файла
    try:
        return (time.time() - os.path.getmtime(os.path.join(ROOT, RAW_FILE))) / 3600.0
    except Exception:
        return None


def github_request(url, token, data=None, method="GET"):
    headers = {
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": USER_AGENT,
    }
    body = None
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def has_active_run(token, repo):
    """Есть ли сейчас активный (in_progress или queued) запуск сбора."""
    url = ("https://api.github.com/repos/%s/actions/workflows/%s/runs"
           "?per_page=20" % (repo, WORKFLOW))
    try:
        data = json.loads(github_request(url, token).decode("utf-8"))
    except Exception as e:
        print("Не удалось проверить активные запуски: %s" % e)
        return True  # не знаем — безопаснее ничего не дёргать
    for run in data.get("workflow_runs", []):
        if run.get("status") in ("in_progress", "queued"):
            started = run.get("run_started_at") or run.get("created_at")
            try:
                dt = datetime.fromisoformat(started.replace("Z", "+00:00"))
                age_h = (datetime.now(timezone.utc) - dt).total_seconds() / 3600.0
                if age_h <= 2.5:
                    return True
            except Exception:
                return True
    return False


def dispatch_collect(token, repo):
    url = ("https://api.github.com/repos/%s/actions/workflows/%s/dispatches"
           % (repo, WORKFLOW))
    github_request(url, token, data={"ref": BRANCH}, method="POST")


def send_telegram(text):
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        print(text)
        return
    try:
        data = urllib.parse.urlencode({"chat_id": chat_id, "text": text[:4000]}).encode("utf-8")
        req = urllib.request.Request("https://api.telegram.org/bot%s/sendMessage" % token, data=data)
        with urllib.request.urlopen(req, timeout=30) as resp:
            resp.read()
    except Exception as e:
        print("Telegram не отправлен: %s" % e)


def main():
    token = os.environ.get("GITHUB_TOKEN")
    repo = os.environ.get("GITHUB_REPOSITORY")
    if not token or not repo:
        print("GITHUB_TOKEN/GITHUB_REPOSITORY не заданы — самолечение пропущено.")
        return

    age = raw_age_hours()
    if age is None:
        print("Не удалось определить возраст raw_servers.txt — самолечение пропущено.")
        return
    print("Возраст raw_servers.txt: %.2f ч (порог %.1f ч)" % (age, max_age_hours()))
    if age <= max_age_hours():
        print("Сбор свежий, лечение не нужно.")
        return
    if has_active_run(token, repo):
        print("Активный запуск сбора уже есть — лечение не нужно.")
        return
    try:
        dispatch_collect(token, repo)
    except Exception as e:
        print("Не удалось запустить сбор принудительно: %s" % e)
        return
    msg = ("🛠 KoteitoVPN: самолечение\n"
           "Сбор серверов молчал %.1f ч (планировщик GitHub пропускал запуски).\n"
           "collect_and_test запущен принудительно." % age)
    print(msg)
    send_telegram(msg)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("Самолечение пропущено: %s" % e)
