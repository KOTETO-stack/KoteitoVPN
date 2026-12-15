"""Сторож подписки: следит, чтобы конвейер не вставал молча.

Раз в часовой цикл метронома проверяет, когда последний раз обновлялся
output/subscription.txt (по коммитам через GitHub API). Если подписка не
обновлялась дольше MAX_HOURS часов — шлёт тревогу в Telegram. Так владелец
узнаёт о поломке сразу, а не через сутки.

Скрипт никогда не падает с ошибкой: сторож не должен ломать конвейер.
"""
import json
import os
import urllib.request
from datetime import datetime, timezone

# Порог тревоги; можно переопределить env WATCHDOG_MAX_HOURS.
# 6 ч — компромисс: и не спамит при троттлинге cron, и ловит поломку
# быстрее суток (реальный инцидент был замечен только на 7.1 ч).
MAX_HOURS = float(os.environ.get("WATCHDOG_MAX_HOURS", "6"))
REPO = os.environ.get("GITHUB_REPOSITORY", "")
TOKEN = os.environ.get("GITHUB_TOKEN", "")


def telegram(text):
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    chat = os.environ.get("TELEGRAM_CHAT_ID")
    print(text)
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


def last_subscription_ts():
    """Дата последнего коммита output/subscription.txt (ISO) или None."""
    url = ("https://api.github.com/repos/%s/commits?path=output/subscription.txt"
           "&per_page=1" % REPO)
    headers = {"Accept": "application/vnd.github+json",
               "User-Agent": "KoteitoVPN-watchdog"}
    if TOKEN:
        headers["Authorization"] = "Bearer %s" % TOKEN
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    if not data:
        return None
    return data[0]["commit"]["committer"]["date"]


def main():
    if not REPO:
        print("Сторож: нет GITHUB_REPOSITORY, пропускаю")
        return
    try:
        ts = last_subscription_ts()
    except Exception as e:
        # API недоступен — это НЕ «всё хорошо», сообщаем о неизвестном состоянии.
        telegram("⚠️ Сторож: GitHub API недоступен (%s), состояние подписки неизвестно. "
                 "Проверьте Actions -> Heartbeat." % e)
        return
    if not ts:
        telegram("⚠️ Сторож: не удалось получить дату подписки (пустой ответ API). "
                 "Состояние неизвестно — проверьте Actions -> Heartbeat.")
        return
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    age_h = (datetime.now(timezone.utc) - dt).total_seconds() / 3600.0
    print("Сторож: подписка обновлена %.1f ч назад (%s UTC)" % (age_h, ts[:16]))
    if age_h >= MAX_HOURS:
        telegram("🚨 Сторож: подписка не обновлялась %.1f ч (норма — не больше %.0f ч).\n"
                 "Последнее обновление: %s UTC.\n"
                 "Похоже, метроном застрял — загляни в Actions -> Heartbeat."
                 % (age_h, MAX_HOURS, ts[:16].replace("T", " ")))
    else:
        print("Сторож: всё в норме")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("Сторож: непредвиденная ошибка (%s), конвейер продолжается" % e)
