#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_subscription.py
Финальный шаг workflow. Делит ОДИН пул конфигов на SUBSCRIPTION_COUNT подписок.
Серверы в подписках не повторяются (кроме закреплённых, см. ниже).

 Подписка 1 -> output/subscription.txt
 Подписка 2 -> output/subscription_cellular.txt (старое имя файла сохранено)
 Подписка 3 -> output/subscription_3.txt и т.д.

Как делится пул:
 - конфиги сортируются по sort_key (пинг с бонусами Reality, стабильных транспортов,
   маскировки, подтверждений пользователей, давления блокировок и советов ИИ; штраф за недоступность из РФ по output/ru_probe.json — только
   когда ВСЕ русские узлы проверки согласны (узлы шумят, сигнал слабый));
 - серверы, зелёные на мобильной сети не позже LTE_PIN_DAYS дней назад (lte_results.txt),
   закрепляются: идут первыми и не режутся лимитом MAX_PER_COUNTRY (всё равно не больше
   MAX_SERVERS в подписке);
 - закреплённые не режутся и фильтрами: страны из EXCLUDED_COUNTRIES (Россия) и vless без
   Reality и TLS для них не действуют, потому что замер на твоей сети сильнее
   (PINNED_IGNORE_FILTERS = True);
 - закреплённые попадают В КАЖДУЮ подписку (PIN_IN_ALL_SUBSCRIPTIONS = True), остальные
   серверы без повторов; False возвращает старое поведение, когда закреплённые делятся
   по кругу между подписками;
 - лучшие раздаются по кругу;
 - в подписке не больше MAX_SERVERS серверов (из них MOBILE_RESERVE мест под мобильную добавку)
   и MAX_PER_COUNTRY на страну;
 - незакреплённых серверов из ТСПУ-сетей (в основном Cloudflare) в подписке не больше
   MAX_TSPU_PER_SUB: по замерам LTE они зелёные реже остальных, но не всегда красные;
 - серверы из EXCLUDED_COUNTRIES (Россия) в основной пул не берутся;
 - vless без Reality и TLS не берётся;
 - записи без адреса или порта (мусор в источниках) в подписки не берутся;
 - подписка добивается запасными до круглого десятка (каждый запасной один раз).

Названия: порядковые номера в конце («-1», «-2», «Лос-Анджелес-3») убираются при записи
подписок (STRIP_SERVER_NUMBERS = True). Подтверждения пользователей ищутся и по очищенному
названию, и по старому с номером.

Мобильная добавка (MOBILE_QUOTA серверов в КАЖДУЮ подписку), из НАШЕГО пула:
 - сначала серверы из России (MOBILE_COUNTRIES), которых нет в основной выдаче:
   лучшие по проверке из РФ (ru_probe.json), затем без данных проверки;
 - затем зарубежные серверы; отбрасываются только те, кого ВСЕ русские узлы
   проверки назвали недоступными (пробы из РФ — слабый сигнал, узлы шумят);
 - серверы из ТСПУ-сетей (в основном Cloudflare) в добавку не берутся
   (MOBILE_EXCLUDE_TSPU = True): они отвечают российской точке, но на LTE
   обычно красные; число пропущенных пишется в лог;
 - названия не меняются, отдельной подписки нет;
 - без повторов между подписками и с уже вошедшими серверами;
 - список добавленных серверов пишется в output/subscription_mobile_list.txt
   (только для просмотра, без ссылок);
 - MOBILE_QUOTA = 0 выключает добавку.

Экспериментальные слоты (scripts/explore.py, выключаются EXPLORE_ENABLED = False в explore.py):
 - после мобильной добавки наверх КАЖДОЙ подписки ставятся контрольные и разнообразные серверы
   для замера на LTE (до 16 новых и 2 контрольных), подписка обрезается с конца до MAX_SERVERS;
 - список для замера пишется в output/subscription_explore_list.txt;
 - любая ошибка модуля не ломает сборку.

Дополнительные сигналы (scripts/net_signals.py, выключаются SIGNALS_ENABLED = False):
 - списки IP, заблокированных РКН (antifilter): такие серверы в подписки не попадают совсем
   (если сервер не замерен зелёным на мобильной сети и списки не выглядят слишком широкими,
   см. RKN_EXCLUDE и RKN_EXCLUDE_MAX_SHARE в net_signals.py);
 - сети хостеров с ограничением ТСПУ "16 КБ" (data/tspu_asn.json): мягкий штраф;
 - приоритет стран из данных (ответ с российских узлов, доля в списках РКН и в
   ТСПУ-сетях): бонус или штраф до 30 мс, отчёт в output/country_priority.json;
 - замеры на LTE: бонус и штраф с учётом свежести, закрепление зелёных, оценка серверов без
   замера по протоколу, подсети /24 и сети (подробности в net_signals.py);
 - любая ошибка сигналов не ломает сборку, сортировка тогда работает как раньше.

Защита от просадки (SHRINK_GUARD): если новая подписка меньше доли SHRINK_GUARD
от прошлой версии файла, она НЕ перезаписывается (сборка с плохой проверкой
не должна портить подписки). SHRINK_GUARD = 0 выключает защиту.

ASN-карта: после записи подписок в лог выводится сворачиваемый блок
"название | протокол | адрес | сеть" (по output/asn_info.json от geo_flag.py).

Если для подписки серверов нет, её файл не перезаписывается.
Результат кодируется в base64 (формат Karing/Hiddyfi/v2rayNG).
"""
import base64
import ipaddress
import json
import os
import re
import sys
import time
import urllib.parse
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from ai_weights import score as ai_score
except Exception:
    def ai_score(uri):
        return 0

try:
    import net_signals
except Exception as _signals_err:   # файла нет или в нём ошибка: работаем без сигналов
    net_signals = None
    _SIGNALS_IMPORT_ERROR = str(_signals_err)
else:
    _SIGNALS_IMPORT_ERROR = ""

IN_FILE = os.path.join(os.path.dirname(__file__), "..", "masked_configs.json")
OUT_DIR = os.path.join(os.path.dirname(__file__), "..", "output")
OUT_SUB = os.path.join(OUT_DIR, "subscription.txt")
OUT_READABLE = os.path.join(OUT_DIR, "subscription_readable.txt")
OUT_SUB_CELLULAR = os.path.join(OUT_DIR, "subscription_cellular.txt")
OUT_READABLE_CELLULAR = os.path.join(OUT_DIR, "subscription_cellular_readable.txt")
OUT_SUB_AI = os.path.join(OUT_DIR, "subscription_ai.txt")
OUT_READABLE_AI = os.path.join(OUT_DIR, "subscription_ai_readable.txt")
OUT_MOBILE_LIST = os.path.join(OUT_DIR, "subscription_mobile_list.txt")
AI_MAX_SERVERS = 60                   # максимум серверов в подписке для ИИ
OUT_COUNTRY_PRIORITY = os.path.join(OUT_DIR, "country_priority.json")
REPORTS_FILE = os.path.join(OUT_DIR, "server_reports.json")
OONI_INDEX_FILE = os.path.join(OUT_DIR, "ooni_censorship_index.json")
# ru_probe отключен: файл не используется при ранжировании
ASN_FILE = os.path.join(OUT_DIR, "asn_info.json")

SUBSCRIPTION_COUNT = 2                # на сколько подписок делить пул (2 и больше)

OONI_PRESSURE_THRESHOLD = 50          # % — выше этого порога давление считается высоким
OONI_HIGH_PRESSURE_MULTIPLIER = 1.5   # во столько раз усиливаем бонусы при высоком давлении

MAX_SERVERS = 100                     # максимум серверов в ОДНОЙ подписке (вместе с мобильной добавкой)
MOBILE_RESERVE = 10                   # сколько мест из MAX_SERVERS оставлено под мобильную добавку
MAX_TSPU_PER_SUB = 10                 # не больше стольких незакреплённых серверов из ТСПУ-сетей (Cloudflare и др.) в ОДНОЙ подписке (0 = без лимита)
REALITY_BONUS_MS = 50
TRANSPORT_BONUS_MS = 20               # для type=xhttp/grpc/ws
CELLULAR_BONUS_MS = 80                # бонус протоколам из CELLULAR_PROTOCOLS
CELLULAR_PROTOCOLS = set()            # пусто: на LTE дело в серверах, а не в протоколе
STABLE_TRANSPORTS = {"xhttp", "grpc", "ws"}
MAX_PER_COUNTRY = 10                  # максимум серверов одной страны в ОДНОЙ подписке
EXCLUDED_COUNTRIES = {"RU", "UA"}     # Россия и Украина не берём в основной пул (решение владельца, Memory.md п.36)

ALLOW_VLESS = True                    # False = vless не берётся совсем
ALLOW_PLAIN_VLESS = False             # vless без Reality и без TLS не берётся

PINNED_IGNORE_FILTERS = True          # закреплённые (зелёные на LTE) не режутся фильтрами страны и vless
PIN_IN_ALL_SUBSCRIPTIONS = True       # закреплённые есть в КАЖДОЙ подписке (False = делятся по кругу)

STRIP_SERVER_NUMBERS = True           # убирать порядковые номера «-1», «-2» в конце названия

REPORT_BONUS_MS = 150                 # подтверждённый человеком сервер важнее
REPORT_TTL_HOURS = 48                 # сколько часов подтверждение актуально

AI_POINT_MS = 5                       # 1 балл совета ИИ = 5 мс бонуса
AI_MAX_BONUS_MS = 150                 # потолок влияния ИИ

MASK_POINT_MS = 10                    # 1 балл маскировки = 10 мс бонуса
MASK_MAX_BONUS_MS = 80                # потолок влияния оценки маскировки (увеличен под новые баллы)

# Приоритет «незаметных» SNI: у сервера с SNI популярного российского сайта
# TLS-приветствие выглядит как заход на обычный сайт, а не на VPN.
# САМИ КОНФИГИ НЕ МЕНЯЕМ (см. xray_mask.py: подмена SNI ломает серверы) —
# просто выбираем серверы, у которых SNI уже такой.
RU_SNI_BONUS_MS = 80                  # бонус серверам с SNI из RU_SNI_HOSTS (увеличен)
RU_SNI_HOSTS = {
    # Крупнейшие РФ-сайты (белый трафик, DPI их не блокирует):
    "vk.com", "m.vk.com", "userapi.com", "vkvideo.ru", "vk-cdn.net",
    "ok.ru", "dzen.ru", "ya.ru", "yandex.ru", "mail.ru",
    "gosuslugi.ru", "spb.gosuslugi.ru", "esia.gosuslugi.ru",
    "sberbank.ru", "online.sberbank.ru", "vtb.ru", "alfabank.ru", "tbank.ru",
    "avito.ru", "m.avito.ru", "hh.ru", "superjob.ru",
    "yandex.net", "yandex.com", "kinopoisk.ru", "music.yandex.ru",
    "rutube.ru", "vkplay.ru", "mvideo.ru", "ozon.ru", "wildberries.ru",
    "telegram.org", "core.telegram.org", "web.telegram.org",
    "cloudflare.com", "cloudflare.net", "cloudflarestatic.com",
}
# SNI, которые гарантированно привлекают внимание DPI (блокируемые ресурсы):
BLOCKED_SNI_PENALTY_MS = 80           # штраф за SNI из BLOCKED_SNI_HOSTS (увеличен)
BLOCKED_SNI_HOSTS = {
    "youtube.com", "www.youtube.com", "googlevideo.com", "ytimg.com",
    "instagram.com", "www.instagram.com", "cdninstagram.com",
    "facebook.com", "www.facebook.com", "fbcdn.net",
    "twitter.com", "www.twitter.com", "x.com", "t.co",
    "tiktok.com", "www.tiktok.com", "tiktokcdn.com",
    "discord.com", "cdn.discordapp.com",
    "netflix.com", "nflxvideo.net",
    "pornhub.com", "xvideos.com",
}

MAX_PER_PORT = 15                     # максимум серверов с ОДНИМ портом в одной подписке (0 = без лимита)

CDN_MOBILE_BONUS_MS = 40              # бонус CDN-серверам (Cloudflare и т.п.) в мобильной добавке
CDN_MAIN_BONUS_MS = 30                # бонус CDN-серверам в ОСНОВНОЙ подписке: РКН не может
                                      # заблокировать весь Cloudflare, поэтому такие серверы
                                      # живут в России дольше «голых» VPS-IP
CDN_ASNS = {"AS13335"}                # Cloudflare
CDN_NAME_WORDS = ("cloudflare", "google", "amazon", "fastly", "akamai", "gcore")
CDN_HOST_SUFFIXES = (".workers.dev", ".pages.dev", ".vercel.app", ".deno.dev", ".onrender.com")

SITE_REACH_FILE = os.path.join(OUT_DIR, "site_reach.json")
SITE_REACH_TTL_HOURS = 30             # старше этого результат проверки сайтов не учитывается
SITE_REACH_BONUS_MS = 120             # бонус серверам, через которые открывается claude/chatgpt (в ИИ-подписке)

RISK_FILE = os.path.join(OUT_DIR, "risk_scores.json")
RISK_TTL_HOURS = 30                   # старше этого результата риск-модели не учитывается
RISK_MAX_PENALTY_MS = 150             # максимальный штраф риск-модели: риск 100 = +150 мс к пингу
LTE_RED_DROP = True                   # сервер с живым красным замером LTE уходит из подписки
LTE_RED_DROP_MAX_SHARE = 0.4          # красных больше этой доли пула: похоже на проблему сети, не убираем

PROBE_PENALTY_MS = 0                  # отключено: ru_probe даёт ложные данные, только путает ранжирование
PROBE_TTL_HOURS = 48                  # оставлено для совместимости (ru_probe.yml всё равно собирает данные)

AI_PATTERNS_FILE = os.path.join(OUT_DIR, "ai_patterns.json")
AI_PATTERN_TTL_HOURS = 48             # отчёт ИИ-аналитики старше этого не учитывается
AI_PATTERN_PENALTY_MS = 60            # штраф серверам из «плохой» сети (только при confidence=high)

SIGNALS_ENABLED = True                # списки РКН, сети ТСПУ, приоритет стран (scripts/net_signals.py)
MOBILE_EXCLUDE_RKN = True             # в мобильную добавку не берём серверы из списков РКН
MOBILE_EXCLUDE_TSPU = True            # в мобильную добавку не берём серверы из ТСПУ-сетей (False = как раньше)

MOBILE_QUOTA = 40                     # серверов мобильной добавки в КАЖДУЮ подписку (0 = выключено)
MOBILE_COUNTRIES = {"RU"}             # страны, которые берём ТОЛЬКО для мобильной добавки

SHRINK_GUARD = 0.4                    # новая подписка меньше этой доли прошлой: файл не перезаписывается (0 = выключено)
                                      # 0.4, а не 0.6, пока подписки ужимаются с 200 до 100; после первой удачной сборки можно вернуть 0.6
SHRINK_GUARD_MIN_OLD = 20             # защита работает, если в прошлой версии было не меньше стольких серверов

HY2_SCHEMES = {"hysteria2", "hy2"}

TYPE_RE = re.compile(r"[?&]type=([a-zA-Z0-9_-]+)", re.IGNORECASE)
SECURITY_RE = re.compile(r"[?&]security=([a-zA-Z0-9_-]+)", re.IGNORECASE)
NUMBER_SUFFIX_RE = re.compile(r"\s*-\s*\d+\s*$")


def clean_name(name):
    """Убирает порядковый номер в конце названия: «США Лос-Анджелес-3» -> «США Лос-Анджелес»."""
    if not STRIP_SERVER_NUMBERS:
        return name
    cleaned = NUMBER_SUFFIX_RE.sub("", name or "").strip()
    return cleaned or name


def server_name(c):
    """Название сервера для подписки (без номера)."""
    return clean_name(c.get("display_name") or c.get("remark") or "VPN")


_FALLBACK_NAME = "VPN"


def name_country(c):
    """ISO-код страны из флага в начале названия (\U0001f1fa\U0001f1f8 -> US) или None.
    Владелец считает страну по флагу в названии, а не по geo-данным: названия приходят
    из источников и часто честнее geo-базы."""
    name = c.get("display_name") or c.get("remark") or ""
    codes = [ord(ch) for ch in name[:2]]
    if len(codes) == 2 and all(0x1F1E6 <= x <= 0x1F1FF for x in codes):
        return "".join(chr(x - 0x1F1E6 + ord("A")) for x in codes)
    return None


def effective_country(c):
    """Страна для лимита MAX_PER_COUNTRY: сначала флаг из названия, потом geo-данные."""
    return name_country(c) or c.get("country_code", "??")


def norm_cc(cc):
    """ISO-код страны в верхнем регистре (2.6); пустое/битое -> "??". """
    try:
        return str(cc or "").strip().upper() or "??"
    except Exception:
        return "??"


def load_reports():
    if not os.path.exists(REPORTS_FILE):
        return {}
    try:
        with open(REPORTS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}


def load_probe():
    """ru_probe отключен: возвращаем пустой словарь."""
    return {}


def load_asn():
    """Читает output/asn_info.json (хост -> сеть), его пишет geo_flag.py."""
    if not os.path.exists(ASN_FILE):
        return {}
    try:
        with open(ASN_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}


def atomic_write_text(path, text):
    """Атомарная запись (2.8): tmp + os.replace — файл не может остаться наполовину."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def count_servers(path):
    """Сколько серверов (строк со ссылкой) в текстовом файле подписки."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            return sum(1 for line in f if "://" in line)
    except OSError:
        return 0


def _parse_iso_utc(s):
    """datetime в UTC; naive считаем UTC (2.3). None — разобрать не удалось."""
    try:
        dt = datetime.fromisoformat(str(s))
    except (ValueError, TypeError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def is_confirmed(display_name, reports, now):
    """True, если есть подтверждение "работает" не старше REPORT_TTL_HOURS
    и оно не было позже отменено."""
    if not isinstance(reports, dict):
        return False
    entry = reports.get(display_name)
    if not isinstance(entry, dict) or not entry.get("last_ok"):
        return False
    last_ok = _parse_iso_utc(entry["last_ok"])
    if last_ok is None:
        return False
    age = (now - last_ok).total_seconds()
    # 2.3: будущее время — недостоверное (clock skew), считаем подтверждение протухшим
    if age < 0 or age > REPORT_TTL_HOURS * 3600:
        return False
    last_fail_raw = entry.get("last_fail")
    if last_fail_raw:
        last_fail = _parse_iso_utc(last_fail_raw)
        if last_fail is not None and last_fail > last_ok:
            return False
    return True


def report_confirmed(c, reports, now):
    """Подтверждение ищется по названию без номера и по старому названию с номером."""
    raw_name = c.get("display_name") or c.get("remark") or "VPN"
    return is_confirmed(clean_name(raw_name), reports, now) or is_confirmed(raw_name, reports, now)


def load_ooni_pressure():
    """Читает output/ooni_censorship_index.json. Процент давления или None."""
    if not os.path.exists(OONI_INDEX_FILE):
        return None
    try:
        with open(OONI_INDEX_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data.get("pressure_percent")
    except (json.JSONDecodeError, OSError):
        return None


def print_ooni_operators():
    """Выводит в лог давление блокировок по операторам РФ (поле operators из OONI)."""
    if not os.path.exists(OONI_INDEX_FILE):
        return
    try:
        with open(OONI_INDEX_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError):
        return
    ops = data.get("operators") or []
    types = data.get("blocking_types") or {}
    if not ops and not types:
        return
    print("::group::OONI по операторам РФ (давление блокировок)")
    for o in ops:
        print("%s %s: %s%% (измерений %s)" % (
            o.get("asn", "?"), o.get("name", ""), o.get("pressure", "?"), o.get("measurements", "?")))
    if types:
        print("Способы блокировок (как вернул OONI): " +
              ", ".join("%s %s" % (k, v) for k, v in types.items()))
    print("::endgroup::")


def rename_uri(raw: str, display_name: str) -> str:
    base = raw.split("#", 1)[0]
    return f"{base}#{urllib.parse.quote(display_name)}"


def extract_transport(raw: str) -> str:
    m = TYPE_RE.search(raw)
    return m.group(1).lower() if m else ""


def is_plain_vless(c) -> bool:
    """vless без Reality и без TLS (security=none или параметра нет)."""
    if c.get("proto") != "vless":
        return False
    if c.get("security_tag") == "reality":
        return False
    m = SECURITY_RE.search(c.get("raw", ""))
    security = m.group(1).lower() if m else ""
    return security not in ("reality", "tls")


def vless_allowed(c) -> bool:
    if c.get("proto") != "vless":
        return True
    if not ALLOW_VLESS:
        return False
    if not ALLOW_PLAIN_VLESS and is_plain_vless(c):
        return False
    return True


def has_valid_address(c) -> bool:
    """False для записей без адреса или порта в ссылке (мусор в источниках)."""
    try:
        u = urllib.parse.urlparse(c.get("raw", ""))
        return bool(u.hostname) and u.port is not None
    except ValueError:
        return False


def is_pinned(c, pinned) -> bool:
    """True, если сервер закреплён (зелёный на LTE). Любая ошибка = не закреплён."""
    if pinned is None:
        return False
    try:
        return bool(pinned(c))
    except Exception:
        return False


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip().strip("[]"))
        return True
    except ValueError:
        return False


def mask_info(c) -> dict:
    """Оценка маскировки по параметрам ссылки (DPI-релевантные фичи)."""
    info = {
        "score": 0, "vision": False, "insecure": False,
        "ip_sni": False, "obfs": False, "sni": "",
        "has_pbk": False, "has_sid": False, "transport": "",
        "alpn_h2": False, "grpc_reality": False,
    }
    raw = c.get("raw", "")
    try:
        u = urllib.parse.urlparse(raw)
        q = {k.lower(): v for k, v in urllib.parse.parse_qsl(u.query, keep_blank_values=True)}
        port = u.port
        scheme = (u.scheme or "").lower()
    except Exception:
        return info

    proto = (c.get("proto") or scheme or "").lower()
    security = q.get("security", "").lower()
    is_reality = c.get("security_tag") == "reality" or security == "reality"
    is_hy2 = proto in HY2_SCHEMES or scheme in HY2_SCHEMES
    uses_tls = is_reality or security == "tls" or is_hy2 or proto == "trojan"
    sni = (q.get("sni") or q.get("peer") or q.get("servername") or "").strip()
    info["sni"] = sni.lower()
    info["transport"] = (q.get("type") or "tcp").lower()

    if uses_tls:
        if not sni:
            info["score"] -= 2
        elif _is_ip(sni):
            info["ip_sni"] = True
            info["score"] -= 2
        else:
            info["score"] += 2  # есть доменный SNI — хорошо

    # Reality — лучшая маскировка
    if is_reality:
        info["score"] += 3
        if q.get("pbk"):
            info["has_pbk"] = True
            info["score"] += 1
        if q.get("sid"):
            info["has_sid"] = True
            info["score"] += 1

        # Vision (VLESS over gRPC-подобный flow) — очень хорошо для DPI
        if "vision" in q.get("flow", "").lower():
            info["vision"] = True
            info["score"] += 3

        # gRPC транспорт + Reality — идеальная комбинация
        if info["transport"] == "grpc":
            info["grpc_reality"] = True
            info["score"] += 2

    # TLS (не Reality) — проверяем ALPN h2
    if uses_tls and not is_reality:
        alpn = q.get("alpn", "").lower()
        if "h2" in alpn:
            info["alpn_h2"] = True
            info["score"] += 1

    # Хорошие транспорты для DPI
    if info["transport"] in ("grpc", "ws", "httpupgrade", "h2"):
        info["score"] += 1

    if q.get("insecure", "").lower() in ("1", "true") or q.get("allowinsecure", "").lower() in ("1", "true"):
        info["insecure"] = True
        info["score"] -= 3  # усилен штраф

    if is_hy2 and q.get("obfs"):
        info["obfs"] = True
        info["score"] += 1

    if port == 443:
        info["score"] += 1

    return info


def safe_ping(c):
    """ping_ms как float (2.9): None/строка/мусор -> 9999, чтобы sorted не падал."""
    try:
        return float(c.get("ping_ms", 9999))
    except (TypeError, ValueError):
        return 9999.0


def port_of(c):
    """Порт сервера из ссылки. None — разобрать не удалось."""
    try:
        return urllib.parse.urlparse(c.get("raw", "")).port
    except ValueError:
        return None


def is_cdn_server(c):
    """True, если сервер за большим CDN (Cloudflare и т.п.) — такие лучше держат
    мобильные сети: IP не палится как «VPS-хостинг», а фронт выглядит обычным сайтом."""
    host = ""
    try:
        host = (urllib.parse.urlparse(c.get("raw", "")).hostname or "").lower()
    except ValueError:
        pass
    if any(host.endswith(suf) for suf in CDN_HOST_SUFFIXES):
        return True
    if str(c.get("net_asn", "") or "").upper() in CDN_ASNS:
        return True
    blob = " ".join(str(c.get(k, "") or "") for k in ("net_name", "net_isp")).lower()
    return any(w in blob for w in CDN_NAME_WORDS)


def load_site_reach():
    """{host:port: {claude: bool, chatgpt: bool, ...}} из последней проверки сайтов.
    Результат старше SITE_REACH_TTL_HOURS часов не учитывается."""
    try:
        with open(SITE_REACH_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        updated = datetime.strptime(data.get("updated", ""), "%Y-%m-%d %H:%M UTC").replace(tzinfo=timezone.utc)
        if updated > datetime.now(timezone.utc) or \
                datetime.now(timezone.utc) - updated > timedelta(hours=SITE_REACH_TTL_HOURS):
            print("Проверка сайтов старше %d часов — не учитываю." % SITE_REACH_TTL_HOURS)
            return {}
        results = data.get("results")
        return results if isinstance(results, dict) else {}
    except (OSError, ValueError):
        return {}


def load_risk():
    """{host:port: риск 0-100} из риск-модели (risk_model.py).
    Результат старше RISK_TTL_HOURS часов не учитывается."""
    try:
        with open(RISK_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        updated = datetime.strptime(data.get("updated", ""), "%Y-%m-%d %H:%M UTC").replace(tzinfo=timezone.utc)
        if updated > datetime.now(timezone.utc) or \
                datetime.now(timezone.utc) - updated > timedelta(hours=RISK_TTL_HOURS):
            print("Оценки риск-модели старше %d часов — не учитываю." % RISK_TTL_HOURS)
            return {}
        scores = data.get("scores")
        if not isinstance(scores, dict):
            return {}
        out = {}
        for k, r in scores.items():
            try:
                out[k] = max(0, min(100, int((r or {}).get("risk", 0))))  # 2.9: clamp 0..100
            except (TypeError, ValueError, AttributeError):
                continue
        return out
    except (OSError, ValueError):
        return {}


def load_ai_patterns():
    """Читает output/ai_patterns.json (ИИ-аналитика блокировок, ai_patterns.py).
    Возвращает (bad_asns_list, asn_weights_dict).
    bad_asns — только при confidence=high и свежести (для жёсткого штрафа).
    asn_weights — непрерывные веса (share*100) для плавного штрафа всегда, если свежие."""
    try:
        with open(AI_PATTERNS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError):
        return [], {}
    if not isinstance(data, dict):
        return [], {}
    try:
        updated = float(data.get("updated", 0))
        if time.time() - updated > AI_PATTERN_TTL_HOURS * 3600:
            print("Отчёт ИИ-аналитики старше %d часов — не учитываю." % AI_PATTERN_TTL_HOURS)
            return [], {}
    except (TypeError, ValueError):
        return [], {}

    # bad_asns: только при confidence=high (жёсткий штраф)
    bad_asns = []
    if data.get("confidence") == "high":
        bad = data.get("bad_asns")
        if isinstance(bad, list):
            bad_asns = [str(item.get("key", "")).upper() for item in bad
                        if isinstance(item, dict) and item.get("key")]

    # asn_weights: непрерывные веса для плавного штрафа (всегда, если свежие)
    asn_weights = {}
    for item in data.get("asn_weights", []):
        if not isinstance(item, dict):
            continue
        key = str(item.get("key", "")).upper()
        weight = item.get("weight")
        if key and isinstance(weight, (int, float)):
            # weight 0..100 -> штраф 0..AI_PATTERN_PENALTY_MS пропорционально
            asn_weights[key] = weight

    return bad_asns, asn_weights


def addr_key_of(c):
    """host:port для любой ссылки (в отличие от probe_key — не только vless/trojan)."""
    try:
        u = urllib.parse.urlparse(c.get("raw", ""))
        if not u.hostname or not u.port:
            return None
        return "%s:%d" % (u.hostname.lower(), u.port)
    except ValueError:
        return None


def probe_key(raw: str):
    """host:port для vless/trojan (так записаны результаты в ru_probe.json)."""
    try:
        u = urllib.parse.urlparse(raw)
        if (u.scheme or "").lower() not in ("vless", "trojan"):
            return None
        if not u.hostname or not u.port:
            return None
        return "%s:%d" % (u.hostname.lower(), u.port)
    except Exception:
        return None


def probe_ratio(c, probe, now_ts):
    """Доля российских узлов, у которых сервер ответил (0..1).
    None: нет данных, данные старые или это Hy2."""
    if not probe:
        return None
    key = probe_key(c.get("raw", ""))
    entry = probe.get(key) if key else None
    if not entry:
        return None
    try:
        t = float(entry.get("t", 0))
        if t > now_ts or now_ts - t > PROBE_TTL_HOURS * 3600:  # будущее время — недостоверное (2.3)
            return None
        total = int(entry.get("total", 0))
        ok = int(entry.get("ok", 0))
    except (TypeError, ValueError):
        return None
    if total <= 0:
        return None
    return ok / float(total)


def probe_penalty_ms(c, probe, now_ts) -> float:
    """ru_probe отключен: штраф всегда 0."""
    return 0


def make_sort_key(reports, now, probe, sig=None):
    pressure = load_ooni_pressure()
    risk_scores = load_risk()
    if risk_scores:
        worst = max(risk_scores.values())
        print(f"Риск-модель: оценок {len(risk_scores)}, максимальный риск {worst}/100 "
              f"(штраф до {RISK_MAX_PENALTY_MS} мс).")
    high_pressure = pressure is not None and pressure >= OONI_PRESSURE_THRESHOLD
    multiplier = OONI_HIGH_PRESSURE_MULTIPLIER if high_pressure else 1
    reality_bonus = REALITY_BONUS_MS * multiplier
    cellular_bonus = CELLULAR_BONUS_MS * multiplier
    now_ts = time.time()
    if pressure is not None:
        print(f"Индикатор давления блокировок OONI (РФ): {pressure}% "
              f"({'высокое, бонусы усилены' if high_pressure else 'в норме'})")
    if probe:
        print(f"Проверка из РФ: записей {len(probe)}, штраф до {PROBE_PENALTY_MS} мс")
    bad_asns, asn_weights = load_ai_patterns()
    if bad_asns:
        print(f"ИИ-аналитика: «плохих» сетей {len(bad_asns)} "
              f"({', '.join(bad_asns[:5])}...), жёсткий штраф {AI_PATTERN_PENALTY_MS} мс "
              f"при confidence=high")
    if asn_weights:
        print(f"ИИ-аналитика: непрерывных ASN-весов {len(asn_weights)}, "
              f"плавный штраф до {AI_PATTERN_PENALTY_MS} мс (пропорционально доле заблокированных)")

    def sort_key(c):
        ping = safe_ping(c)
        bonus = reality_bonus if c.get("security_tag") == "reality" else 0
        if extract_transport(c.get("raw", "")) in STABLE_TRANSPORTS:
            bonus += TRANSPORT_BONUS_MS
        if c.get("proto") in CELLULAR_PROTOCOLS:
            bonus += cellular_bonus
        if is_cdn_server(c):
            bonus += CDN_MAIN_BONUS_MS

        mi = mask_info(c)
        mask_bonus = mi["score"] * MASK_POINT_MS
        bonus += max(-MASK_MAX_BONUS_MS, min(MASK_MAX_BONUS_MS, mask_bonus))
        sni = mi.get("sni", "")
        if sni in RU_SNI_HOSTS:
            bonus += RU_SNI_BONUS_MS
        elif sni in BLOCKED_SNI_HOSTS:
            bonus -= BLOCKED_SNI_PENALTY_MS

        if report_confirmed(c, reports, now):
            bonus += REPORT_BONUS_MS

        ai_bonus = ai_score(rename_uri(c.get("raw", ""), server_name(c))) * AI_POINT_MS
        bonus += max(-AI_MAX_BONUS_MS, min(AI_MAX_BONUS_MS, ai_bonus))

        # probe_penalty_ms отключено (PROBE_PENALTY_MS = 0): ru_probe даёт ложные данные

        penalty = 0
        # Жёсткий штраф: сеть в bad_asns (только при confidence=high)
        if bad_asns and str(c.get("net_asn", "") or "").upper() in bad_asns:
            penalty += AI_PATTERN_PENALTY_MS
        # Плавный штраф: непрерывный вес ASN (share * 100 -> пропорциональный штраф)
        elif asn_weights:
            asn = str(c.get("net_asn", "") or "").upper()
            w = asn_weights.get(asn)
            if w:
                # w в диапазоне 0..100, штраф пропорционален: w/100 * AI_PATTERN_PENALTY_MS
                penalty += int(w * AI_PATTERN_PENALTY_MS / 100)

        risk = risk_scores.get(addr_key_of(c))
        if risk:
            penalty += risk * RISK_MAX_PENALTY_MS / 100.0

        extra = 0
        if sig is not None:
            try:
                extra = sig.adjust_ms(c)      # штрафы РКН и ТСПУ, замеры LTE, минус бонус страны
            except Exception:
                extra = 0

        return ping - bonus + penalty + extra
    return sort_key


def output_paths(index):
    """0 -> subscription.txt, 1 -> subscription_cellular.txt (старое имя),
    2 и дальше -> subscription_3.txt, subscription_4.txt, ..."""
    if index == 0:
        return OUT_SUB, OUT_READABLE
    if index == 1:
        return OUT_SUB_CELLULAR, OUT_READABLE_CELLULAR
    n = index + 1
    return (os.path.join(OUT_DIR, "subscription_%d.txt" % n),
            os.path.join(OUT_DIR, "subscription_%d_readable.txt" % n))


def label_for(index):
    if index == 0:
        return "основная"
    if index == 1:
        return "вторая"
    return "подписка %d" % (index + 1)


def split_pool(configs, sort_key, n, pinned=None, tspu_fn=None):
    """Делит пул на n подписок: лучшие серверы раздаются по кругу.
    pinned(c) -> True ставит сервер в самое начало и снимает с него лимит MAX_PER_COUNTRY
    (и, при PINNED_IGNORE_FILTERS, фильтры страны и vless). При PIN_IN_ALL_SUBSCRIPTIONS
    закреплённые попадают в каждую подписку."""
    seen = set()
    pool = []
    main_limit = MAX_SERVERS - (MOBILE_RESERVE if MOBILE_QUOTA > 0 else 0)
    tspu_cache = {}

    def in_tspu(c):
        if tspu_fn is None:
            return False
        key = c["raw"]
        if key not in tspu_cache:
            try:
                tspu_cache[key] = bool(tspu_fn(c))
            except Exception:
                tspu_cache[key] = False
        return tspu_cache[key]

    valid = [c for c in configs if has_valid_address(c)]
    if len(valid) != len(configs):
        print(f"Отсеяно записей без адреса или порта: {len(configs) - len(valid)}")

    def exempt(c):
        return PINNED_IGNORE_FILTERS and is_pinned(c, pinned)

    def excluded(c):
        # 2.6 (fail-safe): исключаем, если страна из EXCLUDED_COUNTRIES определена
        # ЛЮБЫМ из источников — и по geo-базе, и по флагу в названии. Раньше сервер
        # с флагом Украины в названии, но с чужим country_code, проходил в подписку.
        return norm_cc(c.get("country_code")) in EXCLUDED_COUNTRIES or name_country(c) in EXCLUDED_COUNTRIES

    candidates = [c for c in valid if not excluded(c) or exempt(c)]
    kept_excluded = sum(1 for c in candidates if excluded(c))
    if kept_excluded:
        print(f"Закреплённые серверы из {sorted(EXCLUDED_COUNTRIES)} оставлены в пуле: {kept_excluded}")
    before = len(candidates)
    candidates = [c for c in candidates if vless_allowed(c) or exempt(c)]
    if before != len(candidates):
        print(f"vless отфильтрован: {before - len(candidates)} серверов "
              f"(ALLOW_VLESS={ALLOW_VLESS}, ALLOW_PLAIN_VLESS={ALLOW_PLAIN_VLESS})")

    ordered = sorted(candidates, key=sort_key)
    pin_set = set()
    if pinned is not None:
        pins = []
        for c in ordered:
            if is_pinned(c, pinned):
                pins.append(c)
        pin_set = {c["raw"] for c in pins}
        ordered = pins + [c for c in ordered if c["raw"] not in pin_set]

    for c in ordered:
        if c["raw"] in seen:
            continue
        seen.add(c["raw"])
        pool.append(c)

    groups = [[] for _ in range(n)]
    counts = [dict() for _ in range(n)]
    tspu_counts = [0] * n
    port_counts = [dict() for _ in range(n)]
    tspu_capped = 0
    leftovers = []
    turn = 0
    names = [set() for _ in range(n)]
    for c in pool:
        cc = effective_country(c)
        cport = port_of(c)
        is_pin = c["raw"] in pin_set
        is_tspu = (not is_pin) and MAX_TSPU_PER_SUB > 0 and in_tspu(c)
        cname = server_name(c)
        placed = False
        tspu_blocked = False
        port_blocked = False
        # Два прохода: сначала стараемся не повторять названия внутри одной подписки,
        # повтор названия разрешаем только если иначе сервер совсем некуда положить.
        for unique_name in ((True, False) if not is_pin else (False,)):
            for step in range(n):
                g = (turn + step) % n
                if len(groups[g]) >= main_limit:
                    continue
                if not is_pin and counts[g].get(cc, 0) >= MAX_PER_COUNTRY:
                    continue
                if is_tspu and tspu_counts[g] >= MAX_TSPU_PER_SUB:
                    tspu_blocked = True
                    continue
                if (not is_pin) and MAX_PER_PORT > 0 and cport is not None \
                        and port_counts[g].get(cport, 0) >= MAX_PER_PORT:
                    port_blocked = True
                    continue
                if unique_name and cname in names[g]:
                    continue
                groups[g].append(c)
                counts[g][cc] = counts[g].get(cc, 0) + 1
                if cport is not None:
                    port_counts[g][cport] = port_counts[g].get(cport, 0) + 1
                if is_tspu:
                    tspu_counts[g] += 1
                names[g].add(cname)
                turn = (g + 1) % n
                placed = True
                break
            if placed:
                break
        if not placed:
            if tspu_blocked:
                tspu_capped += 1       # сверх лимита ТСПУ: не берём и в запасные
            elif port_blocked:
                # мягкий лимит порта: повторяем обход без него, чтобы сервер не пропал
                for step in range(n):
                    g = (turn + step) % n
                    if len(groups[g]) >= main_limit:
                        continue
                    if not is_pin and counts[g].get(cc, 0) >= MAX_PER_COUNTRY:
                        continue
                    if is_tspu and tspu_counts[g] >= MAX_TSPU_PER_SUB:
                        continue
                    groups[g].append(c)
                    counts[g][cc] = counts[g].get(cc, 0) + 1
                    if cport is not None:
                        port_counts[g][cport] = port_counts[g].get(cport, 0) + 1
                    if is_tspu:
                        tspu_counts[g] += 1
                    names[g].add(cname)
                    turn = (g + 1) % n
                    break
                else:
                    # 2.4: если и без портового лимита мест нет — сервер идёт в запасные,
                    # а не пропадает молча
                    leftovers.append(c)
            else:
                leftovers.append(c)
    if MAX_TSPU_PER_SUB > 0 and tspu_fn is not None:
        print(f"Лимит серверов из ТСПУ-сетей ({MAX_TSPU_PER_SUB} на подписку): "
              f"взято {sum(tspu_counts)}, не вошло из-за лимита {tspu_capped}.")
    if pin_set:
        placed_pins = sum(1 for c in pool if c["raw"] in pin_set)
        print(f"Закреплено вверху (зелёные на LTE): {placed_pins} серверов.")
        if PIN_IN_ALL_SUBSCRIPTIONS and n > 1:
            pins_sorted = [c for c in pool if c["raw"] in pin_set]
            for g in range(n):
                rest = [c for c in groups[g] if c["raw"] not in pin_set]
                groups[g] = (pins_sorted + rest)[:main_limit]
            print(f"Закреплённые серверы есть в каждой подписке ({len(pins_sorted)} в каждой).")
    return groups, leftovers


def make_disjoint(groups, leftovers, allow_repeat_bases=None):
    """Гарантирует, что подписки не пересекаются: сервер остаётся только в первой
    подписке, куда попал (повторы закреплённых/экспериментальных серверов
    убираются из остальных), а освободившиеся места добираются из запасных.
    Разводим и по адресам, и по названиям: одинаковые имена в двух подписках
    владелец видит как «одинаковые сервера»."""
    if len(groups) < 2:
        return 0
    allow_repeat_bases = allow_repeat_bases or set()
    seen = set()
    seen_names = set()
    removed = 0
    # Размер каждой подписки запоминаем ДО удаления повторов: убрали дубли —
    # добираем из запасных до прежнего размера, а не до укороченного.
    pre_lens = [len(g) for g in groups]
    for g in groups:
        keep = []
        for c in g:
            base = c["raw"].split("#", 1)[0]
            nm = server_name(c)
            # 2.1: повторы РАЗРЕШЕНЫ для закреплённых (PIN_IN_ALL_SUBSCRIPTIONS —
            # пин должен быть в КАЖДОЙ подписке) и для экспериментальных серверов
            # (explore ставит их в каждую подписку намеренно). Обычные серверы —
            # по-прежнему без пересечений.
            allowed = (bool(base) and base in allow_repeat_bases) or bool(c.get("explore"))
            dup = bool(base) and base in seen and not allowed
            if not dup and not allowed and nm != _FALLBACK_NAME and nm in seen_names:
                dup = True
            if dup:
                removed += 1
                continue
            if base:
                seen.add(base)
            seen_names.add(nm)
            keep.append(c)
        g[:] = keep
    added = 0
    for gi, g in enumerate(groups):
        target = min(-(-pre_lens[gi] // 10) * 10, MAX_SERVERS)
        while len(g) < target and leftovers:
            cc_now = {}
            for c in g:
                k = effective_country(c)
                cc_now[k] = cc_now.get(k, 0) + 1
            names_now = {server_name(c) for c in g}
            pick = None
            for idx, c in enumerate(leftovers):
                base = c["raw"].split("#", 1)[0]
                if not base or base in seen:
                    continue
                nm = server_name(c)
                if nm in seen_names or nm in names_now:
                    continue
                if cc_now.get(effective_country(c), 0) >= MAX_PER_COUNTRY:
                    continue
                pick = idx
                break
            if pick is None:
                # запасных со свежим названием нет — берём хотя бы с новым адресом
                pick = next((i for i, c in enumerate(leftovers)
                             if c["raw"].split("#", 1)[0]
                             and c["raw"].split("#", 1)[0] not in seen), None)
            if pick is None:
                break
            c = leftovers.pop(pick)
            base = c["raw"].split("#", 1)[0]
            seen.add(base)
            seen_names.add(server_name(c))
            g.append(c)
            added += 1
    if removed:
        print(f"Подписки разведены без повторов (адреса и названия): убрано пересечений {removed}, "
              f"добрано из запасных {added}.")
    return removed


def pad_to_ten(group, leftovers):
    """Добивает подписку запасными до круглого десятка. Каждый запасной один раз.
    Сначала ищем запасного с новым названием и не переполненной страной."""
    target = -(-len(group) // 10) * 10
    while len(group) < target and leftovers:
        cc_now = {}
        for c in group:
            k = effective_country(c)
            cc_now[k] = cc_now.get(k, 0) + 1
        names_now = {server_name(c) for c in group}
        pick = None
        for idx, c in enumerate(leftovers):
            if server_name(c) in names_now:
                continue
            if cc_now.get(effective_country(c), 0) >= MAX_PER_COUNTRY:
                continue
            pick = idx
            break
        if pick is None:
            # 2.5: ослабляем по приоритету — сначала игнорируем только лимит страны,
            # имя всё ещё должно быть уникальным; совсем без кандидата — берём первого.
            pick = next((i for i, c in enumerate(leftovers)
                         if server_name(c) not in names_now), None)
        if pick is None:
            pick = 0
        group.append(leftovers.pop(pick))
    return group


def is_tspu_server(sig, c):
    """True/False: сервер в ТСПУ-сети; None, если определить не удалось.
    Пробует методы net_signals.Signals по очереди, затем поля evaluate(c)."""
    for name in ("is_tspu", "in_tspu", "is_tspu_net"):
        fn = getattr(sig, name, None)
        if callable(fn):
            try:
                return bool(fn(c))
            except Exception:
                return None
    try:
        e = sig.evaluate(c)
    except Exception:
        return None
    if isinstance(e, dict):
        for key in ("tspu", "is_tspu", "in_tspu"):
            if key in e:
                return bool(e[key])
    return None


def pick_mobile(configs, groups, sort_key, probe, sig=None):
    """Выбирает кандидатов мобильной добавки из нашего же пула.
    Порядок: серверы из MOBILE_COUNTRIES (лучшие по проверке из РФ, потом без
    данных), затем зарубежные. Сервер пропускается только когда ВСЕ русские узлы
    проверки назвали его недоступным (пробы из РФ — слабый сигнал).
    Серверы, уже вошедшие в подписки, пропускаются; серверы из списков РКН тоже
    (если MOBILE_EXCLUDE_RKN), и серверы из ТСПУ-сетей (если MOBILE_EXCLUDE_TSPU)."""
    now_ts = time.time()
    seen = {c["raw"].split("#", 1)[0] for g in groups for c in g}
    cands = []
    ru_total = foreign_ok = rkn_skipped = tspu_skipped = tspu_unknown = 0
    rkn_unknown = 0
    for c in configs:
        base = c.get("raw", "").split("#", 1)[0]
        if not base or base in seen or not vless_allowed(c) or not has_valid_address(c):
            continue
        seen.add(base)
        if sig is not None and MOBILE_EXCLUDE_RKN:
            try:
                if sig.is_rkn(c):
                    rkn_skipped += 1
                    continue
            except Exception:
                # 2.7 (fail-closed): не смогли проверить РКН — не рискуем в мобильной добавке
                rkn_unknown += 1
                continue
        if sig is not None and MOBILE_EXCLUDE_TSPU:
            verdict = is_tspu_server(sig, c)
            if verdict is None:
                tspu_unknown += 1
            elif verdict:
                tspu_skipped += 1
                continue
        # ru_probe отключён для мобильной добавки: ложные данные
        is_mob_country = c.get("country_code", "??") in MOBILE_COUNTRIES
        if is_mob_country:
            ru_total += 1
        else:
            foreign_ok += 1
        cdn = is_cdn_server(c)
        score = sort_key(c) - (CDN_MOBILE_BONUS_MS if cdn else 0)
        cands.append((0 if is_mob_country else 1, score, c))
    cands.sort(key=lambda t: t[:2])
    print(f"Мобильная добавка: серверов из {sorted(MOBILE_COUNTRIES)} в пуле {ru_total} "
          f", зарубежных {foreign_ok}, "
          f"пропущено из-за списков РКН {rkn_skipped}, из-за ТСПУ-сетей {tspu_skipped}, "
          f"кандидатов {len(cands)}.")
    if MOBILE_EXCLUDE_TSPU and sig is not None and tspu_unknown:
        print(f"ВНИМАНИЕ: у {tspu_unknown} серверов не удалось определить ТСПУ-сеть "
              f"(в net_signals.py нет is_tspu и поля tspu в evaluate), они не отсеяны.")
    if rkn_unknown:
        print(f"ВНИМАНИЕ: у {rkn_unknown} серверов ошибка проверки РКН — исключены из мобильной добавки (fail-closed).")
    out = []
    for t in cands:
        item = dict(t[2])
        item["mobile"] = True
        out.append(item)
    return out


def add_mobile(groups, mobile):
    """Добавляет в каждую подписку до MOBILE_QUOTA серверов мобильной добавки
    по кругу, без повторов между подписками и с уже вошедшими серверами."""
    if not mobile or not groups:
        return 0
    n = len(groups)
    used = {c["raw"].split("#", 1)[0] for g in groups for c in g}
    taken = [0] * n
    added = 0
    turn = 0
    for c in mobile:
        if all(t >= MOBILE_QUOTA for t in taken):
            break
        base = c["raw"].split("#", 1)[0]
        if base in used:
            continue
        for step in range(n):
            g = (turn + step) % n
            if taken[g] < MOBILE_QUOTA and len(groups[g]) < MAX_SERVERS:
                groups[g].append(c)
                used.add(base)
                taken[g] += 1
                added += 1
                turn = (g + 1) % n
                break
    return added


def write_mobile_list(groups, probe):
    """Пишет output/subscription_mobile_list.txt: список серверов мобильной
    добавки для просмотра. Это не подписка, ссылок в файле нет."""
    now_ts = time.time()
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = ["# Мобильная добавка, обновлено %s" % stamp,
             "# Это НЕ подписка, ссылок здесь нет. Только для просмотра.",
             "# ru_probe отключён (ложные данные)"]
    total = 0
    for i, g in enumerate(groups):
        items = [c for c in g if c.get("mobile")]
        total += len(items)
        lines.append("")
        lines.append("== %s: %d ==" % (label_for(i), len(items)))
        for c in items:
            lines.append("%s | %s | %s" % (
                server_name(c), c.get("proto", "?"), c.get("country_code", "??")))
    lines.insert(3, "# Всего серверов: %d" % total)
    try:
        with open(OUT_MOBILE_LIST, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        print(f"Список мобильной добавки записан: {OUT_MOBILE_LIST} ({total} серверов)")
    except OSError as e:
        print(f"Список мобильной добавки не записан: {e}")


def print_asn_map(written, asn):
    """Выводит в лог сворачиваемый блок: название | протокол | адрес | сеть.
    written: список (индекс подписки, список серверов) только для записанных подписок."""
    if not written:
        return
    if not asn:
        print("ASN-карта: файла output/asn_info.json нет (geo_flag.py ещё не обновлён?)")
        return
    print("::group::ASN-карта подписок (название | протокол | адрес | сеть)")
    for i, group in written:
        print("== %s ==" % label_for(i))
        for c in group:
            try:
                u = urllib.parse.urlparse(c.get("raw", ""))
                host = (u.hostname or "").lower()
                port = u.port
            except ValueError:
                host, port = "", None
            info = asn.get(host) or {}
            mark = " [моб]" if c.get("mobile") else ""
            dc = " DC" if info.get("hosting") else ""
            print("%s%s | %s | %s:%s | %s %s%s" % (
                server_name(c), mark, c.get("proto", "?"), host, port,
                info.get("asn", "?"), info.get("name", ""), dc))
    print("::endgroup::")


def render_subscription(configs, reports, now, probe, out_sub, out_readable, label):
    """Записывает подписку. Возвращает True, если файлы записаны."""
    if not configs:
        print(f"[{label}] серверов нет, файл не перезаписан, остаётся прошлая версия")
        return False

    if SHRINK_GUARD > 0:
        old_n = count_servers(out_readable)
        if old_n >= SHRINK_GUARD_MIN_OLD and len(configs) < SHRINK_GUARD * old_n:
            print(f"[{label}] ЗАЩИТА: новых серверов {len(configs)} против {old_n} в прошлой версии "
                  f"(меньше {int(SHRINK_GUARD * 100)}%), файл НЕ перезаписан, остаётся прошлая версия")
            return False

    final_lines = []
    name_seen = {}
    broken_lines = 0
    for c in configs:
        display_name = server_name(c)
        # Одинаковые названия различаем номером: «США Нью-Йорк ·2» — иначе в Karing
        # куча одинаковых строк и владелец не поймёт, какой сервер работает.
        if display_name != _FALLBACK_NAME and display_name in name_seen:
            name_seen[display_name] += 1
            display_name = f"{display_name} ·{name_seen[display_name]}"
        else:
            name_seen[display_name] = 1
        if report_confirmed(c, reports, now):
            display_name = f"{display_name} \u2705"
        line = rename_uri(c["raw"], display_name)
        # 2.10: newline в ссылке ломает формат подписки — битые строки не выводим
        if "\n" in line or "\r" in line:
            broken_lines += 1
            continue
        final_lines.append(line)

    if broken_lines:
        print(f"[{label}] пропущено битых строк (newline в ссылке): {broken_lines}")

    body = "\n".join(final_lines)
    encoded = base64.b64encode(body.encode("utf-8")).decode("utf-8")

    # 2.8: обе части пары (readable/base64) готовим в памяти и пишем атомарно
    # (tmp + os.replace) — старый shrink-guard выше уже посчитан по старому файлу.
    atomic_write_text(out_readable, body + "\n")
    atomic_write_text(out_sub, encoded)

    reality_count = sum(1 for c in configs if c.get("security_tag") == "reality")
    hy2_count = sum(1 for c in configs if c.get("proto") == "hysteria2")
    stable_transport_count = sum(
        1 for c in configs if extract_transport(c.get("raw", "")) in STABLE_TRANSPORTS
    )
    confirmed_count = sum(1 for c in configs if report_confirmed(c, reports, now))
    mobile_count = sum(1 for c in configs if c.get("mobile"))
    mobile_ru = sum(1 for c in configs if c.get("mobile") and c.get("country_code") in MOBILE_COUNTRIES)
    countries_count = len({c.get("country_code", "??") for c in configs if not c.get("mobile")})
    masks = [mask_info(c) for c in configs]
    print(f"[{label}] вошло {len(final_lines)} серверов (лимит {MAX_SERVERS}), "
          f"из них Reality: {reality_count}, Hysteria2: {hy2_count}, "
          f"стабильные транспорты (xhttp/grpc/ws): {stable_transport_count}, "
          f"подтверждено пользователями: {confirmed_count}, "
          f"стран: {countries_count} (лимит {MAX_PER_COUNTRY} на страну).")
    print(f"[{label}] мобильная добавка: {mobile_count} (из России: {mobile_ru}).")
    print(f"[{label}] маскировка: vision {sum(m['vision'] for m in masks)}, "
          f"insecure {sum(m['insecure'] for m in masks)}, "
          f"sni-IP {sum(m['ip_sni'] for m in masks)}, "
          f"obfs {sum(m['obfs'] for m in masks)}.")
    print(f"[{label}] файл: {out_sub}")
    return True


def build_signals(configs, probe):
    """Готовит дополнительные сигналы. При любой ошибке возвращает None."""
    if not SIGNALS_ENABLED:
        print("Дополнительные сигналы выключены (SIGNALS_ENABLED = False).")
        return None
    if net_signals is None:
        print("Дополнительные сигналы выключены: scripts/net_signals.py не загрузился (%s)."
              % (_SIGNALS_IMPORT_ERROR or "файла нет"))
        return None
    try:
        net_signals.refresh_rkn()
        sig = net_signals.Signals(load_asn())
        # ru_probe отключён: не передаём probe_ratio в sig.prepare
        sig.prepare(configs, None)
        sig.print_summary()
        sig.write_country_report(OUT_COUNTRY_PRIORITY)
        return sig
    except Exception as e:
        print("Дополнительные сигналы выключены из-за ошибки: %s" % e)
        return None


def drop_rkn_blocked(configs, sig):
    """Убирает из пула серверы, чьи IP в списках РКН: они из России не подключаются.
    Если списки слишком широкие (см. RKN_EXCLUDE_MAX_SHARE в net_signals.py) или сигналов нет,
    пул не меняется."""
    if sig is None:
        return configs
    try:
        keep, dropped = sig.drop_blocked(configs)
    except Exception as e:
        print("Исключение серверов из списков РКН пропущено из-за ошибки: %s" % e)
        return configs
    if not dropped:
        print("Исключено серверов из списков РКН: 0.")
        return configs
    print("Исключено серверов из списков РКН: %d (в пуле осталось %d)." % (len(dropped), len(keep)))
    print("::group::Исключённые серверы (название | адрес | сеть)")
    for c in dropped:
        try:
            e = sig.evaluate(c)
            print("%s | %s:%s | %s" % (server_name(c),
                                       e.get("ip") or c.get("host"), c.get("port"),
                                       ("AS%s" % e["asn"]) if e.get("asn") else "?"))
        except Exception:
            pass
    print("::endgroup::")
    return keep


def drop_lte_dead(configs, sig):
    """Убирает серверы, красные в последнем замере LTE (не мигающие и не ночные):
    твой замер «к» или «х» = сервер не работает, значит в подписке ему не место.
    Защита: если красных больше LTE_RED_DROP_MAX_SHARE пула — похоже на общую
    проблему сети, ничего не убираем."""
    if sig is None or not LTE_RED_DROP:
        return configs
    try:
        keep, dropped = sig.drop_lte_dead(configs)
    except Exception as e:
        print("Удаление красных замеров LTE пропущено: %s" % e)
        return configs
    if not dropped:
        print("Красные замеры LTE: мёртвых серверов 0.")
        return configs
    if len(dropped) > LTE_RED_DROP_MAX_SHARE * len(configs):
        print("Красных замеров LTE слишком много (%d из %d) — похоже на проблему сети, "
              "ничего не убираю." % (len(dropped), len(configs)))
        return configs
    print("Убрано серверов с красным замером LTE: %d (в пуле осталось %d)." % (len(dropped), len(keep)))
    return keep


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(IN_FILE, "r", encoding="utf-8") as f:
        configs = json.load(f)

    ai_list = [c for c in configs if c.get("ai_only")]
    configs = [c for c in configs if not c.get("ai_only")]
    if ai_list:
        print(f"Серверы для ИИ: выделено {len(ai_list)} "
              f"(WARP/Tor/onion/1.1.1.1/insecure) — добавим их в конец основных подписок.")

    reports = load_reports()
    probe = load_probe()
    now = datetime.now(timezone.utc)
    print_ooni_operators()
    sig = build_signals(configs, probe)
    configs = drop_rkn_blocked(configs, sig)
    configs = drop_lte_dead(configs, sig)
    sort_key = make_sort_key(reports, now, probe, sig)

    count = max(1, SUBSCRIPTION_COUNT)
    pinned_fn = sig.is_lte_pinned if sig is not None else None
    tspu_fn = (lambda c: is_tspu_server(sig, c) is True) if sig is not None else None
    groups, leftovers = split_pool(configs, sort_key, count, pinned_fn, tspu_fn)
    print(f"Пул после фильтров: {sum(len(g) for g in groups) + len(leftovers)} серверов, "
          f"делим на {count} подписок.")

    groups = [pad_to_ten(g, leftovers) for g in groups]

    if MOBILE_QUOTA > 0:
        mobile = pick_mobile(configs, groups, sort_key, probe, sig)
        added = add_mobile(groups, mobile)
        print(f"Мобильная добавка: добавлено в подписки {added} (квота {MOBILE_QUOTA} на подписку).")
        write_mobile_list(groups, probe)

    # Экспериментальные слоты: разнообразные и контрольные серверы наверху каждой подписки
    # (scripts/explore.py). Любая ошибка модуля не ломает сборку.
    try:
        import explore
        groups = explore.apply(groups, configs, MAX_SERVERS)
    except Exception as e:
        print("Эксперимент (explore.py) пропущен: %s" % e)

    # Подписки без пересечений: закреплённые/экспериментальные серверы остаются
    # только в первой подписке, остальные получают запасных из того же пула.
    try:
        # 2.1: закреплённые (зелёные на LTE) должны остаться в КАЖДОЙ подписке —
        # передаём их базы как разрешённые повторы; explore-серверы разрешены
        # внутри make_disjoint по метке c["explore"].
        pin_bases = {c["raw"].split("#", 1)[0] for c in configs
                     if is_pinned(c, pinned_fn) and c["raw"].split("#", 1)[0]}
        make_disjoint(groups, leftovers, allow_repeat_bases=pin_bases)
    except Exception as e:
        print("Развятие подписок пропущено: %s" % e)
    # Серверы для ИИ живут в конце основных подписок (просьба владельца: всё в двух
    # подписках, никто не ставит четыре). Отдельный файл subscription_ai.txt
    # продолжаем писать для совместимости уже установленных ссылок.
    ai_uniq = []
    if ai_list:
        ai_list = drop_rkn_blocked(ai_list, sig)
        ai_list = drop_lte_dead(ai_list, sig)
        reach = load_site_reach()

        def ai_sort_key(c):
            key = addr_key_of(c)
            r = reach.get(key) if key else None
            bonus = 0
            if r and (r.get("claude") or r.get("chatgpt")):
                bonus += SITE_REACH_BONUS_MS
            return sort_key(c) - bonus

        seen = set()
        for c in sorted(ai_list, key=ai_sort_key):
            if c["raw"] in seen:
                continue
            seen.add(c["raw"])
            ai_uniq.append(c)
        ai_uniq = ai_uniq[:AI_MAX_SERVERS]
        # Хвост ИИ уважает лимиты «как раньше»: не больше MAX_SERVERS в подписке,
        # не больше MAX_PER_COUNTRY на страну (по флагу из названия), без повторов
        # названий и адресов. Куда не влез — только в отдельный ИИ-файл.
        used_names = {server_name(c) for g in groups for c in g}
        used_bases = {c["raw"].split("#", 1)[0] for g in groups for c in g}
        ccnt = [{} for _ in groups]
        for gi, g in enumerate(groups):
            for c in g:
                k = effective_country(c)
                ccnt[gi][k] = ccnt[gi].get(k, 0) + 1
        turn_ai = 0
        ai_placed = 0
        for c in ai_uniq:
            base = c["raw"].split("#", 1)[0]
            nm = server_name(c)
            if nm != _FALLBACK_NAME and nm in used_names:
                continue
            if base and base in used_bases:
                continue
            cc = effective_country(c)
            for step in range(len(groups)):
                g = (turn_ai + step) % len(groups)
                if len(groups[g]) >= MAX_SERVERS:
                    continue
                if ccnt[g].get(cc, 0) >= MAX_PER_COUNTRY:
                    continue
                groups[g].append(c)
                ccnt[g][cc] = ccnt[g].get(cc, 0) + 1
                used_names.add(nm)
                if base:
                    used_bases.add(base)
                ai_placed += 1
                turn_ai = (g + 1) % len(groups)
                break
        print(f"Серверы для ИИ добавлены в конец основных подписок: {ai_placed} из {len(ai_uniq)} "
              f"(лимиты подписки соблюдены; остальные — только в ИИ-файле).")

    written = []
    for i, group in enumerate(groups):
        out_sub, out_readable = output_paths(i)
        if sig is not None:
            try:
                rkn_n, tspu_n = sig.group_stats(group)
                print(f"[{label_for(i)}] из {len(group)} серверов в списках РКН: {rkn_n}, в ТСПУ-сетях: {tspu_n}.")
            except Exception:
                pass
        if render_subscription(group, reports, now, probe, out_sub, out_readable, label_for(i)):
            written.append((i, group))

    print_asn_map(written, load_asn())

    if ai_uniq:
        render_subscription(ai_uniq, reports, now, probe, OUT_SUB_AI, OUT_READABLE_AI, "для ИИ")
    else:
        print("Серверов для ИИ нет — отдельный ИИ-файл не обновляется.")

    try:
        import build_singbox
        build_singbox.main()
    except Exception as e:
        print("sing-box подписка пропущена: %s" % e)


if __name__ == "__main__":
    main()
