#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
net_signals.py
Дополнительные сигналы для сортировки серверов. Подключается из build_subscription.py.
Сама подписку не пишет и сборку не ломает: любая ошибка здесь означает "сигнала нет".

Что считает:
 1. Списки IP, заблокированных РКН (antifilter). Скачиваются раз в RKN_TTL_HOURS часов
    и кладутся в .cache/signals (в workflow этот каталог хранится в кэше). Сервер, чей IP
    попал в список, получает штраф RKN_PENALTY_MS. Если в списки попало слишком много
    серверов пула (больше RKN_MAX_SHARE), список считается слишком широким и штраф
    смягчается до RKN_SOFT_PENALTY_MS, а в логе появляется предупреждение.
 2. Сети хостеров, на которые ТСПУ ставит ограничение "зависание после ~16 КБ"
    (data/tspu_asn.json, редактируется вручную): мягкий штраф у каждой сети свой.
 3. Приоритет стран, считается из данных, а не вручную: доля серверов страны, ответивших
    с российских узлов (ru_probe), доля серверов в списках РКН и в ТСПУ-сетях. Страна лучше
    медианной получает бонус до COUNTRY_BONUS_MAX_MS, хуже медианной штраф. Мало данных у
    страны (меньше COUNTRY_MIN_SERVERS серверов) значит бонуса нет.
 4. Замеры на реальном LTE (lte_results.txt в корне репозитория, формат как у lte_table.py).
    Версия 2 слоя:
    - Свежесть. Вес замера зависит от возраста по дате в метке («ГГГГ-ММ-ДД ЧЧ:ММ», время
      московское): до 3 дней 1.0, до 7 дней 0.8, до 14 дней 0.5, до 30 дней 0.25; старые
      строки без даты («день», «ночь», «26окт») весят LTE_LEGACY_WEIGHT.
    - Ночь. С 23:00 до 06:59 по Москве на мобильной сети почти ничего не работает, поэтому
      красный ночной замер не считается вовсе, если у сервера есть другие замеры: он не
      делает сервер «мигающим» и не отнимает у него закрепление. Если у сервера только ночные
      красные замеры, штраф умножается на LTE_NIGHT_RED_FACTOR. Зелёный ночной замер даёт
      добавку LTE_NIGHT_GREEN_EXTRA_MS («ночной выживший»), ночью выбирать не из чего.
      Сводки по протоколам, подсетям, признакам и режим белых списков тоже не берут красные
      ночные замеры (раньше брали).
    - Прямой замер. Сервер, зелёный в последнем замере (не мигал), получает бонус
      LTE_SERVER_GREEN_BONUS_MS * вес; красный получает штраф LTE_SERVER_RED_PENALTY_MS * вес.
    - Закрепление. Сервер, зелёный на LTE не позже LTE_PIN_DAYS дней назад, build_subscription.py
      ставит в самый верх и не режет лимитом на страну.
    - Серверы без своего замера оцениваются по свежим замерам (не старше LTE_STATS_DAYS дней):
      по протоколу (если у протокола почти все замеры красные, штраф LTE_PROTO_DEAD_PENALTY_MS;
      если почти все зелёные, бонус), по подсети /24 (рядом зелёный сервер без красных: бонус,
      рядом красный без зелёных: небольшой штраф) или, если подсети нет в замерах, по сети (ASN),
      а также по признакам из ссылки сервера (см. п. 6).
      Общий потолок для таких серверов LTE_UNMEASURED_CAP_MS.
    Замеры сняты на одном операторе, поэтому слой по мере накопления данных можно усиливать.
    В лог выводится проверка слоёв по замерам.
 5. Режим белых списков (версия 3). Когда на мобильной сети зарубежные серверы почти все красные,
    а российские зелёные (так работают белые списки: пропускаются только российские адреса, а
    российский сервер выводит в обычный интернет), российские серверы получают бонус до
    RU_MODE_MAX_MS и перестают исключаться по спискам РКН и штрафоваться за них. Включается сам
    по свежим замерам LTE (RU_MODE = "auto"); можно принудительно: "on" всегда, "off" никогда.
    Бонус плавный: растёт с разницей долей зелёных (российские минус зарубежные), поэтому режим
    не «мигает». Российский сервер с красным свежим замером бонуса не получает.
 6. Признаки серверов (версия 4). У каждого замеренного сервера, который есть в текущем пуле,
    берутся признаки из его ссылки: SNI целиком и его «семья» (последние две части домена,
    например h1clayd.click), отпечаток (fp), flow, защита (sec: reality, tls, none), транспорт
    (tr), порт. Если сервера в пуле нет, признаки берутся из описания замера в lte_results.txt
    (их туда пишет lte_bot.py после « | »). По свежим решающим замерам считается доля зелёных у
    каждого значения признака. Серверу БЕЗ своего замера поправка считается по его признакам, у которых не
    меньше FEAT_MIN_N замеров (берётся самый заметный признак и половина следующего): значение, у которого зелёных больше, чем у
    всех замеренных, даёт бонус, меньше даёт штраф. Доли сглажены (FEAT_PRIOR), потолок поправки
    FEAT_MAX_MS. Серверы с собственным замером этим слоем не затрагиваются. В логе печатается
    таблица признаков, отчёт идёт в output/network_signals.json. Выключается FEAT_ENABLED = False.
Итог для сервера: adjust_ms(c) = штрафы + замеры LTE + бонус режима белых списков - бонус страны
(в мс, как пинг).
"""
import bisect
import ipaddress
import json
import os
import re
import statistics
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(ROOT, "data")
TSPU_FILE = os.path.join(DATA_DIR, "tspu_asn.json")
CACHE_DIR = os.environ.get("SIGNALS_CACHE") or os.path.join(ROOT, ".cache", "signals")

# ---------- списки РКН ----------
RKN_SOURCES = [
    ("antifilter_allyouneed", "https://antifilter.download/list/allyouneed.lst"),
    ("antifilter_community", "https://community.antifilter.download/list/community.lst"),
]
RKN_TTL_HOURS = 12            # как часто обновлять скачанные списки
RKN_MIN_ENTRIES = 500         # меньше строк = скачалась ерунда, старый файл не трогаем
RKN_DOWNLOAD_TIMEOUT = 60
RKN_PENALTY_MS = 250          # штраф серверу из списков РКН
RKN_SOFT_PENALTY_MS = 80      # штраф, если списки слишком широкие
RKN_MAX_SHARE = 0.4           # доля пула в списках, выше которой штраф смягчается
RKN_EXCLUDE = True            # серверы с IP из списков РКН в подписки не берутся совсем
RKN_EXCLUDE_MAX_SHARE = 0.6   # если в списках больше этой доли пула, списки считаются слишком
                              # широкими: серверы не убираются, остаётся только штраф

RKN_SAVE_LIST = True          # сохранять объединённый список подсетей в data/rkn_blocked_cidr.txt
RKN_LIST_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "rkn_blocked_cidr.txt")
RKN_SAVE_MAX_LINES = 200000   # список длиннее не сохраняем (чтобы не раздувать репозиторий)
RKN_FLAGGED_MAX = 300         # сколько попавших в списки серверов пула записывать в отчёт

# ---------- ТСПУ ----------
TSPU_DEFAULT_PENALTY_MS = 50  # штраф сети из data/tspu_asn.json, если свой не указан

# ---------- приоритет стран ----------
COUNTRY_MIN_SERVERS = 8       # меньше серверов у страны = бонуса нет
COUNTRY_MIN_PROBED = 5        # столько серверов страны должны иметь проверку из РФ
COUNTRY_BONUS_MAX_MS = 30     # потолок бонуса и штрафа страны
COUNTRY_SPAN_MS = 120         # мс за разницу качества в 1.0 (потом режется потолком)
COUNTRY_WEIGHTS = {"probe": 0.6, "rkn": 0.2, "tspu": 0.2}

MAX_TOTAL_PENALTY_MS = 300    # потолок суммы штрафов РКН и ТСПУ

# ---------- замеры на LTE ----------
LTE_FILE = os.path.join(ROOT, "lte_results.txt")
LTE_CACHE = os.path.join(CACHE_DIR, "lte_ip_info.json")   # IP -> сеть, чтобы не спрашивать ip-api каждый час
MSK = timezone(timedelta(hours=3))                        # время в метках замеров: Москва

LTE_SERVER_GREEN_BONUS_MS = 300   # бонус серверу, зелёному в последнем замере (умножается на вес свежести)
LTE_SERVER_RED_PENALTY_MS = 250   # штраф серверу, красному в последнем замере (умножается на вес свежести)
LTE_PIN_DAYS = 7                  # зелёный замер не старше стольких дней закрепляет сервер вверху подписок
LTE_LEGACY_WEIGHT = 0.35          # вес замера без читаемой даты в метке (старые строки «день», «ночь»)
LTE_NIGHT_HOURS = (23, 7)         # ночь по Москве: с 23:00 до 06:59 (окно переходит через полночь)
LTE_NIGHT_RED_FACTOR = 0.3        # во сколько раз слабее штраф, если у сервера только ночные красные замеры
LTE_NIGHT_GREEN_EXTRA_MS = 100    # добавка к бонусу серверу, зелёному ночью («ночной выживший»)
LTE_NIGHT_GREEN_DAYS = 14         # ночной зелёный замер учитывается, если не старше стольких дней
LTE_STATS_DAYS = 14               # в сводки по протоколам и подсетям идут замеры не старше стольких дней

LTE_ASN_MAX_MS = 60               # потолок эффекта по сети для серверов без своего замера
LTE_ASN_MIN_SOLID = 3             # столько замеренных (не мигавших) серверов нужно в сети
LTE_ASN_PRIOR = 3                 # чем меньше замеров в сети, тем слабее её эффект

LTE_NEIGHBOR_GREEN_BONUS_MS = 80  # рядом (в той же подсети /24) есть зелёный сервер и нет красных
LTE_NEIGHBOR_RED_PENALTY_MS = 30  # рядом красный сервер и нет зелёных

LTE_PROTO_MIN_N = 6               # столько свежих замеров нужно у протокола, чтобы он влиял
LTE_PROTO_DEAD_SHARE = 0.10       # доля зелёных не выше этой: протокол на LTE почти не работает
LTE_PROTO_DEAD_PENALTY_MS = 150   # штраф серверам такого протокола без своего замера
LTE_PROTO_GOOD_SHARE = 0.50       # доля зелёных не ниже этой: протокол работает хорошо
LTE_PROTO_GOOD_BONUS_MS = 40      # бонус серверам такого протокола без своего замера
LTE_PROTO_MILD_MAX_MS = 30        # потолок мягкой поправки между порогами

LTE_UNMEASURED_CAP_MS = 150       # потолок суммарной поправки серверу без своего замера

# ---------- признаки серверов (SNI, отпечаток, flow, транспорт, порт) ----------
FEAT_ENABLED = True               # False = слой признаков выключен
FEAT_KEYS = ("snifam", "sni", "fp", "flow", "tr", "sec", "port")   # по каким признакам считаем
FEAT_MIN_N = 5                    # столько решающих замеров нужно у значения признака, чтобы оно влияло
FEAT_PRIOR = 4                    # сглаживание: сколько «воображаемых» замеров с общей долей добавляется
FEAT_SPAN_MS = 120                # мс за разницу долей зелёных в 1.0 (потом режется потолком)
FEAT_MAX_MS = 60                  # потолок поправки от признаков серверу без замера
FEAT_LOG_MIN_N = 3                # в лог идут значения признаков с таким числом замеров и больше
FEAT_LOG_MAX_ROWS = 60            # сколько строк таблицы признаков печатать
FEAT_REPORT_MAX_ROWS = 80         # сколько значений признаков писать в network_signals.json

# ---------- режим белых списков (российские серверы выше) ----------
RU_MODE = "auto"                  # "auto": включается сам по замерам LTE, "on": всегда, "off": выключен
RU_MODE_FRESH_DAYS = 5            # в расчёт идут замеры LTE не старше стольких дней
RU_MODE_MIN_RU = 3                # столько замеренных российских серверов нужно, чтобы судить
RU_MODE_MIN_FOREIGN = 8           # и столько зарубежных
RU_MODE_MAX_MS = 200              # потолок бонуса российским серверам
RU_MODE_SPAN = 0.6                # разница долей зелёных (РФ минус заграница), при которой бонус максимален
RU_MODE_EXEMPT_DIFF = 0.2         # при такой разнице российские серверы не исключаются по спискам РКН


def log(msg):
    print(msg)


def asn_number(value):
    """'AS16276', 'AS16276 OVH SAS', 16276, '16276' -> 16276. Иначе None."""
    m = re.search(r"(\d+)", str(value or ""))
    return int(m.group(1)) if m else None


LABEL_DT_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{1,2}):(\d{2}))?")


def parse_label_time(label):
    """Метка замера «ГГГГ-ММ-ДД ЧЧ:ММ» -> время (московское) или None для старых меток без даты."""
    m = LABEL_DT_RE.search(label or "")
    if not m:
        return None
    try:
        return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)),
                        int(m.group(4) or 12), int(m.group(5) or 0), tzinfo=MSK)
    except ValueError:
        return None


def is_night_time(t):
    """True, если время t (московское) попадает в ночное окно LTE_NIGHT_HOURS."""
    if t is None:
        return False
    start, end = LTE_NIGHT_HOURS
    if start > end:
        return t.hour >= start or t.hour < end
    return start <= t.hour < end


def is_night_label(label, t):
    """Ночной ли замер: по времени в метке, а у старых меток без даты по слову «ночь»."""
    if t is not None:
        return is_night_time(t)
    return "ноч" in (label or "").lower()


def weight_for_age(age):
    """Вес замера по возрасту в днях (None: старая метка без даты)."""
    if age is None:
        return LTE_LEGACY_WEIGHT
    if age <= 3:
        return 1.0
    if age <= 7:
        return 0.8
    if age <= 14:
        return 0.5
    if age <= 30:
        return 0.25
    return 0.1


def proto_from_text(text):
    """vless, trojan, hysteria2, vmess или other по названию протокола в тексте."""
    t = (text or "").lower()
    if "hysteria" in t or "hy2" in t:
        return "hysteria2"
    if "trojan" in t:
        return "trojan"
    if "vless" in t:
        return "vless"
    if "vmess" in t:
        return "vmess"
    return "other"


def prefix24(ip):
    """'163.245.42.48' -> '163.245.42' (только IPv4), иначе ''."""
    try:
        addr = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return ""
    if addr.version != 4:
        return ""
    return ".".join(str(addr).split(".")[:3])


# =====================================================================
#                          признаки серверов
# =====================================================================
FEAT_RE = re.compile(r"\b(sni|fp|flow|sec|tr|host|alpn|ins|obfs)=([^\s|]+)")


def _is_ip(text):
    try:
        ipaddress.ip_address(str(text).strip().strip("[]"))
        return True
    except ValueError:
        return False


def _norm_val(value):
    return re.sub(r"[\s;|]+", "", str(value or "").strip().lower())


def sni_family(sni):
    """'717252g.nl8.h1clayd.click' -> 'h1clayd.click'. Для IP и коротких имён пусто."""
    s = _norm_val(sni)
    if not s or s == "ip" or _is_ip(s):
        return ""
    labels = [x for x in s.split(".") if x]
    return ".".join(labels[-2:]) if len(labels) >= 2 else ""


def _finish_features(feat, port=None):
    """Добавляет порт и «семью» SNI к словарю признаков."""
    out = dict(feat)
    if port:
        out["port"] = str(port)
    fam = sni_family(out.get("sni"))
    if fam:
        out["snifam"] = fam
    return out


def desc_features(desc):
    """Признаки из описания замера в lte_results.txt (после « | », пишет lte_bot.py)."""
    out = {}
    for k, v in FEAT_RE.findall(desc or ""):
        out[k] = v.lower()
    return out


def uri_features(raw):
    """Неприватные признаки из ссылки vless://, trojan://, hysteria2://: sec, sni, fp, flow, tr."""
    out = {}
    try:
        u = urllib.parse.urlparse(str(raw or "").strip())
        q = {k.lower(): v for k, v in urllib.parse.parse_qsl(u.query, keep_blank_values=True)}
    except ValueError:
        return out
    scheme = (u.scheme or "").lower()
    if not scheme:
        return out
    hy2 = scheme in ("hysteria2", "hy2")
    security = q.get("security", "").strip().lower()
    if not security:
        security = "tls" if (scheme == "trojan" or hy2) else "none"
    out["sec"] = security
    sni = _norm_val(q.get("sni") or q.get("peer") or q.get("servername"))
    if sni:
        out["sni"] = "ip" if _is_ip(sni) else sni
    fp = _norm_val(q.get("fp"))
    if fp:
        out["fp"] = fp
    flow = _norm_val(q.get("flow")).replace("xtls-rprx-", "")
    if flow:
        out["flow"] = flow
    if not hy2:
        out["tr"] = _norm_val(q.get("type")) or "tcp"
    return out


def features_of(c):
    """Признаки сервера пула c (словарь build_subscription): ссылка, порт, семья SNI."""
    return _finish_features(uri_features(c.get("raw", "")), c.get("port"))


# =====================================================================
#                          списки РКН
# =====================================================================
class IntervalSet:
    """Набор IPv4-диапазонов для быстрой проверки, входит ли адрес."""

    def __init__(self, ranges):
        ranges.sort()
        merged = []
        for s, e in ranges:
            if merged and s <= merged[-1][1] + 1:
                if e > merged[-1][1]:
                    merged[-1][1] = e
            else:
                merged.append([s, e])
        self.starts = [m[0] for m in merged]
        self.ends = [m[1] for m in merged]
        self.count = len(merged)

    def contains(self, ip_str):
        try:
            n = int(ipaddress.IPv4Address(str(ip_str).strip()))
        except ValueError:
            return False
        i = bisect.bisect_right(self.starts, n) - 1
        return i >= 0 and n <= self.ends[i]

    def cidr_lines(self):
        """Диапазоны в виде строк CIDR (по порядку адресов)."""
        out = []
        for s, e in zip(self.starts, self.ends):
            for net in ipaddress.summarize_address_range(ipaddress.IPv4Address(s), ipaddress.IPv4Address(e)):
                out.append(str(net))
        return out


def _download(url, timeout=RKN_DOWNLOAD_TIMEOUT):
    req = urllib.request.Request(url, headers={"User-Agent": "KoteitoVPN-signals/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def refresh_rkn():
    """Скачивает списки РКН, если кэш старше RKN_TTL_HOURS. При ошибке остаётся старый файл."""
    try:
        os.makedirs(CACHE_DIR, exist_ok=True)
    except OSError as e:
        log("РКН-списки: каталог кэша недоступен (%s)" % e)
        return
    for name, url in RKN_SOURCES:
        path = os.path.join(CACHE_DIR, name + ".lst")
        exists = os.path.exists(path)
        if exists and (time.time() - os.path.getmtime(path)) < RKN_TTL_HOURS * 3600:
            continue
        try:
            text = _download(url)
            n = sum(1 for line in text.splitlines() if line.strip() and not line.startswith("#"))
            if n < RKN_MIN_ENTRIES:
                log("РКН-список %s: в ответе только %d строк, не используем%s"
                    % (name, n, ", остаётся прошлый файл" if exists else ""))
                continue
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(text)
            os.replace(tmp, path)
            log("РКН-список %s: скачано %d строк" % (name, n))
        except Exception as e:
            log("РКН-список %s: не скачан (%s)%s"
                % (name, e, ", используем прошлый файл" if exists else ""))


def load_rkn():
    """Читает скачанные списки. Возвращает (IntervalSet, число строк по источникам)."""
    ranges = []
    per_source = {}
    for name, _url in RKN_SOURCES:
        path = os.path.join(CACHE_DIR, name + ".lst")
        if not os.path.exists(path):
            continue
        n = 0
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    parts = line.split()
                    if not parts or parts[0].startswith("#"):
                        continue
                    token = parts[0]
                    try:
                        if "/" in token:
                            net = ipaddress.ip_network(token, strict=False)
                            if net.version != 4:
                                continue
                            ranges.append((int(net.network_address), int(net.broadcast_address)))
                        else:
                            v = int(ipaddress.IPv4Address(token))
                            ranges.append((v, v))
                        n += 1
                    except ValueError:
                        continue
        except OSError:
            continue
        per_source[name] = n
    return IntervalSet(ranges), per_source


# =====================================================================
#                          сети ТСПУ
# =====================================================================
def load_tspu():
    """data/tspu_asn.json -> {номер_ASN: {"name": ..., "penalty": мс}}."""
    try:
        with open(TSPU_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    out = {}
    block = data.get("asn", {}) if isinstance(data, dict) else {}
    for key, val in block.items():
        n = asn_number(key)
        if n is None:
            continue
        if isinstance(val, dict):
            try:
                pen = float(val.get("penalty", TSPU_DEFAULT_PENALTY_MS))
            except (TypeError, ValueError):
                pen = TSPU_DEFAULT_PENALTY_MS
            name = str(val.get("name", ""))
        else:
            pen, name = TSPU_DEFAULT_PENALTY_MS, str(val or "")
        out[n] = {"name": name, "penalty": max(0.0, pen)}
    return out


# =====================================================================
#                          замеры на LTE
# =====================================================================
class LteLayer:
    """Читает lte_results.txt и даёт поправку серверу по его замеру, подсети, протоколу или сети."""

    def __init__(self, asn_info):
        self.ok = False
        self.now = datetime.now(timezone.utc)
        self.servers = {}     # "ip:порт" -> запись замера
        self.by_host = {}     # "хост:порт" -> та же запись
        self.asn = {}         # номер сети -> {green, red, flaky, name}
        self.proto_stats = {}     # протокол -> {"g": зелёных, "n": всего} по свежим замерам
        self.overall_share = None  # общая доля зелёных по свежим замерам
        self.net24 = {}           # подсеть /24 -> [зелёных, красных] по свежим замерам
        self.feat_stats = {}      # (признак, значение) -> [зелёных, всего] по свежим решающим замерам
        self.feat_share = None    # общая доля зелёных среди замеров, у которых известны признаки
        self.feat_n = 0           # сколько замеров с признаками вошло в расчёт
        try:
            self._load(asn_info or {})
        except Exception as e:
            log("Слой замеров LTE выключен: %s" % e)

    def _ip_info(self, ips, asn_info):
        """Сети для IP: сначала из asn_info.json текущего пула, потом из кэша, потом ip-api."""
        rev = {}
        for _host, v in asn_info.items():
            if isinstance(v, dict) and v.get("ip") and v.get("asn"):
                rev[v["ip"]] = v
        try:
            with open(LTE_CACHE, "r", encoding="utf-8") as f:
                cache = json.load(f)
            if not isinstance(cache, dict):
                cache = {}
        except (OSError, ValueError):
            cache = {}
        info, missing = {}, []
        for ip in sorted(set(ips)):
            if ip in rev:
                v = rev[ip]
                info[ip] = {"as": ("%s %s" % (v["asn"], v.get("name", ""))).strip(),
                            "asname": v.get("name", ""), "isp": v.get("isp", ""),
                            "hosting": bool(v.get("hosting"))}
            elif ip in cache:
                info[ip] = cache[ip]
            else:
                missing.append(ip)
        if missing:
            try:
                import lte_table
                got = lte_table.lookup(missing)
                for ip, d in got.items():
                    info[ip] = d
                    cache[ip] = d
                os.makedirs(CACHE_DIR, exist_ok=True)
                with open(LTE_CACHE, "w", encoding="utf-8") as f:
                    json.dump(cache, f, ensure_ascii=False)
            except Exception as e:
                log("Замеры LTE: сети для %d IP не определены (%s)" % (len(missing), e))
        return info

    def _load(self, asn_info):
        if not os.path.exists(LTE_FILE):
            log("Замеры LTE: файла lte_results.txt нет, слой выключен.")
            return
        import lte_table
        rows = lte_table.parse_results(LTE_FILE)
        if not rows:
            log("Замеры LTE: в lte_results.txt нет замеров, слой выключен.")
            return
        ips = {h: lte_table.resolve(h) for h in sorted({r["host"] for r in rows})}
        info = self._ip_info([ip for ip in ips.values() if ip], asn_info)
        servers, nets = lte_table.build(rows, ips, info)
        for key, s in servers.items():
            _ip, _sep, port = key.rpartition(":")
            rec = {"ip": s["ip"], "asn": asn_number(s["asn"]), "g": s["g"], "r": s["r"],
                   "last": s["last"], "flaky": bool(s["flaky"]), "key": key,
                   "t": None, "desc": "", "proto": "other", "night_g_t": None, "feat": {}}
            self.servers[key] = rec
            for h in s["hosts"]:
                self.by_host["%s:%s" % (h, port)] = rec
        for asn_s, n in nets.items():
            num = asn_number(asn_s)
            if num is None:
                continue
            self.asn[num] = {"green": n["green"], "red": n["red"], "flaky": n["flaky"],
                             "name": n.get("name", "")}
        self._attach_times()
        self.ok = True

    def _attach_times(self):
        """Время и описание последнего замера каждого сервера (по дате в метке lte_results.txt).
        Файл идёт по порядку времени, поэтому побеждает последняя строка сервера.
        Заодно применяет правило ночи: красные ночные замеры не считаются."""
        index = {}
        for key, rec in self.servers.items():
            index[key.lower()] = rec
        for key, rec in self.by_host.items():
            index[key.lower()] = rec
        try:
            with open(LTE_FILE, "r", encoding="utf-8") as f:
                lines = f.read().splitlines()
        except OSError:
            return
        history = {}    # id(записи) -> [(время, G или R, метка)] по порядку строк
        for line in lines:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            parts = [p.strip() for p in s.split(";")]
            if len(parts) < 3 or parts[1].upper() not in ("G", "R"):
                continue
            rec = index.get(parts[2].lower())
            if rec is None:
                continue
            t = parse_label_time(parts[0])
            rec["t"] = t
            rec["desc"] = parts[3] if len(parts) > 3 else ""
            found = desc_features(rec["desc"])
            if found:
                merged = dict(rec.get("feat") or {})
                merged.update(found)
                rec["feat"] = _finish_features(merged, parts[2].rpartition(":")[2])
            history.setdefault(id(rec), []).append((t, parts[1].upper(), parts[0]))
        for rec in self.servers.values():
            rec["proto"] = proto_from_text(rec.get("desc", ""))
            self._apply_night_rule(rec, history.get(id(rec), []))

    def _apply_night_rule(self, rec, rows):
        """Красный замер ночью не считается: ночью красное не значит, что сервер мёртвый.
        Если у сервера есть замеры вне ночных красных, его состояние (зелёных, красных, последний
        замер, мигание, время) пересчитывается без них. Если ночные красные единственные,
        запись остаётся как есть (штраф потом смягчит LTE_NIGHT_RED_FACTOR).
        Самый свежий зелёный замер ночью запоминается в night_g_t."""
        marked = [(t, res, is_night_label(label, t)) for t, res, label in rows]
        rec["night_g_t"] = None
        for t, res, night in marked:
            if res == "G" and night and t is not None:
                if rec["night_g_t"] is None or t > rec["night_g_t"]:
                    rec["night_g_t"] = t
        kept = [(t, res) for t, res, night in marked if not (res == "R" and night)]
        if not kept or len(kept) == len(marked):
            return
        greens = sum(1 for _t, res in kept if res == "G")
        reds = len(kept) - greens
        rec["g"], rec["r"] = greens, reds
        rec["last"] = kept[-1][1]
        rec["t"] = kept[-1][0]
        rec["flaky"] = greens > 0 and reds > 0

    def match(self, c, ip):
        port = c.get("port")
        rec = self.servers.get("%s:%s" % (ip, port)) if ip else None
        if rec is None:
            rec = self.by_host.get("%s:%s" % (str(c.get("host", "")).strip().lower(), port))
        return rec

    def is_dead(self, c, ip):
        """True, если последний замер сервера красный (или х = мёртв с фрагментацией),
        замер не мигающий и не ночной (ночью красное не значит мёртвое)."""
        rec = self.match(c, ip)
        if rec is None or rec.get("flaky") or rec.get("last") != "R":
            return False
        return not is_night_time(rec.get("t"))

    # --- свежесть, закрепление, сводки ---
    def age_days(self, rec):
        t = rec.get("t")
        if t is None:
            return None
        return max(0.0, (self.now - t).total_seconds() / 86400.0)

    def weight(self, rec):
        """Вес замера по его возрасту."""
        return weight_for_age(self.age_days(rec))

    def night_green_age(self, rec):
        """Возраст (дни) ночного зелёного замера или None, если его нет или он старше LTE_NIGHT_GREEN_DAYS."""
        t = rec.get("night_g_t")
        if t is None:
            return None
        age = max(0.0, (self.now - t).total_seconds() / 86400.0)
        return age if age <= LTE_NIGHT_GREEN_DAYS else None

    def decisive(self, rec):
        """True, если по замеру можно судить о сервере: не мигает, последний замер зелёный или красный,
        и это не красный ночной замер (ночью красное ничего не значит)."""
        if rec["flaky"] or rec["last"] not in ("G", "R"):
            return False
        if rec["last"] == "R" and is_night_time(rec.get("t")):
            return False
        return True

    def pinned(self, c, ip):
        """True: сервер зелёный на LTE (последний замер, не мигает) не позже LTE_PIN_DAYS дней назад."""
        rec = self.match(c, ip)
        if rec is None or rec["flaky"] or rec["last"] != "G":
            return False
        age = self.age_days(rec)
        return age is not None and age <= LTE_PIN_DAYS

    def night_survivor(self, c, ip):
        """True: сервер зелёный (не мигает) и был зелёным ночью не позже LTE_NIGHT_GREEN_DAYS дней назад."""
        rec = self.match(c, ip)
        if rec is None or rec["flaky"] or rec["last"] != "G":
            return False
        return self.night_green_age(rec) is not None

    def compute_priors(self):
        """Доли зелёных по протоколам и подсетям /24 по свежим замерам (не старше LTE_STATS_DAYS дней).
        Красные ночные замеры не считаются. Затем считает сводку по признакам."""
        stats, net24 = {}, {}
        g_all = r_all = 0
        for rec in self.servers.values():
            if not self.decisive(rec):
                continue
            age = self.age_days(rec)
            if age is None or age > LTE_STATS_DAYS:
                continue
            green = rec["last"] == "G"
            st = stats.setdefault(rec.get("proto") or "other", {"g": 0, "n": 0})
            st["n"] += 1
            if green:
                st["g"] += 1
                g_all += 1
            else:
                r_all += 1
            p = prefix24(rec.get("ip"))
            if p:
                cell = net24.setdefault(p, [0, 0])
                cell[0 if green else 1] += 1
        self.proto_stats = stats
        total = g_all + r_all
        self.overall_share = (g_all / float(total)) if total else None
        self.net24 = net24
        self.compute_feature_stats()

    def compute_feature_stats(self):
        """Доля зелёных у каждого значения признака по свежим решающим замерам."""
        self.feat_stats, self.feat_share, self.feat_n = {}, None, 0
        if not FEAT_ENABLED:
            return
        stats = {}
        g_all = n_all = 0
        for rec in self.servers.values():
            if not self.decisive(rec):
                continue
            age = self.age_days(rec)
            if age is None or age > LTE_STATS_DAYS:
                continue
            feat = rec.get("feat") or {}
            if not feat:
                continue
            green = rec["last"] == "G"
            n_all += 1
            if green:
                g_all += 1
            for k in FEAT_KEYS:
                v = feat.get(k)
                if not v:
                    continue
                cell = stats.setdefault((k, v), [0, 0])
                cell[1] += 1
                if green:
                    cell[0] += 1
        self.feat_stats = stats
        self.feat_n = n_all
        self.feat_share = (g_all / float(n_all)) if n_all else None

    def feature_ms(self, c):
        """Поправка серверу без замера по его признакам: минус бонус, плюс штраф, в пределах FEAT_MAX_MS."""
        if not FEAT_ENABLED or not self.feat_stats or self.feat_share is None:
            return 0.0
        feat = features_of(c)
        base = self.feat_share
        parts = []
        for k in FEAT_KEYS:
            v = feat.get(k)
            if not v:
                continue
            cell = self.feat_stats.get((k, v))
            if not cell or cell[1] < FEAT_MIN_N:
                continue
            share = (cell[0] + FEAT_PRIOR * base) / float(cell[1] + FEAT_PRIOR)
            parts.append((base - share) * FEAT_SPAN_MS)
        if not parts:
            return 0.0
        # нейтральные признаки (порт 443, tcp) не должны разбавлять сильный: берём самый заметный
        # и половину следующего по силе
        parts.sort(key=lambda x: -abs(x))
        value = parts[0] + (0.5 * parts[1] if len(parts) > 1 else 0.0)
        return max(-float(FEAT_MAX_MS), min(float(FEAT_MAX_MS), value))

    # --- поправка серверу ---
    def adjust_ms(self, c, ip, asn):
        """Минус: бонус (сервер, подсеть, протокол или сеть зелёные), плюс: штраф."""
        rec = self.match(c, ip)
        if rec is not None:
            if rec["flaky"]:
                return 0.0
            w = self.weight(rec)
            if rec["last"] == "G":
                bonus = float(LTE_SERVER_GREEN_BONUS_MS) * w
                night_age = self.night_green_age(rec)
                if night_age is not None:
                    bonus += float(LTE_NIGHT_GREEN_EXTRA_MS) * weight_for_age(night_age)
                return -bonus
            if rec["last"] == "R":
                factor = LTE_NIGHT_RED_FACTOR if is_night_time(rec.get("t")) else 1.0
                return float(LTE_SERVER_RED_PENALTY_MS) * w * factor
        return self.unmeasured_ms(c, ip, asn)

    def unmeasured_ms(self, c, ip, asn):
        """Поправка серверу без своего замера: протокол, подсеть /24 (или сеть ASN) и признаки."""
        total = 0.0
        proto = proto_from_text(c.get("proto") or "")
        st = self.proto_stats.get(proto)
        if st and st["n"] >= LTE_PROTO_MIN_N:
            share = st["g"] / float(st["n"])
            if share <= LTE_PROTO_DEAD_SHARE:
                total += LTE_PROTO_DEAD_PENALTY_MS
            elif share >= LTE_PROTO_GOOD_SHARE:
                total -= LTE_PROTO_GOOD_BONUS_MS
            elif self.overall_share is not None:
                total += (self.overall_share - share) * 2.0 * LTE_PROTO_MILD_MAX_MS

        cell = self.net24.get(prefix24(ip))
        if cell and (cell[0] > 0) != (cell[1] > 0):
            total += -float(LTE_NEIGHBOR_GREEN_BONUS_MS) if cell[0] > 0 else float(LTE_NEIGHBOR_RED_PENALTY_MS)
        else:
            n = self.asn.get(asn) if asn is not None else None
            if n:
                solid = n["green"] + n["red"]
                if solid >= LTE_ASN_MIN_SOLID:
                    share = n["green"] / float(solid)
                    shrink = solid / float(solid + LTE_ASN_PRIOR)
                    total += (0.5 - share) * 2.0 * LTE_ASN_MAX_MS * shrink
        try:
            total += self.feature_ms(c)
        except Exception:
            pass
        return max(-float(LTE_UNMEASURED_CAP_MS), min(float(LTE_UNMEASURED_CAP_MS), total))


# =====================================================================
#                          главный объект
# =====================================================================
class Signals:
    def __init__(self, asn_info=None):
        self.asn_info = asn_info or {}
        self.rkn, self.rkn_sources = load_rkn()
        self.tspu = load_tspu()
        self.lte = LteLayer(self.asn_info)
        self.rkn_penalty = RKN_PENALTY_MS
        self.exclude_active = True      # prepare() выключает, если списки РКН слишком широкие
        self.country = {}
        self.ru_boost = 0.0             # бонус российским серверам в режиме белых списков, мс
        self.ru_exempt_active = False   # российские серверы не исключаются по спискам РКН
        self.ru_stats = {}              # данные режима белых списков для лога и отчёта
        self._memo = {}
        self._lte_memo = {}
        self._pinned = []
        self._night = []

    # --- поиск IP и сети сервера ---
    def lookup(self, c):
        host = str(c.get("host", "")).strip().lower()
        info = self.asn_info.get(host) or {}
        ip = str(c.get("net_ip") or info.get("ip") or "").strip()
        asn = asn_number(c.get("net_asn") or info.get("asn") or "")
        return ip, asn

    def evaluate(self, c):
        key = c.get("raw") or id(c)
        hit = self._memo.get(key)
        if hit is not None:
            return hit
        ip, asn = self.lookup(c)
        rkn = bool(ip) and self.rkn.count > 0 and self.rkn.contains(ip)
        tspu, tname = 0.0, ""
        if asn is not None and asn in self.tspu:
            tspu = self.tspu[asn]["penalty"]
            tname = self.tspu[asn]["name"]
        res = {"ip": ip, "asn": asn, "rkn": rkn, "tspu": tspu, "tspu_name": tname}
        self._memo[key] = res
        return res

    def lte_ms(self, c):
        """Поправка по замерам LTE (минус: бонус). Считается после prepare(), когда готовы сводки."""
        if not self.lte.ok:
            return 0.0
        key = c.get("raw") or id(c)
        hit = self._lte_memo.get(key)
        if hit is not None:
            return hit
        e = self.evaluate(c)
        try:
            value = self.lte.adjust_ms(c, e["ip"], e["asn"])
        except Exception:
            value = 0.0
        self._lte_memo[key] = value
        return value

    # --- режим белых списков ---
    @staticmethod
    def _is_ru(c):
        return (c.get("country_code") or "").upper() == "RU"

    def _compute_ru_mode(self):
        """Решает, включён ли режим белых списков, по свежим замерам LTE: доля зелёных среди российских
        серверов против доли среди зарубежных (замеры только серверов текущего пула, у них известна страна).
        Красные ночные замеры не считаются."""
        self.ru_boost, self.ru_exempt_active, self.ru_stats = 0.0, False, {}
        if RU_MODE == "off":
            self.ru_stats = {"mode": "off"}
            return
        ru, fo = [0, 0], [0, 0]       # [зелёных, всего]
        if self.lte.ok:
            for rec in self.lte.servers.values():
                cc = rec.get("cc")
                if not cc or cc == "??" or not self.lte.decisive(rec):
                    continue
                age = self.lte.age_days(rec)
                if age is None or age > RU_MODE_FRESH_DAYS:
                    continue
                cell = ru if cc == "RU" else fo
                cell[1] += 1
                if rec["last"] == "G":
                    cell[0] += 1
        known = ru[1] >= RU_MODE_MIN_RU and fo[1] >= RU_MODE_MIN_FOREIGN
        diff = None
        if known:
            diff = ru[0] / float(ru[1]) - fo[0] / float(fo[1])
        if RU_MODE == "on":
            self.ru_boost = float(RU_MODE_MAX_MS)
            self.ru_exempt_active = True
        elif diff is not None and diff > 0:
            self.ru_boost = RU_MODE_MAX_MS * min(1.0, diff / RU_MODE_SPAN)
            self.ru_exempt_active = diff >= RU_MODE_EXEMPT_DIFF
        self.ru_stats = {"mode": RU_MODE, "known": known, "ru_green": ru[0], "ru_total": ru[1],
                         "foreign_green": fo[0], "foreign_total": fo[1],
                         "diff": round(diff, 3) if diff is not None else None,
                         "boost_ms": round(self.ru_boost, 1), "exempt_rkn": self.ru_exempt_active}

    def ru_ms(self, c):
        """Бонус российскому серверу в режиме белых списков (минус: бонус). Красный свежий замер бонус отменяет."""
        if self.ru_boost <= 0 or not self._is_ru(c):
            return 0.0
        if self.lte.ok:
            try:
                rec = self.lte.match(c, self.evaluate(c)["ip"])
            except Exception:
                rec = None
            if rec is not None and not rec.get("flaky") and rec.get("last") == "R":
                return 0.0
        return -float(self.ru_boost)

    def _ru_free(self, c):
        """True: российский сервер в режиме белых списков, списки РКН к нему не применяются."""
        return self.ru_exempt_active and self._is_ru(c)

    def is_lte_pinned(self, c):
        """True: сервер зелёный на LTE не позже LTE_PIN_DAYS дней назад (ставится вверх подписок)."""
        if not self.lte.ok:
            return False
        try:
            return self.lte.pinned(c, self.evaluate(c)["ip"])
        except Exception:
            return False

    def is_night_survivor(self, c):
        """True: сервер зелёный на LTE и был зелёным ночью (с 23:00 до 07:00) не позже LTE_NIGHT_GREEN_DAYS дней назад."""
        if not self.lte.ok:
            return False
        try:
            return self.lte.night_survivor(c, self.evaluate(c)["ip"])
        except Exception:
            return False

    def is_rkn(self, c):
        return self.evaluate(c)["rkn"]

    def _lte_green(self, c, e):
        """True, если сервер напрямую замерен зелёным на мобильной сети (не мигает): замер важнее списка."""
        if not self.lte.ok:
            return False
        try:
            rec = self.lte.match(c, e["ip"])
        except Exception:
            return False
        return rec is not None and not rec.get("flaky") and rec.get("last") == "G"

    def blocked(self, c):
        """True, если сервер надо убрать из подписок: его IP в списках РКН."""
        if not RKN_EXCLUDE or not self.exclude_active:
            return False
        if self._ru_free(c):
            return False
        e = self.evaluate(c)
        return bool(e["rkn"]) and not self._lte_green(c, e)

    def drop_blocked(self, configs):
        """Убирает серверы из списков РКН. Возвращает (оставшиеся, убранные)."""
        keep, dropped = [], []
        for c in configs:
            (dropped if self.blocked(c) else keep).append(c)
        return keep, dropped

    def drop_lte_dead(self, configs):
        """Убирает серверы, красные в последнем замере LTE. Возвращает (оставшиеся, убранные)."""
        if not self.lte.ok:
            return configs, []
        keep, dropped = [], []
        for c in configs:
            try:
                dead = self.lte.is_dead(c, self.evaluate(c).get("ip"))
            except Exception:
                dead = False
            (dropped if dead else keep).append(c)
        return keep, dropped

    def penalty_ms(self, c):
        e = self.evaluate(c)
        rkn_pen = self.rkn_penalty if (e["rkn"] and not self._ru_free(c) and not self._lte_green(c, e)) else 0.0
        pen = rkn_pen + e["tspu"]
        return min(pen, MAX_TOTAL_PENALTY_MS)

    def country_bonus_ms(self, c):
        return self.country.get(c.get("country_code") or "??", {}).get("bonus_ms", 0.0)

    def adjust_ms(self, c):
        """Что добавить к баллу сервера: штрафы плюс поправка по замерам LTE плюс бонус режима белых
        списков минус бонус страны (мс)."""
        return self.penalty_ms(c) + self.lte_ms(c) + self.ru_ms(c) - self.country_bonus_ms(c)

    # --- подготовка по всему пулу ---
    def prepare(self, configs, ratio_fn):
        """Считает приоритет стран, сводки по замерам LTE и проверяет, не слишком ли широкие списки РКН.
        ratio_fn может быть None (ru_probe отключён) — тогда probe данные не собираются."""
        total = len(configs)
        stats = {}
        rkn_total = 0
        lte_pool = {"G": 0, "R": 0, "flaky": 0}
        self._flagged = []
        self._lte_memo = {}
        for c in configs:
            e = self.evaluate(c)
            cc = c.get("country_code") or "??"
            if self.lte.ok:
                rec = self.lte.match(c, e["ip"])
                if rec is not None:
                    lte_pool["flaky" if rec["flaky"] else rec["last"]] += 1
                    if c.get("proto"):
                        rec["proto"] = proto_from_text(c.get("proto"))
                    rec["cc"] = cc
                    if FEAT_ENABLED:
                        try:
                            merged = dict(rec.get("feat") or {})
                            merged.update(features_of(c))     # ссылка из текущего пула важнее описания замера
                            rec["feat"] = merged
                        except Exception:
                            pass
            s = stats.setdefault(cc, {"n": 0, "probe": [], "rkn": 0, "tspu": 0})
            s["n"] += 1
            if e["rkn"]:
                s["rkn"] += 1
                rkn_total += 1
                if len(self._flagged) < RKN_FLAGGED_MAX:
                    self._flagged.append({"ip": e["ip"], "country": cc, "asn": e["asn"],
                                          "name": c.get("display_name") or ""})
            if e["tspu"] > 0:
                s["tspu"] += 1
            # ru_probe отключён: ratio_fn = None, probe данные не собираем
            if ratio_fn is not None:
                try:
                    r = ratio_fn(c)
                except Exception:
                    r = None
                if r is not None:
                    s["probe"].append(r)

        self._pinned = []
        self._night = []
        if self.lte.ok:
            try:
                self.lte.compute_priors()
            except Exception as err:
                log("Замеры LTE: сводки по протоколам, подсетям и признакам не посчитаны (%s)" % err)

        try:
            self._compute_ru_mode()
        except Exception as err:
            self.ru_boost, self.ru_exempt_active = 0.0, False
            self.ru_stats = {"mode": RU_MODE, "error": str(err)}
            log("Режим белых списков не посчитан (%s)" % err)

        if self.lte.ok:
            for c in configs:
                name = c.get("display_name") or c.get("remark") or "VPN"
                if self.is_lte_pinned(c):
                    self._pinned.append(name)
                if self.is_night_survivor(c):
                    self._night.append(name)

        if total and self.rkn.count > 0 and rkn_total / float(total) > RKN_EXCLUDE_MAX_SHARE:
            self.exclude_active = False
            log("ВНИМАНИЕ: в списках РКН %d из %d серверов (%d%%), это больше порога %d%%: списки похожи на "
                "слишком широкие, серверы НЕ исключаются, остаётся только штраф"
                % (rkn_total, total, round(100.0 * rkn_total / total), round(100 * RKN_EXCLUDE_MAX_SHARE)))
        if total and self.rkn.count > 0 and rkn_total / float(total) > RKN_MAX_SHARE:
            self.rkn_penalty = RKN_SOFT_PENALTY_MS
            log("ВНИМАНИЕ: в списках РКН %d из %d серверов (%d%%), это слишком много; "
                "штраф смягчён до %d мс" % (rkn_total, total, round(100.0 * rkn_total / total),
                                           RKN_SOFT_PENALTY_MS))

        use_rkn = self.rkn.count > 0
        use_tspu = bool(self.tspu)
        eligible = {cc: s for cc, s in stats.items() if s["n"] >= COUNTRY_MIN_SERVERS}
        probe_means = [sum(s["probe"]) / len(s["probe"])
                       for s in eligible.values() if len(s["probe"]) >= COUNTRY_MIN_PROBED]
        use_probe = len(probe_means) >= 2
        median_probe = statistics.median(probe_means) if use_probe else None

        quality = {}
        for cc, s in eligible.items():
            comps = []
            if use_probe:
                if len(s["probe"]) >= COUNTRY_MIN_PROBED:
                    pm = sum(s["probe"]) / len(s["probe"])
                else:
                    pm = median_probe       # нет проверки: нейтрально
                comps.append((COUNTRY_WEIGHTS["probe"], pm))
            if use_rkn:
                comps.append((COUNTRY_WEIGHTS["rkn"], 1.0 - s["rkn"] / s["n"]))
            if use_tspu:
                comps.append((COUNTRY_WEIGHTS["tspu"], 1.0 - s["tspu"] / s["n"]))
            if comps:
                wsum = sum(w for w, _ in comps)
                quality[cc] = sum(w * v for w, v in comps) / wsum
        median_q = statistics.median(quality.values()) if len(quality) >= 3 else None

        self.country = {}
        for cc, s in stats.items():
            q = quality.get(cc)
            bonus = 0.0
            if q is not None and median_q is not None:
                bonus = max(-COUNTRY_BONUS_MAX_MS, min(COUNTRY_BONUS_MAX_MS, (q - median_q) * COUNTRY_SPAN_MS))
            self.country[cc] = {
                "servers": s["n"],
                "probed": len(s["probe"]),
                "probe_mean": round(sum(s["probe"]) / len(s["probe"]), 3) if s["probe"] else None,
                "rkn_share": round(s["rkn"] / float(s["n"]), 3),
                "tspu_share": round(s["tspu"] / float(s["n"]), 3),
                "quality": round(q, 3) if q is not None else None,
                "bonus_ms": round(bonus, 1),
            }
        self._totals = {"servers": total, "rkn": rkn_total,
                        "tspu": sum(s["tspu"] for s in stats.values())}
        self._lte_pool = lte_pool

    # --- отчёты ---
    def print_summary(self):
        t = getattr(self, "_totals", {"servers": 0, "rkn": 0, "tspu": 0})
        src = ", ".join("%s: %d" % (k, v) for k, v in self.rkn_sources.items()) or "списков нет"
        log("Сигналы: списки РКН (%s), диапазонов после слияния %d; сетей ТСПУ в файле %d."
            % (src, self.rkn.count, len(self.tspu)))
        log("Сигналы: из %d серверов пула в списках РКН %d (штраф %d мс), в ТСПУ-сетях %d."
            % (t["servers"], t["rkn"], self.rkn_penalty, t["tspu"]))
        self.print_lte()
        ranked = sorted(((cc, v) for cc, v in self.country.items() if v["quality"] is not None),
                        key=lambda kv: -kv[1]["bonus_ms"])
        if ranked:
            log("::group::Приоритет стран (бонус в мс, качество 0..1)")
            for cc, v in ranked:
                log("%s: бонус %+.1f мс, качество %.2f, серверов %d, проверено из РФ %d, "
                    "в РКН %d%%, в ТСПУ-сетях %d%%"
                    % (cc, v["bonus_ms"], v["quality"], v["servers"], v["probed"],
                       round(100 * v["rkn_share"]), round(100 * v["tspu_share"])))
            log("::endgroup::")
        else:
            log("Приоритет стран: данных пока мало, бонусов нет.")

    def print_ru_mode(self):
        """Строка про режим белых списков."""
        rs = self.ru_stats
        if not rs or rs.get("mode") == "off":
            return
        if rs.get("error"):
            return
        if rs.get("known"):
            log("Режим белых списков (%s): на LTE за %d дн. российских серверов зелёных %d из %d, "
                "зарубежных %d из %d; бонус российским серверам %d мс, исключение по спискам РКН для "
                "российских %s."
                % (rs["mode"], RU_MODE_FRESH_DAYS, rs["ru_green"], rs["ru_total"], rs["foreign_green"],
                   rs["foreign_total"], round(rs["boost_ms"]), "выключено" if rs["exempt_rkn"] else "действует"))
        else:
            log("Режим белых списков (%s): замеров мало (российских %d, нужно %d; зарубежных %d, нужно %d), "
                "бонус российским серверам %d мс."
                % (rs["mode"], rs["ru_total"], RU_MODE_MIN_RU, rs["foreign_total"], RU_MODE_MIN_FOREIGN,
                   round(rs["boost_ms"])))

    def print_features(self):
        """Таблица признаков серверов: доля зелёных по SNI, семье SNI, отпечатку, flow, транспорту, порту."""
        if not FEAT_ENABLED:
            return
        lte = self.lte
        if not lte.feat_stats or lte.feat_share is None:
            log("Признаки серверов: пока нет замеров с известными признаками (они берутся из ссылок серверов "
                "пула и из описаний новых замеров).")
            return
        log("Признаки серверов: решающих замеров с признаками %d, зелёных среди них %d%%; значения с "
            "%d и более замерами меняют оценку серверов без замера (до %d мс)."
            % (lte.feat_n, round(100 * lte.feat_share), FEAT_MIN_N, FEAT_MAX_MS))
        rows = [(k, v, g, n) for (k, v), (g, n) in lte.feat_stats.items() if n >= FEAT_LOG_MIN_N]
        rows.sort(key=lambda r: (-r[3], r[0], r[1]))
        if not rows:
            return
        log("::group::Признаки серверов на LTE (зелёных из замеренных; влияют при %d+ замерах)" % FEAT_MIN_N)
        for k, v, g, n in rows[:FEAT_LOG_MAX_ROWS]:
            mark = ""
            if n >= FEAT_MIN_N:
                share = (g + FEAT_PRIOR * lte.feat_share) / float(n + FEAT_PRIOR)
                ms = (lte.feat_share - share) * FEAT_SPAN_MS
                if abs(ms) >= 1:
                    mark = " -> %s %d мс" % ("бонус" if ms < 0 else "штраф", round(abs(ms)))
            log("%s=%s: %d из %d%s" % (k, v, g, n, mark))
        log("::endgroup::")

    def print_lte(self):
        """Сводка по замерам LTE и проверка слоёв РКН и ТСПУ на этих замерах."""
        if not self.lte.ok:
            return
        pool = getattr(self, "_lte_pool", {"G": 0, "R": 0, "flaky": 0})
        log("Замеры LTE: серверов в замерах %d, сетей с данными %d; в текущем пуле: зелёных %d, "
            "красных %d, мигающих %d (бонус до %d мс, штраф до %d мс, умножаются на свежесть замера; "
            "для серверов без замера эффект до %d мс)."
            % (len(self.lte.servers), len(self.lte.asn), pool["G"], pool["R"], pool["flaky"],
               LTE_SERVER_GREEN_BONUS_MS, LTE_SERVER_RED_PENALTY_MS, LTE_UNMEASURED_CAP_MS))
        self.print_ru_mode()
        pinned = getattr(self, "_pinned", [])
        log("Замеры LTE: закреплено вверху подписок (зелёные на LTE не старше %d дн.): %d."
            % (LTE_PIN_DAYS, len(pinned)))
        if pinned:
            log("::group::Закреплённые серверы (зелёные на LTE)")
            for name in pinned:
                log(name)
            log("::endgroup::")
        night = getattr(self, "_night", [])
        log("Замеры LTE: ночных выживших (зелёные с %02d:00 до %02d:00 по Москве, не старше %d дн.): %d; "
            "красные ночные замеры не считаются."
            % (LTE_NIGHT_HOURS[0], LTE_NIGHT_HOURS[1], LTE_NIGHT_GREEN_DAYS, len(night)))
        if night:
            log("::group::Ночные выжившие (зелёные ночью)")
            for name in night:
                log(name)
            log("::endgroup::")
        if self.lte.proto_stats:
            share = ("%d%%" % round(100 * self.lte.overall_share)) if self.lte.overall_share is not None else "?"
            parts = []
            for proto, st in sorted(self.lte.proto_stats.items(), key=lambda kv: -kv[1]["n"]):
                mark = ""
                if st["n"] >= LTE_PROTO_MIN_N:
                    sh = st["g"] / float(st["n"])
                    if sh <= LTE_PROTO_DEAD_SHARE:
                        mark = " (почти не работает, штраф %d мс)" % LTE_PROTO_DEAD_PENALTY_MS
                    elif sh >= LTE_PROTO_GOOD_SHARE:
                        mark = " (работает хорошо, бонус %d мс)" % LTE_PROTO_GOOD_BONUS_MS
                parts.append("%s %d из %d%s" % (proto, st["g"], st["n"], mark))
            log("Замеры LTE по протоколам (свежие, за %d дн., зелёных всего %s): %s."
                % (LTE_STATS_DAYS, share, "; ".join(parts)))
        self.print_features()
        groups = {"в списках РКН": [0, 0], "в ТСПУ-сетях": [0, 0], "в остальных": [0, 0]}
        for rec in self.lte.servers.values():
            if rec["flaky"] or rec["last"] not in ("G", "R"):
                continue
            in_rkn = bool(rec["ip"]) and self.rkn.count > 0 and self.rkn.contains(rec["ip"])
            in_tspu = rec["asn"] is not None and rec["asn"] in self.tspu
            name = "в списках РКН" if in_rkn else ("в ТСПУ-сетях" if in_tspu else "в остальных")
            groups[name][1] += 1
            if rec["last"] == "G":
                groups[name][0] += 1
        parts = ["%s: зелёных %d из %d" % (k, g, t) for k, (g, t) in groups.items()]
        log("Проверка слоёв по замерам LTE (замеренные серверы): " + "; ".join(parts) +
            ". Если у РКН или ТСПУ доля зелёных не ниже, чем у остальных, слой надо ослабить.")

    def group_stats(self, group):
        rkn = sum(1 for c in group if self.is_rkn(c))
        tspu = sum(1 for c in group if self.evaluate(c)["tspu"] > 0)
        return rkn, tspu

    def save_rkn_list(self):
        """Пишет объединённый список подсетей РКН в data/rkn_blocked_cidr.txt (только если он изменился).
        Возвращает число строк в файле или 0."""
        if not RKN_SAVE_LIST or self.rkn.count == 0:
            return 0
        try:
            lines = self.rkn.cidr_lines()
            if len(lines) > RKN_SAVE_MAX_LINES:
                log("Список РКН не сохранён в репозиторий: %d строк (предел %d)" % (len(lines), RKN_SAVE_MAX_LINES))
                return 0
            header = ["# Подсети и адреса, заблокированные РКН (объединённые списки antifilter: %s)."
                      % ", ".join(name for name, _u in RKN_SOURCES),
                      "# Файл создаёт scripts/net_signals.py, вручную не править. Только IPv4, по одной подсети в строке."]
            text = "\n".join(header + lines) + "\n"
            try:
                with open(RKN_LIST_FILE, "r", encoding="utf-8") as f:
                    if f.read() == text:
                        return len(lines)
            except OSError:
                pass
            os.makedirs(os.path.dirname(RKN_LIST_FILE), exist_ok=True)
            with open(RKN_LIST_FILE, "w", encoding="utf-8") as f:
                f.write(text)
            log("Список РКН сохранён: data/rkn_blocked_cidr.txt (%d строк)" % len(lines))
            return len(lines)
        except Exception as e:
            log("Список РКН не сохранён (%s)" % e)
            return 0

    def feature_report(self):
        """Таблица признаков для network_signals.json: «признак=значение» -> [зелёных, всего]."""
        rows = sorted(self.lte.feat_stats.items(), key=lambda kv: (-kv[1][1], kv[0]))
        return {"%s=%s" % (k, v): [g, n] for (k, v), (g, n) in rows[:FEAT_REPORT_MAX_ROWS]}

    def write_country_report(self, path):
        """Пишет output/country_priority.json (как раньше) и рядом output/network_signals.json
        со всеми сигналами: списки РКН, сети ТСПУ, страны, замеры LTE. Из него собирается README."""
        updated = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
        countries = dict(sorted(self.country.items(), key=lambda kv: -kv[1]["bonus_ms"]))
        t = getattr(self, "_totals", {"servers": 0, "rkn": 0, "tspu": 0})
        list_lines = self.save_rkn_list()
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            data = {
                "updated_utc": updated,
                "rkn_ranges": self.rkn.count,
                "rkn_penalty_ms": self.rkn_penalty,
                "tspu_asn_count": len(self.tspu),
                "countries": countries,
            }
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=1)
        except OSError as e:
            log("Приоритет стран: файл не записан (%s)" % e)
            return
        try:
            pool = getattr(self, "_lte_pool", {"G": 0, "R": 0, "flaky": 0})
            full = {
                "updated_utc": updated,
                "rkn": {
                    "sources": dict(self.rkn_sources),
                    "ranges": self.rkn.count,
                    "penalty_ms": self.rkn_penalty,
                    "pool_total": t["servers"],
                    "pool_flagged": t["rkn"],
                    "flagged_servers": getattr(self, "_flagged", []),
                    "list_file": "data/rkn_blocked_cidr.txt" if list_lines else "",
                    "list_lines": list_lines,
                },
                "tspu": {
                    "asn_count": len(self.tspu),
                    "pool_flagged": t["tspu"],
                    "asn": {str(k): v for k, v in sorted(self.tspu.items())},
                },
                "countries": countries,
                "lte": {
                    "ok": bool(self.lte.ok),
                    "servers_measured": len(self.lte.servers),
                    "networks": len(self.lte.asn),
                    "pool_green": pool["G"], "pool_red": pool["R"], "pool_flaky": pool["flaky"],
                    "pinned": len(getattr(self, "_pinned", [])),
                    "night_survivors": len(getattr(self, "_night", [])),
                    "protocols": {k: dict(v) for k, v in self.lte.proto_stats.items()},
                    "features": self.feature_report(),
                    "features_measured": self.lte.feat_n,
                    "server_bonus_ms": LTE_SERVER_GREEN_BONUS_MS,
                    "server_penalty_ms": LTE_SERVER_RED_PENALTY_MS,
                    "network_max_ms": LTE_ASN_MAX_MS,
                    "ru_mode": dict(self.ru_stats),
                },
            }
            out = os.path.join(os.path.dirname(path), "network_signals.json")
            with open(out, "w", encoding="utf-8") as f:
                json.dump(full, f, ensure_ascii=False, indent=1)
        except Exception as e:
            log("Сводка сигналов (network_signals.json) не записана (%s)" % e)
