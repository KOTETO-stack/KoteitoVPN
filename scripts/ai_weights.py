"""Читает советы ИИ (output/ai_advice.json) и паттерны (output/ai_patterns.json),
считает вес сервера. Вес влияет только на порядок сортировки."""
import json
import os
import re
from urllib.parse import urlparse, parse_qs, unquote

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ADVICE_PATH = os.path.join(ROOT, "output", "ai_advice.json")
PATTERNS_PATH = os.path.join(ROOT, "output", "ai_patterns.json")

ALLOWED_FIELDS = {"protocol", "security", "port", "country"}
ALLOWED_PROTOCOLS = {"vless", "trojan", "hysteria2"}
ALLOWED_SECURITY = {"reality", "tls", "none"}
MAX_WEIGHT = 20

FLAG_RE = re.compile("[\U0001F1E6-\U0001F1FF]{2}")


def load_asn_weights(path=PATTERNS_PATH):
    """Читает непрерывные веса ASN из ai_patterns.json -> {asn: weight}."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    weights = {}
    for item in data.get("asn_weights", []):
        if not isinstance(item, dict):
            continue
        key = str(item.get("key", "")).upper()
        weight = item.get("weight")
        if key and isinstance(weight, (int, float)):
            # Вес 0..100, приводим к шкале правил (~±20): делим на 5, клэмпим
            w = max(-MAX_WEIGHT, min(MAX_WEIGHT, int(round(weight / 5))))
            if w != 0:
                weights[key] = w
    return weights


def describe(uri):
    """Разбирает ссылку на признаки: protocol, security, port, country (флаг)."""
    try:
        u = urlparse(uri.strip())
        scheme = u.scheme.lower()
        proto = "hysteria2" if scheme in ("hy2", "hysteria2") else scheme
        q = parse_qs(u.query)
        security = (q.get("security", [""])[0] or "").lower() or "none"
        if proto == "hysteria2":
            security = "tls"
        try:
            port = str(u.port or "")
        except ValueError:
            port = ""
        name = unquote(u.fragment or "")
        m = FLAG_RE.search(name)
        country = m.group(0) if m else ""
        return {"protocol": proto, "security": security, "port": port, "country": country}
    except Exception:
        return {}


def load_rules(path=ADVICE_PATH):
    """Загружает и повторно проверяет правила. Невалидные пропускаются."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    rules = []
    rules_raw = data.get("rules")
    if not isinstance(rules_raw, list):
        rules_raw = []
    seen = set()
    for r in rules_raw[:12]:
        try:
            field = str(r["field"])
            value = str(r["value"])
            weight = int(r["weight"])
        except Exception:
            continue
        if field not in ALLOWED_FIELDS:
            continue
        if field == "protocol" and value not in ALLOWED_PROTOCOLS:
            continue
        if field == "security" and value not in ALLOWED_SECURITY:
            continue
        if field == "port" and not value.isdigit():
            continue
        if field == "country" and not FLAG_RE.fullmatch(value):
            continue
        weight = max(-MAX_WEIGHT, min(MAX_WEIGHT, weight))
        key = (field, value, weight)
        if key in seen:
            continue
        seen.add(key)
        rules.append((field, value, weight))
    return rules


_RULES = None
_ASN_WEIGHTS = None


def score(uri):
    """Сумма весов по правилам ИИ + ASN веса из ai_patterns. Больше = выше в подписке."""
    global _RULES, _ASN_WEIGHTS
    if _RULES is None:
        _RULES = load_rules()
    if _ASN_WEIGHTS is None:
        _ASN_WEIGHTS = load_asn_weights()
    if not _RULES and not _ASN_WEIGHTS:
        return 0
    d = describe(uri)
    base = sum(w for field, value, w in _RULES if d.get(field) == value)
    # ASN вес: нужно достать ASN из ссылки — не тривиально без asn_info.json.
    # build_subscription.py уже применяет AI_PATTERN_PENALTY_MS через bad_asns (confidence=high).
    # Здесь оставляем только правила; ASN-веса используются в build_subscription через ai_patterns.
    return max(-60, min(60, base))
