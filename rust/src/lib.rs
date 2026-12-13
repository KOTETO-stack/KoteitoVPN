// -*- coding: utf-8 -*-
//! ai_weights — Rust-версия (пилот переписи Python → Rust, волна 1)
//!
//! Читает советы ИИ (output/ai_advice.json) и считает вес сервера.
//! Вес влияет только на порядок сортировки, не на то, пройдёт ли сервер проверку.
//!
//! Порт scripts/ai_weights.py. Библиотека (как в Python — модуль без main):
//!   describe(uri) → {protocol, security, port, country}
//!   load_rules(path) → Vec<Rule> (валидация как в Python: первые 12, whitelist полей,
//!                     clamp веса ±20, невалидные пропускаются)
//!   score_with(rules, uri) → сумма весов
//!   score(uri) → как score, но с ленивой загрузкой по умолчанию (аналог _RULES)
//!
//! Точные аналоги Python-семантики: urlparse/urlsplit (scheme/netloc/port/fragment),
//! int(строка) с base 10 (пробелы, знак, подчёркивания между цифрами),
//! str() JSON-значений, parse_qs без keep_blank_values (пустые значения и пары
//! без '=' отбрасываются, первый ключ побеждает), unquote/unquote_plus (errors=replace),
//! поиск/strict-сопоставление флага-эмодзи [\U0001F1E6-\U0001F1FF]{2}.
//!
//! Отличия (задокументировано): isdigit() для порта — только ASCII-цифры
//! (Python пропустил бы юникод-цифры вроде "٤٤٣" — в данных ИИ не встречаются);
//! str(float) в Python-нотации эмулируется приближённо (не влияет: такие value
//! всё равно отфильтровываются whitelist'ом).

use serde_json::{Map, Value};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const ALLOWED_FIELDS: [&str; 4] = ["protocol", "security", "port", "country"];
pub const ALLOWED_PROTOCOLS: [&str; 3] = ["vless", "trojan", "hysteria2"];
pub const ALLOWED_SECURITY: [&str; 3] = ["reality", "tls", "none"];
pub const MAX_WEIGHT: i64 = 20;

#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub field: String,
    pub value: String,
    pub weight: i64,
}

// ---------- unquote / unquote_plus (errors="replace", как в xray_mask) ----------

fn unquote_bytes(s: &str) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let h1 = bytes.get(i + 1).copied();
            let h2 = bytes.get(i + 2).copied();
            let hex = |b: u8| -> Option<u8> {
                match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                }
            };
            if let (Some(a), Some(b)) = (h1.and_then(hex), h2.and_then(hex)) {
                out.push(a * 16 + b);
                i += 3;
                continue;
            }
        }
        let ch_len = if bytes[i] < 0x80 {
            1
        } else if bytes[i] >> 5 == 0b110 {
            2
        } else if bytes[i] >> 4 == 0b1110 {
            3
        } else if bytes[i] >> 3 == 0b11110 {
            4
        } else {
            1
        };
        let end = (i + ch_len).min(bytes.len());
        out.extend_from_slice(&bytes[i..end]);
        i = end;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// unquote_plus: сначала '+' → ' ', затем unquote.
fn unquote_plus(s: &str) -> String {
    unquote_bytes(&s.replace('+', " "))
}

// ---------- int(s, 10) в семантике Python (для порта и веса-строки) ----------

/// int(строка, 10) — семантика Python ДЛЯ ВЕСА-СТРОКИ: окружающие пробелы, знак,
/// подчёркивания только МЕЖДУ цифрами. ASCII-цифры (юникод-десятичные не поддерживаются —
/// не встречаются). ВНИМАНИЕ: порт URI парсится иначе (см. py_port) — Python 3.12
/// urlparse.port принимает только ASCII-цифры без знака/пробелов.
pub fn py_int_str(s: &str) -> Option<i64> {
    let t = s.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\u{0b}' || c == '\u{0c}');
    // Python strip() для int() — юникод-пробелы тоже; расширяем
    let t = t.trim_matches(|c: char| c.is_whitespace());
    if t.is_empty() {
        return None;
    }
    let (sign, body) = match t.as_bytes()[0] {
        b'+' => (1i64, &t[1..]),
        b'-' => (-1i64, &t[1..]),
        _ => (1i64, t),
    };
    if body.is_empty() {
        return None;
    }
    let bytes = body.as_bytes();
    let mut digits = String::with_capacity(body.len());
    let mut prev_digit = false;
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'0'..=b'9' => {
                digits.push(b as char);
                prev_digit = true;
            }
            b'_' => {
                // подчёркивание допустимо только между цифрами
                let next_digit = bytes.get(idx + 1).map(|c| c.is_ascii_digit()).unwrap_or(false);
                if !prev_digit || !next_digit {
                    return None;
                }
                prev_digit = false;
            }
            _ => return None,
        }
    }
    if digits.is_empty() {
        return None;
    }
    digits.parse::<i64>().ok().map(|v| sign * v)
}

// ---------- str() JSON-значения в семантике Python ----------

fn py_str(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                Some(i.to_string())
            } else if let Some(u) = n.as_u64() {
                Some(u.to_string())
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    Some(if f.is_nan() { "nan".into() } else { "inf".into() })
                } else if f.fract() == 0.0 && f.abs() < 1e16 {
                    Some(format!("{:.1}", f)) // Python repr(443.0) = "443.0"
                } else {
                    Some(format!("{}", f))
                }
            } else {
                None
            }
        }
        Some(Value::Bool(b)) => Some(if *b { "True".into() } else { "False".into() }),
        Some(Value::Null) => Some("None".into()),
        _ => None, // массив/объект → не пройдёт whitelist, как в Python
    }
}

/// int() JSON-значения в семантике Python (int(5.7)=5, int("10")=10, int(True)=1).
fn py_int(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                Some(i)
            } else if let Some(u) = n.as_u64() {
                i64::try_from(u).ok()
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    None // int(nan)/int(inf) — ошибка в Python → правило пропускается
                } else {
                    Some(f as i64) // усечение к нулю, как в Python; переполнение → clamp даст то же ±20
                }
            } else {
                None
            }
        }
        Some(Value::Bool(b)) => Some(if *b { 1 } else { 0 }),
        Some(Value::String(s)) => py_int_str(s),
        _ => None,
    }
}

// ---------- urlparse/urlsplit (достаточно для vless/trojan/hy2/ss/vmess URI) ----------

struct SplitUrl {
    scheme: String,
    netloc: String,
    query: String,
    fragment: String,
}

fn urlsplit(url: &str) -> SplitUrl {
    // Python 3.12 urlsplit удаляет \t \r \n из URL
    let cleaned: String = url
        .chars()
        .filter(|c| *c != '\t' && *c != '\r' && *c != '\n')
        .collect();
    let b = cleaned.as_bytes();

    let mut scheme = String::new();
    let mut pos = 0usize;
    if let Some(i) = cleaned.find(':') {
        // scheme: i>0, первый символ — ASCII-буква, все символы до ':' из scheme_chars
        if i > 0 && b[0].is_ascii_alphabetic() {
            let s = &cleaned[..i];
            if s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
            {
                scheme = s.to_ascii_lowercase();
                pos = i + 1;
            }
        }
    }

    let rest = &cleaned[pos..];
    let mut netloc = String::new();
    let mut after = rest;
    if rest.starts_with("//") {
        let r = &rest[2..];
        let end = r
            .find(|c| c == '/' || c == '?' || c == '#')
            .unwrap_or(r.len());
        netloc = r[..end].to_string();
        after = &r[end..];
    }

    // фрагмент отделяется ПЕРВЫМ (первый '#'; в query '#' попасть уже не может)
    let (before_frag, fragment) = match after.find('#') {
        Some(i) => (&after[..i], &after[i + 1..]),
        None => (after, ""),
    };
    let (_, query) = match before_frag.find('?') {
        Some(i) => (&before_frag[..i], &before_frag[i + 1..]),
        None => (before_frag, ""),
    };

    SplitUrl {
        scheme,
        netloc,
        query: query.to_string(),
        fragment: fragment.to_string(),
    }
}

/// Аналог u.port: только ASCII-цифры (Python 3.12: int("+443")/int(" 443") дают
/// ValueError), вне 0..=65535 → "" (в Python ловится try).
fn py_port(netloc: &str) -> String {
    // _hostinfo: часть после последнего '@'
    let hostinfo = match netloc.rfind('@') {
        Some(i) => &netloc[i + 1..],
        None => netloc,
    };
    // hostinfo.partition('['): если '[' есть где угодно — разбор через скобки
    let port_part: &str = if hostinfo.contains('[') {
        let bracketed = &hostinfo[hostinfo.find('[').unwrap() + 1..];
        match bracketed.find(']') {
            Some(i) => {
                let tail = &bracketed[i + 1..];
                match tail.find(':') {
                    Some(j) => &tail[j + 1..],
                    None => "",
                }
            }
            None => "",
        }
    } else {
        // hostname.partition(':') — первый ':'
        match hostinfo.find(':') {
            Some(j) => &hostinfo[j + 1..],
            None => "",
        }
    };
    if port_part.is_empty() {
        return String::new(); // порт None → ""
    }
    // Python 3.12 urlparse.port: только ASCII-цифры (знак/пробелы/подчёркивания
    // дают ValueError), затем диапазон 0..=65535.
    if !port_part.bytes().all(|c| c.is_ascii_digit()) {
        return String::new();
    }
    match port_part.parse::<i64>() {
        Ok(p) if (0..=65535).contains(&p) => p.to_string(),
        _ => String::new(), // ValueError в Python → ""
    }
}

// ---------- parse_qs (default: separator='&', keep_blank_values=False) ----------

/// Первый value ключа key из query-строки; пары без '=' и с пустым значением
/// отбрасываются (как parse_qs(keep_blank_values=False)).
fn parse_qs_first(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (name, value) = match pair.find('=') {
            Some(i) => (&pair[..i], &pair[i + 1..]),
            None => continue, // нет '=' и не keep_blank_values → skip
        };
        if value.is_empty() {
            continue; // пустое значение отбрасывается
        }
        if unquote_plus(name) == key {
            return Some(unquote_plus(value));
        }
    }
    None
}

// ---------- Флаги-эмодзи [\U0001F1E6-\U0001F1FF]{2} ----------

fn is_regional_indicator(c: char) -> bool {
    ('\u{1F1E6}'..='\u{1F1FF}').contains(&c)
}

/// FLAG_RE.search → первые два подряд региональных индикатора.
fn find_flag(s: &str) -> Option<String> {
    let chars: Vec<char> = s.chars().collect();
    for w in chars.windows(2) {
        if is_regional_indicator(w[0]) && is_regional_indicator(w[1]) {
            return Some(w.iter().collect());
        }
    }
    None
}

/// FLAG_RE.fullmatch — вся строка ровно два региональных индикатора.
fn flag_fullmatch(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    chars.len() == 2 && is_regional_indicator(chars[0]) && is_regional_indicator(chars[1])
}

// ---------- describe ----------

pub fn describe(uri: &str) -> Value {
    // Python: try: ... except Exception: return {}
    let mut m = Map::new();
    let u = urlsplit(uri.trim());
    let proto = if u.scheme == "hy2" || u.scheme == "hysteria2" {
        "hysteria2".to_string()
    } else {
        u.scheme.clone()
    };
    let mut security = match parse_qs_first(&u.query, "security") {
        Some(s) => s.to_lowercase(),
        None => String::new(),
    };
    if security.is_empty() {
        security = "none".to_string();
    }
    if proto == "hysteria2" {
        security = "tls".to_string();
    }
    let port = py_port(&u.netloc);
    let name = unquote_bytes(&u.fragment); // fragment может быть "" — unquote("") = ""
    let country = find_flag(&name).unwrap_or_default();

    m.insert("protocol".into(), Value::String(proto));
    m.insert("security".into(), Value::String(security));
    m.insert("port".into(), Value::String(port));
    m.insert("country".into(), Value::String(country));
    Value::Object(m)
}

// ---------- load_rules ----------

/// Загружает и повторно проверяет правила. Невалидные пропускаются.
pub fn load_rules(path: &Path) -> Vec<Rule> {
    let data: Value = match fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
    {
        Some(d) => d,
        None => return vec![], // файл не читается/битый → [] (как except в Python)
    };
    let empty = Vec::new();
    let rules_json = data
        .get("rules")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let mut rules = Vec::new();
    for r in rules_json.iter().take(12) {
        let Some(field) = py_str(r.get("field")) else { continue };
        let Some(value) = py_str(r.get("value")) else { continue };
        let Some(weight) = py_int(r.get("weight")) else { continue };
        if !ALLOWED_FIELDS.contains(&field.as_str()) {
            continue;
        }
        if field == "protocol" && !ALLOWED_PROTOCOLS.contains(&value.as_str()) {
            continue;
        }
        if field == "security" && !ALLOWED_SECURITY.contains(&value.as_str()) {
            continue;
        }
        // str.isdigit(): непусто и все символы цифры (ASCII; юникод-цифры не встречаются)
        if field == "port" && (value.is_empty() || !value.bytes().all(|c| c.is_ascii_digit())) {
            continue;
        }
        if field == "country" && !flag_fullmatch(&value) {
            continue;
        }
        let weight = weight.clamp(-MAX_WEIGHT, MAX_WEIGHT);
        rules.push(Rule { field, value, weight });
    }
    rules
}

fn default_advice_path() -> PathBuf {
    let root = env::var("KOTEITO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    root.join("output").join("ai_advice.json")
}

// ---------- score ----------

/// Сумма весов по правилам ИИ. Больше = выше в подписке.
pub fn score_with(rules: &[Rule], uri: &str) -> i64 {
    if rules.is_empty() {
        return 0;
    }
    let d = describe(uri);
    let mut total = 0i64;
    for r in rules {
        let matches = d.get(&r.field).and_then(Value::as_str) == Some(r.value.as_str());
        if matches {
            total += r.weight;
        }
    }
    total
}

/// Аналог score() с ленивой мемоизацией _RULES (путь по умолчанию).
pub fn score(uri: &str) -> i64 {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    let rules = RULES.get_or_init(|| load_rules(&default_advice_path()));
    score_with(rules, uri)
}
