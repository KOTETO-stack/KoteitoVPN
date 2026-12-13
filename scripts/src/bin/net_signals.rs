// net_signals — порт scripts/net_signals.py (сигналы сортировки серверов).
// Библиотечная логика + драйвер паритета (сценарий как в build_subscription.build_signals).
// Сеть подменяется фикстурами NET_SIGNALS_FIXTURES (JSON: {url: тело, "__dns__": {...}, "__lookup__": {...}}).
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

// ---------- константы (1:1 с Python) ----------
const RKN_SOURCES: [(&str, &str); 2] = [
    (
        "antifilter_allyouneed",
        "https://antifilter.download/list/allyouneed.lst",
    ),
    (
        "antifilter_community",
        "https://community.antifilter.download/list/community.lst",
    ),
];
const RKN_TTL_HOURS: f64 = 12.0;
const RKN_MIN_ENTRIES: i64 = 500;
const RKN_DOWNLOAD_TIMEOUT: u64 = 60;
const RKN_PENALTY_MS: i64 = 250;
const RKN_SOFT_PENALTY_MS: i64 = 80;
const RKN_MAX_SHARE: f64 = 0.4;
const RKN_EXCLUDE: bool = true;
const RKN_EXCLUDE_MAX_SHARE: f64 = 0.6;
const RKN_SAVE_LIST: bool = true;
const RKN_SAVE_MAX_LINES: i64 = 200000;
const RKN_FLAGGED_MAX: usize = 300;

const TSPU_DEFAULT_PENALTY_MS: f64 = 50.0;

const COUNTRY_MIN_SERVERS: usize = 8;
const COUNTRY_MIN_PROBED: usize = 5;
const COUNTRY_BONUS_MAX_MS: f64 = 30.0;
const COUNTRY_SPAN_MS: f64 = 120.0;
const COUNTRY_W_PROBE: f64 = 0.6;
const COUNTRY_W_RKN: f64 = 0.2;
const COUNTRY_W_TSPU: f64 = 0.2;

const MAX_TOTAL_PENALTY_MS: f64 = 300.0;

const LTE_SERVER_GREEN_BONUS_MS: i64 = 300;
const LTE_SERVER_RED_PENALTY_MS: i64 = 250;
const LTE_PIN_DAYS: f64 = 7.0;
const LTE_LEGACY_WEIGHT: f64 = 0.35;
const LTE_NIGHT_START: u32 = 23;
const LTE_NIGHT_END: u32 = 7;
const LTE_NIGHT_RED_FACTOR: f64 = 0.3;
const LTE_NIGHT_GREEN_EXTRA_MS: i64 = 100;
const LTE_NIGHT_GREEN_DAYS: f64 = 14.0;
const LTE_STATS_DAYS: f64 = 14.0;

const LTE_ASN_MAX_MS: f64 = 60.0;
const LTE_ASN_MIN_SOLID: i64 = 3;
const LTE_ASN_PRIOR: f64 = 3.0;

const LTE_NEIGHBOR_GREEN_BONUS_MS: f64 = 80.0;
const LTE_NEIGHBOR_RED_PENALTY_MS: f64 = 30.0;

const LTE_PROTO_MIN_N: i64 = 6;
const LTE_PROTO_DEAD_SHARE: f64 = 0.10;
const LTE_PROTO_DEAD_PENALTY_MS: f64 = 150.0;
const LTE_PROTO_GOOD_SHARE: f64 = 0.50;
const LTE_PROTO_GOOD_BONUS_MS: f64 = 40.0;
const LTE_PROTO_MILD_MAX_MS: f64 = 30.0;

const LTE_UNMEASURED_CAP_MS: f64 = 150.0;

const FEAT_KEYS: [&str; 7] = ["snifam", "sni", "fp", "flow", "tr", "sec", "port"];
const FEAT_MIN_N: i64 = 5;
const FEAT_PRIOR: f64 = 4.0;
const FEAT_SPAN_MS: f64 = 120.0;
const FEAT_MAX_MS: f64 = 60.0;
const FEAT_LOG_MIN_N: usize = 3;
const FEAT_LOG_MAX_ROWS: usize = 60;
const FEAT_REPORT_MAX_ROWS: usize = 80;

const RU_MODE_FRESH_DAYS: f64 = 5.0;
const RU_MODE_MIN_RU: i64 = 3;
const RU_MODE_MIN_FOREIGN: i64 = 8;
const RU_MODE_MAX_MS: f64 = 200.0;
const RU_MODE_SPAN: f64 = 0.6;
const RU_MODE_EXEMPT_DIFF: f64 = 0.2;

fn log(msg: &str) {
    println!("{}", msg);
}

fn now_epoch_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

// ---------- Python-семантика значений ----------
fn py_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

fn py_bool(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

/// str(value): None -> "None", True -> "True", числа как repr, строки как есть.
fn py_str_val(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(b) => {
            if *b {
                "True".into()
            } else {
                "False".into()
            }
        }
        Value::Number(n) => match n.as_i64() {
            Some(i) => i.to_string(),
            None => py_f64(n.as_f64().unwrap_or(0.0)),
        },
        Value::String(s) => s.clone(),
        _ => serde_json::to_string(v).unwrap_or_default(),
    }
}

/// str(value or ""): ложные значения -> "".
fn py_str_or(v: &Value) -> String {
    if py_truthy(v) {
        py_str_val(v)
    } else {
        String::new()
    }
}

/// repr(float) в стиле Python: 50.0 -> "50.0", 0.1 -> "0.1".
fn py_f64(x: f64) -> String {
    if x.is_nan() {
        return "nan".into();
    }
    if x.is_infinite() {
        return if x > 0.0 { "inf" } else { "-inf" }.into();
    }
    if x == 0.0 && x.is_sign_negative() {
        return "-0.0".into();
    }
    if x == x.trunc() && x.abs() < 1e16 {
        return format!("{:.1}", x);
    }
    format!("{}", x)
}

/// Python float(value) для значения JSON; None если не число/не строка с числом.
fn py_float(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return None;
            }
            // Python float() понимает "1.5", " 2 ", "1e3", "inf", но не "_"
            if t.chars().any(|c| c == '_') {
                return None;
            }
            match t.to_ascii_lowercase().as_str() {
                "inf" | "+inf" | "infinity" | "+infinity" => Some(f64::INFINITY),
                "-inf" | "-infinity" => Some(f64::NEG_INFINITY),
                "nan" | "+nan" | "-nan" => Some(f64::NAN),
                _ => t.parse::<f64>().ok(),
            }
        }
        _ => None,
    }
}

/// round(x, n) в стиле Python (корректное округление двоичного значения).
fn py_round_n(x: f64, n: usize) -> f64 {
    let s = format!("{:.*}", n, x);
    s.parse::<f64>().unwrap_or(x)
}

/// round(x) до int в стиле Python (банк-округление).
fn py_round_i(x: f64) -> i64 {
    let s = format!("{:.0}", x);
    s.parse::<i64>().unwrap_or(0)
}

fn get_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::as_str)
}

fn py_int_str(v: &Value) -> String {
    // str(c.get("port")) для ключей "ip:порт"
    match v {
        Value::Null => "None".into(),
        Value::Number(_) => py_str_val(v),
        Value::String(s) => s.clone(),
        _ => py_str_val(v),
    }
}

/// 'AS16276', 'AS16276 OVH SAS', 16276, '16276' -> 16276. Иначе None.
fn asn_number(value: &Value) -> Option<i64> {
    let s = py_str_or(value);
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() {
            let mut j = i;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            let num: i64 = s[i..j].parse().ok()?;
            return Some(num);
        }
        i += 1;
    }
    None
}

// ---------- время ----------
/// Метка «ГГГГ-ММ-ДД ЧЧ:ММ» (московское время) -> (epoch_utc, час_МСК). None для старых меток.
fn parse_label_time(label: &str) -> Option<(i64, u32)> {
    let b = label.as_bytes();
    let digits = |i: usize, n: usize| -> bool {
        i + n <= b.len() && b[i..i + n].iter().all(|c| c.is_ascii_digit())
    };
    let num = |i: usize, n: usize| -> i64 { label[i..i + n].parse().unwrap_or(-1) };
    let mut i = 0usize;
    while i + 10 <= b.len() {
        if digits(i, 4)
            && b[i + 4] == b'-'
            && digits(i + 5, 2)
            && b[i + 7] == b'-'
            && digits(i + 8, 2)
        {
            let y = num(i, 4);
            let mo = num(i + 5, 2);
            let d = num(i + 8, 2);
            let mut hh: i64 = 12;
            let mut mm: i64 = 0;
            let j = i + 10;
            let mut matched = false;
            if j < b.len() && (b[j] == b' ' || b[j] == b'T') {
                // (\d{1,2}):(\d{2})
                let mut k = j + 1;
                let mut nd = 0;
                while k < b.len() && b[k].is_ascii_digit() && nd < 2 {
                    k += 1;
                    nd += 1;
                }
                if nd >= 1 && k < b.len() && b[k] == b':' && digits(k + 1, 2) {
                    hh = num(j + 1, nd);
                    mm = num(k + 1, 2);
                    matched = true;
                }
            }
            // datetime(...) -> ValueError при плохой дате
            let valid = mo >= 1
                && mo <= 12
                && d >= 1
                && hh >= 0
                && hh <= 23
                && mm >= 0
                && mm <= 59
                && d >= 1
                && d <= days_in_month(y, mo);
            if !valid {
                return None;
            }
            let days = days_from_civil(y, mo, d);
            let epoch = days * 86400 + (hh * 3600 + mm * 60) - 3 * 3600;
            let _ = matched;
            return Some((epoch, hh as u32));
        }
        i += 1;
    }
    None
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn is_night_time(t: &Option<(i64, u32)>) -> bool {
    let (_e, hour) = match t {
        Some(v) => *v,
        None => return false,
    };
    // start > end: окно через полночь
    hour >= LTE_NIGHT_START || hour < LTE_NIGHT_END
}

fn is_night_label(label: &str, t: &Option<(i64, u32)>) -> bool {
    if t.is_some() {
        return is_night_time(t);
    }
    label.to_lowercase().contains("ноч")
}

fn weight_for_age(age: Option<f64>) -> f64 {
    match age {
        None => LTE_LEGACY_WEIGHT,
        Some(a) => {
            if a <= 3.0 {
                1.0
            } else if a <= 7.0 {
                0.8
            } else if a <= 14.0 {
                0.5
            } else if a <= 30.0 {
                0.25
            } else {
                0.1
            }
        }
    }
}

fn proto_from_text(text: &str) -> String {
    let t = text.to_lowercase();
    if t.contains("hysteria") || t.contains("hy2") {
        return "hysteria2".into();
    }
    if t.contains("trojan") {
        return "trojan".into();
    }
    if t.contains("vless") {
        return "vless".into();
    }
    if t.contains("vmess") {
        return "vmess".into();
    }
    "other".into()
}

// ---------- IP ----------
/// Строгий IPv4 как ipaddress.IPv4Address: 4 октета, без ведущих нулей.
fn parse_ipv4(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out: u32 = 0;
    for p in parts {
        if p.is_empty() || !p.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        if p.len() > 1 && p.starts_with('0') {
            return None;
        }
        let v: u64 = p.parse().ok()?;
        if v > 255 {
            return None;
        }
        out = (out << 8) | (v as u32);
    }
    Some(out)
}

/// Минимальная проверка IPv6 (валидность как ipaddress.ip_address, упрощённо, но строго по структуре).
fn valid_ipv6(s: &str) -> bool {
    if !s.contains(':') {
        return false;
    }
    if s.matches("::").count() > 1 {
        return false;
    }
    // зона %eth0 не поддерживается ip_address? Поддерживается, но в замерах её нет — считаем невалидом.
    if s.contains('%') {
        return false;
    }
    let double = s.contains("::");
    let (head, tail) = match s.find("::") {
        Some(i) => (&s[..i], &s[i + 2..]),
        None => (s, ""),
    };
    let mut groups: Vec<&str> = Vec::new();
    for part in head.split(':') {
        groups.push(part);
    }
    if double {
        let tail_groups: Vec<&str> = if tail.is_empty() {
            Vec::new()
        } else {
            tail.split(':').collect()
        };
        for g in tail_groups {
            groups.push(g);
        }
    } else if !tail.is_empty() {
        return false;
    }
    // хвостовая IPv4-часть
    let mut n_groups = 0usize;
    for (idx, g) in groups.iter().enumerate() {
        let last = idx == groups.len() - 1;
        if g.contains('.') {
            if !last && !double {
                return false;
            }
            if parse_ipv4(g).is_none() {
                return false;
            }
            n_groups += 2;
        } else {
            if g.is_empty() {
                return false;
            }
            if g.len() > 4 || !g.bytes().all(|c| c.is_ascii_hexdigit()) {
                return false;
            }
            n_groups += 1;
        }
    }
    if double {
        n_groups <= 8
    } else {
        n_groups == 8
    }
}

/// ipaddress.ip_address(...): Some(4|6) для валидного адреса.
fn ip_version(text: &str) -> Option<u8> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    if t.contains(':') {
        if valid_ipv6(t) {
            Some(6)
        } else {
            None
        }
    } else if parse_ipv4(t).is_some() {
        Some(4)
    } else {
        None
    }
}

/// '163.245.42.48' -> '163.245.42' (только IPv4), иначе ''.
fn prefix24(ip: &str) -> String {
    let t = ip.trim();
    match ip_version(t) {
        Some(4) => {
            let parts: Vec<&str> = t.split('.').collect();
            parts[..3].join(".")
        }
        _ => String::new(),
    }
}

// ---------- признаки серверов ----------
fn _is_ip(text: &str) -> bool {
    let t = text.trim();
    let stripped = t.trim_matches(|c| c == '[' || c == ']');
    ip_version(stripped).is_some()
}

fn _norm_val(value: &str) -> String {
    value.trim().to_lowercase().chars().filter(|c| {
        !c.is_whitespace() && *c != ';' && *c != '|'
    }).collect()
}

/// '717252g.nl8.h1clayd.click' -> 'h1clayd.click'. Для IP и коротких имён пусто.
fn sni_family(sni: &str) -> String {
    let s = _norm_val(sni);
    if s.is_empty() || s == "ip" || _is_ip(&s) {
        return String::new();
    }
    let labels: Vec<&str> = s.split('.').filter(|x| !x.is_empty()).collect();
    if labels.len() >= 2 {
        labels[labels.len() - 2..].join(".")
    } else {
        String::new()
    }
}

/// Добавляет порт и «семью» SNI к словарю признаков (upsert с сохранением порядка).
fn finish_features(feat: Vec<(String, String)>, port: Option<String>) -> Vec<(String, String)> {
    let mut out = feat;
    if let Some(p) = port {
        upsert(&mut out, "port".to_string(), p);
    }
    let sni = out
        .iter()
        .find(|(k, _)| k == "sni")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let fam = sni_family(&sni);
    if !fam.is_empty() {
        upsert(&mut out, "snifam".to_string(), fam);
    }
    out
}

fn upsert(v: &mut Vec<(String, String)>, key: String, value: String) {
    match v.iter_mut().find(|(k, _)| *k == key) {
        Some(slot) => slot.1 = value,
        None => v.push((key, value)),
    }
}

const FEAT_KEYS_RE: [&str; 9] = ["sni", "fp", "flow", "sec", "tr", "host", "alpn", "ins", "obfs"];

/// Признаки из описания замера в lte_results.txt (после « | », пишет lte_bot.py).
fn desc_features(desc: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let b = desc.as_bytes();
    let is_word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let is_space = |c: u8| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
    let mut i = 0usize;
    while i < b.len() {
        if i == 0 || !is_word(b[i - 1]) {
            let mut hit = false;
            for k in FEAT_KEYS_RE {
                if desc[i..].starts_with(k)
                    && i + k.len() < b.len()
                    && b[i + k.len()] == b'='
                {
                    let start = i + k.len() + 1;
                    let mut end = start;
                    while end < b.len() && !is_space(b[end]) && b[end] != b'|' {
                        end += 1;
                    }
                    if end > start {
                        let val = desc[start..end].to_lowercase();
                        upsert(&mut out, k.to_string(), val);
                        i = end;
                        hit = true;
                    }
                    break;
                }
            }
            if hit {
                continue;
            }
        }
        i += 1;
    }
    out
}

// ---------- urlsplit + parse_qsl (Python-семантика) ----------
struct SplitUrl {
    scheme: String,
    query: String,
}

fn urlsplit_full(url: &str) -> SplitUrl {
    let cleaned: String = url
        .chars()
        .filter(|c| *c != '\t' && *c != '\r' && *c != '\n')
        .collect();
    let b = cleaned.as_bytes();
    let mut scheme = String::new();
    let mut pos = 0usize;
    if let Some(i) = cleaned.find(':') {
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
    let mut after_netloc = pos;
    if rest.starts_with("//") {
        let r = &rest[2..];
        let end = r
            .find(|c| c == '/' || c == '?' || c == '#')
            .unwrap_or(r.len());
        after_netloc = pos + 2 + end;
    }
    // query: между '?' и '#'
    let tail = &cleaned[after_netloc..];
    let query = match tail.find('?') {
        Some(qi) => {
            let q_end = tail[qi + 1..].find('#').map(|h| qi + 1 + h).unwrap_or(tail.len());
            tail[qi + 1..q_end].to_string()
        }
        None => String::new(),
    };
    SplitUrl { scheme, query }
}

fn unquote_bytes(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = |b: u8| -> Option<u8> {
                match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                }
            };
            if let (Some(a), Some(bx)) = (
                bytes.get(i + 1).copied().and_then(hex),
                bytes.get(i + 2).copied().and_then(hex),
            ) {
                out.push(a * 16 + bx);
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

fn unquote_plus(s: &str) -> String {
    let spaced = s.replace('+', " ");
    unquote_bytes(&spaced)
}

/// parse_qsl(query, keep_blank_values=True): пары (ключ, значение), '+' = пробел.
fn parse_qsl(q: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.find('=') {
            Some(i) => (&pair[..i], &pair[i + 1..]),
            None => (pair, ""),
        };
        let kp = unquote_plus(k);
        let vp = unquote_plus(v);
        upsert(&mut out, kp, vp); // dict: позиция первого, значение последнего
    }
    out
}

/// Неприватные признаки из ссылки vless://, trojan://, hysteria2://: sec, sni, fp, flow, tr.
fn uri_features(raw: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let u = urlsplit_full(raw.trim());
    let q_list = parse_qsl(&u.query);
    let scheme = u.scheme.clone();
    if scheme.is_empty() {
        return out;
    }
    let hy2 = scheme == "hysteria2" || scheme == "hy2";
    let qget = |key: &str| -> Option<String> {
        q_list
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    };
    let security = match qget("security") {
        Some(s) => s.trim().to_lowercase(),
        None => String::new(),
    };
    let security = if security.is_empty() {
        if scheme == "trojan" || hy2 {
            "tls".to_string()
        } else {
            "none".to_string()
        }
    } else {
        security
    };
    out.push(("sec".to_string(), security));
    let sni_raw = qget("sni")
        .filter(|v| !v.is_empty())
        .or_else(|| qget("peer").filter(|v| !v.is_empty()))
        .or_else(|| qget("servername").filter(|v| !v.is_empty()));
    if let Some(sni_raw) = sni_raw {
        let sni = _norm_val(&sni_raw);
        if !sni.is_empty() {
            let val = if _is_ip(&sni) { "ip".to_string() } else { sni };
            out.push(("sni".to_string(), val));
        }
    }
    if let Some(fp_raw) = qget("fp") {
        let fp = _norm_val(&fp_raw);
        if !fp.is_empty() {
            out.push(("fp".to_string(), fp));
        }
    }
    if let Some(flow_raw) = qget("flow") {
        let flow = _norm_val(&flow_raw).replace("xtls-rprx-", "");
        if !flow.is_empty() {
            out.push(("flow".to_string(), flow));
        }
    }
    if !hy2 {
        let tr = match qget("type") {
            Some(t) => {
                let norm = _norm_val(&t);
                if norm.is_empty() {
                    "tcp".to_string()
                } else {
                    norm
                }
            }
            None => "tcp".to_string(),
        };
        out.push(("tr".to_string(), tr));
    }
    out
}

/// Признаки сервера пула c: ссылка, порт, семья SNI.
fn features_of(c: &Map<String, Value>) -> Vec<(String, String)> {
    let raw = get_str(c, "raw").unwrap_or("");
    let port = match c.get("port") {
        Some(v) => {
            if py_truthy(v) {
                Some(py_str_val(v))
            } else {
                None
            }
        }
        None => None,
    };
    finish_features(uri_features(raw), port)
}

// =====================================================================
//                          множества диапазонов IPv4
// =====================================================================
struct IntervalSet {
    starts: Vec<u32>,
    ends: Vec<u32>,
    count: usize,
}

impl IntervalSet {
    fn new(ranges: &mut Vec<(u32, u32)>) -> IntervalSet {
        ranges.sort();
        let mut merged: Vec<(u32, u32)> = Vec::new();
        for (s, e) in ranges.iter() {
            if let Some(last) = merged.last_mut() {
                if *s <= last.1.saturating_add(1) {
                    if *e > last.1 {
                        last.1 = *e;
                    }
                    continue;
                }
            }
            merged.push((*s, *e));
        }
        let count = merged.len();
        IntervalSet {
            starts: merged.iter().map(|(s, _)| *s).collect(),
            ends: merged.iter().map(|(_, e)| *e).collect(),
            count,
        }
    }

    fn contains(&self, ip_str: &str) -> bool {
        let n = match parse_ipv4(ip_str.trim()) {
            Some(v) => v,
            None => return false,
        };
        // bisect_right(starts, n) - 1
        let mut lo = 0usize;
        let mut hi = self.starts.len();
        while lo < hi {
            let mid = (lo + hi) / 2;
            if self.starts[mid] <= n {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            return false;
        }
        let i = lo - 1;
        n <= self.ends[i]
    }

    /// Диапазоны в виде строк CIDR (по порядку адресов), как summarize_address_range.
    fn cidr_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        for i in 0..self.starts.len() {
            let mut s = self.starts[i] as u64;
            let e = self.ends[i] as u64;
            while s <= e {
                // наибольший блок 2^k, выровненный по s и не выходящий за e
                let max_by_align = s.trailing_zeros().min(32);
                let remaining = e - s + 1;
                let max_by_size = 63 - remaining.leading_zeros();
                let k = max_by_align.min(max_by_size).min(32);
                out.push(format!(
                    "{}.{}.{}.{}",
                    (s >> 24) & 255,
                    (s >> 16) & 255,
                    (s >> 8) & 255,
                    s & 255
                ));
                out.last_mut().unwrap().push_str(&format!("/{}", 32 - k));
                s += 1u64 << k;
            }
        }
        out
    }
}

// =====================================================================
//                          сеть и состояние
// =====================================================================
struct State {
    fixtures: Option<Map<String, Value>>,
    cache_dir: PathBuf,
    tspu_file: PathBuf,
    lte_file: PathBuf,
    lte_cache: PathBuf,
    rkn_list_file: PathBuf,
    ru_mode: String,
    feat_enabled: bool,
}

impl State {
    fn fix(&self, key: &str) -> Option<&Value> {
        self.fixtures.as_ref().and_then(|m| m.get(key))
    }

    fn dns_resolve(&self, host: &str) -> Option<String> {
        // IP-литерал резолвится всегда (как socket.gethostbyname)
        if ip_version(host).is_some() {
            return Some(host.to_string());
        }
        if self.fixtures.is_some() {
            // режим фикстур: сети, которых нет в карте "__dns__", не резолвятся
            if let Some(v) = self.fix("__dns__") {
                if let Some(ip) = v.get(host).and_then(Value::as_str) {
                    return Some(ip.to_string());
                }
            }
            return None;
        }
        use std::net::ToSocketAddrs;
        match format!("{}:80", host).to_socket_addrs() {
            Ok(mut addrs) => addrs.next().map(|a| a.ip().to_string()),
            Err(_) => None,
        }
    }
}

fn mtime_secs(path: &Path) -> Option<u64> {
    fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn download(state: &State, url: &str) -> Result<String, String> {
    if let Some(v) = state.fix(url) {
        return match v {
            Value::String(s) => Ok(s.clone()),
            other => Ok(serde_json::to_string(other).unwrap_or_default()),
        };
    }
    if state.fixtures.is_some() {
        return Err(format!("нет фиксатуры: {}", url));
    }
    // Реальный режим: только plain HTTP (HTTPS требует TLS-крейтов).
    if let Some(rest) = url.strip_prefix("http://") {
        let (host_port, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let addr = format!("{}:80", host_port);
        let mut stream = match TcpStream::connect(&addr) {
            Ok(s) => s,
            Err(e) => return Err(format!("urlopen error {}", e)),
        };
        let req = format!(
            "GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: KoteitoVPN-signals/1.0\r\nConnection: close\r\n\r\n",
            path, host_port
        );
        if let Err(e) = stream.write_all(req.as_bytes()) {
            return Err(format!("urlopen error {}", e));
        }
        let mut buf = Vec::new();
        if let Err(e) = stream.read_to_end(&mut buf) {
            return Err(format!("urlopen error {}", e));
        }
        let sep = b"\r\n\r\n";
        let body_start = buf
            .windows(4)
            .position(|w| w == sep)
            .map(|p| p + 4)
            .unwrap_or(0);
        Ok(String::from_utf8_lossy(&buf[body_start..]).into_owned())
    } else {
        Err("HTTPS недоступен без TLS-крейтов".into())
    }
}

/// Скачивает списки РКН, если кэш старше RKN_TTL_HOURS. При ошибке остаётся старый файл.
fn refresh_rkn(state: &State) {
    if fs::create_dir_all(&state.cache_dir).is_err() {
        log("РКН-списки: каталог кэша недоступен (mkdir)");
        return;
    }
    let now = now_epoch_f64();
    for (name, url) in RKN_SOURCES {
        let path = state.cache_dir.join(format!("{}.lst", name));
        let exists = path.exists();
        if exists {
            if let Some(mt) = mtime_secs(&path) {
                if now - (mt as f64) < RKN_TTL_HOURS * 3600.0 {
                    continue;
                }
            }
        }
        match download(state, url) {
            Ok(text) => {
                let n: i64 = text
                    .split('\n')
                    .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
                    .count() as i64;
                if n < RKN_MIN_ENTRIES {
                    let tail = if exists { ", остаётся прошлый файл" } else { "" };
                    log(&format!(
                        "РКН-список {}: в ответе только {} строк, не используем{}",
                        name, n, tail
                    ));
                    continue;
                }
                let tmp = state.cache_dir.join(format!("{}.lst.tmp", name));
                if fs::write(&tmp, text.as_bytes()).is_ok() {
                    let _ = fs::rename(&tmp, &path);
                }
                log(&format!("РКН-список {}: скачано {} строк", name, n));
            }
            Err(e) => {
                let tail = if exists { ", используем прошлый файл" } else { "" };
                log(&format!("РКН-список {}: не скачан ({}){}", name, e, tail));
            }
        }
    }
}

/// ipaddress.ip_network(token, strict=False) для IPv4 -> (network, broadcast).
fn parse_cidr4(token: &str) -> Option<(u32, u32)> {
    let (addr_part, prefix_part) = match token.find('/') {
        Some(i) => (&token[..i], &token[i + 1..]),
        None => (token, ""),
    };
    if addr_part.contains(':') {
        return None; // IPv6: net.version != 4
    }
    let ip = parse_ipv4(addr_part)?;
    let prefix: u32 = if prefix_part.is_empty() {
        32
    } else {
        if !prefix_part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        match prefix_part.parse::<u32>() {
            Ok(p) if p <= 32 => p,
            _ => return None,
        }
    };
    let mask: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let network = ip & mask;
    let broadcast = network | !mask;
    Some((network, broadcast))
}

/// Читает скачанные списки. Возвращает (IntervalSet, число строк по источникам).
fn load_rkn(state: &State) -> (IntervalSet, Vec<(String, i64)>) {
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    let mut per_source: Vec<(String, i64)> = Vec::new();
    for (name, _url) in RKN_SOURCES {
        let path = state.cache_dir.join(format!("{}.lst", name));
        if !path.exists() {
            continue;
        }
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(_) => {
                per_source.push((name.to_string(), 0));
                continue;
            }
        };
        let mut n: i64 = 0;
        for line in text.split('\n') {
            let token = match line.split_whitespace().next() {
                Some(t) => t,
                None => continue,
            };
            if token.starts_with('#') {
                continue;
            }
            let parsed = if token.contains('/') {
                parse_cidr4(token)
            } else {
                parse_ipv4(token).map(|v| (v, v))
            };
            if let Some((s, e)) = parsed {
                ranges.push((s, e));
                n += 1;
            }
        }
        per_source.push((name.to_string(), n));
    }
    (IntervalSet::new(&mut ranges), per_source)
}

struct TspuInfo {
    name: String,
    penalty: f64,
}

/// data/tspu_asn.json -> {номер_ASN: {"name": ..., "penalty": мс}}.
fn load_tspu(state: &State) -> std::collections::BTreeMap<i64, TspuInfo> {
    let mut out = std::collections::BTreeMap::new();
    let text = match fs::read_to_string(&state.tspu_file) {
        Ok(t) => t,
        Err(_) => return out,
    };
    let data: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(_) => return out,
    };
    let block = match data.get("asn").filter(|v| v.is_object()) {
        Some(v) => v.clone(),
        None => return out,
    };
    if let Some(obj) = block.as_object() {
        for (key, val) in obj {
            let n = match asn_number(&Value::String(key.clone())) {
                Some(n) => n,
                None => continue,
            };
            let (pen, name) = if let Some(sub) = val.as_object() {
                let pen = sub
                    .get("penalty")
                    .and_then(py_float)
                    .unwrap_or(TSPU_DEFAULT_PENALTY_MS);
                let name = match sub.get("name") {
                    Some(v) => py_str_val(v),
                    None => String::new(),
                };
                (pen, name)
            } else {
                (TSPU_DEFAULT_PENALTY_MS, py_str_or(val))
            };
            out.insert(n, TspuInfo { name, penalty: pen.max(0.0) });
        }
    }
    out
}

// =====================================================================
//                          lte_table (подмножество)
// =====================================================================
struct LtRow {
    label: String,
    res: String,
    host: String,
    port: i64,
    note: String,
}

/// lte_table.parse_results: метка;G/R/X;host:port;описание;мс (F — нейтрально, X = R).
fn lt_parse_results(path: &Path) -> Result<Vec<LtRow>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}", e))?;
    let mut rows: Vec<LtRow> = Vec::new();
    for (idx, raw) in text.split('\n').enumerate() {
        let n = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let p: Vec<String> = line.split(';').map(|x| x.trim().to_string()).collect();
        let mut tag = if p.len() > 1 {
            p[1].to_uppercase()
        } else {
            String::new()
        };
        if tag == "X" {
            // х = мёртв даже с фрагментацией: считаем красным
            tag = "R".into();
        }
        if p.len() < 3 || (tag != "G" && tag != "R") {
            if tag != "F" {
                // ф = работает с фрагментацией: для основной подписки нейтрально
                log(&format!(
                    "пропущена строка {} (нужно: метка;G или R;host:port): {}",
                    n, line
                ));
            }
            continue;
        }
        let (host, port_str) = match p[2].rfind(':') {
            Some(i) => (&p[2][..i], &p[2][i + 1..]),
            None => ("", p[2].as_str()),
        };
        let host = host.trim_matches(|c| c == '[' || c == ']').to_string();
        if host.is_empty() || port_str.is_empty() || !port_str.bytes().all(|c| c.is_ascii_digit())
        {
            log(&format!("пропущена строка {} (нет host:port): {}", n, line));
            continue;
        }
        rows.push(LtRow {
            label: p[0].clone(),
            res: tag,
            host: host.to_lowercase(),
            port: port_str.parse().unwrap_or(0),
            note: if p.len() > 3 { p[3].clone() } else { String::new() },
        });
    }
    Ok(rows)
}

/// IP-адрес для хоста (или None, если имя не резолвится).
fn lt_resolve(state: &State, host: &str) -> Option<String> {
    state.dns_resolve(host)
}

/// Сеть для списка IP через ip-api.com (пачки по 100). Возвращает {ip: данные}.
fn lt_lookup(state: &State, ips: &[String]) -> Map<String, Value> {
    let mut info = Map::new();
    if let Some(v) = state.fix("__lookup__") {
        if let Some(obj) = v.as_object() {
            for ip in ips {
                if let Some(d) = obj.get(ip) {
                    info.insert(ip.clone(), d.clone());
                }
            }
        }
        return info;
    }
    // Реальный режим: HTTP POST http://ip-api.com/batch
    for chunk in ips.chunks(100) {
        let body = Value::Array(
            chunk
                .iter()
                .map(|ip| {
                    let mut m = Map::new();
                    m.insert(
                        "query".into(),
                        Value::String(ip.clone()),
                    );
                    m.insert(
                        "fields".into(),
                        Value::String(
                            "status,query,as,asname,isp,hosting,countryCode".into(),
                        ),
                    );
                    Value::Object(m)
                })
                .collect(),
        );
        let body_str = serde_json::to_string(&body).unwrap_or_else(|_| "[]".into());
        match http_post_json("http://ip-api.com/batch", &body_str, 25) {
            Ok(resp) => {
                if let Ok(Value::Array(list)) = serde_json::from_str::<Value>(&resp) {
                    for d in list {
                        if d.get("status").and_then(Value::as_str) == Some("success") {
                            if let Some(q) = d.get("query").and_then(Value::as_str) {
                                info.insert(q.to_string(), d.clone());
                            }
                        }
                    }
                }
            }
            Err(e) => {
                log(&format!("ip-api.com не ответил: {}", e));
                continue;
            }
        }
    }
    info
}

fn http_post_json(url: &str, body: &str, timeout_secs: u64) -> Result<String, String> {
    let rest = url.strip_prefix("http://").ok_or("HTTPS недоступен без TLS-крейтов")?;
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let addr = format!("{}:80", host_port);
    let mut stream = TcpStream::connect(&addr).map_err(|e| format!("{}", e))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(timeout_secs)))
        .ok();
    let req = format!(
        "POST {} HTTP/1.0\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        path,
        host_port,
        body.len(),
        body
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("{}", e))?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| format!("{}", e))?;
    let sep = b"\r\n\r\n";
    let body_start = buf
        .windows(4)
        .position(|w| w == sep)
        .map(|p| p + 4)
        .unwrap_or(0);
    Ok(String::from_utf8_lossy(&buf[body_start..]).into_owned())
}

#[derive(Default, Clone)]
struct LtServer {
    ip: Option<String>,
    hosts: Vec<String>,
    g: i64,
    r: i64,
    last: Option<String>,
    note: String,
    asn: String,
    flaky: bool,
}

#[derive(Default, Clone)]
struct LtNet {
    name: String,
    dc: i64,
    servers: i64,
    green: i64,
    red: i64,
    flaky: i64,
    keys: Vec<String>,
    green_share: Option<f64>,
}

/// Сводит замеры по серверам (IP:порт), затем по сетям (ASN).
fn lt_build(
    rows: &[LtRow],
    ips: &HashMap<String, Option<String>>,
    info: &Map<String, Value>,
) -> Result<(Vec<(String, LtServer)>, Vec<(String, LtNet)>), String> {
    let mut servers: Vec<(String, LtServer)> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for r in rows {
        let ip = ips.get(&r.host).cloned().flatten();
        let key = format!(
            "{}:{}",
            ip.clone().unwrap_or_else(|| r.host.clone()),
            r.port
        );
        let si = match index.get(&key) {
            Some(i) => *i,
            None => {
                servers.push((key.clone(), LtServer { ip, ..Default::default() }));
                index.insert(key.clone(), servers.len() - 1);
                servers.len() - 1
            }
        };
        let s = &mut servers[si].1;
        if !s.hosts.contains(&r.host) {
            s.hosts.push(r.host.clone());
        }
        if r.res == "G" {
            s.g += 1;
        } else {
            s.r += 1;
        }
        s.last = Some(r.res.clone());
        if !r.note.is_empty() {
            s.note = r.note.clone();
        }
    }

    let mut nets: Vec<(String, LtNet)> = Vec::new();
    let mut nindex: HashMap<String, usize> = HashMap::new();
    for (key, s) in servers.iter_mut() {
        let d = match &s.ip {
            Some(ip) => info.get(ip).filter(|v| py_truthy(v)),
            None => None,
        };
        let asn = match d.and_then(|v| v.get("as")) {
            Some(a) if py_truthy(a) => {
                let asn_str = py_str_val(a);
                let tokens: Vec<&str> = asn_str.split_whitespace().collect();
                match tokens.first() {
                    Some(t) => t.to_string(),
                    None => return Err("IndexError: list index out of range".into()),
                }
            }
            _ => "неизвестно".into(),
        };
        let ni = match nindex.get(&asn) {
            Some(i) => *i,
            None => {
                let name = match d {
                    Some(v) => {
                        let asname = v.get("asname").filter(|x| py_truthy(x));
                        let isp = v.get("isp").filter(|x| py_truthy(x));
                        match asname.or(isp) {
                            Some(x) => py_str_val(x),
                            None => String::new(),
                        }
                    }
                    None => String::new(),
                };
                nets.push((asn.clone(), LtNet { name, ..Default::default() }));
                nindex.insert(asn.clone(), nets.len() - 1);
                nets.len() - 1
            }
        };
        let n = &mut nets[ni].1;
        n.servers += 1;
        n.keys.push(key.clone());
        if let Some(v) = d {
            if v.get("hosting").map(py_truthy).unwrap_or(false) {
                n.dc += 1;
            }
        }
        s.asn = asn;
        s.flaky = s.g > 0 && s.r > 0;
        if s.flaky {
            n.flaky += 1;
        } else if s.last.as_deref() == Some("G") {
            n.green += 1;
        } else {
            n.red += 1;
        }
    }
    for (_k, n) in nets.iter_mut() {
        let solid = n.green + n.red;
        n.green_share = if solid != 0 {
            Some(py_round_n(n.green as f64 / solid as f64, 2))
        } else {
            None
        };
    }
    Ok((servers, nets))
}

// =====================================================================
//                          замеры на LTE
// =====================================================================
#[derive(Default, Clone)]
struct Rec {
    ip: Option<String>,
    asn: Option<i64>,
    g: i64,
    r: i64,
    last: Option<String>,
    flaky: bool,
    key: String,
    t: Option<(i64, u32)>,
    desc: String,
    proto: String,
    night_g_t: Option<(i64, u32)>,
    feat: Vec<(String, String)>,
    cc: Option<String>,
}

#[derive(Default, Clone)]
struct AsnAgg {
    green: i64,
    red: i64,
    flaky: i64,
    name: String,
}

/// Читает lte_results.txt и даёт поправку серверу по его замеру, подсети, протоколу или сети.
struct LteLayer {
    ok: bool,
    now: f64,
    servers: Vec<(String, Rec)>,
    server_index: HashMap<String, usize>,
    by_host: HashMap<String, usize>,
    asn: std::collections::BTreeMap<i64, AsnAgg>,
    proto_stats: Vec<(String, [i64; 2])>,
    overall_share: Option<f64>,
    net24: Vec<(String, [i64; 2])>,
    feat_stats: Vec<((String, String), [i64; 2])>,
    feat_share: Option<f64>,
    feat_n: i64,
}

impl LteLayer {
    fn new(state: &State, asn_info: &Map<String, Value>) -> LteLayer {
        let mut layer = LteLayer {
            ok: false,
            now: now_epoch_f64(),
            servers: Vec::new(),
            server_index: HashMap::new(),
            by_host: HashMap::new(),
            asn: std::collections::BTreeMap::new(),
            proto_stats: Vec::new(),
            overall_share: None,
            net24: Vec::new(),
            feat_stats: Vec::new(),
            feat_share: None,
            feat_n: 0,
        };
        if let Err(e) = layer.load(state, asn_info) {
            log(&format!("Слой замеров LTE выключен: {}", e));
        }
        layer
    }

    fn load(&mut self, state: &State, asn_info: &Map<String, Value>) -> Result<(), String> {
        if !state.lte_file.exists() {
            log("Замеры LTE: файла lte_results.txt нет, слой выключен.");
            return Ok(());
        }
        let rows = lt_parse_results(&state.lte_file)?;
        if rows.is_empty() {
            log("Замеры LTE: в lte_results.txt нет замеров, слой выключен.");
            return Ok(());
        }
        let mut hosts: Vec<String> = rows.iter().map(|r| r.host.clone()).collect();
        hosts.sort();
        hosts.dedup();
        let mut ips: HashMap<String, Option<String>> = HashMap::new();
        for h in &hosts {
            ips.insert(h.clone(), lt_resolve(state, h));
        }
        let wanted: Vec<String> = ips.values().filter_map(|v| v.clone()).collect();
        let info = self.ip_info(state, &wanted, asn_info);
        let (servers, nets) = lt_build(&rows, &ips, &info)?;
        for (key, s) in servers {
            let port = match key.rfind(':') {
                Some(i) => key[i + 1..].to_string(),
                None => key.clone(),
            };
            let rec = Rec {
                ip: s.ip.clone(),
                asn: asn_number(&Value::String(s.asn.clone())),
                g: s.g,
                r: s.r,
                last: s.last.clone(),
                flaky: s.flaky,
                key: key.clone(),
                t: None,
                desc: String::new(),
                proto: "other".into(),
                night_g_t: None,
                feat: Vec::new(),
                cc: None,
            };
            let idx = self.servers.len();
            self.servers.push((key.clone(), rec));
            self.server_index.insert(key.clone(), idx);
            for h in &s.hosts {
                self.by_host.insert(format!("{}:{}", h, port), idx);
            }
        }
        for (asn_s, n) in nets {
            let num = match asn_number(&Value::String(asn_s)) {
                Some(v) => v,
                None => continue,
            };
            self.asn.insert(
                num,
                AsnAgg {
                    green: n.green,
                    red: n.red,
                    flaky: n.flaky,
                    name: n.name,
                },
            );
        }
        self.attach_times(state);
        self.ok = true;
        Ok(())
    }

    /// Сети для IP: сначала из asn_info.json текущего пула, потом из кэша, потом ip-api.
    fn ip_info(
        &self,
        state: &State,
        wanted: &[String],
        asn_info: &Map<String, Value>,
    ) -> Map<String, Value> {
        let mut rev: HashMap<String, &Value> = HashMap::new();
        for (_host, v) in asn_info.iter() {
            if v.is_object()
                && v.get("ip").map(py_truthy).unwrap_or(false)
                && v.get("asn").map(py_truthy).unwrap_or(false)
            {
                if let Some(ip) = v.get("ip").and_then(Value::as_str) {
                    rev.insert(ip.to_string(), v);
                }
            }
        }
        let mut cache: Map<String, Value> = match fs::read_to_string(&state.lte_cache) {
            Ok(t) => match serde_json::from_str::<Value>(&t) {
                Ok(Value::Object(m)) => m,
                _ => Map::new(),
            },
            Err(_) => Map::new(),
        };
        let mut info: Map<String, Value> = Map::new();
        let mut missing: Vec<String> = Vec::new();
        let mut uniq: Vec<String> = wanted.to_vec();
        uniq.sort();
        uniq.dedup();
        for ip in uniq {
            if let Some(v) = rev.get(&ip) {
                let asn_v = v.get("asn").cloned().unwrap_or(Value::Null);
                let name_v = v
                    .get("name")
                    .cloned()
                    .unwrap_or(Value::String(String::new()));
                let name_str = py_str_val(&name_v);
                let as_str = format!("{} {}", py_str_val(&asn_v), name_str)
                    .trim()
                    .to_string();
                let mut d = Map::new();
                d.insert("as".into(), Value::String(as_str));
                d.insert("asname".into(), Value::String(name_str));
                d.insert(
                    "isp".into(),
                    Value::String(match v.get("isp") {
                        Some(x) => py_str_val(x),
                        None => String::new(),
                    }),
                );
                d.insert(
                    "hosting".into(),
                    Value::Bool(v.get("hosting").map(py_truthy).unwrap_or(false)),
                );
                info.insert(ip, Value::Object(d));
            } else if let Some(c) = cache.get(&ip) {
                info.insert(ip, c.clone());
            } else {
                missing.push(ip);
            }
        }
        if !missing.is_empty() {
            let got = lt_lookup(state, &missing);
            for (ip, d) in got {
                info.insert(ip.clone(), d.clone());
                cache.insert(ip, d);
            }
            let _ = fs::create_dir_all(&state.cache_dir);
            let compact = dump_compact_py(&Value::Object(cache));
            let _ = fs::write(&state.lte_cache, compact);
        }
        info
    }

    /// Время и описание последнего замера каждого сервера (по дате в метке lte_results.txt).
    /// Заодно применяет правило ночи: красные ночные замеры не считаются.
    fn attach_times(&mut self, state: &State) {
        let mut index: HashMap<String, usize> = HashMap::new();
        for (i, (key, _rec)) in self.servers.iter().enumerate() {
            index.insert(key.to_lowercase(), i);
        }
        for (key, idx) in self.by_host.iter() {
            index.insert(key.to_lowercase(), *idx);
        }
        let lines = match fs::read_to_string(&state.lte_file) {
            Ok(t) => t,
            Err(_) => return,
        };
        let mut history: HashMap<usize, Vec<(Option<(i64, u32)>, String, String)>> =
            HashMap::new();
        for raw in lines.split('\n') {
            let s = raw.trim();
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            let parts: Vec<String> = s.split(';').map(|p| p.trim().to_string()).collect();
            if parts.len() < 3 || (parts[1] != "G" && parts[1] != "R") {
                continue;
            }
            let tag = parts[1].clone();
            let label = parts[0].clone();
            let rec_idx = match index.get(&parts[2].to_lowercase()) {
                Some(i) => *i,
                None => continue,
            };
            let t = parse_label_time(&parts[0]);
            let desc = if parts.len() > 3 {
                parts[3].clone()
            } else {
                String::new()
            };
            let found = desc_features(&desc);
            let port_str = match parts[2].rfind(':') {
                Some(i) => parts[2][i + 1..].to_string(),
                None => parts[2].clone(),
            };
            {
                let rec = &mut self.servers[rec_idx].1;
                rec.t = t;
                rec.desc = desc;
                if !found.is_empty() {
                    let mut merged = rec.feat.clone();
                    for (k, v) in found {
                        upsert(&mut merged, k, v);
                    }
                    rec.feat = finish_features(merged, Some(port_str));
                }
            }
            history.entry(rec_idx).or_default().push((t, tag, label));
        }
        let n_servers = self.servers.len();
        for i in 0..n_servers {
            let rows = history.get(&i).cloned().unwrap_or_default();
            let rec = &mut self.servers[i].1;
            rec.proto = proto_from_text(&rec.desc.clone());
            Self::apply_night_rule(rec, &rows);
        }
    }

    /// Красный замер ночью не считается: ночью красное не значит, что сервер мёртвый.
    /// Если у сервера есть замеры вне ночных красных, его состояние пересчитывается без них.
    fn apply_night_rule(rec: &mut Rec, rows: &[(Option<(i64, u32)>, String, String)]) {
        rec.night_g_t = None;
        for (t, res, label) in rows {
            if res == "G" && is_night_label(label, t) {
                if let Some(tt) = t {
                    if rec.night_g_t.is_none() || tt.0 > rec.night_g_t.unwrap().0 {
                        rec.night_g_t = Some(*tt);
                    }
                }
            }
        }
        let kept: Vec<&(Option<(i64, u32)>, String, String)> = rows
            .iter()
            .filter(|(t, res, label)| !(res == "R" && is_night_label(label, t)))
            .collect();
        if kept.is_empty() || kept.len() == rows.len() {
            return;
        }
        let greens = kept.iter().filter(|(_, res, _)| res == "G").count() as i64;
        let reds = kept.len() as i64 - greens;
        rec.g = greens;
        rec.r = reds;
        rec.last = Some(kept.last().unwrap().1.clone());
        rec.t = kept.last().unwrap().0;
        rec.flaky = greens > 0 && reds > 0;
    }

    fn find(&self, c: &Map<String, Value>, ip: &Option<String>) -> Option<usize> {
        let port = match c.get("port") {
            Some(v) => py_int_str(v),
            None => "None".to_string(),
        };
        if let Some(ip) = ip {
            if !ip.is_empty() {
                if let Some(i) = self.server_index.get(&format!("{}:{}", ip, port)) {
                    return Some(*i);
                }
            }
        }
        let host = match c.get("host") {
            Some(v) => py_str_val(v).trim().to_lowercase(),
            None => String::new(),
        };
        self.by_host.get(&format!("{}:{}", host, port)).copied()
    }

    fn rec(&self, idx: usize) -> &Rec {
        &self.servers[idx].1
    }

    /// True, если последний замер сервера красный (или х = мёртв с фрагментацией),
    /// замер не мигающий и не ночной (ночью красное не значит мёртвое).
    fn is_dead(&self, c: &Map<String, Value>, ip: &Option<String>) -> bool {
        let idx = match self.find(c, ip) {
            Some(i) => i,
            None => return false,
        };
        let rec = self.rec(idx);
        if rec.flaky || rec.last.as_deref() != Some("R") {
            return false;
        }
        !is_night_time(&rec.t)
    }

    fn age_days(&self, rec: &Rec) -> Option<f64> {
        let t = rec.t?;
        Some(((self.now - t.0 as f64) / 86400.0).max(0.0))
    }

    fn weight(&self, rec: &Rec) -> f64 {
        weight_for_age(self.age_days(rec))
    }

    /// Возраст (дни) ночного зелёного замера или None, если его нет или он старше LTE_NIGHT_GREEN_DAYS.
    fn night_green_age(&self, rec: &Rec) -> Option<f64> {
        let t = rec.night_g_t?;
        let age = ((self.now - t.0 as f64) / 86400.0).max(0.0);
        if age <= LTE_NIGHT_GREEN_DAYS {
            Some(age)
        } else {
            None
        }
    }

    /// True, если по замеру можно судить о сервере: не мигает, последний замер зелёный или красный,
    /// и это не красный ночной замер (ночью красное ничего не значит).
    fn decisive(&self, rec: &Rec) -> bool {
        if rec.flaky {
            return false;
        }
        match rec.last.as_deref() {
            Some("G") => true,
            Some("R") => !is_night_time(&rec.t),
            _ => false,
        }
    }

    /// True: сервер зелёный на LTE (последний замер, не мигает) не позже LTE_PIN_DAYS дней назад.
    fn pinned(&self, c: &Map<String, Value>, ip: &Option<String>) -> bool {
        let idx = match self.find(c, ip) {
            Some(i) => i,
            None => return false,
        };
        let rec = self.rec(idx);
        if rec.flaky || rec.last.as_deref() != Some("G") {
            return false;
        }
        match self.age_days(rec) {
            Some(age) => age <= LTE_PIN_DAYS,
            None => false,
        }
    }

    /// True: сервер зелёный (не мигает) и был зелёным ночью не позже LTE_NIGHT_GREEN_DAYS дней назад.
    fn night_survivor(&self, c: &Map<String, Value>, ip: &Option<String>) -> bool {
        let idx = match self.find(c, ip) {
            Some(i) => i,
            None => return false,
        };
        let rec = self.rec(idx);
        if rec.flaky || rec.last.as_deref() != Some("G") {
            return false;
        }
        self.night_green_age(rec).is_some()
    }

    /// Доли зелёных по протоколам и подсетям /24 по свежим замерам (не старше LTE_STATS_DAYS).
    /// Красные ночные замеры не считаются. Затем считает сводку по признакам.
    fn compute_priors(&mut self) {
        let mut stats: Vec<(String, [i64; 2])> = Vec::new();
        let mut net24: Vec<(String, [i64; 2])> = Vec::new();
        let mut g_all: i64 = 0;
        let mut r_all: i64 = 0;
        for (_key, rec) in self.servers.iter() {
            if !self.decisive(rec) {
                continue;
            }
            let age = match self.age_days(rec) {
                Some(a) => a,
                None => continue,
            };
            if age > LTE_STATS_DAYS {
                continue;
            }
            let green = rec.last.as_deref() == Some("G");
            let proto = if rec.proto.is_empty() {
                "other".to_string()
            } else {
                rec.proto.clone()
            };
            match stats.iter_mut().find(|(k, _)| *k == proto) {
                Some((_, cell)) => {
                    cell[1] += 1;
                    if green {
                        cell[0] += 1;
                    }
                }
                None => stats.push((proto, [if green { 1 } else { 0 }, 1])),
            }
            if green {
                g_all += 1;
            } else {
                r_all += 1;
            }
            let p = prefix24(rec.ip.as_deref().unwrap_or(""));
            if !p.is_empty() {
                match net24.iter_mut().find(|(k, _)| *k == p) {
                    Some((_, cell)) => cell[if green { 0 } else { 1 }] += 1,
                    None => net24.push((
                        p,
                        [if green { 1 } else { 0 }, if green { 0 } else { 1 }],
                    )),
                }
            }
        }
        self.proto_stats = stats;
        let total = g_all + r_all;
        self.overall_share = if total > 0 {
            Some(g_all as f64 / total as f64)
        } else {
            None
        };
        self.net24 = net24;
        self.compute_feature_stats();
    }

    /// Доля зелёных у каждого значения признака по свежим решающим замерам.
    fn compute_feature_stats(&mut self) {
        self.feat_stats = Vec::new();
        self.feat_share = None;
        self.feat_n = 0;
        if !state_feat_enabled() {
            return;
        }
        let mut stats: Vec<((String, String), [i64; 2])> = Vec::new();
        let mut g_all: i64 = 0;
        let mut n_all: i64 = 0;
        for (_key, rec) in self.servers.iter() {
            if !self.decisive(rec) {
                continue;
            }
            let age = match self.age_days(rec) {
                Some(a) => a,
                None => continue,
            };
            if age > LTE_STATS_DAYS {
                continue;
            }
            if rec.feat.is_empty() {
                continue;
            }
            let green = rec.last.as_deref() == Some("G");
            n_all += 1;
            if green {
                g_all += 1;
            }
            for key in FEAT_KEYS {
                let v = match rec.feat.iter().find(|(k, _)| k == key) {
                    Some((_, v)) => v.clone(),
                    None => continue,
                };
                if v.is_empty() {
                    continue;
                }
                match stats
                    .iter_mut()
                    .find(|((k2, v2), _)| k2 == key && *v2 == v)
                {
                    Some((_, cell)) => {
                        cell[1] += 1;
                        if green {
                            cell[0] += 1;
                        }
                    }
                    None => stats.push((
                        (key.to_string(), v),
                        [if green { 1 } else { 0 }, 1],
                    )),
                }
            }
        }
        self.feat_stats = stats;
        self.feat_n = n_all;
        self.feat_share = if n_all > 0 {
            Some(g_all as f64 / n_all as f64)
        } else {
            None
        };
    }

    /// Поправка серверу без замера по его признакам: минус бонус, плюс штраф, в пределах FEAT_MAX_MS.
    fn feature_ms(&self, c: &Map<String, Value>) -> f64 {
        if !state_feat_enabled() || self.feat_stats.is_empty() || self.feat_share.is_none() {
            return 0.0;
        }
        let feat = features_of(c);
        let base = self.feat_share.unwrap();
        let mut parts: Vec<f64> = Vec::new();
        for key in FEAT_KEYS {
            let v = match feat.iter().find(|(k, _)| k == key) {
                Some((_, v)) => v.clone(),
                None => continue,
            };
            if v.is_empty() {
                continue;
            }
            let cell = match self
                .feat_stats
                .iter()
                .find(|((k2, v2), _)| k2 == key && *v2 == v)
            {
                Some((_, cell)) => *cell,
                None => continue,
            };
            if cell[1] < FEAT_MIN_N {
                continue;
            }
            let share = (cell[0] as f64 + FEAT_PRIOR * base) / (cell[1] as f64 + FEAT_PRIOR);
            parts.push((base - share) * FEAT_SPAN_MS);
        }
        if parts.is_empty() {
            return 0.0;
        }
        // нейтральные признаки (порт 443, tcp) не должны разбавлять сильный: берём самый заметный
        // и половину следующего по силе
        parts.sort_by(|a, b| b.abs().partial_cmp(&a.abs()).unwrap_or(std::cmp::Ordering::Equal));
        let mut value = parts[0];
        if parts.len() > 1 {
            value += 0.5 * parts[1];
        }
        value.max(-FEAT_MAX_MS).min(FEAT_MAX_MS)
    }

    /// Минус: бонус (сервер, подсеть, протокол или сеть зелёные), плюс: штраф.
    fn adjust_ms(&self, c: &Map<String, Value>, ip: &Option<String>, asn: Option<i64>) -> f64 {
        let idx = match self.find(c, ip) {
            Some(i) => i,
            None => return self.unmeasured_ms(c, ip, asn),
        };
        let rec = self.rec(idx);
        if rec.flaky {
            return 0.0;
        }
        let w = self.weight(rec);
        if rec.last.as_deref() == Some("G") {
            let mut bonus = LTE_SERVER_GREEN_BONUS_MS as f64 * w;
            if let Some(night_age) = self.night_green_age(rec) {
                bonus += LTE_NIGHT_GREEN_EXTRA_MS as f64 * weight_for_age(Some(night_age));
            }
            return -bonus;
        }
        if rec.last.as_deref() == Some("R") {
            let factor = if is_night_time(&rec.t) {
                LTE_NIGHT_RED_FACTOR
            } else {
                1.0
            };
            return LTE_SERVER_RED_PENALTY_MS as f64 * w * factor;
        }
        self.unmeasured_ms(c, ip, asn)
    }

    /// Поправка серверу без своего замера: протокол, подсеть /24 (или сеть ASN) и признаки.
    fn unmeasured_ms(&self, c: &Map<String, Value>, ip: &Option<String>, asn: Option<i64>) -> f64 {
        let mut total = 0.0f64;
        let proto = proto_from_text(&match c.get("proto") {
            Some(v) => py_str_or(v),
            None => String::new(),
        });
        let st = self.proto_stats.iter().find(|(k, _)| *k == proto);
        if let Some((_, cell)) = st {
            if cell[1] >= LTE_PROTO_MIN_N {
                let share = cell[0] as f64 / cell[1] as f64;
                if share <= LTE_PROTO_DEAD_SHARE {
                    total += LTE_PROTO_DEAD_PENALTY_MS;
                } else if share >= LTE_PROTO_GOOD_SHARE {
                    total -= LTE_PROTO_GOOD_BONUS_MS;
                } else if let Some(overall) = self.overall_share {
                    total += (overall - share) * 2.0 * LTE_PROTO_MILD_MAX_MS;
                }
            }
        }

        let ip_str = ip.clone().unwrap_or_default();
        let cell = self
            .net24
            .iter()
            .find(|(k, _)| *k == prefix24(&ip_str))
            .map(|(_, cell)| *cell);
        match cell {
            Some(cell) if (cell[0] > 0) != (cell[1] > 0) => {
                if cell[0] > 0 {
                    total += -LTE_NEIGHBOR_GREEN_BONUS_MS;
                } else {
                    total += LTE_NEIGHBOR_RED_PENALTY_MS;
                }
            }
            _ => {
                let n = match asn {
                    Some(a) => self.asn.get(&a),
                    None => None,
                };
                if let Some(n) = n {
                    let solid = n.green + n.red;
                    if solid >= LTE_ASN_MIN_SOLID {
                        let share = n.green as f64 / solid as f64;
                        let shrink = solid as f64 / (solid as f64 + LTE_ASN_PRIOR);
                        total += (0.5 - share) * 2.0 * LTE_ASN_MAX_MS * shrink;
                    }
                }
            }
        }
        total += self.feature_ms(c);
        total.max(-LTE_UNMEASURED_CAP_MS).min(LTE_UNMEASURED_CAP_MS)
    }
}

// =====================================================================
//       глобальный флаг FEAT_ENABLED + Python-совместимые дампы
// =====================================================================

use std::sync::atomic::{AtomicBool, Ordering};

static FEAT_ENABLED_STATE: AtomicBool = AtomicBool::new(true);

/// Глобальный флаг FEAT_ENABLED (в Python — модульная переменная, драйвер её патчит).
fn state_feat_enabled() -> bool {
    FEAT_ENABLED_STATE.load(Ordering::Relaxed)
}

fn set_feat_enabled(v: bool) {
    FEAT_ENABLED_STATE.store(v, Ordering::Relaxed);
}

/// json.dump без indent: разделители по умолчанию (", ", ": ").
fn dump_compact_py(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            if m.is_empty() {
                return "{}".to_string();
            }
            let parts: Vec<String> = m
                .iter()
                .map(|(k, val)| {
                    format!(
                        "{}: {}",
                        serde_json::to_string(k).unwrap_or_else(|_| "\"\"".into()),
                        dump_compact_py(val)
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
        Value::Array(a) => {
            if a.is_empty() {
                return "[]".to_string();
            }
            let parts: Vec<String> = a.iter().map(dump_compact_py).collect();
            format!("[{}]", parts.join(", "))
        }
        other => serde_json::to_string(other).unwrap_or_else(|_| "null".into()),
    }
}

/// json.dump с indent (ensure_ascii=False).
fn dump_py(v: &Value, indent: usize, level: usize) -> String {
    match v {
        Value::Object(m) => {
            if m.is_empty() {
                return "{}".to_string();
            }
            let inner = " ".repeat(indent * (level + 1));
            let outer = " ".repeat(indent * level);
            let parts: Vec<String> = m
                .iter()
                .map(|(k, val)| {
                    format!(
                        "{}{}: {}",
                        inner,
                        serde_json::to_string(k).unwrap_or_else(|_| "\"\"".into()),
                        dump_py(val, indent, level + 1)
                    )
                })
                .collect();
            format!("{{\n{}\n{}}}", parts.join(",\n"), outer)
        }
        Value::Array(a) => {
            if a.is_empty() {
                return "[]".to_string();
            }
            let inner = " ".repeat(indent * (level + 1));
            let outer = " ".repeat(indent * level);
            let parts: Vec<String> = a
                .iter()
                .map(|val| format!("{}{}", inner, dump_py(val, indent, level + 1)))
                .collect();
            format!("[\n{}\n{}]", parts.join(",\n"), outer)
        }
        other => serde_json::to_string(other).unwrap_or_else(|_| "null".into()),
    }
}

/// time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()).
fn strftime_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86400) as i64;
    let sod = secs % 86400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        y, m, d, sod / 3600, (sod % 3600) / 60, sod % 60
    )
}

/// days-from-epoch -> (год, месяц, день); алгоритм Howard Hinnant.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Первый истинный Python-or среди значений (или последнее/Null).
fn py_first<'a>(vals: &[&'a Value]) -> &'a Value {
    for v in vals {
        if py_truthy(v) {
            return v;
        }
    }
    vals.last().copied().unwrap_or(&Value::Null)
}

/// str(a or b or "") для цепочки значений.
fn py_or_str(vals: &[&Value]) -> String {
    let v = py_first(vals);
    if py_truthy(v) {
        py_str_val(v)
    } else {
        String::new()
    }
}

/// statistics.median: сортировка, середина или среднее двух середин.
fn py_median(mut vals: Vec<f64>) -> f64 {
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = vals.len();
    if n == 0 {
        return 0.0;
    }
    if n % 2 == 1 {
        vals[n / 2]
    } else {
        (vals[n / 2 - 1] + vals[n / 2]) / 2.0
    }
}

fn py_mean(vals: &[f64]) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    vals.iter().sum::<f64>() / vals.len() as f64
}

// =====================================================================
//                            Signals
// =====================================================================

#[derive(Clone)]
struct Eval {
    ip: String,
    asn: Option<i64>,
    rkn: bool,
    tspu: f64,
    tspu_name: String,
}

#[derive(Clone)]
struct CountryStat {
    servers: i64,
    probed: usize,
    probe_mean: Option<f64>,
    rkn_share: f64,
    tspu_share: f64,
    quality: Option<f64>,
    bonus_ms: f64,
}

#[derive(Default, Clone)]
struct CcStat {
    n: i64,
    probe: Vec<f64>,
    rkn: i64,
    tspu: i64,
}

/// Ключ memo: c.get("raw") or id(c).
fn memo_key(c: &Map<String, Value>) -> String {
    match c.get("raw").and_then(Value::as_str) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => format!("@{:p}", c),
    }
}

fn is_ru(c: &Map<String, Value>) -> bool {
    py_or_str(&[c.get("country_code").unwrap_or(&Value::Null)]).to_uppercase() == "RU"
}

struct Signals<'a> {
    state: &'a State,
    asn_info: Map<String, Value>,
    rkn: IntervalSet,
    rkn_sources: Vec<(String, i64)>,
    tspu: std::collections::BTreeMap<i64, TspuInfo>,
    lte: LteLayer,
    rkn_penalty: i64,
    exclude_active: bool,
    country: Vec<(String, CountryStat)>,
    ru_boost: f64,
    ru_exempt_active: bool,
    ru_stats: Map<String, Value>,
    memo: HashMap<String, Eval>,
    lte_memo: HashMap<String, f64>,
    pinned: Vec<String>,
    night: Vec<String>,
    flagged: Vec<Value>,
    totals: (i64, i64, i64),
    lte_pool: (i64, i64, i64),
}

impl<'a> Signals<'a> {
    fn new(state: &'a State, asn_info: Map<String, Value>) -> Signals<'a> {
        let (rkn, rkn_sources) = load_rkn(state);
        let tspu = load_tspu(state);
        let lte = LteLayer::new(state, &asn_info);
        Signals {
            state,
            asn_info,
            rkn,
            rkn_sources,
            tspu,
            lte,
            rkn_penalty: RKN_PENALTY_MS,
            exclude_active: true,
            country: Vec::new(),
            ru_boost: 0.0,
            ru_exempt_active: false,
            ru_stats: Map::new(),
            memo: HashMap::new(),
            lte_memo: HashMap::new(),
            pinned: Vec::new(),
            night: Vec::new(),
            flagged: Vec::new(),
            totals: (0, 0, 0),
            lte_pool: (0, 0, 0),
        }
    }

    // --- поиск IP и сети сервера ---
    fn lookup(&self, c: &Map<String, Value>) -> (String, Option<i64>) {
        let host_v = c
            .get("host")
            .cloned()
            .unwrap_or(Value::String(String::new()));
        let host = py_str_val(&host_v).trim().to_lowercase();
        let info_v: &Value = match self.asn_info.get(&host) {
            Some(v) if py_truthy(v) => v,
            _ => &Value::Null,
        };
        let empty = Value::String(String::new());
        let ip = py_or_str(&[
            c.get("net_ip").unwrap_or(&Value::Null),
            info_v.get("ip").unwrap_or(&Value::Null),
            &empty,
        ])
        .trim()
        .to_string();
        let asn = asn_number(py_first(&[
            c.get("net_asn").unwrap_or(&Value::Null),
            info_v.get("asn").unwrap_or(&Value::Null),
            &empty,
        ]));
        (ip, asn)
    }

    fn evaluate(&mut self, c: &Map<String, Value>) -> Eval {
        let key = memo_key(c);
        if let Some(hit) = self.memo.get(&key) {
            return hit.clone();
        }
        let (ip, asn) = self.lookup(c);
        let rkn = !ip.is_empty() && self.rkn.count > 0 && self.rkn.contains(&ip);
        let mut tspu = 0.0f64;
        let mut tspu_name = String::new();
        if let Some(a) = asn {
            if let Some(t) = self.tspu.get(&a) {
                tspu = t.penalty;
                tspu_name = t.name.clone();
            }
        }
        let res = Eval {
            ip,
            asn,
            rkn,
            tspu,
            tspu_name,
        };
        self.memo.insert(key, res.clone());
        res
    }

    /// Поправка по замерам LTE (минус: бонус). Считается после prepare().
    fn lte_ms(&mut self, c: &Map<String, Value>) -> f64 {
        if !self.lte.ok {
            return 0.0;
        }
        let key = memo_key(c);
        if let Some(&hit) = self.lte_memo.get(&key) {
            return hit;
        }
        let e = self.evaluate(c);
        let value = self.lte.adjust_ms(c, &Some(e.ip.clone()), e.asn);
        self.lte_memo.insert(key, value);
        value
    }

    // --- режим белых списков ---
    fn compute_ru_mode(&mut self) {
        self.ru_boost = 0.0;
        self.ru_exempt_active = false;
        let mut rs = Map::new();
        let mode = self.state.ru_mode.clone();
        if mode == "off" {
            rs.insert("mode".into(), Value::String("off".into()));
            self.ru_stats = rs;
            return;
        }
        let mut ru = (0i64, 0i64);
        let mut fo = (0i64, 0i64);
        if self.lte.ok {
            let n = self.lte.servers.len();
            for i in 0..n {
                let rec = self.lte.servers[i].1.clone();
                let cc = match &rec.cc {
                    Some(cc) if !cc.is_empty() && cc != "??" => cc.clone(),
                    _ => continue,
                };
                if !self.lte.decisive(&rec) {
                    continue;
                }
                let age = self.lte.age_days(&rec);
                match age {
                    Some(a) if a <= RU_MODE_FRESH_DAYS => {}
                    _ => continue,
                }
                let cell = if cc == "RU" { &mut ru } else { &mut fo };
                cell.1 += 1;
                if rec.last.as_deref() == Some("G") {
                    cell.0 += 1;
                }
            }
        }
        let known = ru.1 >= RU_MODE_MIN_RU && fo.1 >= RU_MODE_MIN_FOREIGN;
        let diff: Option<f64> = if known {
            Some(ru.0 as f64 / ru.1 as f64 - fo.0 as f64 / fo.1 as f64)
        } else {
            None
        };
        if mode == "on" {
            self.ru_boost = RU_MODE_MAX_MS;
            self.ru_exempt_active = true;
        } else if let Some(d) = diff {
            if d > 0.0 {
                self.ru_boost = RU_MODE_MAX_MS * (1.0f64).min(d / RU_MODE_SPAN);
                self.ru_exempt_active = d >= RU_MODE_EXEMPT_DIFF;
            }
        }
        rs.insert("mode".into(), Value::String(mode));
        rs.insert("known".into(), Value::Bool(known));
        rs.insert("ru_green".into(), Value::from(ru.0));
        rs.insert("ru_total".into(), Value::from(ru.1));
        rs.insert("foreign_green".into(), Value::from(fo.0));
        rs.insert("foreign_total".into(), Value::from(fo.1));
        rs.insert(
            "diff".into(),
            match diff {
                Some(d) => Value::from(py_round_n(d, 3)),
                None => Value::Null,
            },
        );
        rs.insert("boost_ms".into(), Value::from(py_round_n(self.ru_boost, 1)));
        rs.insert("exempt_rkn".into(), Value::Bool(self.ru_exempt_active));
        self.ru_stats = rs;
    }

    /// Бонус российскому серверу в режиме белых списков (минус: бонус).
    fn ru_ms(&mut self, c: &Map<String, Value>) -> f64 {
        if self.ru_boost <= 0.0 || !is_ru(c) {
            return 0.0;
        }
        if self.lte.ok {
            let e = self.evaluate(c);
            if let Some(i) = self.lte.find(c, &Some(e.ip)) {
                let rec = self.lte.rec(i);
                if !rec.flaky && rec.last.as_deref() == Some("R") {
                    return 0.0;
                }
            }
        }
        -self.ru_boost
    }

    /// True: российский сервер в режиме белых списков, списки РКН к нему не применяются.
    fn ru_free(&self, c: &Map<String, Value>) -> bool {
        self.ru_exempt_active && is_ru(c)
    }

    /// True: сервер зелёный на LTE не позже LTE_PIN_DAYS дней назад.
    fn is_lte_pinned(&mut self, c: &Map<String, Value>) -> bool {
        if !self.lte.ok {
            return false;
        }
        let e = self.evaluate(c);
        self.lte.pinned(c, &Some(e.ip))
    }

    /// True: сервер зелёный на LTE и был зелёным ночью не позже LTE_NIGHT_GREEN_DAYS дней назад.
    fn is_night_survivor(&mut self, c: &Map<String, Value>) -> bool {
        if !self.lte.ok {
            return false;
        }
        let e = self.evaluate(c);
        self.lte.night_survivor(c, &Some(e.ip))
    }

    fn is_rkn(&mut self, c: &Map<String, Value>) -> bool {
        self.evaluate(c).rkn
    }

    /// True, если сервер напрямую замерен зелёным на мобильной сети (не мигает).
    fn lte_green(&self, c: &Map<String, Value>, e: &Eval) -> bool {
        if !self.lte.ok {
            return false;
        }
        match self.lte.find(c, &Some(e.ip.clone())) {
            Some(i) => {
                let rec = self.lte.rec(i);
                !rec.flaky && rec.last.as_deref() == Some("G")
            }
            None => false,
        }
    }

    /// True, если сервер надо убрать из подписок: его IP в списках РКН.
    fn blocked(&mut self, c: &Map<String, Value>) -> bool {
        if !RKN_EXCLUDE || !self.exclude_active {
            return false;
        }
        if self.ru_free(c) {
            return false;
        }
        let e = self.evaluate(c);
        e.rkn && !self.lte_green(c, &e)
    }

    /// Убирает серверы из списков РКН. Возвращает индексы (оставшиеся, убранные).
    fn drop_blocked(&mut self, configs: &[&Map<String, Value>]) -> (Vec<usize>, Vec<usize>) {
        let mut keep = Vec::new();
        let mut dropped = Vec::new();
        for (i, c) in configs.iter().enumerate() {
            if self.blocked(c) {
                dropped.push(i);
            } else {
                keep.push(i);
            }
        }
        (keep, dropped)
    }

    /// Убирает серверы, красные в последнем замере LTE. Возвращает индексы (оставшиеся, убранные).
    fn drop_lte_dead(&mut self, configs: &[&Map<String, Value>]) -> (Vec<usize>, Vec<usize>) {
        if !self.lte.ok {
            return ((0..configs.len()).collect(), Vec::new());
        }
        let mut keep = Vec::new();
        let mut dropped = Vec::new();
        for (i, c) in configs.iter().enumerate() {
            let e = self.evaluate(c);
            let dead = self.lte.is_dead(c, &Some(e.ip));
            if dead {
                dropped.push(i);
            } else {
                keep.push(i);
            }
        }
        (keep, dropped)
    }

    fn penalty_ms(&mut self, c: &Map<String, Value>) -> f64 {
        let e = self.evaluate(c);
        let rkn_pen = if e.rkn && !self.ru_free(c) && !self.lte_green(c, &e) {
            self.rkn_penalty as f64
        } else {
            0.0
        };
        let pen = rkn_pen + e.tspu;
        pen.min(MAX_TOTAL_PENALTY_MS)
    }

    fn country_bonus_ms(&self, c: &Map<String, Value>) -> f64 {
        let code = py_or_str(&[c.get("country_code").unwrap_or(&Value::Null)]);
        let code = if code.is_empty() { "??".to_string() } else { code };
        self.country
            .iter()
            .find(|(cc, _)| *cc == code)
            .map(|(_, s)| s.bonus_ms)
            .unwrap_or(0.0)
    }

    /// Что добавить к баллу сервера: штрафы + поправка LTE + бонус РУ-режима - бонус страны (мс).
    fn adjust_ms(&mut self, c: &Map<String, Value>) -> f64 {
        let pen = self.penalty_ms(c);
        let lms = self.lte_ms(c);
        let rms = self.ru_ms(c);
        let cb = self.country_bonus_ms(c);
        (pen + lms) + rms - cb
    }

    // --- подготовка по всему пулу ---
    fn prepare(&mut self, configs: &[&Map<String, Value>], ratios: &Map<String, Value>) {
        let total = configs.len() as i64;
        let mut stats: Vec<(String, CcStat)> = Vec::new();
        let mut rkn_total = 0i64;
        let mut lte_pool = (0i64, 0i64, 0i64);
        self.flagged.clear();
        self.lte_memo.clear();
        for c in configs {
            let e = self.evaluate(c);
            let cc = py_or_str(&[c.get("country_code").unwrap_or(&Value::Null)]);
            let cc = if cc.is_empty() { "??".to_string() } else { cc };
            if self.lte.ok {
                if let Some(idx) = self.lte.find(c, &Some(e.ip.clone())) {
                    {
                        let rec = &mut self.lte.servers[idx].1;
                        if rec.flaky {
                            lte_pool.2 += 1;
                        } else {
                            match rec.last.as_deref() {
                                Some("G") => lte_pool.0 += 1,
                                Some("R") => lte_pool.1 += 1,
                                _ => {}
                            }
                        }
                    }
                    if py_truthy(c.get("proto").unwrap_or(&Value::Null)) {
                        let proto =
                            proto_from_text(&py_str_or(c.get("proto").unwrap_or(&Value::Null)));
                        self.lte.servers[idx].1.proto = proto;
                    }
                    self.lte.servers[idx].1.cc = Some(cc.clone());
                    if state_feat_enabled() {
                        let mut merged = self.lte.servers[idx].1.feat.clone();
                        for (k, v) in features_of(c) {
                            upsert(&mut merged, k, v);
                        }
                        self.lte.servers[idx].1.feat = merged;
                    }
                }
            }
            if !stats.iter().any(|(k, _)| *k == cc) {
                stats.push((cc.clone(), CcStat::default()));
            }
            let entry = stats.iter_mut().find(|(k, _)| *k == cc).unwrap();
            entry.1.n += 1;
            if e.rkn {
                entry.1.rkn += 1;
                rkn_total += 1;
                if self.flagged.len() < RKN_FLAGGED_MAX {
                    let mut d = Map::new();
                    d.insert("ip".into(), Value::String(e.ip.clone()));
                    d.insert("country".into(), Value::String(cc.clone()));
                    d.insert(
                        "asn".into(),
                        e.asn.map(Value::from).unwrap_or(Value::Null),
                    );
                    let name = py_or_str(&[c.get("display_name").unwrap_or(&Value::Null)]);
                    d.insert("name".into(), Value::String(name));
                    self.flagged.push(Value::Object(d));
                }
            }
            if e.tspu > 0.0 {
                entry.1.tspu += 1;
            }
            let r = c
                .get("raw")
                .and_then(Value::as_str)
                .and_then(|raw| ratios.get(raw))
                .and_then(py_float);
            if let Some(r) = r {
                entry.1.probe.push(r);
            }
        }

        self.pinned.clear();
        self.night.clear();
        if self.lte.ok {
            self.lte.compute_priors();
        }

        self.compute_ru_mode();

        if self.lte.ok {
            for c in configs {
                let dn = c.get("display_name").unwrap_or(&Value::Null);
                let rk = c.get("remark").unwrap_or(&Value::Null);
                let name = if py_truthy(dn) {
                    py_str_val(dn)
                } else if py_truthy(rk) {
                    py_str_val(rk)
                } else {
                    "VPN".to_string()
                };
                if self.is_lte_pinned(c) {
                    self.pinned.push(name.clone());
                }
                if self.is_night_survivor(c) {
                    self.night.push(name);
                }
            }
        }

        if total > 0
            && self.rkn.count > 0
            && rkn_total as f64 / total as f64 > RKN_EXCLUDE_MAX_SHARE
        {
            self.exclude_active = false;
            log(&format!(
                "ВНИМАНИЕ: в списках РКН {} из {} серверов ({}%), это больше порога {}%: списки похожи на слишком широкие, серверы НЕ исключаются, остаётся только штраф",
                rkn_total,
                total,
                py_round_i(100.0 * rkn_total as f64 / total as f64),
                py_round_i(100.0 * RKN_EXCLUDE_MAX_SHARE)
            ));
        }
        if total > 0 && self.rkn.count > 0 && rkn_total as f64 / total as f64 > RKN_MAX_SHARE {
            self.rkn_penalty = RKN_SOFT_PENALTY_MS;
            log(&format!(
                "ВНИМАНИЕ: в списках РКН {} из {} серверов ({}%), это слишком много; штраф смягчён до {} мс",
                rkn_total,
                total,
                py_round_i(100.0 * rkn_total as f64 / total as f64),
                RKN_SOFT_PENALTY_MS
            ));
        }

        let use_rkn = self.rkn.count > 0;
        let use_tspu = !self.tspu.is_empty();
        let eligible: Vec<&(String, CcStat)> = stats
            .iter()
            .filter(|(_, s)| s.n >= COUNTRY_MIN_SERVERS as i64)
            .collect();
        let probe_means: Vec<f64> = eligible
            .iter()
            .filter(|(_, s)| s.probe.len() >= COUNTRY_MIN_PROBED)
            .map(|(_, s)| py_mean(&s.probe))
            .collect();
        let use_probe = probe_means.len() >= 2;
        let median_probe = if use_probe {
            Some(py_median(probe_means.clone()))
        } else {
            None
        };

        let mut quality: Vec<(String, f64)> = Vec::new();
        for (cc, s) in &eligible {
            let mut comps: Vec<(f64, f64)> = Vec::new();
            if use_probe {
                let pm = if s.probe.len() >= COUNTRY_MIN_PROBED {
                    py_mean(&s.probe)
                } else {
                    median_probe.unwrap_or(0.0)
                };
                comps.push((COUNTRY_W_PROBE, pm));
            }
            if use_rkn {
                comps.push((COUNTRY_W_RKN, 1.0 - s.rkn as f64 / s.n as f64));
            }
            if use_tspu {
                comps.push((COUNTRY_W_TSPU, 1.0 - s.tspu as f64 / s.n as f64));
            }
            if !comps.is_empty() {
                let wsum: f64 = comps.iter().map(|(w, _)| w).sum();
                let acc: f64 = comps.iter().map(|(w, v)| w * v).sum();
                quality.push((cc.clone(), acc / wsum));
            }
        }
        let median_q = if quality.len() >= 3 {
            Some(py_median(quality.iter().map(|(_, q)| *q).collect()))
        } else {
            None
        };

        self.country.clear();
        for (cc, s) in &stats {
            let q = quality.iter().find(|(k, _)| k == cc).map(|(_, q)| *q);
            let mut bonus = 0.0f64;
            if let (Some(qv), Some(mq)) = (q, median_q) {
                bonus = ((qv - mq) * COUNTRY_SPAN_MS)
                    .max(-COUNTRY_BONUS_MAX_MS)
                    .min(COUNTRY_BONUS_MAX_MS);
            }
            self.country.push((
                cc.clone(),
                CountryStat {
                    servers: s.n,
                    probed: s.probe.len(),
                    probe_mean: if s.probe.is_empty() {
                        None
                    } else {
                        Some(py_round_n(py_mean(&s.probe), 3))
                    },
                    rkn_share: py_round_n(s.rkn as f64 / s.n as f64, 3),
                    tspu_share: py_round_n(s.tspu as f64 / s.n as f64, 3),
                    quality: q.map(|qv| py_round_n(qv, 3)),
                    bonus_ms: py_round_n(bonus, 1),
                },
            ));
        }
        self.totals = (total, rkn_total, stats.iter().map(|(_, s)| s.tspu).sum());
        self.lte_pool = lte_pool;
    }

    // --- отчёты ---
    fn print_summary(&self) {
        let (ts, tr, tt) = self.totals;
        let src = if self.rkn_sources.is_empty() {
            "списков нет".to_string()
        } else {
            self.rkn_sources
                .iter()
                .map(|(k, v)| format!("{}: {}", k, v))
                .collect::<Vec<_>>()
                .join(", ")
        };
        log(&format!(
            "Сигналы: списки РКН ({}), диапазонов после слияния {}; сетей ТСПУ в файле {}.",
            src, self.rkn.count, self.tspu.len()
        ));
        log(&format!(
            "Сигналы: из {} серверов пула в списках РКН {} (штраф {} мс), в ТСПУ-сетях {}.",
            ts, tr, self.rkn_penalty, tt
        ));
        self.print_lte();
        let mut ranked: Vec<&(String, CountryStat)> = self
            .country
            .iter()
            .filter(|(_, v)| v.quality.is_some())
            .collect();
        ranked.sort_by(|a, b| {
            b.1.bonus_ms
                .partial_cmp(&a.1.bonus_ms)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        if !ranked.is_empty() {
            log("::group::Приоритет стран (бонус в мс, качество 0..1)");
            for (cc, v) in ranked {
                log(&format!(
                    "{}: бонус {:+.1} мс, качество {:.2}, серверов {}, проверено из РФ {}, в РКН {}%, в ТСПУ-сетях {}%",
                    cc,
                    v.bonus_ms,
                    v.quality.unwrap_or(0.0),
                    v.servers,
                    v.probed,
                    py_round_i(100.0 * v.rkn_share),
                    py_round_i(100.0 * v.tspu_share)
                ));
            }
            log("::endgroup::");
        } else {
            log("Приоритет стран: данных пока мало, бонусов нет.");
        }
    }

    fn print_ru_mode(&self) {
        let rs = &self.ru_stats;
        if rs.is_empty() {
            return;
        }
        if rs.get("mode").and_then(Value::as_str) == Some("off") {
            return;
        }
        if rs.get("error").is_some() {
            return;
        }
        let mode = rs.get("mode").map(py_str_val).unwrap_or_default();
        let boost_ms = rs.get("boost_ms").and_then(py_float).unwrap_or(0.0);
        let gi = |k: &str| -> i64 { rs.get(k).and_then(Value::as_i64).unwrap_or(0) };
        if rs.get("known").map(py_truthy).unwrap_or(false) {
            log(&format!(
                "Режим белых списков ({}): на LTE за {} дн. российских серверов зелёных {} из {}, зарубежных {} из {}; бонус российским серверам {} мс, исключение по спискам РКН для российских {}.",
                mode,
                RU_MODE_FRESH_DAYS as i64,
                gi("ru_green"),
                gi("ru_total"),
                gi("foreign_green"),
                gi("foreign_total"),
                py_round_i(boost_ms),
                if rs.get("exempt_rkn").map(py_truthy).unwrap_or(false) {
                    "выключено"
                } else {
                    "действует"
                }
            ));
        } else {
            log(&format!(
                "Режим белых списков ({}): замеров мало (российских {}, нужно {}; зарубежных {}, нужно {}), бонус российским серверам {} мс.",
                mode,
                gi("ru_total"),
                RU_MODE_MIN_RU,
                gi("foreign_total"),
                RU_MODE_MIN_FOREIGN,
                py_round_i(boost_ms)
            ));
        }
    }

    fn print_features(&self) {
        if !state_feat_enabled() {
            return;
        }
        let lte = &self.lte;
        if lte.feat_stats.is_empty() || lte.feat_share.is_none() {
            log("Признаки серверов: пока нет замеров с известными признаками (они берутся из ссылок серверов пула и из описаний новых замеров).");
            return;
        }
        let feat_share = lte.feat_share.unwrap_or(0.0);
        log(&format!(
            "Признаки серверов: решающих замеров с признаками {}, зелёных среди них {}%; значения с {} и более замерами меняют оценку серверов без замера (до {} мс).",
            lte.feat_n,
            py_round_i(100.0 * feat_share),
            FEAT_MIN_N,
            FEAT_MAX_MS as i64
        ));
        let mut rows: Vec<&((String, String), [i64; 2])> = lte
            .feat_stats
            .iter()
            .filter(|(_, cell)| cell[1] >= FEAT_LOG_MIN_N as i64)
            .collect();
        rows.sort_by(|a, b| {
            let (ka, va) = &a.0;
            let (kb, vb) = &b.0;
            b.1[1]
                .cmp(&a.1[1])
                .then_with(|| ka.cmp(kb))
                .then_with(|| va.cmp(vb))
        });
        if rows.is_empty() {
            return;
        }
        log(&format!(
            "::group::Признаки серверов на LTE (зелёных из замеренных; влияют при {}+ замерах)",
            FEAT_MIN_N
        ));
        for ((k, v), cell) in rows.iter().take(FEAT_LOG_MAX_ROWS) {
            let (g, n) = (cell[0], cell[1]);
            let mut mark = String::new();
            if n >= FEAT_MIN_N {
                let share = (g as f64 + FEAT_PRIOR * feat_share) / (n as f64 + FEAT_PRIOR);
                let ms = (feat_share - share) * FEAT_SPAN_MS;
                if ms.abs() >= 1.0 {
                    mark = format!(
                        " -> {} {} мс",
                        if ms < 0.0 { "бонус" } else { "штраф" },
                        py_round_i(ms.abs())
                    );
                }
            }
            log(&format!("{}={}: {} из {}{}", k, v, g, n, mark));
        }
        log("::endgroup::");
    }

    fn print_lte(&self) {
        if !self.lte.ok {
            return;
        }
        let (pg, pr, pf) = self.lte_pool;
        log(&format!(
            "Замеры LTE: серверов в замерах {}, сетей с данными {}; в текущем пуле: зелёных {}, красных {}, мигающих {} (бонус до {} мс, штраф до {} мс, умножаются на свежесть замера; для серверов без замера эффект до {} мс).",
            self.lte.servers.len(),
            self.lte.asn.len(),
            pg,
            pr,
            pf,
            LTE_SERVER_GREEN_BONUS_MS,
            LTE_SERVER_RED_PENALTY_MS,
            LTE_UNMEASURED_CAP_MS as i64
        ));
        self.print_ru_mode();
        log(&format!(
            "Замеры LTE: закреплено вверху подписок (зелёные на LTE не старше {} дн.): {}.",
            LTE_PIN_DAYS as i64,
            self.pinned.len()
        ));
        if !self.pinned.is_empty() {
            log("::group::Закреплённые серверы (зелёные на LTE)");
            for name in &self.pinned {
                log(name);
            }
            log("::endgroup::");
        }
        log(&format!(
            "Замеры LTE: ночных выживших (зелёные с {:02}:00 до {:02}:00 по Москве, не старше {} дн.): {}; красные ночные замеры не считаются.",
            LTE_NIGHT_START,
            LTE_NIGHT_END,
            LTE_NIGHT_GREEN_DAYS as i64,
            self.night.len()
        ));
        if !self.lte.proto_stats.is_empty() {
            let share = match self.lte.overall_share {
                Some(s) => format!("{}%", py_round_i(100.0 * s)),
                None => "?".to_string(),
            };
            let mut protos: Vec<&(String, [i64; 2])> = self.lte.proto_stats.iter().collect();
            protos.sort_by(|a, b| b.1[1].cmp(&a.1[1]));
            let mut parts: Vec<String> = Vec::new();
            for (proto, st) in protos {
                let (g, n) = (st[0], st[1]);
                let mut mark = String::new();
                if n >= LTE_PROTO_MIN_N {
                    let sh = g as f64 / n as f64;
                    if sh <= LTE_PROTO_DEAD_SHARE {
                        mark = format!(
                            " (почти не работает, штраф {} мс)",
                            LTE_PROTO_DEAD_PENALTY_MS as i64
                        );
                    } else if sh >= LTE_PROTO_GOOD_SHARE {
                        mark = format!(
                            " (работает хорошо, бонус {} мс)",
                            LTE_PROTO_GOOD_BONUS_MS as i64
                        );
                    }
                }
                parts.push(format!("{} {} из {}{}", proto, g, n, mark));
            }
            log(&format!(
                "Замеры LTE по протоколам (свежие, за {} дн., зелёных всего {}): {}.",
                LTE_STATS_DAYS as i64,
                share,
                parts.join("; ")
            ));
        }
        self.print_features();
        let mut groups: Vec<(&str, i64, i64)> = vec![
            ("в списках РКН", 0, 0),
            ("в ТСПУ-сетях", 0, 0),
            ("в остальных", 0, 0),
        ];
        for (_key, rec) in &self.lte.servers {
            if rec.flaky || !matches!(rec.last.as_deref(), Some("G") | Some("R")) {
                continue;
            }
            let in_rkn = match &rec.ip {
                Some(ip) => !ip.is_empty() && self.rkn.count > 0 && self.rkn.contains(ip),
                None => false,
            };
            let in_tspu = match rec.asn {
                Some(a) => self.tspu.contains_key(&a),
                None => false,
            };
            let gi = if in_rkn {
                0
            } else if in_tspu {
                1
            } else {
                2
            };
            groups[gi].2 += 1;
            if rec.last.as_deref() == Some("G") {
                groups[gi].1 += 1;
            }
        }
        let parts: Vec<String> = groups
            .iter()
            .map(|(k, g, t)| format!("{}: зелёных {} из {}", k, g, t))
            .collect();
        log(&format!(
            "Проверка слоёв по замерам LTE (замеренные серверы): {}. Если у РКН или ТСПУ доля зелёных не ниже, чем у остальных, слой надо ослабить.",
            parts.join("; ")
        ));
    }

    fn group_stats(&mut self, group: &[&Map<String, Value>]) -> (i64, i64) {
        let mut rkn = 0i64;
        let mut tspu = 0i64;
        for c in group {
            if self.is_rkn(c) {
                rkn += 1;
            }
            if self.evaluate(c).tspu > 0.0 {
                tspu += 1;
            }
        }
        (rkn, tspu)
    }

    /// Пишет объединённый список подсетей РКН в rkn_list_file (только если изменился).
    /// Возвращает число строк в файле или 0.
    fn save_rkn_list(&self) -> i64 {
        if !RKN_SAVE_LIST || self.rkn.count == 0 {
            return 0;
        }
        match self.save_rkn_list_inner() {
            Ok(n) => n,
            Err(e) => {
                log(&format!("Список РКН не сохранён ({})", e));
                0
            }
        }
    }

    fn save_rkn_list_inner(&self) -> Result<i64, String> {
        let lines = self.rkn.cidr_lines();
        if lines.len() as i64 > RKN_SAVE_MAX_LINES {
            log(&format!(
                "Список РКН не сохранён в репозиторий: {} строк (предел {})",
                lines.len(),
                RKN_SAVE_MAX_LINES
            ));
            return Ok(0);
        }
        let names: Vec<&str> = RKN_SOURCES.iter().map(|(n, _)| *n).collect();
        let header = vec![
            format!(
                "# Подсети и адреса, заблокированные РКН (объединённые списки antifilter: {}).",
                names.join(", ")
            ),
            "# Файл создаёт scripts/net_signals.py, вручную не править. Только IPv4, по одной подсети в строке.".to_string(),
        ];
        let mut all = header;
        all.extend(lines.iter().cloned());
        let text = format!("{}\n", all.join("\n"));
        if let Ok(existing) = fs::read_to_string(&self.state.rkn_list_file) {
            if existing == text {
                return Ok(lines.len() as i64);
            }
        }
        if let Some(parent) = self.state.rkn_list_file.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(&self.state.rkn_list_file, text).map_err(|e| format!("{}", e))?;
        log(&format!(
            "Список РКН сохранён: data/rkn_blocked_cidr.txt ({} строк)",
            lines.len()
        ));
        Ok(lines.len() as i64)
    }

    /// Таблица признаков для network_signals.json: «признак=значение» -> [зелёных, всего].
    fn feature_report(&self) -> Map<String, Value> {
        let mut rows: Vec<&((String, String), [i64; 2])> = self.lte.feat_stats.iter().collect();
        rows.sort_by(|a, b| {
            let (ka, va) = &a.0;
            let (kb, vb) = &b.0;
            b.1[1]
                .cmp(&a.1[1])
                .then_with(|| ka.cmp(kb))
                .then_with(|| va.cmp(vb))
        });
        let mut out = Map::new();
        for ((k, v), cell) in rows.iter().take(FEAT_REPORT_MAX_ROWS) {
            out.insert(
                format!("{}={}", k, v),
                Value::Array(vec![Value::from(cell[0]), Value::from(cell[1])]),
            );
        }
        out
    }

    fn country_json(&self) -> Map<String, Value> {
        let mut ranked: Vec<(String, CountryStat)> = self.country.clone();
        ranked.sort_by(|a, b| {
            b.1.bonus_ms
                .partial_cmp(&a.1.bonus_ms)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let mut countries = Map::new();
        for (cc, v) in ranked {
            let mut d = Map::new();
            d.insert("servers".into(), Value::from(v.servers));
            d.insert("probed".into(), Value::from(v.probed as i64));
            d.insert(
                "probe_mean".into(),
                v.probe_mean.map(Value::from).unwrap_or(Value::Null),
            );
            d.insert("rkn_share".into(), Value::from(v.rkn_share));
            d.insert("tspu_share".into(), Value::from(v.tspu_share));
            d.insert(
                "quality".into(),
                v.quality.map(Value::from).unwrap_or(Value::Null),
            );
            d.insert("bonus_ms".into(), Value::from(v.bonus_ms));
            countries.insert(cc, Value::Object(d));
        }
        countries
    }

    /// Пишет country_priority.json и рядом network_signals.json со всеми сигналами.
    fn write_country_report(&mut self, path: &Path) {
        let updated = strftime_utc();
        let countries = self.country_json();
        let (ts, tr, tt) = self.totals;
        let list_lines = self.save_rkn_list();
        let mut data = Map::new();
        data.insert("updated_utc".into(), Value::String(updated.clone()));
        data.insert("rkn_ranges".into(), Value::from(self.rkn.count as i64));
        data.insert("rkn_penalty_ms".into(), Value::from(self.rkn_penalty));
        data.insert(
            "tspu_asn_count".into(),
            Value::from(self.tspu.len() as i64),
        );
        data.insert("countries".into(), Value::Object(countries.clone()));
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Err(e) = fs::write(path, dump_py(&Value::Object(data), 1, 0)) {
            log(&format!("Приоритет стран: файл не записан ({})", e));
            return;
        }
        let mut rkn_obj = Map::new();
        let mut sources = Map::new();
        for (k, v) in &self.rkn_sources {
            sources.insert(k.clone(), Value::from(*v));
        }
        rkn_obj.insert("sources".into(), Value::Object(sources));
        rkn_obj.insert("ranges".into(), Value::from(self.rkn.count as i64));
        rkn_obj.insert("penalty_ms".into(), Value::from(self.rkn_penalty));
        rkn_obj.insert("pool_total".into(), Value::from(ts));
        rkn_obj.insert("pool_flagged".into(), Value::from(tr));
        rkn_obj.insert(
            "flagged_servers".into(),
            Value::Array(self.flagged.clone()),
        );
        rkn_obj.insert(
            "list_file".into(),
            Value::String(if list_lines > 0 {
                "data/rkn_blocked_cidr.txt".to_string()
            } else {
                String::new()
            }),
        );
        rkn_obj.insert("list_lines".into(), Value::from(list_lines));

        let mut tspu_obj = Map::new();
        tspu_obj.insert("asn_count".into(), Value::from(self.tspu.len() as i64));
        tspu_obj.insert("pool_flagged".into(), Value::from(tt));
        let mut asn_obj = Map::new();
        for (k, v) in &self.tspu {
            let mut d = Map::new();
            d.insert("name".into(), Value::String(v.name.clone()));
            d.insert("penalty".into(), Value::from(v.penalty));
            asn_obj.insert(k.to_string(), Value::Object(d));
        }
        tspu_obj.insert("asn".into(), Value::Object(asn_obj));

        let mut lte_obj = Map::new();
        lte_obj.insert("ok".into(), Value::Bool(self.lte.ok));
        lte_obj.insert(
            "servers_measured".into(),
            Value::from(self.lte.servers.len() as i64),
        );
        lte_obj.insert("networks".into(), Value::from(self.lte.asn.len() as i64));
        lte_obj.insert("pool_green".into(), Value::from(self.lte_pool.0));
        lte_obj.insert("pool_red".into(), Value::from(self.lte_pool.1));
        lte_obj.insert("pool_flaky".into(), Value::from(self.lte_pool.2));
        lte_obj.insert("pinned".into(), Value::from(self.pinned.len() as i64));
        lte_obj.insert(
            "night_survivors".into(),
            Value::from(self.night.len() as i64),
        );
        let mut protos = Map::new();
        for (k, st) in &self.lte.proto_stats {
            let mut d = Map::new();
            d.insert("g".into(), Value::from(st[0]));
            d.insert("n".into(), Value::from(st[1]));
            protos.insert(k.clone(), Value::Object(d));
        }
        lte_obj.insert("protocols".into(), Value::Object(protos));
        lte_obj.insert("features".into(), Value::Object(self.feature_report()));
        lte_obj.insert("features_measured".into(), Value::from(self.lte.feat_n));
        lte_obj.insert(
            "server_bonus_ms".into(),
            Value::from(LTE_SERVER_GREEN_BONUS_MS),
        );
        lte_obj.insert(
            "server_penalty_ms".into(),
            Value::from(LTE_SERVER_RED_PENALTY_MS),
        );
        lte_obj.insert(
            "network_max_ms".into(),
            Value::from(LTE_ASN_MAX_MS as i64),
        );
        lte_obj.insert("ru_mode".into(), Value::Object(self.ru_stats.clone()));

        let mut full = Map::new();
        full.insert("updated_utc".into(), Value::String(updated));
        full.insert("rkn".into(), Value::Object(rkn_obj));
        full.insert("tspu".into(), Value::Object(tspu_obj));
        full.insert("countries".into(), Value::Object(countries));
        full.insert("lte".into(), Value::Object(lte_obj));

        let out = match path.parent() {
            Some(p) => p.join("network_signals.json"),
            None => PathBuf::from("network_signals.json"),
        };
        if let Err(e) = fs::write(&out, dump_py(&Value::Object(full), 1, 0)) {
            log(&format!(
                "Сводка сигналов (network_signals.json) не записана ({})",
                e
            ));
        }
    }
}

// =====================================================================
//                        драйвер паритета (main)
// =====================================================================

fn read_json_path(path: &str) -> Option<Value> {
    match fs::read_to_string(path) {
        Ok(t) => serde_json::from_str::<Value>(&t).ok(),
        Err(_) => None,
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 10 {
        eprintln!("использование: net_signals <cache_dir> <tspu_file> <lte_file> <lte_cache> <rkn_list_file> <asn_info.json> <configs.json> <ratios.json> <out_country.json>");
        std::process::exit(2);
    }
    // NET_SIGNALS_FIXTURES: JSON {url: тело, "__dns__": {host: ip}, "__lookup__": {ip: {...}}}
    // Если переменная задана, но файла нет — работаем с пустой картой фикстур
    // (как Python-драйвер: скачивание всегда падает с "нет фиксатуры: url").
    let fixtures: Option<Map<String, Value>> = match env::var("NET_SIGNALS_FIXTURES") {
        Ok(p) => fs::read_to_string(&p)
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .and_then(|v| v.as_object().cloned())
            .or_else(|| Some(Map::new())),
        Err(_) => None,
    };
    let ru_mode = env::var("NET_SIGNALS_RU_MODE").unwrap_or_else(|_| "auto".to_string());
    let feat_enabled = match env::var("NET_SIGNALS_FEAT_ENABLED") {
        Ok(s) => s != "0",
        Err(_) => true,
    };
    set_feat_enabled(feat_enabled);
    let state = State {
        fixtures,
        cache_dir: PathBuf::from(&args[1]),
        tspu_file: PathBuf::from(&args[2]),
        lte_file: PathBuf::from(&args[3]),
        lte_cache: PathBuf::from(&args[4]),
        rkn_list_file: PathBuf::from(&args[5]),
        ru_mode,
        feat_enabled,
    };

    refresh_rkn(&state);

    let asn_info: Map<String, Value> = match read_json_path(&args[6]) {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };
    let mut sig = Signals::new(&state, asn_info);

    let configs_raw = read_json_path(&args[7]).unwrap_or(Value::Array(Vec::new()));
    let mut configs: Vec<Map<String, Value>> = Vec::new();
    if let Value::Array(items) = &configs_raw {
        for it in items {
            if let Value::Object(m) = it {
                configs.push(m.clone());
            }
        }
    }
    let ratios: Map<String, Value> = match read_json_path(&args[8]) {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };

    let cfg_refs: Vec<&Map<String, Value>> = configs.iter().collect();
    sig.prepare(&cfg_refs, &ratios);
    sig.print_summary();

    for (i, c) in configs.iter().enumerate() {
        let e = sig.evaluate(c);
        let asn_s = match e.asn {
            Some(a) => a.to_string(),
            None => "None".to_string(),
        };
        println!(
            "EVAL|{}|ip={}|asn={}|rkn={}|tspu={}|tspu_name={}",
            i,
            e.ip,
            asn_s,
            py_bool(e.rkn),
            py_f64(e.tspu),
            e.tspu_name
        );
        let pen = sig.penalty_ms(c);
        let lms = sig.lte_ms(c);
        let rms = sig.ru_ms(c);
        let cb = sig.country_bonus_ms(c);
        let adj = (pen + lms) + rms - cb;
        println!(
            "ADJ|{}|adjust={}|penalty={}|lte={}|ru={}|cb={}",
            i,
            py_f64(adj),
            py_f64(pen),
            py_f64(lms),
            py_f64(rms),
            py_f64(cb)
        );
        let dead = sig.lte.is_dead(c, &Some(e.ip));
        println!(
            "FLAGS|{}|rkn={}|blocked={}|pinned={}|night={}|dead={}",
            i,
            py_bool(e.rkn),
            py_bool(sig.blocked(c)),
            py_bool(sig.is_lte_pinned(c)),
            py_bool(sig.is_night_survivor(c)),
            py_bool(dead)
        );
    }

    let cfg_refs: Vec<&Map<String, Value>> = configs.iter().collect();
    let (keep, dropped) = sig.drop_blocked(&cfg_refs);
    let kept: Vec<&Map<String, Value>> = keep.iter().map(|&i| &configs[i]).collect();
    let (keep2, dropped2) = sig.drop_lte_dead(&kept);
    println!(
        "DROP|keep={}|dropped={}|keep_lte={}|dropped_lte={}",
        keep.len(),
        dropped.len(),
        keep2.len(),
        dropped2.len()
    );

    sig.write_country_report(Path::new(&args[9]));
}
