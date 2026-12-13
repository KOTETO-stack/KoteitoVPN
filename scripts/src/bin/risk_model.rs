// risk_model.py — порт версии 2: ИИ-оценка риска блокировки серверов.
// Логистическая регрессия (градиентный спуск) + признаковой вектор 1:1 с Python.
// Аргументы (для паритет-драйвера): <root> <out_dir> <data_dir>.
//
// Примечание: ИИ-отчёт (Cloudflare/Groq) и Telegram требуют HTTPS; без TLS-крейтов
// эти вызовы печатают ошибку и пропускаются (скрипт никогда не роняет сборку).

use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

// ---------- константы (1:1 с Python) ----------

const EPOCHS: usize = 400;
const LR: f64 = 0.2;
const HIGH_RISK: i64 = 70;
const ALERT_SHARE: f64 = 0.15;

const FEATURES: [&str; 14] = [
    "reality", "tls", "plain", "ws", "grpc", "xhttp", "hy2", "insecure",
    "port_http", "port_exotic", "asn_rkn", "tspu", "sni_blocked", "hosting",
];

const TLS_PORTS: [i64; 6] = [443, 8443, 2053, 2083, 2087, 2096];
const HTTP_PORTS: [i64; 7] = [80, 8080, 2052, 2082, 2086, 2095, 8880];

const BLOCKED_SNI_HOSTS: [&str; 8] = [
    "youtube.com", "www.youtube.com", "googlevideo.com", "instagram.com",
    "facebook.com", "twitter.com", "x.com", "tiktok.com",
];

// Используется в Wave 7 (реальные HTTPS-запросы к Groq); сейчас путь ИИ — заглушка.
#[allow(dead_code)]
const GROQ_MODEL: &str = "llama-3.3-70b-versatile";
const CF_MODELS: [&str; 2] = [
    "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
    "@cf/meta/llama-3.1-8b-instruct",
];

// ---------- py-хелперы ----------

/// repr(float) в стиле Python (shortest roundtrip; экспонента от -4 и 16).
fn py_repr_f64(x: f64) -> String {
    if x.is_nan() {
        return "nan".into();
    }
    if x.is_infinite() {
        return if x > 0.0 { "inf" } else { "-inf" }.into();
    }
    if x == 0.0 {
        return if x.is_sign_negative() { "-0.0" } else { "0.0" }.into();
    }
    let sci = format!("{:e}", x); // shortest: "d.dddde±X"
    let (mant, exp) = sci.split_once('e').unwrap();
    let e: i32 = exp.parse().unwrap_or(0);
    if e < -4 || e >= 16 {
        // научная запись: мантисса как есть (без ".0"), экспонента e±NN
        let sign = if e < 0 { '-' } else { '+' };
        format!("{}e{}{:02}", mant, sign, e.abs())
    } else {
        let neg = mant.starts_with('-');
        let digits: String = mant.chars().filter(|c| c.is_ascii_digit()).collect();
        let mut out = String::new();
        if neg {
            out.push('-');
        }
        if e >= 0 {
            let ip = (e as usize) + 1;
            if digits.len() > ip {
                out.push_str(&digits[..ip]);
                out.push('.');
                out.push_str(&digits[ip..]);
            } else {
                out.push_str(&digits);
                for _ in digits.len()..ip {
                    out.push('0');
                }
                out.push_str(".0");
            }
        } else {
            out.push_str("0.");
            for _ in 0..(-e - 1) {
                out.push('0');
            }
            out.push_str(&digits);
        }
        out
    }
}

fn json_str(v: &Value) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "null".into())
}

/// json.dump с ensure_ascii=False; числа через py_repr_f64 (repr float как в Python).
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
                    format!("{}{}: {}", inner, json_str(&Value::String(k.clone())), dump_py(val, indent, level + 1))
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
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if n.is_i64() && f.trunc() == f && f.abs() < 9.0e15 {
                    return n.to_string(); // int как int
                }
                py_repr_f64(f)
            } else {
                n.to_string()
            }
        }
        other => json_str(other),
    }
}

/// json.dump без indent (separators по умолчанию ", " / ": ").
fn dump_compact_py(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            if m.is_empty() {
                return "{}".to_string();
            }
            let parts: Vec<String> = m
                .iter()
                .map(|(k, val)| format!("{}: {}", json_str(&Value::String(k.clone())), dump_compact_py(val)))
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
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if n.is_i64() && f.trunc() == f && f.abs() < 9.0e15 {
                    return n.to_string();
                }
                py_repr_f64(f)
            } else {
                n.to_string()
            }
        }
        other => json_str(other),
    }
}

/// round(x, n) в стиле Python (банк-округление двоичного значения).
fn py_round_n(x: f64, n: usize) -> f64 {
    let s = format!("{:.*}", n, x);
    s.parse::<f64>().unwrap_or(x)
}

/// round(x) до int в стиле Python.
fn py_round_i(x: f64) -> i64 {
    let s = format!("{:.0}", x);
    s.parse::<i64>().unwrap_or(0)
}

fn read_json(path: &Path) -> Option<Value> {
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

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
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if n.is_i64() || (f.trunc() == f && f.abs() < 9.0e15 && n.is_u64()) {
                    return format!("{}", n);
                }
                py_repr_f64(f)
            } else {
                n.to_string()
            }
        }
        Value::String(s) => s.clone(),
        other => json_str(other),
    }
}

/// int(x) для значений замеров (числа/строки); некорректное -> 0.
fn py_int_of(v: &Value) -> i64 {
    match v {
        Value::Number(n) => n.as_f64().map(|f| f.trunc() as i64).unwrap_or(0),
        Value::String(s) => s.trim().parse::<i64>().unwrap_or(0),
        Value::Bool(b) => {
            if *b {
                1
            } else {
                0
            }
        }
        _ => 0,
    }
}

/// float(x or 0) для penalty ТСПУ: falsy -> 0.0; некорректная строка -> None (пропустить).
fn py_float_of(v: &Value) -> Option<f64> {
    match v {
        Value::Null => Some(0.0),
        Value::Number(n) => n.as_f64(),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        Value::String(s) => {
            if s.is_empty() {
                Some(0.0)
            } else {
                s.trim().parse::<f64>().ok()
            }
        }
        _ => None,
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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

/// datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC").
fn now_utc_str() -> String {
    let secs = now_secs();
    let days = (secs / 86400) as i64;
    let sod = secs % 86400;
    let (y, m, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02} {:02}:{:02} UTC", y, m, d, sod / 3600, (sod % 3600) / 60)
}

/// datetime.now(timezone.utc).strftime("%Y-%m-%d").
fn today_str() -> String {
    let secs = now_secs();
    let (y, m, d) = civil_from_days((secs / 86400) as i64);
    format!("{:04}-{:02}-{:02}", y, m, d)
}

// ---------- URL-хелперы (семантика urllib.parse 1:1) ----------

pub struct UrlParts {
    /// hostname (lowercase, без скобок) или None.
    pub host: Option<String>,
    /// Ok(None) — порта нет/пустой; Err — ValueError (некорректный/вне диапазона).
    pub port: Result<Option<i64>, ()>,
}

/// Разбор scheme://netloc как urllib.parse._hostinfo.
fn urlparse_parts(raw: &str) -> UrlParts {
    let i = match raw.find("://") {
        Some(i) => i,
        None => return UrlParts { host: None, port: Ok(None) },
    };
    let rest = &raw[i + 3..];
    let end = rest
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    let netloc = &rest[..end];
    let hostport = match netloc.rfind('@') {
        Some(j) => &netloc[j + 1..],
        None => netloc,
    };
    if hostport.is_empty() {
        return UrlParts { host: None, port: Ok(None) };
    }
    if let Some(st) = hostport.strip_prefix('[') {
        // bracketed IPv6
        return match st.find(']') {
            Some(j) => {
                let h = &st[..j];
                let r = &st[j + 1..];
                let p = r.strip_prefix(':');
                let port = match p {
                    None => Ok(None),
                    Some(ps) if ps.is_empty() => Ok(None),
                    Some(ps) => match parse_port(ps) {
                        Some(v) => Ok(Some(v)),
                        None => Err(()),
                    },
                };
                UrlParts { host: Some(h.to_lowercase()), port }
            }
            None => UrlParts { host: None, port: Ok(None) }, // Invalid IPv6 URL
        };
    }
    // Python: partition(':') по ПЕРВОМУ двоеточию
    let (host, portstr) = match hostport.find(':') {
        Some(j) => (&hostport[..j], Some(&hostport[j + 1..])),
        None => (hostport, None),
    };
    let port = match portstr {
        None => Ok(None),
        Some(p) if p.is_empty() => Ok(None),
        Some(p) => match parse_port(p) {
            Some(v) => Ok(Some(v)),
            None => Err(()),
        },
    };
    if host.is_empty() {
        return UrlParts { host: None, port };
    }
    UrlParts { host: Some(host.to_lowercase()), port }
}

/// int(portstr): только цифры, диапазон 0..=65535 (ведущие нули ок), иначе ValueError.
fn parse_port(p: &str) -> Option<i64> {
    if p.is_empty() || !p.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    match p.parse::<i64>() {
        Ok(v) if (0..=65535).contains(&v) => Some(v),
        _ => None,
    }
}

/// addr_key: "host:port" из ссылки или None.
fn addr_key(raw: &str) -> Option<String> {
    let parts = urlparse_parts(raw);
    let host = parts.host?;
    let port = parts.port.ok()?; // ValueError -> None
    let port = port?;
    Some(format!("{}:{}", host, port))
}

/// ip_of: хост, если он IPv4-литерал ([0-9.]+), иначе "".
fn ip_of(raw: &str) -> String {
    match urlparse_parts(raw).host {
        Some(h) => {
            if !h.is_empty() && h.bytes().all(|c| c.is_ascii_digit() || c == b'.') {
                h
            } else {
                String::new()
            }
        }
        None => String::new(),
    }
}

/// unquote_plus: '+' -> ' ', %XX -> байты, UTF-8 с заменой некорректных.
fn unquote_plus(s: &str) -> String {
    let mut bytes: Vec<u8> = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let hex = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                bytes.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < b.len() => {
                if let (Some(a), Some(c)) = (hex(b[i + 1]), hex(b[i + 2])) {
                    bytes.push(a * 16 + c);
                    i += 3;
                } else {
                    bytes.push(b'%');
                    i += 1;
                }
            }
            c => {
                bytes.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// parse_qs: ключи в порядке первого появления, пустые значения пропускаются.
fn parse_qs(query: &str) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = match part.find('=') {
            Some(j) => (&part[..j], &part[j + 1..]),
            None => continue, // нет '=' -> пара пропускается
        };
        if k.is_empty() {
            continue;
        }
        let val = unquote_plus(v);
        if val.is_empty() {
            continue; // keep_blank_values=False
        }
        let key = unquote_plus(k);
        match out.iter_mut().find(|(k2, _)| *k2 == key) {
            Some((_, list)) => list.push(val),
            None => out.push((key, vec![val])),
        }
    }
    out
}

/// sni_of: первый из sni/peer/servername, strip().lower().
fn sni_of(raw: &str) -> String {
    let query = match raw.find('?') {
        Some(i) => {
            let q = &raw[i + 1..];
            match q.find('#') {
                Some(j) => &q[..j],
                None => q,
            }
        }
        None => "",
    };
    let q = parse_qs(query);
    for key in ["sni", "peer", "servername"] {
        if let Some((_, list)) = q.iter().find(|(k, _)| k == key) {
            if let Some(v) = list.first() {
                return v.trim().to_lowercase();
            }
        }
    }
    String::new()
}

/// re.match(r"^([a-z0-9]+)://", raw) — только строчные.
fn scheme_of(raw: &str) -> String {
    match raw.find("://") {
        Some(i) if i > 0 => {
            let s = &raw[..i];
            if s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) {
                s.to_string()
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}

/// re.search(r"security=([a-z0-9]+)") -> группа lowercase.
fn sec_of(raw: &str) -> String {
    let pat = b"security=";
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i + pat.len() <= bytes.len() {
        if &bytes[i..i + pat.len()] == pat {
            let rest = &raw[i + pat.len()..];
            let end = rest
                .bytes()
                .position(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit()))
                .unwrap_or(rest.len());
            return rest[..end].to_lowercase();
        }
        i += 1;
    }
    String::new()
}

/// re.search(r"[?&]type=([a-z0-9]+)") -> группа lowercase.
fn type_of(raw: &str) -> String {
    let pat = b"type=";
    let bytes = raw.as_bytes();
    for i in 0..bytes.len() {
        if (bytes[i] == b'?' || bytes[i] == b'&')
            && i + pat.len() <= bytes.len()
            && &bytes[i + 1..i + 1 + pat.len()] == pat
        {
            let rest = &raw[i + 1 + pat.len()..];
            let end = rest
                .bytes()
                .position(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit()))
                .unwrap_or(rest.len());
            return rest[..end].to_lowercase();
        }
    }
    String::new()
}

/// Python str.lstrip("AS"): срезать слева символы 'A'/'S'.
fn lstrip_as(s: &str) -> String {
    let mut idx = 0;
    for c in s.chars() {
        if c == 'A' || c == 'S' {
            idx += 1;
        } else {
            break;
        }
    }
    s[idx..].to_string()
}

// ---------- загрузка данных ----------

/// Пул серверов: masked_configs.json, иначе output/raw_servers.txt.
fn load_pool(root: &Path, out_dir: &Path) -> Vec<Value> {
    let masked = read_json(&root.join("masked_configs.json"));
    if let Some(Value::Array(a)) = &masked {
        if !a.is_empty() {
            return a.clone();
        }
    }
    println!("masked_configs.json нет (риск-модель запущена до маскировки?) — читаю output/raw_servers.txt.");
    match fs::read_to_string(out_dir.join("raw_servers.txt")) {
        Ok(text) => text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|l| {
                let mut m = Map::new();
                m.insert("raw".into(), Value::String(l.to_string()));
                Value::Object(m)
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

type Labels = (
    HashSet<String>,
    HashMap<String, i64>,
    HashSet<String>,
    HashSet<String>,
);

/// Метки «заблокирован»: РКН-списки (rkn_seen), мёртвый probe, красный замер LTE.
fn load_labels(data_dir: &Path, out_dir: &Path) -> Labels {
    let mut rkn_ips: HashSet<String> = HashSet::new();
    let mut asn_hist: HashMap<String, i64> = HashMap::new();
    let seen = read_json(&data_dir.join("rkn_seen.json")).unwrap_or(Value::Null);
    if let Value::Object(m) = &seen {
        for (ip, info) in m.iter() {
            rkn_ips.insert(ip.to_lowercase());
            let asn_v = info.get("asn").cloned().unwrap_or(Value::String(String::new()));
            let empty_s = Value::String(String::new());
            let asn = py_str_val(if py_truthy(&asn_v) { &asn_v } else { &empty_s }).to_uppercase();
            if !asn.is_empty() {
                *asn_hist.entry(asn).or_insert(0) += 1;
            }
        }
    }
    let mut dead: HashSet<String> = HashSet::new();
    let probe = read_json(&out_dir.join("ru_probe.json")).unwrap_or(Value::Null);
    if let Value::Object(m) = &probe {
        for (key, r) in m.iter() {
            let total = py_int_of(r.get("total").unwrap_or(&Value::from(0)));
            let ok = py_int_of(r.get("ok").unwrap_or(&Value::from(0)));
            if total >= 2 && ok == 0 {
                dead.insert(key.to_lowercase());
            }
        }
    }
    let mut lte_red: HashSet<String> = HashSet::new();
    if let Ok(text) = fs::read_to_string(data_dir.join("lte_results_archive.txt")) {
        for line in text.lines() {
            let parts: Vec<&str> = line.trim().split(';').collect();
            if parts.len() >= 3 && (parts[1] == "R" || parts[1] == "X") && parts[2].contains(':') {
                lte_red.insert(parts[2].trim().to_lowercase());
            }
        }
    }
    (rkn_ips, asn_hist, dead, lte_red)
}

/// ASN-карта (host -> asn/hosting) и ТСПУ-штрафы (asn -> penalty).
fn load_context(out_dir: &Path) -> (Map<String, Value>, HashMap<String, f64>) {
    let asn_map = match read_json(&out_dir.join("asn_info.json")) {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };
    let mut tspu: HashMap<String, f64> = HashMap::new();
    let sig = read_json(&out_dir.join("network_signals.json")).unwrap_or(Value::Null);
    if let Value::Object(m) = &sig {
        if let Some(asn_m) = m
            .get("tspu")
            .and_then(|t| t.get("asn"))
            .and_then(Value::as_object)
        {
            for (asn, info) in asn_m.iter() {
                if let Some(p) = py_float_of(info.get("penalty").unwrap_or(&Value::from(0))) {
                    tspu.insert(asn.clone(), p);
                }
            }
        }
    }
    (asn_map, tspu)
}

// ---------- признаки, метки, модель ----------

/// Вектор признаков сервера (см. FEATURES), 1:1 с Python features_of.
fn features_of(
    c: &Value,
    asn_hist: &HashMap<String, i64>,
    tspu: &HashMap<String, f64>,
    asn_map: &Map<String, Value>,
) -> Vec<f64> {
    let raw = c.get("raw").and_then(Value::as_str).unwrap_or("");
    let scheme = scheme_of(raw);
    let sec = sec_of(raw);
    let tr = type_of(raw);
    let parts = urlparse_parts(raw);
    let host = parts.host.clone().unwrap_or_default();
    let port = parts.port.ok().flatten();

    let empty = Map::new();
    let info = asn_map.get(&host).filter(|v| py_truthy(v));
    let im = info.and_then(Value::as_object).unwrap_or(&empty);
    let asn_v = im.get("asn").cloned().unwrap_or(Value::String(String::new()));
    let empty_s = Value::String(String::new());
    let asn = py_str_val(if py_truthy(&asn_v) { &asn_v } else { &empty_s }).to_uppercase();

    let mut v = vec![0.0f64; FEATURES.len()];
    v[0] = if sec == "reality" { 1.0 } else { 0.0 };
    v[1] = if sec == "tls" { 1.0 } else { 0.0 };
    v[2] = if sec != "tls" && sec != "reality" { 1.0 } else { 0.0 };
    v[3] = if tr == "ws" { 1.0 } else { 0.0 };
    v[4] = if tr == "grpc" { 1.0 } else { 0.0 };
    v[5] = if tr == "xhttp" { 1.0 } else { 0.0 };
    v[6] = if scheme == "hysteria2" || scheme == "hy2" || scheme == "tuic" { 1.0 } else { 0.0 };
    v[7] = if raw.contains("allowInsecure=1") { 1.0 } else { 0.0 };
    if let Some(p) = port {
        if HTTP_PORTS.contains(&p) {
            v[8] = 1.0;
        } else if !TLS_PORTS.contains(&p) {
            v[9] = 1.0;
        }
    }
    let hist = asn_hist.get(&asn).copied().unwrap_or(0);
    v[10] = (hist as f64 / 10.0).min(1.0);
    let stripped = lstrip_as(&asn);
    let pen = match tspu.get(&stripped) {
        Some(p) => *p,
        None => tspu.get(&asn).copied().unwrap_or(0.0),
    };
    v[11] = (pen / 100.0).min(1.0);
    v[12] = if BLOCKED_SNI_HOSTS.contains(&sni_of(raw).as_str()) { 1.0 } else { 0.0 };
    v[13] = if py_truthy(im.get("hosting").unwrap_or(&Value::Null)) { 1.0 } else { 0.0 };
    v
}

/// Метка: IP в списках РКН, мёртвый probe, красный замер LTE.
fn label_of(raw: &str, rkn_ips: &HashSet<String>, dead: &HashSet<String>, lte_red: &HashSet<String>) -> i64 {
    let key = addr_key(raw);
    let ip = ip_of(raw);
    if rkn_ips.contains(&ip)
        || key.as_ref().map(|k| dead.contains(k)).unwrap_or(false)
        || key.as_ref().map(|k| lte_red.contains(k)).unwrap_or(false)
    {
        1
    } else {
        0
    }
}

/// Логистическая регрессия (GD). Возвращает (mean, std, w, b).
fn fit(x: &[Vec<f64>], y: &[i64]) -> (Vec<f64>, Vec<f64>, Vec<f64>, f64) {
    let n = x.len();
    let m = x[0].len();
    let mut mean = vec![0.0f64; m];
    for j in 0..m {
        let s: f64 = (0..n).map(|i| x[i][j]).sum();
        mean[j] = s / n as f64;
    }
    let mut std = vec![0.0f64; m];
    for j in 0..m {
        let var: f64 = (0..n).map(|i| (x[i][j] - mean[j]) * (x[i][j] - mean[j])).sum::<f64>() / n as f64;
        let sd = var.sqrt();
        std[j] = if sd == 0.0 { 1.0 } else { sd };
    }
    let xs: Vec<Vec<f64>> = (0..n)
        .map(|i| (0..m).map(|j| (x[i][j] - mean[j]) / std[j]).collect())
        .collect();
    let pos_raw: i64 = y.iter().sum();
    let pos = if pos_raw == 0 { 1i64 } else { pos_raw };
    let neg = n as i64 - pos_raw;
    let pw = ((neg as f64 / pos as f64).max(1.0)).min(5.0);
    let mut w = vec![0.0f64; m];
    let mut b = 0.0f64;
    for _ in 0..EPOCHS {
        let mut gw = vec![0.0f64; m];
        let mut gb = 0.0f64;
        for i in 0..n {
            let z = b + (0..m).map(|j| w[j] * xs[i][j]).sum::<f64>();
            let p = 1.0 / (1.0 + (-z.max(-30.0).min(30.0)).exp());
            let g = (y[i] as f64 - p) * if y[i] != 0 { pw } else { 1.0 };
            for j in 0..m {
                gw[j] += g * xs[i][j];
            }
            gb += g;
        }
        for j in 0..m {
            w[j] += LR * gw[j] / n as f64;
        }
        b += LR * gb / n as f64;
    }
    (mean, std, w, b)
}

fn predict(mean: &[f64], std: &[f64], w: &[f64], b: f64, v: &[f64]) -> f64 {
    let z = b + (0..w.len()).map(|j| w[j] * ((v[j] - mean[j]) / std[j])).sum::<f64>();
    1.0 / (1.0 + (-z.max(-30.0).min(30.0)).exp())
}

/// Площадь под ROC-кривой (на обучении).
fn auc(y: &[i64], p: &[f64]) -> f64 {
    let pos: Vec<f64> = (0..y.len()).filter(|i| y[*i] != 0).map(|i| p[i]).collect();
    let neg: Vec<f64> = (0..y.len()).filter(|i| y[*i] == 0).map(|i| p[i]).collect();
    if pos.is_empty() || neg.is_empty() {
        return 0.5;
    }
    let mut wins = 0.0f64;
    for a in &pos {
        for bq in &neg {
            if a > bq {
                wins += 1.0;
            } else if a == bq {
                wins += 0.5;
            }
        }
    }
    wins / (pos.len() * neg.len()) as f64
}

// ---------- ИИ-отчёт и тревога (HTTPS недоступен без TLS-крейтов) ----------

fn env_trim(key: &str) -> String {
    env::var(key).unwrap_or_default().trim().to_string()
}

/// Короткий ИИ-отчёт о паттернах блокировок. Cloudflare приоритетнее, Groq запасной.
fn ai_report(w: &[f64], _mean: &[f64], _std: &[f64], _scores: &[(String, (i64, i64))], n: usize, pos: i64) -> Option<String> {
    let cf_acc = env_trim("CF_ACCOUNT_ID");
    let cf_tok = env_trim("CF_API_TOKEN");
    let groq_key = env_trim("GROQ_API_KEY");
    if (cf_acc.is_empty() || cf_tok.is_empty()) && groq_key.is_empty() {
        println!("CF_ACCOUNT_ID/CF_API_TOKEN (или GROQ_API_KEY) не заданы — ИИ-комментарий пропущен (модель работает и без него).");
        return None;
    }
    let mut ranked: Vec<(usize, f64)> = w.iter().copied().enumerate().collect();
    ranked.sort_by(|a, b| b.1.abs().partial_cmp(&a.1.abs()).unwrap_or(std::cmp::Ordering::Equal));
    let ranked: Vec<(String, f64)> = ranked
        .into_iter()
        .take(8)
        .map(|(i, v)| (FEATURES[i].to_string(), v))
        .collect();
    let _lines = {
        let mut l: Vec<String> = vec!["Признаки и веса модели (мс-эквивалент важности):".into()];
        l.extend(ranked.iter().map(|(k, v)| format!("- {}: {:+.2}", k, v)));
        l.push(format!(
            "Обучено на {} серверах, заблокированных {} ({:.0}%).",
            n,
            pos,
            100.0 * pos as f64 / (n.max(1) as f64)
        ));
        l
    };
    if !cf_acc.is_empty() && !cf_tok.is_empty() {
        for model in CF_MODELS {
            let short = model.rsplit('/').next().unwrap_or(model);
            println!("Cloudflare Workers AI ({}): ошибка (HTTPS недоступен без TLS-крейтов).", short);
        }
    }
    if !groq_key.is_empty() {
        println!("Groq: ошибка запроса (HTTPS недоступен без TLS-крейтов), отчёт пропущен.");
    }
    None
}

fn send_telegram(_text: &str) {
    let token = env_trim("TELEGRAM_BOT_TOKEN");
    let chat_id = env_trim("TELEGRAM_CHAT_ID");
    if token.is_empty() || chat_id.is_empty() {
        return;
    }
    println!("Telegram: не отправлено (HTTPS недоступен без TLS-крейтов).");
}

/// Тревога «похоже на волну блокировок». Раз в сутки.
fn maybe_alert(scores: &[(String, (i64, i64))], pool_n: usize, data_dir: &Path) {
    let high = scores.iter().filter(|(_, r)| r.0 >= HIGH_RISK).count() as i64;
    let share = high as f64 / (pool_n.max(1) as f64);
    if share < ALERT_SHARE || pool_n < 30 {
        return;
    }
    let today = today_str();
    let state_path = data_dir.join("risk_alert_state.json");
    let state = read_json(&state_path).unwrap_or(Value::Null);
    if let Value::Object(m) = &state {
        if m.get("last_alert").and_then(Value::as_str) == Some(today.as_str()) {
            return;
        }
    }
    println!(
        "ВНИМАНИЕ: {:.0}% пула ({} из {}) с риском >= {} — похоже на волну блокировок.",
        100.0 * share,
        high,
        pool_n,
        HIGH_RISK
    );
    send_telegram(&format!(
        "⚠️ KoteitoVPN: {:.0}% пула ({} из {} серверов) с высоким риском блокировки (>= {}/100). Похоже на волну блокировок. Подробности: output/risk_scores.json",
        100.0 * share,
        high,
        pool_n,
        HIGH_RISK
    ));
    let mut m = Map::new();
    m.insert("last_alert".into(), Value::String(today));
    match fs::write(&state_path, dump_compact_py(&Value::Object(m))) {
        Ok(_) => {}
        Err(e) => println!("Состояние тревоги не записано: {}.", e),
    }
}

// ---------- запуск ----------

fn run(root: &Path, out_dir: &Path, data_dir: &Path) -> Result<(), String> {
    let started = now_secs();
    let pool = load_pool(root, out_dir);
    if pool.len() < 20 {
        println!("Пул слишком мал ({} серверов) — риск-модель не обучается.", pool.len());
        return Ok(());
    }
    let (rkn_ips, asn_hist, dead, lte_red) = load_labels(data_dir, out_dir);
    let (asn_map, tspu) = load_context(out_dir);

    let mut x: Vec<Vec<f64>> = Vec::new();
    let mut y: Vec<i64> = Vec::new();
    let mut keys: Vec<String> = Vec::new();
    for c in &pool {
        let raw = c.get("raw").and_then(Value::as_str).unwrap_or("");
        let key = match addr_key(raw) {
            Some(k) => k,
            None => continue,
        };
        if keys.contains(&key) {
            continue;
        }
        keys.push(key);
        x.push(features_of(c, &asn_hist, &tspu, &asn_map));
        y.push(label_of(raw, &rkn_ips, &dead, &lte_red));
    }

    let n = x.len();
    let pos: i64 = y.iter().sum();
    println!(
        "Риск-модель: серверов {}, заблокированных {} ({:.0}%), признаков {}.",
        n,
        pos,
        100.0 * pos as f64 / (n.max(1) as f64),
        FEATURES.len()
    );
    if n < 20 {
        println!("После разбора ссылок осталось мало данных — обучение пропущено.");
        return Ok(());
    }
    if pos == 0 || pos == n as i64 {
        println!(
            "Все метки одинаковые ({} из {}) — обучение пропущено, риски не выданы.",
            pos, n
        );
        return Ok(());
    }

    let (mean, std, w, b) = fit(&x, &y);
    let p: Vec<f64> = (0..n).map(|i| predict(&mean, &std, &w, b, &x[i])).collect();
    let q = auc(&y, &p);
    println!("Качество на истории (AUC): {:.2} (0.5 = угадывание, 1.0 = идеал).", q);

    // scores: порядок вставки = порядок keys
    let mut scores: Vec<(String, (i64, i64))> = Vec::new();
    for (i, key) in keys.iter().enumerate() {
        scores.push((key.clone(), (py_round_i(100.0 * p[i]), y[i])));
    }
    let high = scores.iter().filter(|(_, r)| r.0 >= HIGH_RISK).count();
    println!("Высокий риск (>= {}): {} серверов.", HIGH_RISK, high);
    let mut top: Vec<&(String, (i64, i64))> = scores.iter().collect();
    top.sort_by(|a, b| b.1 .0.cmp(&a.1 .0)); // stable, как sorted Python
    for item in top.iter().take(10) {
        let (risk, yy): (i64, i64) = item.1;
        println!(
            "  риск {:3}  {}{}",
            risk,
            item.0,
            if yy != 0 { "  [уже заблокирован]" } else { "" }
        );
    }

    // risk_weights.json (indent=1)
    let mut wj = Map::new();
    wj.insert("version".into(), Value::from(1));
    wj.insert("updated".into(), Value::String(now_utc_str()));
    wj.insert(
        "features".into(),
        Value::Array(FEATURES.iter().map(|f| Value::String(f.to_string())).collect()),
    );
    wj.insert("mean".into(), Value::Array(mean.iter().map(|f| serde_json::json!(f)).collect()));
    wj.insert("std".into(), Value::Array(std.iter().map(|f| serde_json::json!(f)).collect()));
    wj.insert("w".into(), Value::Array(w.iter().map(|f| serde_json::json!(f)).collect()));
    wj.insert("b".into(), serde_json::json!(b));
    wj.insert("trained_on".into(), Value::from(n as i64));
    wj.insert("positives".into(), Value::from(pos));
    wj.insert("auc".into(), serde_json::json!(py_round_n(q, 3)));
    if let Err(e) = fs::write(data_dir.join("risk_weights.json"), dump_py(&Value::Object(wj), 1, 0)) {
        println!("Веса не записаны: {}.", e);
    }

    // risk_scores.json (compact)
    let mut scores_m = Map::new();
    for (k, (risk, yy)) in &scores {
        let mut sm = Map::new();
        sm.insert("risk".into(), Value::from(*risk));
        sm.insert("y".into(), Value::from(*yy));
        scores_m.insert(k.clone(), Value::Object(sm));
    }
    let mut sj = Map::new();
    sj.insert("updated".into(), Value::String(now_utc_str()));
    sj.insert("model".into(), Value::String("logreg-v1".into()));
    sj.insert("trained_on".into(), Value::from(n as i64));
    sj.insert("positives".into(), Value::from(pos));
    sj.insert("auc".into(), serde_json::json!(py_round_n(q, 3)));
    sj.insert("scores".into(), Value::Object(scores_m));
    if let Err(e) = fs::write(out_dir.join("risk_scores.json"), dump_compact_py(&Value::Object(sj))) {
        println!("Оценки не записаны: {}.", e);
    }

    let report = ai_report(&w, &mean, &std, &scores, n, pos);
    if let Some(rep) = report {
        let text = format!("Обновлено: {}\n\n{}\n", now_utc_str(), rep);
        if let Err(e) = fs::write(out_dir.join("risk_ai_report.txt"), text) {
            println!("Отчёт ИИ не записан: {}.", e);
        }
        println!("Groq-отчёт:\n{}", rep);
        send_telegram(&format!("🤖 KoteitoVPN, отчёт риск-модели (AUC {:.2}):\n\n{}", q, rep));
    }

    maybe_alert(&scores, n, data_dir);
    println!("Готово за {:.0} сек.", (now_secs() - started) as f64);
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 4 {
        println!("использование: risk_model <root> <out_dir> <data_dir>");
        std::process::exit(2);
    }
    let root = PathBuf::from(&args[1]);
    let out_dir = PathBuf::from(&args[2]);
    let data_dir = PathBuf::from(&args[3]);
    if let Err(e) = run(&root, &out_dir, &data_dir) {
        println!("risk_model: непредвиденная ошибка ({}), сборка не падает.", e);
    }
}
