// -*- coding: utf-8 -*-
//! ru_probe — Rust-версия (пилот переписи Python → Rust, волна 2).
//!
//! Проверка серверов с российских узлов check-host.net (TCP, vless/trojan).
//! Каждый запуск проверяет порцию серверов, которых не проверяли дольше всего,
//! и дописывает результат в output/ru_probe.json. Подписку он не меняет.
//!
//! Порт scripts/ru_probe.py.
//!
//! Транспорт (отличия от Python, задокументированы):
//!   - check-host.net и Telegram — HTTPS, без TLS-крейтов недоступны. В реальном
//!     режиме get_json возвращает ошибку "HTTPS недоступен без TLS-крейтов":
//!     russian_nodes() падает → печатается telegram-строка и тихий exit 0
//!     (конвейер не роняем, как в Python). Для офлайн-проверки логики транспорт
//!     подменяется фиксатурами: env RU_PROBE_FIXTURES — путь к JSON
//!     {url: ответ}; специальные значения: {"__status__": 429} → RateLimited,
//!     {"__status__": N} → RuntimeError("HTTP N"), {"__error__": "msg"} →
//!     RuntimeError("msg"); отсутствующий URL → RuntimeError("нет фиксатуры: URL").
//!   - Telegram: если заданы TELEGRAM_BOT_TOKEN/TELEGRAM_CHAT_ID, в реальном
//!     режиме печать + попытка HTTPS невозможна → "Telegram: ошибка ..." (в
//!     Python текст исключения другой — не паритетная часть, harness токены
//!     снимает). В режиме фиксатур — только печать, как в эталон-драйвере.
//!
//! Прочие точные аналоги Python: urlsplit/hostname/port (Python 3.12),
//! unquote (errors=replace), quote (safe='/'), base64.b64decode(validate=False)
//! с дописыванием '=', json.dump(ensure_ascii=False, indent=0, sort_keys=True)
//! (свой pretty-printer), стабильная сортировка batch по (stale, prio, t),
//! backoff 429 с паузами 30/60/90, POLL_SECONDS=30.

use serde_json::{Map, Value};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

const API: &str = "https://check-host.net";
const POLL_SECONDS: u64 = 30;
const REFRESH_HOURS: f64 = 24.0;
const KEEP_HOURS: f64 = 72.0;
const RATE_LIMIT_PAUSES: [u64; 3] = [30, 60, 90];

// ---------- urlsplit (Python 3.12, копия подхода из koteito-ai-weights) ----------

struct SplitUrl {
    scheme: String,
    netloc: String,
    fragment: String,
}

fn urlsplit(url: &str) -> SplitUrl {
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
    let mut netloc = String::new();
    if rest.starts_with("//") {
        let r = &rest[2..];
        let end = r
            .find(|c| c == '/' || c == '?' || c == '#')
            .unwrap_or(r.len());
        netloc = r[..end].to_string();
    }
    // фрагмент отделяется ПЕРВЫМ '#'
    let fragment = match cleaned[pos + netloc.len()..].find('#') {
        Some(i) => cleaned[pos + netloc.len() + i + 1..].to_string(),
        None => String::new(),
    };

    SplitUrl {
        scheme,
        netloc,
        fragment,
    }
}

/// Аналог u.hostname: после последнего '@', для [IPv6] — внутри скобок, lowercase.
/// None если host пуст.
fn py_hostname(netloc: &str) -> Option<String> {
    let hostinfo = match netloc.rfind('@') {
        Some(i) => &netloc[i + 1..],
        None => netloc,
    };
    let host: &str = if hostinfo.contains('[') {
        let bracketed = &hostinfo[hostinfo.find('[').unwrap() + 1..];
        match bracketed.find(']') {
            Some(i) => &bracketed[..i],
            None => return Some(hostinfo.to_ascii_lowercase()),
        }
    } else {
        match hostinfo.find(':') {
            Some(j) => &hostinfo[..j],
            None => hostinfo,
        }
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

/// Аналог u.port: только ASCII-цифры (Python 3.12), 0..=65535; ValueError → None.
fn py_port(netloc: &str) -> Option<i64> {
    let hostinfo = match netloc.rfind('@') {
        Some(i) => &netloc[i + 1..],
        None => netloc,
    };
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
        match hostinfo.find(':') {
            Some(j) => &hostinfo[j + 1..],
            None => "",
        }
    };
    if port_part.is_empty() {
        return None;
    }
    if !port_part.bytes().all(|c| c.is_ascii_digit()) {
        return None; // ValueError в Python
    }
    match port_part.parse::<i64>() {
        Ok(p) if (0..=65535).contains(&p) => Some(p),
        _ => None,
    }
}

// ---------- unquote (errors="replace") ----------

fn unquote(s: &str) -> String {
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

// ---------- quote (safe='/') ----------

fn py_quote(s: &str) -> String {
    let mut out = String::new();
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

// ---------- base64.b64decode(validate=False) ----------

fn b64_decode_py(text: &str) -> Option<Vec<u8>> {
    // validate=False: неалфавитные символы отбрасываются ДО декодирования
    let filtered: String = text
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/')
        .collect();
    if filtered.is_empty() {
        // Python: b64decode("") = b""
        return Some(Vec::new());
    }
    let rem = filtered.len() % 4;
    let padded = if rem == 0 {
        filtered
    } else {
        format!("{}{}", filtered, "=".repeat(4 - rem))
    };
    // строго standard alphabet + '=' паддинг в конце
    let mut acc: u32 = 0;
    let mut nbits = 0u32;
    let mut out = Vec::new();
    for c in padded.bytes() {
        if c == b'=' {
            break;
        }
        let v = match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | v;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push(((acc >> nbits) & 0xFF) as u8);
        }
    }
    Some(out)
}

// ---------- dump_py: json.dump(ensure_ascii=False, indent=0, sort_keys=True) ----------

/// json.dumps(v, ensure_ascii=False, indent=0, sort_keys=True).
/// indent=0: перевод строки перед КАЖДЫМ элементом, отступ 0 пробелов.
fn dump_py_sorted(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            if m.is_empty() {
                return "{}".to_string();
            }
            // sort_keys=True: ключи сортируются на каждом уровне (по code points)
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|k| {
                    format!(
                        "{}: {}",
                        serde_json::to_string(k).unwrap_or_else(|_| "\"\"".into()),
                        dump_py_sorted(&m[*k])
                    )
                })
                .collect();
            format!("{{\n{}\n}}", parts.join(",\n"))
        }
        Value::Array(a) => {
            if a.is_empty() {
                return "[]".to_string();
            }
            let parts: Vec<String> = a.iter().map(dump_py_sorted).collect();
            format!("[\n{}\n]", parts.join(",\n"))
        }
        other => serde_json::to_string(other).unwrap_or_else(|_| "null".into()),
    }
}

// ---------- время ----------

fn now_f() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn now_i() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn sleep_s(secs: u64) {
    // В режиме фиксатур паузы отключены (ускорение harness);
    // в реальном режиме спим как Python.
    if FIXTURE_MODE.get().copied().unwrap_or(false) {
        return;
    }
    std::thread::sleep(std::time::Duration::from_secs(secs));
}

fn sleep_f(secs: f64) {
    if FIXTURE_MODE.get().copied().unwrap_or(false) {
        return;
    }
    std::thread::sleep(std::time::Duration::from_secs_f64(secs));
}

// ---------- транспорт: get_json + фиксатуры ----------

struct State {
    fixtures: Option<Map<String, Value>>,
    out_dir: PathBuf,
    probe_file: PathBuf,
    batch: usize,
    max_nodes: usize,
}

static FIXTURE_MODE: OnceLock<bool> = OnceLock::new();

enum HttpResult {
    Ok(Value),
    RateLimited,
    Err(String),
}

/// Аналог get_json(url). В реальном режиме HTTPS недоступен (нет TLS-крейтов).
fn get_json(st: &State, url: &str) -> HttpResult {
    match &st.fixtures {
        None => HttpResult::Err("HTTPS недоступен без TLS-крейтов".to_string()),
        Some(fix) => match fix.get(url) {
            None => HttpResult::Err(format!("нет фиксатуры: {}", url)),
            Some(Value::Object(m)) => {
                if let Some(s) = m.get("__status__").and_then(|v| v.as_i64()) {
                    if s == 429 {
                        HttpResult::RateLimited
                    } else {
                        HttpResult::Err(format!("HTTP {}", s))
                    }
                } else if let Some(e) = m.get("__error__").and_then(|v| v.as_str()) {
                    HttpResult::Err(e.to_string())
                } else {
                    HttpResult::Ok(Value::Object(m.clone()))
                }
            }
            Some(v) => HttpResult::Ok(v.clone()),
        },
    }
}

/// json.loads(r.read().decode("utf-8", "replace")) — в реальном режиме не достижимо
/// (TLS нет); оставлен для симметрии с Python.
#[allow(dead_code)]
fn http_get_real(_url: &str) -> HttpResult {
    HttpResult::Err("HTTPS недоступен без TLS-крейтов".to_string())
}

// ---------- telegram ----------

/// Аналог telegram(): печать всегда; отправка — только если заданы token и chat
/// (в реальном режиме HTTPS недоступен → печатаем ошибку и идём дальше, как Python).
fn telegram(st: &State, text: &str) {
    println!("{}", text);
    let token = env::var("TELEGRAM_BOT_TOKEN").ok().filter(|s| !s.is_empty());
    let chat = env::var("TELEGRAM_CHAT_ID").ok().filter(|s| !s.is_empty());
    let (token, chat) = match (token, chat) {
        (Some(t), Some(c)) => (t, c),
        _ => return,
    };
    // Отправка: HTTPS api.telegram.org — без TLS-крейтов недоступна.
    // Печатаем ошибку и продолжаем (в Python — "Telegram: ошибка <исключение>").
    let body = format!(
        "{{\"chat_id\": {}, \"text\": {}}}",
        serde_json::to_string(&chat).unwrap_or_else(|_| "\"\"".into()),
        {
            let t: String = text.chars().take(3500).collect();
            serde_json::to_string(&t).unwrap_or_else(|_| "\"\"".into())
        }
    );
    let _ = (token, body);
    if st.fixtures.is_none() {
        println!("Telegram: ошибка HTTPS недоступен без TLS-крейтов");
    }
}

// ---------- чтение ссылок ----------

fn read_links(path: &Path) -> Vec<String> {
    let text = match fs::read(path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
        Err(_) => return Vec::new(),
    };
    let text = text.trim().to_string();
    let text = if !text.contains("://") {
        // base64.b64decode(text + "=" * (-len(text) % 4)).decode("utf-8", "ignore")
        match b64_decode_py(&text) {
            Some(bytes) => String::from_utf8_lossy(&bytes).to_string(),
            None => return Vec::new(),
        }
    } else {
        text
    };
    text.lines()
        .map(|l| l.trim().to_string())
        .filter(|l| l.contains("://"))
        .collect()
}

// ---------- key_of ----------

/// (host:port, имя) для vless/trojan, иначе None. Точная семантика key_of.
fn key_of(line: &str) -> Option<(String, String)> {
    let u = urlsplit(line);
    if u.scheme != "vless" && u.scheme != "trojan" {
        return None;
    }
    let hostname = match py_hostname(&u.netloc) {
        Some(h) => h,
        None => return None,
    };
    let port = match py_port(&u.netloc) {
        Some(p) => p,
        None => return None,
    };
    // name = unquote(u.fragment) or u.hostname
    let name_raw = unquote(&u.fragment);
    let name = if name_raw.is_empty() {
        hostname.clone()
    } else {
        name_raw
    };
    // "%s:%d" % (u.hostname.lower(), u.port)
    Some((format!("{}:{}", hostname.to_lowercase(), port), name))
}

// ---------- candidates ----------

/// names: Vec<(ключ, имя)> в порядке вставки (аналог dict), prio: HashMap<ключ, i64>.
fn candidates(st: &State) -> (Vec<(String, String)>, HashMap<String, i64>) {
    let mut names: Vec<(String, String)> = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut prio: HashMap<String, i64> = HashMap::new();

    for fname in ["subscription_readable.txt", "subscription_cellular_readable.txt"] {
        for line in read_links(&st.out_dir.join(fname)) {
            if let Some((k, name)) = key_of(&line) {
                if !seen.contains_key(&k) {
                    seen.insert(k.clone(), names.len());
                    names.push((k.clone(), name));
                }
                prio.insert(k, 0);
            }
        }
    }
    for line in read_links(&st.out_dir.join("raw_servers.txt")) {
        if let Some((k, name)) = key_of(&line) {
            if !seen.contains_key(&k) {
                seen.insert(k.clone(), names.len());
                names.push((k.clone(), name));
            }
            prio.entry(k).or_insert(1);
        }
    }
    (names, prio)
}

// ---------- load/save данных ----------

fn load_data(st: &State) -> Map<String, Value> {
    match fs::read_to_string(&st.probe_file) {
        Ok(text) => match serde_json::from_str::<Value>(&text) {
            Ok(Value::Object(m)) => m,
            _ => Map::new(),
        },
        Err(_) => Map::new(),
    }
}

fn save_data(st: &State, data: &Map<String, Value>) {
    let _ = fs::create_dir_all(&st.out_dir);
    let tmp = st.probe_file.with_extension("json.tmp");
    let text = dump_py_sorted(&Value::Object(data.clone()));
    let _ = fs::write(&tmp, text);
    let _ = fs::rename(&tmp, &st.probe_file);
}

// ---------- py-семантика значений ----------

/// bool(value) в Python для JSON-значений.
fn py_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// float(value) в Python для JSON-значений (t). None → ошибка (в Python TypeError).
fn py_float(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

/// str(loc[0]) в Python: первый символ строки / первый элемент списка.
fn py_index0_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => s.chars().next().map(|c| c.to_string()),
        Value::Array(a) => a.first().map(|x| match x {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => if *b { "True".into() } else { "False".into() },
            Value::Null => "None".into(),
            _ => String::new(),
        }),
        _ => None, // TypeError в Python (индексация числа/объекта) — избегаем в сценариях
    }
}

// ---------- russian_nodes ----------

/// Русские узлы check-host.net: sorted(...)[:MAX_NODES]. Err(сообщение) — как исключение.
fn russian_nodes(st: &State) -> Result<Vec<String>, String> {
    let resp = match get_json(st, &format!("{}/nodes/hosts", API)) {
        HttpResult::Ok(v) => v,
        HttpResult::RateLimited => return Err(String::new()), // str(RateLimited()) == ""
        HttpResult::Err(e) => return Err(e),
    };
    // nodes = data.get("nodes", data)
    let nodes_val = match &resp {
        Value::Object(m) => m.get("nodes").cloned().unwrap_or_else(|| resp.clone()),
        _ => return Err("ответ /nodes/hosts не словарь".to_string()),
    };
    let nodes_map = match &nodes_val {
        Value::Object(m) => m,
        _ => return Err("nodes не словарь".to_string()),
    };
    let mut names: Vec<String> = Vec::new();
    for (name, info) in nodes_map {
        let loc = match info {
            Value::Object(m) => m.get("location").cloned(),
            _ => None,
        };
        let is_ru = match &loc {
            Some(l) if py_truthy(l) => match py_index0_str(l) {
                Some(s) => s.to_lowercase() == "ru",
                None => return Err("location[0] не строка".to_string()),
            },
            _ => false,
        };
        if is_ru {
            names.push(name.clone());
        }
    }
    names.sort();
    names.truncate(st.max_nodes);
    Ok(names)
}

// ---------- probe ----------

enum ProbeOutcome {
    RateLimited,
    Fail(String),               // исключение в Python: print("Ошибка %s: %s")
    Done(Option<(i64, i64)>),   // (ok, total) или None
}

/// (ok, total) по завершившимся узлам или None.
fn probe(st: &State, host: &str, port: &str, nodes: &[String]) -> ProbeOutcome {
    // query = "host=%s&%s" % (quote("%s:%s" % (host, port)), "&".join("node=" + n ...))
    let query = format!(
        "host={}&{}",
        py_quote(&format!("{}:{}", host, port)),
        nodes
            .iter()
            .map(|n| format!("node={}", n))
            .collect::<Vec<_>>()
            .join("&")
    );
    let resp = match get_json(st, &format!("{}/check-tcp?{}", API, query)) {
        HttpResult::Ok(v) => v,
        HttpResult::RateLimited => return ProbeOutcome::RateLimited,
        HttpResult::Err(e) => return ProbeOutcome::Fail(e),
    };
    let rid_val = match &resp {
        Value::Object(m) => m.get("request_id").cloned().unwrap_or(Value::Null),
        _ => return ProbeOutcome::Fail("ответ check-tcp не словарь".to_string()),
    };
    if !py_truthy(&rid_val) {
        return ProbeOutcome::Fail("нет request_id".to_string());
    }
    let rid = match &rid_val {
        Value::String(s) => s.clone(),
        other => match other {
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => if *b { "True".into() } else { "False".into() },
            _ => return ProbeOutcome::Fail("request_id не строка".to_string()),
        },
    };

    let deadline = now_f() + POLL_SECONDS as f64;
    let mut result: Value = Value::Object(Map::new());
    while now_f() < deadline {
        sleep_s(3);
        result = match get_json(st, &format!("{}/check-result/{}", API, rid)) {
            HttpResult::Ok(v) => v,
            HttpResult::RateLimited => return ProbeOutcome::RateLimited,
            HttpResult::Err(e) => return ProbeOutcome::Fail(e),
        };
        // if result and all(v is not None for v in result.values()): break
        if let Value::Object(m) = &result {
            if !m.is_empty() && m.values().all(|v| !v.is_null()) {
                break;
            }
        }
    }
    let m = match &result {
        Value::Object(m) => m,
        _ => return ProbeOutcome::Fail("результат не словарь".to_string()),
    };
    let mut ok = 0i64;
    let mut total = 0i64;
    for v in m.values() {
        if v.is_null() {
            continue;
        }
        total += 1;
        if let Value::Array(a) = v {
            if !a.is_empty() {
                if let Value::Object(first) = &a[0] {
                    if first.contains_key("time") {
                        ok += 1;
                    }
                }
            }
        }
    }
    ProbeOutcome::Done(if total > 0 { Some((ok, total)) } else { None })
}

// ---------- probe_enabled ----------

fn probe_enabled() -> bool {
    let v = env::var("RU_PROBE_ENABLED").unwrap_or_else(|_| "1".to_string());
    let v = v.trim().to_lowercase();
    !matches!(v.as_str(), "0" | "false" | "no" | "off")
}

// ---------- случайный джиттер (2 + uniform(0, 1.5)) ----------

fn xorshift_next(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

// ---------- main ----------

fn run(st: &State) -> Result<(), String> {
    if !probe_enabled() {
        println!("Пробы из РФ выключены (RU_PROBE_ENABLED=0), тихо пропускаем");
        return Ok(());
    }
    let (names, prio) = candidates(st);
    if names.is_empty() {
        println!("Нет vless/trojan для проверки");
        return Ok(());
    }
    let name_of: HashMap<String, String> = names.iter().cloned().collect();
    let now = now_f();
    let raw_data = load_data(st);

    // data = {k: v for k, v in data.items() if k in names and now - float(v.get("t", 0)) < KEEP_HOURS * 3600}
    let mut data: Map<String, Value> = Map::new();
    for (k, v) in raw_data.iter() {
        let in_names = names.iter().any(|(nk, _)| nk == k);
        if !in_names {
            continue;
        }
        let t = match v {
            Value::Object(m) => match m.get("t") {
                Some(tv) => match py_float(tv) {
                    Some(f) => f,
                    None => return Err("t в файле не число".to_string()),
                },
                None => 0.0,
            },
            _ => return Err("запись файла не словарь".to_string()),
        };
        if now - t < KEEP_HOURS * 3600.0 {
            data.insert(k.clone(), v.clone());
        }
    }

    // order_key: (0 if stale else 1, prio[k], t); стабильная сортировка по порядку вставки names
    #[derive(Clone)]
    struct OrderItem {
        key: String,
        stale: i64,
        prio: i64,
        t: f64,
        idx: usize,
    }
    let mut order: Vec<OrderItem> = Vec::new();
    for (idx, (k, _)) in names.iter().enumerate() {
        let t = match data.get(k) {
            Some(Value::Object(m)) => match m.get("t") {
                Some(tv) => py_float(tv).unwrap_or(0.0),
                None => 0.0,
            },
            _ => 0.0,
        };
        let stale = if (now - t) > REFRESH_HOURS * 3600.0 { 0 } else { 1 };
        order.push(OrderItem {
            key: k.clone(),
            stale,
            prio: *prio.get(k).unwrap_or(&1),
            t,
            idx,
        });
    }
    order.sort_by(|a, b| {
        (a.stale, a.prio)
            .partial_cmp(&(b.stale, b.prio))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.t.partial_cmp(&b.t).unwrap_or(std::cmp::Ordering::Equal))
            .then(a.idx.cmp(&b.idx))
    });
    let batch: Vec<String> = order
        .into_iter()
        .take(st.batch)
        .map(|o| o.key)
        .collect();

    let nodes = match russian_nodes(st) {
        Ok(n) => n,
        Err(e) => {
            telegram(
                st,
                &format!("🧪 Проверка из РФ: не удалось получить узлы: {}", e),
            );
            return Ok(());
        }
    };
    if nodes.is_empty() {
        telegram(st, "🧪 Проверка из РФ: российских узлов сейчас нет");
        return Ok(());
    }

    let mut checked: Vec<String> = Vec::new();
    let mut rng_state: u64 = now_i() as u64 ^ 0x9E3779B97F4A7C15;
    'batch_loop: for k in &batch {
        let (host, port) = match k.rfind(':') {
            Some(i) => (&k[..i], &k[i + 1..]),
            None => return Err("ключ без двоеточия".to_string()),
        };
        let mut res: Option<(i64, i64)> = None;
        // Адаптивный backoff: паузы 30/60/90 с и повтор вместо мгновенной сдачи.
        let mut exhausted = true;
        for &pause in std::iter::once(&0u64).chain(RATE_LIMIT_PAUSES.iter()) {
            if pause > 0 {
                println!("429, пауза {} с, пробую снова", pause);
                sleep_s(pause);
            }
            match probe(st, host, port, &nodes) {
                ProbeOutcome::RateLimited => continue,
                ProbeOutcome::Done(r) => {
                    res = r;
                    exhausted = false;
                    break;
                }
                ProbeOutcome::Fail(e) => {
                    println!("Ошибка {}: {}", k, e);
                    exhausted = false;
                    break;
                }
            }
        }
        if exhausted {
            println!("Стабильный 429 от check-host, сохраняю прогресс и останавливаюсь");
            break 'batch_loop;
        }
        let (ok, total) = match res {
            Some(r) => r,
            None => continue,
        };
        let mut entry = Map::new();
        entry.insert("ok".to_string(), Value::from(ok));
        entry.insert("total".to_string(), Value::from(total));
        entry.insert("t".to_string(), Value::from(now_i()));
        data.insert(k.clone(), Value::Object(entry));
        checked.push(k.clone());
        // Лёгкий джиттер, чтобы пробы не шли метрономом.
        let r = xorshift_next(&mut rng_state);
        let jitter = (r % 1500) as f64 / 1000.0;
        sleep_f(2.0 + jitter);
    }

    save_data(st, &data);
    let bad: Vec<&String> = checked
        .iter()
        .filter(|k| match data.get(*k) {
            Some(Value::Object(m)) => match m.get("ok") {
                Some(Value::Number(n)) => n.as_f64() == Some(0.0),
                _ => false,
            },
            _ => false,
        })
        .collect();
    println!(
        "Проверено: {}, недоступно из РФ: {}, в файле записей: {}",
        checked.len(),
        bad.len(),
        data.len()
    );

    if env::var("ALWAYS_REPORT")
        .unwrap_or_default()
        .to_lowercase()
        == "true"
    {
        let mut lines = vec![format!(
            "🧪 Проверка из РФ: проверено {}, недоступно {}, всего в файле {}",
            checked.len(),
            bad.len(),
            data.len()
        )];
        for k in bad.iter().take(15) {
            lines.push(format!("✖ {}", name_of.get(*k).cloned().unwrap_or_default()));
        }
        telegram(st, &lines.join("\n"));
    }
    Ok(())
}

fn main() {
    // корень: KOTEITO_ROOT из env, иначе CWD (как в остальных крейтах)
    let root = env::var("KOTEITO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let out_dir = root.join("output");
    let probe_file = out_dir.join("ru_probe.json");

    let fixtures = match env::var("RU_PROBE_FIXTURES") {
        Ok(p) => {
            let text = fs::read_to_string(&p).unwrap_or_else(|e| {
                eprintln!("фикстуры не читаются: {}", e);
                exit(0);
            });
            match serde_json::from_str::<Value>(&text) {
                Ok(Value::Object(m)) => Some(m),
                _ => {
                    eprintln!("фикстуры не словарь");
                    exit(0);
                }
            }
        }
        Err(_) => None,
    };
    let _ = FIXTURE_MODE.set(fixtures.is_some());

    let batch = env::var("PROBE_BATCH")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(60);
    let max_nodes = env::var("PROBE_NODES")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(5);

    let st = State {
        fixtures,
        out_dir,
        probe_file,
        batch,
        max_nodes,
    };

    // Верхнеуровневый try/except: печать + exit 0 (конвейер не роняем).
    if let Err(e) = run(&st) {
        println!("Проверка из РФ: непредвиденная ошибка ({})", e);
    }
    exit(0);
}
