// -*- coding: utf-8 -*-
//! discover_sources — Rust-порт scripts/discover_sources.py (волна 3).
//!
//! Автопоиск источников конфигов через GitHub Code Search API. Скачивает найденные
//! файлы, вытаскивает конфиги (тот же PROTO_RE и понимание base64, что у
//! collect_sources) и подмешивает их в raw_configs.json без дублей по (host, port).
//!
//! Сеть: реальный режим требует TLS-крейтов (волна 7) — без фикстур бинарь печатает
//! подсказку в stderr и завершается кодом 1, подстраховка в workflow запускает Python.
//! Фикстуры: env DISCOVER_SOURCES_FIXTURES — путь к JSON:
//!   {url: body-строка | {"__http_error__": {code,msg}} | {"__error__": str}}
//! body для поисковых URL — текст JSON-ответа /search/code (парсится как json.load).

use serde_json::{Map, Value};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::exit;

const UA: &str = "Mozilla/5.0 (KoteitoVPN-discoverer)";
const TIMEOUT: u64 = 15; // как в discover_sources.py (в фикстурах не используется)
const SEARCH_DELAY: u64 = 8; // в фикстурном режиме паузы пропускаются
const FILES_PER_QUERY: usize = 30;
const MAX_PER_FILE: usize = 500;
const MAX_DISCOVERED: usize = 3000;
const MAX_TOTAL_CANDIDATES: usize = 25000;

const QUERIES: [&str; 3] = [
    "\"vless://\" \"security=reality\"",
    "\"hysteria2://\"",
    "\"trojan://\" \"allowInsecure\"",
];

fn root_dir() -> PathBuf {
    match env::var("KOTEITO_ROOT") {
        Ok(p) if !p.is_empty() => PathBuf::from(p),
        _ => env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    }
}

// ---------- Python-строки: strip (isspace: White_Space + \x1c-\x1f) ----------

fn py_isspace(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

fn py_trim(s: &str) -> &str {
    s.trim_matches(py_isspace)
}

fn re_ws(c: char) -> bool {
    py_isspace(c)
}

// ---------- bytes.decode("utf-8", errors="ignore") ----------
// CPython пропускает максимальную невалидную подпоследовательность (Unicode
// recommendation): невалидный старт-байт или обрыв последовательности.

fn cont(b: u8) -> bool {
    (0x80..=0xbf).contains(&b)
}

fn py_decode_utf8_ignore(data: &[u8]) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(data.len());
    let mut i = 0usize;
    while i < data.len() {
        let b = data[i];
        if b < 0x80 {
            out.push(b);
            i += 1;
            continue;
        }
        let need = match b {
            0xc2..=0xdf => 1,
            0xe0..=0xef => 2,
            0xf0..=0xf4 => 3,
            _ => 0, // 0x80..=0xbf — stray; 0xc0,0xc1,0xf5..=0xff — invalid
        };
        if need == 0 {
            i += 1;
            continue;
        }
        let second_ok = |b2: u8| -> bool {
            match b {
                0xe0 => (0xa0..=0xbf).contains(&b2),
                0xed => (0x80..=0x9f).contains(&b2),
                0xf0 => (0x90..=0xbf).contains(&b2),
                0xf4 => (0x80..=0x8f).contains(&b2),
                _ => cont(b2),
            }
        };
        if i + 1 < data.len() && second_ok(data[i + 1]) && (need == 1 || cont(data[i + 1])) {
            if need == 1 {
                out.extend_from_slice(&data[i..i + 2]);
                i += 2;
                continue;
            }
            if i + 2 < data.len() && cont(data[i + 2]) {
                if need == 2 {
                    out.extend_from_slice(&data[i..i + 3]);
                    i += 3;
                    continue;
                }
                if i + 3 < data.len() && cont(data[i + 3]) {
                    out.extend_from_slice(&data[i..i + 4]);
                    i += 4;
                    continue;
                }
                i += 3;
                continue;
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    String::from_utf8(out).unwrap_or_default()
}

// ---------- base64.b64decode(validate=False) — эмуляция a2b_base64 ----------

fn a2b_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a' + 26) as u32),
        b'0'..=b'9' => Some((b - b'0' + 52) as u32),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn a2b_base64(data: &[u8]) -> Result<Vec<u8>, ()> {
    let mut out: Vec<u8> = Vec::new();
    let mut quad_pos = 0usize;
    let mut leftchar: u32 = 0;
    let mut pads: usize = 0;
    for &b in data {
        if b == b'=' {
            if quad_pos >= 2 {
                pads += 1;
                if quad_pos + pads >= 4 {
                    return Ok(out);
                }
            }
            continue;
        }
        let v = match a2b_val(b) {
            Some(v) => v,
            None => continue,
        };
        pads = 0;
        match quad_pos {
            0 => {
                quad_pos = 1;
                leftchar = v;
            }
            1 => {
                quad_pos = 2;
                out.push(((leftchar << 2) | (v >> 4)) as u8);
                leftchar = v & 0x0f;
            }
            2 => {
                quad_pos = 3;
                out.push(((leftchar << 4) | (v >> 2)) as u8);
                leftchar = v & 0x03;
            }
            _ => {
                quad_pos = 0;
                out.push(((leftchar << 6) | v) as u8);
                leftchar = 0;
            }
        }
    }
    if quad_pos != 0 {
        return Err(());
    }
    Ok(out)
}

/// try_base64_decode из collect_sources.py.
fn try_base64_decode(text: &str) -> Option<String> {
    let stripped = py_trim(text).replace('\n', "").replace('\r', "");
    if stripped.chars().count() < 20 {
        return None;
    }
    if !stripped
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_'))
    {
        return None;
    }
    for pad in 0..4usize {
        let mut candidate = String::with_capacity(stripped.len() + pad);
        candidate.push_str(&stripped);
        for _ in 0..pad {
            candidate.push('=');
        }
        if let Ok(bytes) = a2b_base64(candidate.as_bytes()) {
            let decoded = py_decode_utf8_ignore(&bytes);
            if decoded.contains("://") {
                return Some(decoded);
            }
        }
    }
    None
}

// ---------- PROTO_RE: (?:vless|trojan|hysteria2|hy2)://[^\s"'<>]+ ----------

const ALTS: [&str; 4] = ["vless", "trojan", "hysteria2", "hy2"];

fn proto_findall(text: &str) -> Vec<String> {
    let lower: Vec<char> = text.to_lowercase().chars().collect();
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let mut matched = false;
        for alt in ALTS {
            let alt_c: Vec<char> = alt.chars().collect();
            if i + alt_c.len() > lower.len() {
                continue;
            }
            if lower[i..i + alt_c.len()] != alt_c[..] {
                continue;
            }
            if i + alt_c.len() + 3 > chars.len()
                || chars[i + alt_c.len()] != ':'
                || chars[i + alt_c.len() + 1] != '/'
                || chars[i + alt_c.len() + 2] != '/'
            {
                continue;
            }
            let mut j = i + alt_c.len() + 3;
            while j < chars.len() {
                let c = chars[j];
                if re_ws(c) || c == '"' || c == '\'' || c == '<' || c == '>' {
                    break;
                }
                j += 1;
            }
            if j == i + alt_c.len() + 3 {
                continue;
            }
            out.push(chars[i..j].iter().collect());
            i = j;
            matched = true;
            break;
        }
        if !matched {
            i += 1;
        }
    }
    out
}

// ---------- HOST_PORT_RE / BRACKET_HOST_PORT_RE (search) ----------

fn host_port_re_search(text: &str) -> Option<(String, String)> {
    let chars: Vec<char> = text.chars().collect();
    let is_g1 = |c: char| !(c == ':' || c == '/' || c == '?' || c == '#' || re_ws(c));
    for p in 0..chars.len() {
        if !(chars[p] == ':' && p + 2 < chars.len() && chars[p + 1] == '/' && chars[p + 2] == '/')
        {
            continue;
        }
        let mut q = p + 3;
        while q < chars.len() && chars[q] != '@' && chars[q] != '/' {
            q += 1;
        }
        if q >= chars.len() || chars[q] != '@' {
            continue;
        }
        let mut r = q + 1;
        let g1_start = r;
        while r < chars.len() && is_g1(chars[r]) {
            r += 1;
        }
        if r == g1_start || r >= chars.len() || chars[r] != ':' {
            continue;
        }
        let mut d = r + 1;
        let mut cnt = 0usize;
        while d < chars.len() && chars[d].is_ascii_digit() && cnt < 5 {
            d += 1;
            cnt += 1;
        }
        if cnt == 0 {
            continue;
        }
        return Some((
            chars[g1_start..r].iter().collect(),
            chars[r + 1..r + 1 + cnt].iter().collect(),
        ));
    }
    None
}

fn bracket_host_port_re_search(text: &str) -> Option<(String, String)> {
    let chars: Vec<char> = text.chars().collect();
    let is_hexish = |c: char| c.is_ascii_hexdigit() || c == ':' || c == '.';
    for p in 0..chars.len() {
        if !(chars[p] == ':' && p + 2 < chars.len() && chars[p + 1] == '/' && chars[p + 2] == '/')
        {
            continue;
        }
        let mut q = p + 3;
        while q < chars.len() && chars[q] != '@' && chars[q] != '/' {
            q += 1;
        }
        if q >= chars.len() || chars[q] != '@' {
            continue;
        }
        let mut r = q + 1;
        if r >= chars.len() || chars[r] != '[' {
            continue;
        }
        r += 1;
        let g1_start = r;
        while r < chars.len() && is_hexish(chars[r]) {
            r += 1;
        }
        if r == g1_start || r + 1 >= chars.len() || chars[r] != ']' || chars[r + 1] != ':' {
            continue;
        }
        let mut d = r + 2;
        let mut cnt = 0usize;
        while d < chars.len() && chars[d].is_ascii_digit() && cnt < 5 {
            d += 1;
            cnt += 1;
        }
        if cnt == 0 {
            continue;
        }
        return Some((
            chars[g1_start..r].iter().collect(),
            chars[r + 2..r + 2 + cnt].iter().collect(),
        ));
    }
    None
}

/// Ключ дедупликации: (host, port) или вся строка, если не распарсилось.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Key {
    Hp(String, String),
    Raw(String),
}

fn host_port_key(raw: &str) -> Key {
    if let Some((h, p)) = bracket_host_port_re_search(raw) {
        return Key::Hp(h.to_lowercase(), p);
    }
    if let Some((h, p)) = host_port_re_search(raw) {
        return Key::Hp(h.to_lowercase(), p);
    }
    Key::Raw(raw.to_string())
}

// ---------- urllib.parse.quote (safe='/') и repr ----------

fn py_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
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

/// repr(str) в семантике Python для ASCII-строк: кавычки ' если нет ' внутри,
/// иначе "; экранируются \\, кавычка того же типа и непечатаемые (\n, \r, \t, \xNN).
fn py_repr(s: &str) -> String {
    let has_sq = s.contains('\'');
    let has_dq = s.contains('"');
    let (quote, need_escape) = if has_sq && !has_dq {
        ('"', '"')
    } else {
        ('\'', '\'')
    };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c if c == need_escape => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

// ---------- JSON (как json.dump с ensure_ascii=False) ----------

fn json_str(v: &Value) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "null".into())
}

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
                        json_str(&Value::String(k.clone())),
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
        other => json_str(other),
    }
}

// ---------- транспорт ----------

fn fixtures() -> &'static Option<Map<String, Value>> {
    use std::sync::OnceLock;
    static FIX: OnceLock<Option<Map<String, Value>>> = OnceLock::new();
    FIX.get_or_init(|| {
        match env::var("DISCOVER_SOURCES_FIXTURES") {
            Ok(p) if !p.is_empty() => {
                let text = fs::read_to_string(&p).unwrap_or_default();
                match serde_json::from_str::<Value>(&text) {
                    Ok(Value::Object(m)) => Some(m),
                    _ => Some(Map::new()),
                }
            }
            _ => None,
        }
    })
}

/// Ответ фикстуры: Ok(тело) | Err(строка ошибки как str(e) в Python).
fn fetch_fixture(url: &str) -> Result<String, String> {
    match fixtures() {
        Some(fix) => {
            let v = match fix.get(url) {
                Some(v) => v.clone(),
                None => return Err(format!("нет фикстуры: {}", url)),
            };
            match v {
                Value::String(body) => Ok(body),
                Value::Object(m) => {
                    if let Some(he) = m.get("__http_error__") {
                        let code = he.get("code").and_then(Value::as_i64).unwrap_or(0);
                        let msg = he
                            .get("msg")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        return Err(format!("HTTP Error {}: {}", code, msg));
                    }
                    if let Some(e) = m.get("__error__") {
                        return Err(match e {
                            Value::String(s) => s.clone(),
                            other => serde_json::to_string(other).unwrap_or_default(),
                        });
                    }
                    Err("объектная фикстура без маркеров не поддерживается".into())
                }
                _ => Err("нет фикстуры: ".to_string() + url),
            }
        }
        None => Err(format!(
            "HTTPS недоступен без TLS-крейтов (timeout={}s, UA={}): передаю работу Python",
            TIMEOUT, UA
        )),
    }
}

/// gh_get: HTTP GET + json.load. В фикстурном режиме — тело фикстуры, распарсенное как JSON.
fn gh_get(url: &str) -> Result<Value, String> {
    let body = fetch_fixture(url)?;
    serde_json::from_str::<Value>(&body).map_err(|_| {
        // json.load от Python на невалидном JSON; точный текст не воспроизводим —
        // харнесс использует только валидные JSON-фикстуры.
        "Expecting value: line 1 column 1 (char 0)".to_string()
    })
}

/// fetch_text: тело как текст (decode utf-8 errors=ignore).
fn fetch_text(url: &str) -> Result<String, String> {
    let body = fetch_fixture(url)?;
    Ok(py_decode_utf8_ignore(body.as_bytes()))
}

/// github.com/owner/repo/blob/branch/path -> raw.githubusercontent.com/owner/repo/branch/path
/// str.replace(..., 1) — только первое вхождение (replacen).
fn raw_url_from_html(html_url: &str) -> String {
    html_url
        .replacen("https://github.com/", "https://raw.githubusercontent.com/", 1)
        .replacen("/blob/", "/", 1)
}

fn extract_configs(text: &str) -> Vec<String> {
    let mut found = proto_findall(text);
    if let Some(decoded) = try_base64_decode(text) {
        found.extend(proto_findall(&decoded));
    }
    found
}

fn write_report(root: &PathBuf, lines: &[String]) {
    let report_file = root.join("output").join("discover_report.txt");
    let _ = fs::create_dir_all(root.join("output"));
    match fs::File::create(&report_file) {
        Ok(mut f) => {
            let text = lines.join("\n") + "\n";
            if let Err(e) = f.write_all(text.as_bytes()) {
                eprintln!("[skip] отчёт не записан: {}", e);
            }
        }
        Err(e) => eprintln!("[skip] отчёт не записан: {}", e),
    }
}

fn main() {
    // 1. Токен (как в Python: без него тихий выход, сборка не падает)
    let token = {
        let t = env::var("GITHUB_TOKEN")
            .or_else(|_| env::var("GH_TOKEN"))
            .unwrap_or_default();
        py_trim(&t).to_string()
    };
    if token.is_empty() {
        println!("GITHUB_TOKEN/GH_TOKEN не задан — автопоиск источников пропущен (сборка работает и без него).");
        exit(0);
    }

    // 2. Реальный режим без TLS-крейтов → подстраховка Python
    if fixtures().is_none() {
        eprintln!(
            "Rust-порт discover_sources работает только в режиме фикстур (env DISCOVER_SOURCES_FIXTURES); \
             в реальном режиме нужен TLS (волна 7) — передаю работу Python"
        );
        exit(1);
    }

    let root = root_dir();
    let raw_file = root.join("raw_configs.json");

    let mut report_lines = vec![
        "# Автопоиск источников (GitHub Code Search)".to_string(),
        String::new(),
    ];
    let mut discovered: Vec<String> = Vec::new();
    let mut seen_keys: HashSet<Key> = HashSet::new();

    'queries: for query in QUERIES {
        let api_url = format!(
            "https://api.github.com/search/code?q={}&per_page={}",
            py_quote(query),
            FILES_PER_QUERY
        );
        let data = match gh_get(&api_url) {
            Ok(d) => d,
            Err(e) => {
                report_lines.push(format!(
                    "- запрос {}: ошибка ({})",
                    py_repr(query),
                    e
                ));
                eprintln!("[skip] поиск {} -> {}", py_repr(query), e);
                continue; // time.sleep(SEARCH_DELAY) — в фикстурах не нужен
            }
        };

        let empty = Vec::new();
        let items_all = data
            .get("items")
            .and_then(Value::as_array)
            .unwrap_or(&empty);
        let items: Vec<&Value> = items_all.iter().take(FILES_PER_QUERY).collect();
        let total_count = data
            .get("total_count")
            .and_then(Value::as_i64)
            .unwrap_or(items.len() as i64);
        report_lines.push(format!(
            "- запрос {}: найдено файлов {}",
            py_repr(query),
            total_count
        ));
        let mut files_done = 0usize;
        for item in &items {
            if discovered.len() >= MAX_DISCOVERED {
                break;
            }
            let html_url = (**item)
                .as_object()
                .and_then(|o| o.get("html_url"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let raw_url = raw_url_from_html(html_url);
            if !raw_url.starts_with("https://raw.githubusercontent.com/") {
                continue;
            }
            let text = match fetch_text(&raw_url) {
                Ok(t) => t,
                Err(_) => continue,
            };
            files_done += 1;
            let found_all = extract_configs(&text);
            let found: Vec<String> = found_all.into_iter().take(MAX_PER_FILE).collect();
            for raw in found {
                let key = host_port_key(&raw);
                if seen_keys.contains(&key) {
                    continue;
                }
                seen_keys.insert(key);
                discovered.push(raw);
            }
        }
        let last = report_lines.len() - 1;
        report_lines[last] += &format!(
            ", скачано файлов {}, конфигов {}",
            files_done,
            discovered.len()
        );
        println!(
            "[ok]   {} -> файлов {}, конфигов {}",
            py_repr(query),
            files_done,
            discovered.len()
        );
        if discovered.len() >= MAX_DISCOVERED {
            break 'queries;
        }
    }

    if discovered.is_empty() {
        report_lines.push("- новых конфигов не найдено".to_string());
        println!("Автопоиск: новых конфигов не найдено.");
        write_report(&root, &report_lines);
        exit(0);
    }

    if discovered.len() > MAX_DISCOVERED {
        discovered.truncate(MAX_DISCOVERED);
    }

    // Существующий пул: уникальность по (host, port), существующие не заменяются
    let existing: Vec<String> = fs::read_to_string(&raw_file)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| {
            v.as_array().map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
        })
        .unwrap_or_default();

    let mut existing_keys: HashSet<Key> = HashSet::new();
    for raw in &existing {
        existing_keys.insert(host_port_key(raw));
    }

    let mut added: Vec<String> = Vec::new();
    for raw in &discovered {
        let key = host_port_key(raw);
        if existing_keys.contains(&key) {
            continue;
        }
        existing_keys.insert(key);
        added.push(raw.clone());
    }

    let mut merged = existing.clone();
    merged.extend(added.iter().cloned());
    if merged.len() > MAX_TOTAL_CANDIDATES {
        merged.truncate(MAX_TOTAL_CANDIDATES);
        println!(
            "Пул обрезан до {} (предохранитель MAX_TOTAL_CANDIDATES)",
            MAX_TOTAL_CANDIDATES
        );
    }

    let val: Vec<Value> = merged.iter().map(|s| Value::from(s.as_str())).collect();
    let text = dump_py(&Value::Array(val), 0, 0);
    match fs::File::create(&raw_file).and_then(|mut f| f.write_all(text.as_bytes())) {
        Ok(_) => {
            println!(
                "Автопоиск: найдено {} конфигов, добавлено новых {}, пул стал {}.",
                discovered.len(),
                added.len(),
                merged.len()
            );
            report_lines.push(format!(
                "- найдено конфигов {}, добавлено новых {}, пул стал {}",
                discovered.len(),
                added.len(),
                merged.len()
            ));
            write_report(&root, &report_lines);
        }
        Err(e) => {
            eprintln!("[skip] не удалось записать пул: {}", e);
            report_lines.push(format!("- ошибка записи пула: {}", e));
            write_report(&root, &report_lines);
        }
    }
    exit(0);
}
