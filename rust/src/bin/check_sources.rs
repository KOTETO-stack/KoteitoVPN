// -*- coding: utf-8 -*-
//! check_sources — Rust-версия (перепись Python → Rust, волна 3).
//!
//! Проверка живости источников из sources.txt: качает каждый URL, считает
//! валидные конфиги (vless/vmess/trojan/hysteria2/hy2/ss), пишет
//! output/source_health.json (indent=1) и output/source_health.txt,
//! печатает мёртвые источники в лог. ВСЕГДА exit 0 (диагностика).
//!
//! Порт scripts/check_sources.py.
//!
//! Транспорт (отличия от Python, задокументированы):
//!   - источники — HTTPS, без TLS-крейтов недоступны. В РЕАЛЬНОМ режиме
//!     бинарь печатает подсказку и завершается КОДОМ 1 — в workflow вызов
//!     обёрнут `if ! бинарь; then python scripts/check_sources.py; fi`,
//!     поэтому Python-версия подхватывает работу (конвейер не теряет
//!     качество; при добавлении TLS-крейтов волна 7 переключит сама).
//!     ВАЖНО: это единственный порт с exit 1 в реальном режиме — иначе
//!     отчёт «все источники мертвы» был бы ложью.
//!   - для офлайн-проверки логики транспорт подменяется фикстурами:
//!     env CHECK_SOURCES_FIXTURES — путь к JSON {url: ответ};
//!     значение-строка → тело ответа; {"__http_error__": {"code": C,
//!     "msg": M}} → ошибка «HTTP Error C: M» (как str(HTTPError));
//!     {"__error__": "msg"} → ошибка «msg»; отсутствующий URL →
//!     «нет фикстуры: URL». Режим фикстур → exit 0.
//!
//! Точные аналоги Python:
//!   - base64.b64decode(validate=False) — эмуляция binascii.a2b_base64
//!     (CPython 3.12, non-strict): '=' при пустом кваде игнорируется,
//!     паддинг-квад завершает разбор, некорректная длина → ошибка;
//!   - PROTO_RE findall: (?:vless|vmess|trojan|hysteria2|hy2|ss)://
//!     [^\s"'<>]+, IGNORECASE, альтернации по порядку;
//!   - json.dump(ensure_ascii=False, indent=1);
//!   - порядок sources = порядок URL в sources.txt (ThreadPoolExecutor.map
//!     сохраняет порядок), дубликаты URL: в словаре одна запись (позиция
//!     первой вставки), в счётчиках dead/weak/ok — каждая строка;
//!   - время: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
//!     вручную (civil_from_days, без крейтов);
//!   - ошибки сети: str(e)[:200] (по символам).

use serde_json::{Map, Value};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::exit;
use std::sync::OnceLock;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

const TIMEOUT: u64 = 12; // как в collect_sources.py (в фикстурах не используется)
const UA: &str = "Mozilla/5.0 (KoteitoVPN-source-health)";
const MAX_WORKERS: usize = 20;
const MIN_CONFIGS: usize = 1; // меньше — источник «слабый»
const REPORT_MAX_DEAD: usize = 60; // сколько мёртвых печатать в лог
const WEAK_CONFIGS: usize = 5; // меньше (но ≥ MIN_CONFIGS) — weak

// ---------- базовые пути (как Python: ROOT/output/...) ----------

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

// ---------- \s из Python re (для PROTO_RE) ----------

fn re_ws(c: char) -> bool {
    py_isspace(c)
}

// ---------- splitlines (как str.splitlines) ----------

fn py_splitlines(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push(cur.clone());
                cur.clear();
            }
            '\n' | '\u{0b}' | '\u{0c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}'
            | '\u{2028}' | '\u{2029}' => {
                out.push(cur.clone());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

// ---------- base64.b64decode(validate=False) — эмуляция a2b_base64 ----------

fn a2b_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a' + 26) as u32),
        b'0'..=b'9' => Some((b - b'0' + 52) as u32),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None, // в non-strict такие символы отбрасываются
    }
}

/// binascii.a2b_base64(s, strict_mode=False). Err — binascii.Error
/// (quad_pos 1 в конце: «cannot be 1 more than a multiple of 4»;
/// quad_pos 2/3 в конце: «Incorrect padding»).
fn a2b_base64(data: &[u8]) -> Result<Vec<u8>, ()> {
    let mut out: Vec<u8> = Vec::new();
    let mut quad_pos = 0usize;
    let mut leftchar: u32 = 0;
    let mut pads: usize = 0;
    for &b in data {
        if b == b'=' {
            // "Check for pad sequences and ignore the invalid ones."
            if quad_pos >= 2 {
                pads += 1;
                if quad_pos + pads >= 4 {
                    // "A pad sequence means we should not parse more input."
                    return Ok(out);
                }
            }
            continue;
        }
        let v = match a2b_val(b) {
            Some(v) => v,
            None => continue, // non-strict: мусор отбрасывается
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
        // и quad_pos==1, и 2/3 — binascii.Error в b64decode
        return Err(());
    }
    Ok(out)
}

/// try_base64_decode из check_sources.py (и collect_sources.py).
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
            // .decode("utf-8", errors="ignore")
            let decoded = String::from_utf8_lossy(&bytes).to_string();
            if decoded.contains("://") {
                return Some(decoded);
            }
        }
    }
    None
}

// ---------- PROTO_RE: (?:vless|vmess|trojan|hysteria2|hy2|ss)://[^\s"'<>]+ ----------

const ALTS: [&str; 6] = ["vless", "vmess", "trojan", "hysteria2", "hy2", "ss"];

/// findall PROTO_RE, IGNORECASE. Альтернации перебираются по порядку,
/// как в re.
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
            // требуется "://" сразу после альтернации
            if i + alt_c.len() + 3 > chars.len()
                || chars[i + alt_c.len()] != ':'
                || chars[i + alt_c.len() + 1] != '/'
                || chars[i + alt_c.len() + 2] != '/'
            {
                continue;
            }
            // [^\s"'<>]+ — жадно, минимум 1
            let mut j = i + alt_c.len() + 3;
            while j < chars.len() {
                let c = chars[j];
                if re_ws(c) || c == '"' || c == '\'' || c == '<' || c == '>' {
                    break;
                }
                j += 1;
            }
            if j == i + alt_c.len() + 3 {
                continue; // + требует хотя бы один символ — альтернация не подходит
            }
            let s: String = chars[i..j].iter().collect();
            out.push(s);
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

/// count_configs из check_sources.py.
fn count_configs(raw: &str) -> usize {
    let mut configs = proto_findall(raw);
    if let Some(decoded) = try_base64_decode(raw) {
        configs.extend(proto_findall(&decoded));
    }
    if configs.is_empty() {
        for line in py_splitlines(raw) {
            let line = py_trim(&line);
            if line.is_empty() {
                continue;
            }
            if let Some(dec) = try_base64_decode(line) {
                configs.extend(proto_findall(&dec));
            }
        }
    }
    configs.len()
}

// ---------- транспорт ----------

fn fixtures() -> &'static Option<Map<String, Value>> {
    static FIX: OnceLock<Option<Map<String, Value>>> = OnceLock::new();
    FIX.get_or_init(|| {
        match env::var("CHECK_SOURCES_FIXTURES") {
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

/// fetch_one: Ok(тело) | Err(строка ошибки как str(e) в Python).
fn fetch_one(url: &str) -> Result<String, String> {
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
                        // urllib.error.HTTPError(url, code, msg, ...): str = "HTTP Error C: M"
                        let code = he.get("code").and_then(|x| x.as_i64()).unwrap_or(0);
                        let msg = he
                            .get("msg")
                            .and_then(|x| x.as_str())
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
                    // прочий объект → тело = json.dumps(v, ensure_ascii=False)
                    Ok(serde_json::to_string(&Value::Object(m)).unwrap_or_default())
                }
                other => Ok(serde_json::to_string(&other).unwrap_or_default()),
            }
        }
        None => Err(format!(
            "HTTPS недоступен без TLS-крейтов (timeout={}s, UA={}): передаю работу Python",
            TIMEOUT, UA
        )),
    }
}

// ---------- время ----------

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

/// datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
fn now_str() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (y, m, d) = civil_from_days((secs / 86400) as i64);
    let sod = secs % 86400;
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        y,
        m,
        d,
        sod / 3600,
        (sod % 3600) / 60
    )
}

// ---------- dump_py: json.dump(ensure_ascii=False, indent=1) ----------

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

// ---------- load_sources ----------

fn load_sources(path: &PathBuf) -> Vec<String> {
    let content = fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("не могу прочитать {}: {}", path.display(), e);
        exit(1);
    });
    let mut urls = Vec::new();
    for line in content.split('\n') {
        let line = py_trim(line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        urls.push(line.to_string());
    }
    urls
}

// ---------- check_one ----------

/// (url, status, configs, error); status: ok | weak | dead.
fn check_one(url: &str) -> (String, &'static str, usize, String) {
    let raw = match fetch_one(url) {
        Ok(r) => r,
        Err(e) => {
            // str(e)[:200] — по символам
            let err: String = e.chars().take(200).collect();
            return (url.to_string(), "dead", 0, err);
        }
    };
    let n = count_configs(&raw);
    if n >= WEAK_CONFIGS {
        (url.to_string(), "ok", n, String::new())
    } else if n >= MIN_CONFIGS {
        (url.to_string(), "weak", n, "мало конфигов".to_string())
    } else {
        (
            url.to_string(),
            "weak",
            0,
            "ответил, но конфигов нет".to_string(),
        )
    }
}

fn main() {
    let root = root_dir();
    let sources_file = root.join("sources.txt");
    let out_dir = root.join("output");
    let out_json = out_dir.join("source_health.json");
    let out_txt = out_dir.join("source_health.txt");

    let urls = load_sources(&sources_file);
    println!("Проверяю живость источников: {}", urls.len());

    // ThreadPoolExecutor(20) + map: порядок результатов = порядок URL
    let results: Vec<(String, &'static str, usize, String)> = thread::scope(|s| {
        let n_workers = MAX_WORKERS.min(urls.len().max(1));
        let chunk = (urls.len() + n_workers - 1) / n_workers;
        let handles: Vec<_> = urls
            .chunks(chunk.max(1))
            .map(|ch| {
                s.spawn(move || ch.iter().map(|u| check_one(u)).collect::<Vec<_>>())
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    });

    let now = now_str();
    let mut sources: Map<String, Value> = Map::new();
    let mut dead: Vec<String> = Vec::new();
    let mut weak: Vec<String> = Vec::new();
    let mut ok = 0usize;
    for (url, status, n, err) in &results {
        let mut entry = Map::new();
        entry.insert("status".to_string(), Value::String(status.to_string()));
        entry.insert("configs".to_string(), Value::Number((*n as u64).into()));
        if !err.is_empty() {
            entry.insert("error".to_string(), Value::String(err.clone()));
        }
        // дубликат URL: значение перезаписывается, позиция первой вставки
        // (serde_json preserve_order Map повторяет семантику dict)
        sources.insert(url.clone(), Value::Object(entry));
        match *status {
            "dead" => dead.push(url.clone()),
            "weak" => weak.push(url.clone()),
            _ => ok += 1,
        }
    }

    let report = {
        let mut m = Map::new();
        m.insert("updated".to_string(), Value::String(now.clone()));
        m.insert("total".to_string(), Value::Number((urls.len() as u64).into()));
        m.insert("alive".to_string(), Value::Number((ok as u64).into()));
        m.insert("weak".to_string(), Value::Number((weak.len() as u64).into()));
        m.insert("dead".to_string(), Value::Number((dead.len() as u64).into()));
        m.insert("sources".to_string(), Value::Object(sources.clone()));
        Value::Object(m)
    };

    let _ = fs::create_dir_all(&out_dir);
    let _ = fs::write(&out_json, dump_py(&report, 1, 0));

    // Человекочитаемый отчёт
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!(
        "Источник: health-check, обновлён {}",
        now
    ));
    lines.push(format!(
        "Всего {}: живых {}, слабых {}, мёртвых {}",
        urls.len(),
        ok,
        weak.len(),
        dead.len()
    ));
    lines.push(String::new());
    if !weak.is_empty() {
        lines.push(format!("== Слабые ({}) ==", weak.len()));
        for url in &weak {
            let n = sources
                .get(url)
                .and_then(|v| v.get("configs"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            lines.push(format!("  [{} конф.] {}", n, url));
        }
        lines.push(String::new());
    }
    if !dead.is_empty() {
        lines.push(format!("== Мёртвые ({}) ==", dead.len()));
        for url in &dead {
            let e = sources
                .get(url)
                .and_then(|v| v.get("error"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            lines.push(format!("  [{}] {}", e, url));
        }
    }
    let _ = fs::write(&out_txt, lines.join("\n") + "\n");

    println!(
        "Итог: живых {}, слабых {}, мёртвых {} (из {})",
        ok,
        weak.len(),
        dead.len(),
        urls.len()
    );
    if !dead.is_empty() {
        let shown = &dead[..dead.len().min(REPORT_MAX_DEAD)];
        println!("МЁРТВЫЕ ИСТОЧНИКИ (нужно удалить или заменить в sources.txt):");
        for url in shown {
            println!("  [x] {}", url);
        }
        if dead.len() > shown.len() {
            println!(
                "  ... и ещё {} (полный список в output/source_health.txt)",
                dead.len() - shown.len()
            );
        }
    }
    println!("Отчёт: {}", out_json.display());

    // Никогда не роняем сборку — это только диагностика.
    // В реальном режиме (без фикстур) бинарь завершается кодом 1 —
    // workflow вызывает его как `if ! бинарь; then python ...; fi`.
    if fixtures().is_none() {
        eprintln!(
            "check_sources: HTTPS-транспорт недоступен без TLS-крейтов (волна 7) — нужен Python-вариант"
        );
        exit(1);
    }
    exit(0);
}
