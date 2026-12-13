// Rust-порт scripts/filter_clean.py (версия 4)
// raw_configs.json → clean_configs.json
//  - только vless/trojan/hysteria2(hy2)/wireguard/warp
//  - мусор (expired/invalid/«не работает»/bns/demo/fake/sample/github-хосты) → отброс
//  - WARP/WireGuard/onion/1.1.1.1/Tor/insecure → метка ai_only (ИИ-подписка)
//  - дедуп по (host, port), порядок сохраняется
// Формат вывода байт-в-байт как Python: json.dump(..., ensure_ascii=False, indent=2)
use serde_json::{Map, Value};
use std::env;
use std::fs;
use std::path::PathBuf;

// ---------- urllib.parse.unquote (без '+', errors='replace') ----------
fn unquote_bytes(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h = (bytes[i + 1] as char).to_digit(16);
            let l = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (h, l) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------- urllib.parse.parse_qsl (keep_blank_values=False) ----------
fn parse_qsl(query: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (name_raw, value_raw) = match part.find('=') {
            Some(pos) => (&part[..pos], &part[pos + 1..]),
            None => continue, // нет '=' → отбрасывается
        };
        if value_raw.is_empty() {
            continue; // пустое значение → отбрасывается
        }
        // '+' → ' ', затем unquote
        let name = unquote_bytes(&name_raw.replace('+', " "));
        let value = unquote_bytes(&value_raw.replace('+', " "));
        pairs.push((name, value));
    }
    pairs
}

// ---------- словари/регэкспы (как в Python) ----------
const HARD_SUBSTRINGS: [&str; 4] = ["expired", "invalid", "истек", "не работает"];
const AI_SUBSTRINGS: [&str; 4] = ["warp", "wireguard", "onion", "cloudflare-warp"];
const HARD_WORDS: [&str; 4] = ["bns", "demo", "fake", "sample"];
const AI_WORDS: [&str; 1] = ["tor"];
const BAD_HOSTS: [&str; 2] = ["github.com", "githubusercontent.com"];
const ALLOWED_PROTO: [&str; 6] = ["vless", "trojan", "hysteria2", "hy2", "wireguard", "warp"];

// (?<![a-z0-9])(?:слова)(?![a-z0-9]) — по символам (после .lower())
fn word_search(haystack: &[char], words: &[&str]) -> bool {
    for w in words {
        let wc: Vec<char> = w.chars().collect();
        if wc.len() > haystack.len() {
            continue;
        }
        for start in 0..=(haystack.len() - wc.len()) {
            if haystack[start..start + wc.len()] != wc[..] {
                continue;
            }
            let prev_ok = start == 0
                || !haystack[start - 1].is_ascii_lowercase()
                    && !haystack[start - 1].is_ascii_digit();
            let end = start + wc.len();
            let next_ok = end == haystack.len()
                || !haystack[end].is_ascii_lowercase() && !haystack[end].is_ascii_digit();
            if prev_ok && next_ok {
                return true;
            }
        }
    }
    false
}

// (?<![\d.])1\.1\.1\.1(?!\d)
fn ip_search(haystack: &[char]) -> bool {
    let pat: Vec<char> = "1.1.1.1".chars().collect();
    if pat.len() > haystack.len() {
        return false;
    }
    for start in 0..=(haystack.len() - pat.len()) {
        if haystack[start..start + pat.len()] != pat[..] {
            continue;
        }
        let prev_ok =
            start == 0 || !(haystack[start - 1].is_ascii_digit() || haystack[start - 1] == '.');
        let end = start + pat.len();
        let next_ok = end == haystack.len() || !haystack[end].is_ascii_digit();
        if prev_ok && next_ok {
            return true;
        }
    }
    false
}

#[derive(Default)]
struct Stats {
    fixed_at: i64,
    bad: i64,
    ai: i64,
}

// ---------- parse_config ----------
// Возвращает entry-Map (порядок ключей: proto, security_tag, host, port,
// insecure, remark, raw) либо None.
fn parse_config(raw: &str, stats: &mut Stats) -> Option<Map<String, Value>> {
    let (proto_raw, rest0) = raw.split_once("://")?;
    let proto = proto_raw.to_lowercase();
    if !ALLOWED_PROTO.contains(&proto.as_str()) {
        return None;
    }

    let mut rest = rest0;
    let mut remark = String::new();
    if let Some(pos) = rest.find('#') {
        let frag = rest[pos + 1..].to_string();
        rest = &rest[..pos];
        remark = unquote_bytes(&frag);
    }

    // параметры отделяем до поиска "@"
    let mut query_part = "";
    if let Some(pos) = rest.find('?') {
        query_part = &rest[pos + 1..];
        rest = &rest[..pos];
    }

    let mut hostport_part = rest;
    if rest.contains('@') {
        if rest.matches('@').count() > 1 {
            stats.fixed_at += 1;
        }
        hostport_part = rest.rsplit_once('@').map(|(_, h)| h).unwrap_or(rest);
    }
    hostport_part = hostport_part.split('/').next().unwrap_or("");

    // regex1: ^\[([0-9a-fA-F:.]+)\]:(\d+)$
    // regex2: ^\[?([^\]/:]+)\]?:(\d+)$
    let (host, port) = match parse_hostport(hostport_part) {
        Some(hp) => hp,
        None => return None,
    };

    // dict(): позиция первого вхождения, значение последнего (serde preserve_order делает так же)
    let mut params: Map<String, Value> = Map::new();
    for (k, v) in parse_qsl(query_part) {
        params.insert(k, Value::String(v));
    }

    let sec = params
        .get("security")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let is_reality = sec.to_lowercase() == "reality";
    let insecure = ["allowInsecure", "insecure"]
        .iter()
        .find_map(|k| params.get(*k).and_then(|v| v.as_str()))
        .map(|v| v.to_lowercase())
        .map(|v| v == "1" || v == "true")
        .unwrap_or(false);

    let mut e = Map::new();
    e.insert(
        "proto".into(),
        Value::String(if proto == "hy2" { "hysteria2".into() } else { proto }),
    );
    e.insert(
        "security_tag".into(),
        Value::String(if is_reality { "reality".into() } else { sec }),
    );
    e.insert("host".into(), Value::String(host));
    e.insert("port".into(), Value::Number(port.into()));
    e.insert("insecure".into(), Value::Bool(insecure));
    e.insert("remark".into(), Value::String(remark));
    e.insert("raw".into(), Value::String(raw.to_string()));
    Some(e)
}

// Возвращает (host, port) — семантика двух регэкспов Python (с бэктрекингом).
fn parse_hostport(s: &str) -> Option<(String, i64)> {
    // regex1: ^\[([0-9a-fA-F:.]+)\]:(\d+)$
    if let Some(stripped) = s.strip_prefix('[') {
        if let Some(close) = stripped.find(']') {
            let inner = &stripped[..close];
            if !inner.is_empty()
                && inner
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
            {
                let after = &stripped[close + 1..];
                if let Some(p) = after.strip_prefix(':') {
                    if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
                        return Some((inner.to_string(), p.parse::<i64>().unwrap_or(0)));
                    }
                }
            }
        }
    }

    // regex2: ^\[?([^\]/:]+)\]?:(\d+)$
    let (s2, had_bracket) = match s.strip_prefix('[') {
        Some(t) => (t, true),
        None => (s, false),
    };
    let _ = had_bracket;
    // максимальный прогон символов, не входящих в {']', '/', ':'}
    let run: usize = s2
        .chars()
        .take_while(|c| *c != ']' && *c != '/' && *c != ':')
        .count();
    if run == 0 {
        return None;
    }
    for l in (1..=run).rev() {
        let mut pos = l;
        if s2[pos..].starts_with(']') {
            pos += 1;
        }
        if let Some(p) = s2[pos..].strip_prefix(':') {
            if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
                // точность как у Python int(): ведущие нули ок
                return Some((
                    s2[..l].to_string(),
                    p.parse::<i64>().unwrap_or_else(|_| {
                        // очень большие порты: Python int() бесконечная точность,
                        // но JSON-число ограничено; на практике порты валидные
                        0
                    }),
                ));
            }
        }
    }
    None
}

// ---------- classify ----------
// None = обычный сервер, Some("ai") = только для ИИ-подписки, Some("hard") = мусор
fn classify(entry: &Map<String, Value>) -> Option<&'static str> {
    let host_raw = entry["host"].as_str().unwrap_or("");
    let host = host_raw.to_lowercase();
    let host = host.trim_matches('.'); // strip(".") — с обеих сторон, все точки
    for h in BAD_HOSTS {
        if host == h || host.ends_with(&format!(".{}", h)) {
            return Some("hard");
        }
    }

    let remark = entry["remark"].as_str().unwrap_or("");
    let hay_lower = format!("{} {}", remark, host_raw).to_lowercase();
    for s in HARD_SUBSTRINGS {
        if hay_lower.contains(s) {
            return Some("hard");
        }
    }
    let hay_chars: Vec<char> = hay_lower.chars().collect();
    if word_search(&hay_chars, &HARD_WORDS) {
        return Some("hard");
    }

    let insecure = entry.get("insecure").and_then(|v| v.as_bool()).unwrap_or(false);
    if insecure {
        return Some("ai");
    }
    let proto = entry["proto"].as_str().unwrap_or("");
    if proto == "wireguard" || proto == "warp" {
        return Some("ai");
    }
    for s in AI_SUBSTRINGS {
        if hay_lower.contains(s) {
            return Some("ai");
        }
    }
    if word_search(&hay_chars, &AI_WORDS) || ip_search(&hay_chars) {
        return Some("ai");
    }
    None
}

fn main() {
    let root = env::var("KOTEITO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let in_file = root.join("raw_configs.json");
    let out_file = root.join("clean_configs.json");

    let raw_list: Vec<Value> = match fs::read_to_string(&in_file) {
        Ok(d) => serde_json::from_str(&d).unwrap_or_default(),
        Err(e) => {
            eprintln!("filter_clean: не читается {}: {}", in_file.display(), e);
            std::process::exit(0);
        }
    };

    let mut stats = Stats::default();
    let mut parsed: Vec<Map<String, Value>> = Vec::new();
    for raw in &raw_list {
        let raw = match raw.as_str() {
            Some(s) => s,
            None => continue,
        };
        let entry = match parse_config(raw, &mut stats) {
            Some(e) => e,
            None => continue,
        };
        match classify(&entry) {
            Some("hard") => {
                stats.bad += 1;
                continue;
            }
            Some("ai") => {
                let mut entry = entry;
                entry.insert("ai_only".into(), Value::Bool(true));
                stats.ai += 1;
                parsed.push(entry);
                continue;
            }
            _ => parsed.push(entry),
        }
    }

    // дедуп по (host, port), порядок сохраняется
    let mut seen: Vec<(String, i64)> = Vec::new();
    let mut unique: Vec<&Map<String, Value>> = Vec::new();
    for e in &parsed {
        let key = (
            e["host"].as_str().unwrap_or("").to_string(),
            e["port"].as_i64().unwrap_or(0),
        );
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        unique.push(e);
    }

    let reality_count = unique
        .iter()
        .filter(|e| e.get("security_tag").and_then(|v| v.as_str()) == Some("reality"))
        .count();
    let ai_count = unique
        .iter()
        .filter(|e| e.get("ai_only").and_then(|v| v.as_bool()) == Some(true))
        .count();

    println!(
        "Было: {} -> валидных: {} -> уникальных host:port: {}",
        raw_list.len(),
        parsed.len(),
        unique.len()
    );
    println!("Из них с Reality (security=reality): {}", reality_count);
    println!(
        "Для ИИ-подписки (WARP/Tor/onion/1.1.1.1/insecure): {}",
        ai_count
    );
    println!(
        "Исправлено адресов с несколькими «@»: {}; убрано как мусор: {}",
        stats.fixed_at, stats.bad
    );

    // json.dump(unique, ensure_ascii=False, indent=2) — порядок ключей сохранён
    let arr: Vec<Value> = unique.iter().map(|e| Value::Object((*e).clone())).collect();
    let out = match serde_json::to_string_pretty(&arr) {
        Ok(s) => s,
        Err(_) => "[]".into(),
    };
    if fs::write(&out_file, out.as_bytes()).is_err() {
        eprintln!("filter_clean: не записать {}", out_file.display());
    }
}
