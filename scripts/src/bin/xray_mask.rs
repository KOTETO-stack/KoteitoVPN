// -*- coding: utf-8 -*-
//! xray_mask — Rust-версия (Версия 1, пилот переписи Python → Rust)
//!
//! uTLS fingerprint (fp=chrome) для vless/trojan с TLS или Reality, если fp не задан.
//! Ничего больше в ссылке не меняется: SNI, path, host и остальные параметры задаёт
//! сервер, подмена ломает рабочие серверы.
//!
//! Порт scripts/xray_mask.py байт-в-байт: парсинг query (parse_qsl), порядок ключей
//! как dict в Python, urlencode(safe=":/") с '+' для пробела, %XX в верхнем регистре.
//! Любая ошибка разбора URI → URI остаётся как был (в Python — except: pass).
//!
//! Запуск: xray_mask [in] [out]
//!   по умолчанию: <корень репо>/geo_configs.json → <корень репо>/masked_configs.json,
//!   где корень репо — KOTEITO_ROOT из env, иначе текущий каталог.

use serde_json::{Map, Value};
use std::env;
use std::fs;
use std::path::PathBuf;

// ---------- Точный аналог urllib.parse.parse_qsl(keep_blank_values=True) ----------

fn unquote_bytes(s: &str) -> String {
    // Аналог unquote(errors="replace"): %XX → байты, остальное — UTF-8 литералов,
    // финальное декодирование UTF-8 с заменой невалидного.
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
        // литерал: добавляем его UTF-8 байты как есть
        let ch_len = utf8_len(bytes[i]);
        let end = (i + ch_len).min(bytes.len());
        out.extend_from_slice(&bytes[i..end]);
        i = end;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn utf8_len(b: u8) -> usize {
    if b < 0x80 {
        1
    } else if b >> 5 == 0b110 {
        2
    } else if b >> 4 == 0b1110 {
        3
    } else if b >> 3 == 0b11110 {
        4
    } else {
        1
    }
}

/// Возвращает список (ключ, значение) с сохранением порядка и повторов,
/// как parse_qsl(keep_blank_values=True).
fn parse_qsl(query: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (name_raw, value_raw) = match part.find('=') {
            Some(pos) => (&part[..pos], &part[pos + 1..]),
            None => (part, ""),
        };
        // '+' → ' ', затем unquote
        let name = unquote_bytes(&name_raw.replace('+', " "));
        let value = unquote_bytes(&value_raw.replace('+', " "));
        pairs.push((name, value));
    }
    pairs
}

// ---------- Точный аналог urlencode(params, safe=":/") ----------

fn is_always_safe(b: u8) -> bool {
    // ASCII letters + digits + "_.-~"
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'~')
}

fn quote_plus(s: &str, safe: &[u8]) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let mut buf = [0u8; 4];
        for &b in ch.encode_utf8(&mut buf).as_bytes() {
            if is_always_safe(b) || safe.contains(&b) {
                out.push(b as char);
            } else if b == b' ' {
                out.push('+');
            } else {
                out.push_str(&format!("%{:02X}", b));
            }
        }
    }
    out
}

fn urlencode(params: &[(String, String)]) -> String {
    let safe = b":/";
    params
        .iter()
        .map(|(k, v)| format!("{}={}", quote_plus(k, safe), quote_plus(v, safe)))
        .collect::<Vec<_>>()
        .join("&")
}

// ---------- mask_uri: точный порт mask_uri() из xray_mask.py ----------

/// dict-семантика Python: повтор ключа перезаписывает значение, позиция — первая.
fn dict_from_pairs(pairs: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut dict: Vec<(String, String)> = Vec::new();
    for (k, v) in pairs {
        if let Some(slot) = dict.iter_mut().find(|(ek, _)| *ek == k) {
            slot.1 = v;
        } else {
            dict.push((k, v));
        }
    }
    dict
}

pub fn mask_uri(raw: &str) -> String {
    // Python: raw.split("://", 1) — при отсутствии "://" ValueError → URI без изменений.
    let sep = match raw.find("://") {
        Some(p) => p,
        None => return raw.to_string(),
    };
    let (proto, rest) = (&raw[..sep], &raw[sep + 3..]);
    let (rest, remark) = match rest.find('#') {
        Some(p) => (&rest[..p], &rest[p + 1..]),
        None => (rest, ""),
    };
    let (head, query_str) = match rest.find('?') {
        Some(p) => (&rest[..p], &rest[p + 1..]),
        None => (rest, ""),
    };

    let mut params = dict_from_pairs(parse_qsl(query_str));

    let proto_l = proto.to_lowercase();
    let security = params
        .iter()
        .find(|(k, _)| k == "security")
        .map(|(_, v)| v.to_lowercase())
        .unwrap_or_default();
    let has_utls = proto_l != "hysteria2"
        && proto_l != "hy2"
        && (security == "tls" || security == "reality" || proto_l == "trojan");

    if has_utls && !params.iter().any(|(k, _)| k == "fp") {
        params.push(("fp".to_string(), "chrome".to_string()));
    }

    let new_query = urlencode(&params);
    let new_rest = if new_query.is_empty() {
        head.to_string()
    } else {
        format!("{}?{}", head, new_query)
    };
    if remark.is_empty() {
        format!("{}://{}", proto, new_rest)
    } else {
        format!("{}://{}#{}", proto, new_rest, remark)
    }
}

// ---------- Ввод/вывод: формат как json.dump(ensure_ascii=False, indent=2) ----------

fn root_dir() -> PathBuf {
    if let Ok(r) = env::var("KOTEITO_ROOT") {
        PathBuf::from(r)
    } else {
        PathBuf::from(".")
    }
}

fn main() {
    // Правило проекта: не ронять конвейер — любые ошибки печатаем, exit 0.
    let root = root_dir();
    let args: Vec<String> = env::args().collect();
    let in_file = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| root.join("geo_configs.json").to_string_lossy().into_owned());
    let out_file = args
        .get(2)
        .cloned()
        .unwrap_or_else(|| root.join("masked_configs.json").to_string_lossy().into_owned());

    let text = match fs::read_to_string(&in_file) {
        Ok(t) => t,
        Err(e) => {
            println!(
                "geo_configs.json не читается ({}), маскировка пропущена, на выходе пустой список",
                e
            );
            let _ = fs::write(&out_file, "[]");
            return;
        }
    };
    let mut configs: Vec<Value> = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            println!(
                "geo_configs.json не читается ({}), маскировка пропущена, на выходе пустой список",
                e
            );
            let _ = fs::write(&out_file, "[]");
            return;
        }
    };

    for c in configs.iter_mut() {
        if let Value::Object(Map { .. }) = c {
            if let Some(raw) = c.get("raw").and_then(|v| v.as_str()).map(|s| s.to_string()) {
                // В Python любые исключения внутри mask_uri гасятся (pass):
                // mask_uri в Rust спроектирован непадающим, но перестраховка —
                // не пишем пустоту вместо URI.
                let masked = mask_uri(&raw);
                if !masked.is_empty() {
                    c["raw"] = Value::String(masked);
                }
            }
        }
    }

    let out = serde_json::to_string_pretty(&configs).unwrap_or_else(|_| "[]".to_string());
    if let Err(e) = fs::write(&out_file, out) {
        println!("Не удалось записать {}: {}", out_file, e);
        return;
    }
    println!("Замаскировано конфигов: {}", configs.len());
}
