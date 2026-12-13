// -*- coding: utf-8 -*-
//! build_status_page — Rust-версия (пилот переписи Python → Rust, волна 1)
//!
//! Генерирует docs/index.html (статус подписки, inline SVG sparkline, без фреймворков)
//! и ведёт docs/history.json (последние 24 записи, по одной на час).
//!
//! Порт scripts/build_status_page.py байт-в-байт: те же счётчики протоколов
//! (first-seen порядок при равных частотах), тот же most_common(8) для стран
//! (стабильная сортировка), тот же формат sparkline, ensure_ascii=False/indent=2.
//! Время UTC форматируется вручную (без внешних крейтов), алгоритм civil_from_days.
//!
//! Отличия от Python (задокументированы, конвейер не роняем):
//!   - существующий history.json не-массив → трактуется как []
//!     (Python упал бы с AttributeError на .append);
//!   - запись истории без "total" → 0 (Python упал бы с KeyError).
//!
//! Запуск: build_status_page [sub_readable] [docs_dir]
//!   по умолчанию: <корень репо>/output/subscription_readable.txt и <корень репо>/docs,
//!   где корень репо — KOTEITO_ROOT из env, иначе текущий каталог.

use serde_json::{Map, Value};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_HISTORY_POINTS: usize = 24;

// ---------- unquote (errors="replace", как в xray_mask/dns_test) ----------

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

// ---------- Counter с first-seen порядком (аналог collections.Counter) ----------

fn bump(counter: &mut Vec<(String, i64)>, key: &str) {
    for pair in counter.iter_mut() {
        if pair.0 == key {
            pair.1 += 1;
            return;
        }
    }
    counter.push((key.to_string(), 1));
}

// ---------- UTC-время без внешних крейтов ----------

/// days-from-epoch → (год, месяц, день); алгоритм Howard Hinnant (civil_from_days).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Аналог datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC").
fn utcnow_str() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as u64;
    let days = (secs / 86400) as i64;
    let sod = secs % 86400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        y,
        m,
        d,
        sod / 3600,
        (sod % 3600) / 60
    )
}

// ---------- read_stats ----------

fn read_stats(sub_readable: &Path) -> (i64, Vec<(String, i64)>, Vec<(String, i64)>) {
    let content = match fs::read_to_string(sub_readable) {
        Ok(c) => c,
        Err(_) => return (0, Vec::new(), Vec::new()), // файла нет → (0, {}, {})
    };
    let mut proto_counts: Vec<(String, i64)> = Vec::new();
    let mut country_counts: Vec<(String, i64)> = Vec::new();
    let mut total = 0i64;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        total += 1;
        // proto = line.split("://", 1)[0].lower() — без "://" протоколом становится вся строка
        let proto = match line.find("://") {
            Some(i) => &line[..i],
            None => line,
        };
        bump(&mut proto_counts, &proto.to_lowercase());
        if let Some(i) = line.find('#') {
            let remark = unquote(&line[i + 1..]);
            // country = remark.split(" ")[0] if remark else "?"
            let country = if remark.is_empty() {
                "?".to_string()
            } else {
                remark.split(' ').next().unwrap_or("").to_string()
            };
            bump(&mut country_counts, &country);
        }
    }
    // dict(country_counts.most_common(8)): стабильная сортировка по убыванию
    // (ties -> first-seen, как heapq.nlargest), берём первые 8.
    country_counts.sort_by(|a, b| b.1.cmp(&a.1));
    country_counts.truncate(8);
    (total, proto_counts, country_counts)
}

// ---------- update_history ----------

fn update_history(history_file: &Path, total: i64) -> Vec<Value> {
    let mut history: Vec<Value> = fs::read_to_string(history_file)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .and_then(|v: Value| {
            // не-массив (Python упал бы на .append) → []
            if v.is_array() {
                Some(v)
            } else {
                None
            }
        })
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();

    let mut entry = Map::new();
    entry.insert("time".into(), Value::String(utcnow_str()));
    entry.insert("total".into(), Value::from(total));
    history.push(Value::Object(entry));
    if history.len() > MAX_HISTORY_POINTS {
        history = history.split_off(history.len() - MAX_HISTORY_POINTS);
    }

    let out = serde_json::to_string_pretty(&history).unwrap_or_else(|_| "[]".into());
    let _ = fs::write(history_file, out);
    history
}

// ---------- render_sparkline ----------

fn render_sparkline(history: &[Value]) -> String {
    if history.is_empty() {
        return String::new();
    }
    // values = [h["total"] ...]; отсутствие total → 0.0 (Python упал бы — задокументировано)
    let values: Vec<f64> = history
        .iter()
        .map(|h| h.get("total").and_then(Value::as_f64).unwrap_or(0.0))
        .collect();
    // vmax = max(values) or 1 — ноль в Python «пустой» → 1
    let raw_max = values.iter().cloned().fold(f64::MIN, f64::max);
    let vmax = if raw_max == 0.0 { 1.0 } else { raw_max };
    let vmin = values.iter().cloned().fold(f64::MAX, f64::min);
    let span = (vmax - vmin).max(1.0);
    let width: f64 = 600.0;
    let height: f64 = 120.0;
    let step = width / (values.len().saturating_sub(1)).max(1) as f64;
    let points: Vec<String> = values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let x = i as f64 * step;
            let y = height - ((v - vmin) / span) * (height - 20.0) - 10.0;
            format!("{:.1},{:.1}", x, y)
        })
        .collect();
    let polyline = points.join(" ");
    format!(
        "<svg viewBox=\"0 0 {} {}\" width=\"100%\" height=\"{}\" xmlns=\"http://www.w3.org/2000/svg\">\
<polyline points=\"{}\" fill=\"none\" stroke=\"#4ade80\" stroke-width=\"2\"/></svg>",
        width as i64, height as i64, height as i64, polyline
    )
}

// ---------- render_html ----------

fn render_html(
    total: i64,
    proto_counts: &[(String, i64)],
    country_counts: &[(String, i64)],
    history: &[Value],
) -> String {
    // сортировка по убыванию частоты, стабильная (ties → first-seen), как в Python
    let mut protos = proto_counts.to_vec();
    protos.sort_by(|a, b| b.1.cmp(&a.1));
    let proto_rows: String = protos
        .iter()
        .map(|(p, c)| format!("<li>{}: <b>{}</b></li>", p, c))
        .collect();
    let country_rows: String = country_counts
        .iter()
        .map(|(c, n)| format!("<li>{}: <b>{}</b></li>", c, n))
        .collect();
    let updated = match history.last() {
        Some(h) => h
            .get("time")
            .and_then(Value::as_str)
            .unwrap_or("нет данных")
            .to_string(),
        None => "нет данных".to_string(),
    };
    let sparkline = render_sparkline(history);

    format!(
        r#"<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>KoteitoVPN — статус</title>
<style>
  :root {{ color-scheme: dark light; }}
  body {{ font-family: -apple-system, system-ui, sans-serif; background:#0d1117; color:#e6edf3; max-width:640px; margin:0 auto; padding:24px 16px; }}
  h1 {{ font-size:1.4rem; }}
  .big {{ font-size:2.6rem; font-weight:700; color:#4ade80; }}
  .card {{ background:#161b22; border:1px solid #30363d; border-radius:12px; padding:16px; margin:16px 0; }}
  ul {{ list-style:none; padding:0; margin:0; display:flex; flex-wrap:wrap; gap:10px 20px; }}
  li {{ font-size:0.95rem; }}
  .muted {{ color:#8b949e; font-size:0.85rem; }}
</style>
</head>
<body>
  <h1>KoteitoVPN — статус подписки</h1>
  <div class="card">
    <div class="big">{total}</div>
    <div class="muted">серверов в текущей подписке</div>
  </div>
  <div class="card">
    <div class="muted" style="margin-bottom:8px;">Серверов за последние сутки</div>
    {sparkline}
  </div>
  <div class="card">
    <div class="muted" style="margin-bottom:8px;">По протоколам</div>
    <ul>{proto_rows}</ul>
  </div>
  <div class="card">
    <div class="muted" style="margin-bottom:8px;">Топ стран</div>
    <ul>{country_rows}</ul>
  </div>
  <p class="muted">Обновлено: {updated}. Обновляется автоматически каждый час.</p>
</body>
</html>"#
    )
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let root = env::var("KOTEITO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let sub_readable = args
        .get(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("output").join("subscription_readable.txt"));
    let docs_dir = args
        .get(2)
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("docs"));
    let history_file = docs_dir.join("history.json");
    let index_file = docs_dir.join("index.html");

    let _ = fs::create_dir_all(&docs_dir);
    let (total, proto_counts, country_counts) = read_stats(&sub_readable);
    let history = update_history(&history_file, total);
    let html = render_html(total, &proto_counts, &country_counts, &history);
    let _ = fs::write(&index_file, html);
    println!(
        "Страница статуса собрана: {} серверов, история из {} точек.",
        total,
        history.len()
    );
}
