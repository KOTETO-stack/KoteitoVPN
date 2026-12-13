// -*- coding: utf-8 -*-
//! dns_test — Rust-версия (пилот переписи Python → Rust, волна 1)
//!
//! 1. Проверяет, что host сервера резолвится (не мёртвый/заглушка).
//! 2. Отбраковывает серверы с приватным/локальным IP.
//! 3. Проставляет remote_dns.
//! 4. Дедуплицирует по РЕАЛЬНОМУ IP:port, а не только по домену.
//! Результат: dns_checked_configs.json
//!
//! Порт scripts/dns_test.py. Классификация IP повторяет ipaddress из CPython 3.12.14
//! (списки приватных сетей + исключения, IPv4-mapped IPv6 классифицируется как v4).
//! Отличия от Python (задокументированы, конвейер не роняем):
//!   - вход не читается/не массив → печать + запись "[]" + exit 0
//!     (Python упал бы — в main нет try/except);
//!   - entry без строки "host" или с нечисловым ping_ms → трактуется как fail
//!     (Python упал бы с TypeError/KeyError);
//!   - DNS-резолв системный: как и в Python, результат по доменам зависит от DNS.
//!
//! Запуск: dns_test [in] [out]
//!   по умолчанию: <корень репо>/pinged_configs.json → <корень репо>/dns_checked_configs.json,
//!   где корень репо — KOTEITO_ROOT из env, иначе текущий каталог.

use serde_json::{Map, Value};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::path::PathBuf;
use std::process::exit;
use std::thread;

const RECOMMENDED_DOH: &str = "https://dns.adguard-dns.com/dns-query";

// ---------- Классификация IP (аналог ipaddress CPython 3.12.14) ----------

/// IPv4: is_private по списку CPython 3.12.14 (с исключениями 192.0.0.9/.10).
/// 240.0.0.0/4 уже покрывает 255.255.255.255/32.
fn ipv4_private(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    (o[0] == 0)
        || (o[0] == 10)
        || (o[0] == 127)
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && o[1] >= 16 && o[1] <= 31)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0 && o[3] != 9 && o[3] != 10)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || (o[0] >= 240)
}

fn ipv4_loopback(ip: Ipv4Addr) -> bool {
    ip.octets()[0] == 127
}

fn ipv4_link_local(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 169 && o[1] == 254
}

/// IPv6: приватность/loopback/link-local по спискам CPython 3.12.14.
/// IPv4-mapped (::ffff:a.b.c.d) классифицируется как соответствующий IPv4.
fn ipv6_flags(ip: Ipv6Addr) -> (bool, bool, bool) {
    let seg = ip.segments();
    let mapped = seg[0] == 0
        && seg[1] == 0
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0xffff;
    if mapped {
        let v4 = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            seg[6] as u8,
            (seg[7] >> 8) as u8,
            seg[7] as u8,
        );
        return (
            ipv4_private(v4),
            ipv4_loopback(v4),
            ipv4_link_local(v4),
        );
    }
    let loopback = seg == [0, 0, 0, 0, 0, 0, 0, 1];
    let link_local = (seg[0] & 0xffc0) == 0xfe80; // fe80::/10

    // is_private: входит в одну из сетей И НЕ входит в исключения.
    let s = |i: usize| seg[i];
    let in_net = (seg[0..8] == [0, 0, 0, 0, 0, 0, 0, 1])                   // ::1/128
        || (seg[0..8] == [0, 0, 0, 0, 0, 0, 0, 0])                          // ::/128
        || mapped                                                           // ::ffff:0:0/96
        || (seg[0..3] == [0x64, 0xff9b, 1])                                 // 64:ff9b:1::/48
        || (s(0) == 0x100 && seg[1..4] == [0, 0, 0])                        // 100::/64
        || (s(0) == 0x2001 && (s(1) & 0xfe00) == 0)                         // 2001::/23
        || (s(0) == 0x2001 && s(1) == 0x0db8)                               // 2001:db8::/32
        || (s(0) == 0x2002)                                                 // 2002::/16
        || (s(0) == 0x3fff && (s(1) & 0xf000) == 0)                         // 3fff::/20
        || (s(0) & 0xfe00) == 0xfc00                                        // fc00::/7
        || ((s(0) & 0xffc0) == 0xfe80);                                     // fe80::/10
    let in_exc = (s(0) == 0x2001 && s(1) == 0x0001 && seg[2..7] == [0, 0, 0, 0, 0] && (s(7) == 1 || s(7) == 2))
        || (s(0) == 0x2001 && s(1) == 0x0003)                               // 2001:3::/32
        || (seg[0..3] == [0x2001, 0x0004, 0x0112])                          // 2001:4:112::/48
        || (s(0) == 0x2001 && (s(1) & 0xfff0) == 0x0020)                    // 2001:20::/28
        || (s(0) == 0x2001 && (s(1) & 0xfff0) == 0x0030);                   // 2001:30::/28
    (in_net && !in_exc, loopback, link_local)
}

fn is_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => ipv4_private(v4) || ipv4_loopback(v4) || ipv4_link_local(v4),
        IpAddr::V6(v6) => {
            let (priv_, loop_, link_) = ipv6_flags(v6);
            priv_ || loop_ || link_
        }
    }
}

// ---------- Резолв (аналог resolve_ip) ----------

fn resolve_ip(host: &str) -> Option<String> {
    // литеральный IP → классификация без DNS
    if let Ok(ip) = host.parse::<IpAddr>() {
        return if is_blocked(ip) { None } else { Some(host.to_string()) };
    }
    // домен → системный резолв (как socket.getaddrinfo)
    match (host, 0u16).to_socket_addrs() {
        Ok(addrs) => {
            for a in addrs {
                let ip = a.ip();
                if !is_blocked(ip) {
                    return Some(ip.to_string());
                }
            }
            None
        }
        Err(_) => None,
    }
}

// ---------- check (аналог check) ----------

fn check(entry: &Value) -> Option<Value> {
    let host = entry.as_object()?.get("host")?.as_str()?;
    let ip = resolve_ip(host)?;
    let mut e = entry.clone();
    let m: &mut Map<String, Value> = e.as_object_mut()?;
    m.insert("resolved_ip".into(), Value::String(ip));
    m.insert("remote_dns".into(), Value::String(RECOMMENDED_DOH.into()));
    Some(e)
}

// ---------- Ключи сортировки и дедупа ----------

/// Аналог e.get("ping_ms", 9999). Нечисловое значение → 9999.0 (Python упал бы).
fn ping_key(e: &Value) -> f64 {
    e.get("ping_ms").and_then(Value::as_f64).unwrap_or(9999.0)
}

/// Аналог ключа (resolved_ip, port) в Python-множестве: 443 и 443.0 равны,
/// "443" (строка) не равна числу, отсутствие port — свой ключ (Python упал бы).
fn dedup_key(e: &Value) -> String {
    let ip = e.get("resolved_ip").and_then(Value::as_str).unwrap_or("");
    let port = match e.get("port") {
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(f) = n.as_f64() {
                if f.fract() == 0.0 && f.is_finite() {
                    format!("{}", f as i64)
                } else {
                    format!("{}", f)
                }
            } else {
                n.to_string()
            }
        }
        Some(Value::String(s)) => format!("s:{}", s),
        Some(v) => v.to_string(),
        None => String::new(),
    };
    format!("{}\u{0}{}", ip, port)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let root = env::var("KOTEITO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let in_path = args
        .get(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("pinged_configs.json"));
    let out_path = args
        .get(2)
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("dns_checked_configs.json"));

    let data = match fs::read_to_string(&in_path) {
        Ok(d) => d,
        Err(e) => {
            println!("pinged_configs.json не читается ({}): записываю пустой результат", e);
            let _ = fs::write(&out_path, "[]");
            exit(0);
        }
    };
    let configs: Vec<Value> = match serde_json::from_str(&data) {
        Ok(Value::Array(a)) => a,
        Err(e) => {
            println!("pinged_configs.json не читается ({}): записываю пустой результат", e);
            let _ = fs::write(&out_path, "[]");
            exit(0);
        }
        _ => {
            println!("pinged_configs.json не читается (не массив JSON): записываю пустой результат");
            let _ = fs::write(&out_path, "[]");
            exit(0);
        }
    };
    let total = configs.len();

    // Параллельный резолв: чанки по потокам (аналог ThreadPoolExecutor(max_workers=40)),
    // порядок входа сохраняется (ex.map сохраняет порядок).
    let workers = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .max(1);
    let chunk_size = total.div_ceil(workers).max(1);
    let mut resolved: Vec<Value> = Vec::new();
    thread::scope(|s| {
        let handles: Vec<_> = configs
            .chunks(chunk_size)
            .map(|chunk| {
                s.spawn(move || chunk.iter().filter_map(check).collect::<Vec<Value>>())
            })
            .collect();
        for h in handles {
            if let Ok(part) = h.join() {
                resolved.extend(part);
            }
        }
    });

    println!("DNS-проверка пройдена: {} из {}", resolved.len(), total);

    // Стабильная сортировка по ping_ms (list.sort в Python стабильна).
    resolved.sort_by(|a, b| {
        ping_key(a)
            .partial_cmp(&ping_key(b))
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let mut seen: HashSet<String> = HashSet::new();
    let mut results: Vec<Value> = Vec::new();
    let mut duplicates_removed = 0usize;
    for e in resolved {
        if !seen.insert(dedup_key(&e)) {
            duplicates_removed += 1;
            continue;
        }
        results.push(e);
    }
    if duplicates_removed > 0 {
        println!("Убрано дублей по реальному IP: {}", duplicates_removed);
    }

    let out = serde_json::to_string_pretty(&results).unwrap_or_else(|_| "[]".into());
    let _ = fs::write(&out_path, out);
}
