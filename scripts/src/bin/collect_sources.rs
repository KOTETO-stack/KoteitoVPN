// -*- coding: utf-8 -*-
//! collect_sources — Rust-порт scripts/collect_sources.py (волна 3).
//!
//! Скачивает конфиги (vless://, trojan://, hysteria2://, hy2://) из sources.txt.
//! Каждая ссылка — либо обычный текст, либо base64-строка. Результат:
//! raw_configs.json — список строк-конфигов (ещё не отфильтрованных).
//!
//! Точный порт Python-семантики:
//!   PROTO_RE (4 альтернации по порядку), HOST_PORT_RE / BRACKET_HOST_PORT_RE (search),
//!   base64.b64decode(validate=False) (эмуляция a2b_base64 CPython),
//!   .decode("utf-8", errors="ignore") (пропуск максимальной невалидной подпоследовательности),
//!   random.sample (MT19937 + _randbelow/getrandbits, порог setsize как в CPython),
//!   json.dump(ensure_ascii=False, indent=0), sorted() строк, dict-порядок дедупликации.
//!
//! Сеть: реальный режим без TLS-крейтов (волна 7) — подсказка в stderr + exit 1,
//! подстраховка в workflow запускает Python. Фикстуры: env COLLECT_SOURCES_FIXTURES
//! (путь к JSON: {url: body | {"__http_error__": {code,msg}} | {"__error__": str}}).
//! Для детерминированных тестов: env COLLECT_SOURCES_SEED (int, как random.seed(int));
//! selftest: env COLLECT_SOURCES_SELFTEST="n,k" — печатает JSON-список выбранных индексов.

use serde_json::{Map, Value};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::exit;
use std::sync::OnceLock;
use std::thread;

const TIMEOUT: u64 = 12; // как в collect_sources.py (в фикстурах не используется)
const UA: &str = "Mozilla/5.0 (KoteitoVPN-collector)";
const MAX_WORKERS: usize = 20;
const MAX_PER_SOURCE: usize = 3000;
const MAX_TOTAL_CANDIDATES: usize = 25000;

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

// ---------- \s из Python re ----------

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
            i += 1; // skip 1 байт
            continue;
        }
        // проверки границ и минимума (E0: A0-BF, ED: 80-9F, F0: 90-BF, F4: 80-8F)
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
                i += 3; // обрыв на 4-м байте — skip подпоследовательности из 3
                continue;
            }
            i += 2; // обрыв на 3-м байте — skip 2
            continue;
        }
        i += 1; // старт-байт не начал валидную последовательность — skip 1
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
        _ => None, // в non-strict такие символы отбрасываются
    }
}

/// binascii.a2b_base64(s, strict_mode=False). Err — binascii.Error.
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
            // .decode("utf-8", errors="ignore")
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

/// findall PROTO_RE, IGNORECASE. Альтернации перебираются по порядку, как в re.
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

// ---------- HOST_PORT_RE / BRACKET_HOST_PORT_RE (search, первое совпадение) ----------

/// `://[^@/]*@([^:/?#\s]+):(\d{1,5})` IGNORECASE — поиск по всем стартовым позициям.
fn host_port_re_search(text: &str) -> Option<(String, String)> {
    let chars: Vec<char> = text.chars().collect();
    let is_g1 = |c: char| !(c == ':' || c == '/' || c == '?' || c == '#' || re_ws(c));
    for p in 0..chars.len() {
        if !(chars[p] == ':'
            && p + 2 < chars.len()
            && chars[p + 1] == '/'
            && chars[p + 2] == '/')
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
        let host: String = chars[g1_start..r].iter().collect();
        let port: String = chars[r + 1..r + 1 + cnt].iter().collect();
        return Some((host, port));
    }
    None
}

/// `://[^@/]*@\[([0-9a-fA-F:.]+)\]:(\d{1,5})` IGNORECASE.
fn bracket_host_port_re_search(text: &str) -> Option<(String, String)> {
    let chars: Vec<char> = text.chars().collect();
    let is_hexish = |c: char| c.is_ascii_hexdigit() || c == ':' || c == '.';
    for p in 0..chars.len() {
        if !(chars[p] == ':'
            && p + 2 < chars.len()
            && chars[p + 1] == '/'
            && chars[p + 2] == '/')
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
        if r == g1_start
            || r + 1 >= chars.len()
            || chars[r] != ']'
            || chars[r + 1] != ':'
        {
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
        let host: String = chars[g1_start..r].iter().collect();
        let port: String = chars[r + 2..r + 2 + cnt].iter().collect();
        return Some((host, port));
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

// ---------- random: MT19937 + sample (точный порт CPython) ----------

struct Mt19937 {
    mt: [u32; 624],
    idx: usize,
}

impl Mt19937 {
    fn fresh_state() -> [u32; 624] {
        let mut mt = [0u32; 624];
        mt[0] = 19650218u32;
        for i in 1..624 {
            mt[i] = 1812433253u32
                .wrapping_mul(mt[i - 1] ^ (mt[i - 1] >> 30))
                .wrapping_add(i as u32);
        }
        mt
    }

    /// random.seed(int): |n| → 32-битные слова little-endian (без ведущих нулей,
    /// для 0 — [0]) → init_by_array.
    fn seed_int(&mut self, n: u128) {
        let mut key: Vec<u32> = Vec::new();
        if n == 0 {
            key.push(0);
        } else {
            let mut v = n;
            while v > 0 {
                key.push((v & 0xffff_ffff) as u32);
                v >>= 32;
            }
        }
        self.init_by_array(&key);
    }

    fn init_by_array(&mut self, key: &[u32]) {
        self.mt = Self::fresh_state();
        let mut i = 1usize;
        let mut j = 0usize;
        let mut k = 624usize.max(key.len());
        while k > 0 {
            self.mt[i] = (self.mt[i]
                ^ ((self.mt[i - 1] ^ (self.mt[i - 1] >> 30)).wrapping_mul(1664525)))
            .wrapping_add(key[j])
            .wrapping_add(j as u32);
            i += 1;
            j += 1;
            if i >= 624 {
                self.mt[0] = self.mt[623];
                i = 1;
            }
            if j >= key.len() {
                j = 0;
            }
            k -= 1;
        }
        let mut k = 623i32;
        while k > 0 {
            self.mt[i] = (self.mt[i]
                ^ ((self.mt[i - 1] ^ (self.mt[i - 1] >> 30)).wrapping_mul(1566083941)))
            .wrapping_sub(i as u32);
            i += 1;
            if i >= 624 {
                self.mt[0] = self.mt[623];
                i = 1;
            }
            k -= 1;
        }
        self.mt[0] = 1 << 31;
        self.idx = 624;
    }

    fn genrand(&mut self) -> u32 {
        if self.idx >= 624 {
            for i in 0..624 {
                let y = (self.mt[i] & 0x8000_0000) | (self.mt[(i + 1) % 624] & 0x7fff_ffff);
                let mut next = self.mt[(i + 397) % 624] ^ (y >> 1);
                if y & 1 != 0 {
                    next ^= 0x9908_b0df;
                }
                self.mt[i] = next;
            }
            self.idx = 0;
        }
        let y = self.mt[self.idx];
        self.idx += 1;
        let mut y = y;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9d2c_5680;
        y ^= (y << 15) & 0xefc6_0000;
        y ^= y >> 18;
        y
    }

    /// random.getrandbits(k): слова little-endian, старшее слово сдвигается вправо.
    fn getrandbits(&mut self, k: u32) -> u128 {
        if k == 0 {
            return 0;
        }
        let words = ((k - 1) / 32 + 1) as usize;
        let mut result: u128 = 0;
        let mut kk = k;
        for i in 0..words {
            let mut r = self.genrand();
            if kk < 32 {
                r >>= 32 - kk;
            }
            result |= (r as u128) << (32 * i);
            kk = kk.saturating_sub(32);
        }
        result
    }

    /// _randbelow_with_getrandbits(n): k = n.bit_length(), reject r >= n.
    fn randbelow(&mut self, n: u64) -> u64 {
        let k = 64 - n.leading_zeros(); // bit_length
        loop {
            let r = self.getrandbits(k);
            if (r as u64) < n {
                return r as u64;
            }
        }
    }
}

/// random.sample(population, k) — точный порт алгоритма CPython
/// (pool-вариант при n <= setsize, иначе set-вариант; setsize = 21,
/// при k > 5 += 4 ** ceil(log(k*3, 4)) — считаем в целых, эквивалентно).
fn py_sample<T: Clone>(rng: &mut Mt19937, population: &[T], k: usize) -> Vec<T> {
    let n = population.len();
    let mut result: Vec<T> = Vec::with_capacity(k);
    let mut setsize = 21usize;
    if k > 5 {
        let mut p = 1usize;
        while p < k * 3 {
            p *= 4;
        }
        setsize += p;
    }
    if n <= setsize {
        let mut pool: Vec<T> = population.to_vec();
        for i in 0..k {
            let j = rng.randbelow((n - i) as u64) as usize;
            result.push(pool[j].clone());
            pool[j] = pool[n - i - 1].clone();
        }
    } else {
        let mut selected: HashSet<usize> = HashSet::new();
        for _ in 0..k {
            let mut j = rng.randbelow(n as u64) as usize;
            while selected.contains(&j) {
                j = rng.randbelow(n as u64) as usize;
            }
            selected.insert(j);
            result.push(population[j].clone());
        }
    }
    result
}

/// ГСЧ для продакшена: зерно из времени + pid (как OS-seeding в Python).
fn make_rng() -> Mt19937 {
    let mut rng = Mt19937 {
        mt: Mt19937::fresh_state(),
        idx: 624,
    };
    if let Ok(s) = env::var("COLLECT_SOURCES_SEED") {
        if !s.is_empty() {
            // как int(s) в Python: ведущие пробелы/плюс допустимы
            let t = s.trim();
            let (neg, t) = if let Some(t) = t.strip_prefix('-') {
                (true, t)
            } else {
                (false, t.trim_start_matches('+'))
            };
            let v = u128::from_str_radix(t, 10).unwrap_or(0);
            rng.seed_int(v); // random.seed(abs(n))
            let _ = neg;
            return rng;
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id() as u128;
    rng.seed_int(nanos ^ (pid << 64) ^ 0x5dee_c66d);
    rng
}

// ---------- транспорт ----------

fn fixtures() -> &'static Option<Map<String, Value>> {
    static FIX: OnceLock<Option<Map<String, Value>>> = OnceLock::new();
    FIX.get_or_init(|| {
        match env::var("COLLECT_SOURCES_FIXTURES") {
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
fn fetch_body(url: &str) -> Result<String, String> {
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

/// fetch_one из collect_sources.py: список конфигов одного источника.
fn fetch_one(rng: &mut Mt19937, url: &str) -> Vec<String> {
    let raw = match fetch_body(url) {
        Ok(body) => body,
        Err(e) => {
            eprintln!("[skip] {} -> {}", url, e);
            return Vec::new();
        }
    };

    let mut configs = proto_findall(&raw);

    if let Some(decoded) = try_base64_decode(&raw) {
        configs.extend(proto_findall(&decoded));
    }

    if configs.is_empty() {
        for line in py_splitlines(&raw) {
            let line = py_trim(&line);
            if line.is_empty() {
                continue;
            }
            if let Some(dec) = try_base64_decode(line) {
                configs.extend(proto_findall(&dec));
            }
        }
    }

    let total_found = configs.len();
    if total_found > MAX_PER_SOURCE {
        configs = py_sample(rng, &configs, MAX_PER_SOURCE);
        println!(
            "[ok]   {} -> {} configs (взято случайных {})",
            url, total_found, MAX_PER_SOURCE
        );
    } else {
        println!("[ok]   {} -> {} configs", url, total_found);
    }
    configs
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

// ---------- selftest: py_sample vs Python (фузз) ----------

fn selftest() {
    let spec = env::var("COLLECT_SOURCES_SELFTEST").unwrap_or_default();
    let parts: Vec<&str> = spec.split(',').collect();
    if parts.len() != 2 {
        eprintln!("SELFTEST формат: n,k");
        exit(2);
    }
    let n: usize = parts[0].trim().parse().unwrap_or(0);
    let k: usize = parts[1].trim().parse().unwrap_or(0);
    let pop: Vec<String> = (0..n).map(|i| i.to_string()).collect();
    let mut rng = make_rng();
    let sel = py_sample(&mut rng, &pop, k);
    // печатаем ИНДЕКСЫ выбранных элементов (элемент = его индекс в строковом виде)
    let idx: Vec<Value> = sel.iter().map(|s| Value::from(s.as_str())).collect();
    println!("{}", serde_json::to_string(&Value::Array(idx)).unwrap());
    exit(0);
}

// ---------- main ----------

fn main() {
    if env::var("COLLECT_SOURCES_SELFTEST").is_ok() {
        selftest();
    }

    let root = root_dir();
    let sources_file = root.join("sources.txt");
    let out_file = root.join("raw_configs.json");

    let urls = load_sources(&sources_file);
    println!("Источников в списке: {}", urls.len());

    // ThreadPoolExecutor(max_workers=20) + map: порядок результатов = порядок URL.
    // rng под Mutex — общий, как global random в Python (выборки в воркерах
    // недетерминированы по порядку и в Python).
    let rng_cell = std::sync::Mutex::new(make_rng());
    let per_url: Vec<Vec<String>> = thread::scope(|s| {
        let n_workers = MAX_WORKERS.min(urls.len().max(1));
        let chunk = (urls.len() + n_workers - 1) / n_workers;
        let mut handles = Vec::new();
        for w in 0..n_workers {
            let part: Vec<String> = urls.iter().skip(w * chunk).take(chunk).cloned().collect();
            let rng_ref = &rng_cell;
            handles.push(s.spawn(move || {
                let mut out = Vec::new();
                for url in &part {
                    let mut r = rng_ref.lock().unwrap();
                    out.push(fetch_one(&mut r, url));
                }
                out
            }));
        }
        let mut all: Vec<Vec<String>> = vec![Vec::new(); urls.len()];
        for (w, h) in handles.into_iter().enumerate() {
            let part = h.join().unwrap_or_default();
            for (i, configs) in part.into_iter().enumerate() {
                let idx = w * chunk + i;
                if idx < all.len() {
                    all[idx] = configs;
                }
            }
        }
        all
    });

    let mut all_configs: Vec<String> = Vec::new();
    for configs in &per_url {
        all_configs.extend(configs.iter().cloned());
    }

    // Конфиги из Telegram-каналов (collect_telegram.py)
    let telegram_file = root.join("output").join("telegram_configs.txt");
    if telegram_file.exists() {
        match fs::read_to_string(&telegram_file) {
            Ok(content) => {
                let mut tg_lines: Vec<String> = Vec::new();
                for line in content.split('\n') {
                    let line = py_trim(line);
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    tg_lines.push(line.to_string());
                }
                println!("Добавлено из Telegram-каналов: {}", tg_lines.len());
                all_configs.extend(tg_lines);
            }
            Err(e) => {
                eprintln!("[skip] telegram_configs.txt -> {}", e);
            }
        }
    }

    // Дедупликация по (host, port): dict-порядок первого вхождения
    let mut seen_keys: HashSet<Key> = HashSet::new();
    let mut unique: Vec<String> = Vec::new();
    for raw in &all_configs {
        let key = host_port_key(raw);
        if seen_keys.insert(key) {
            unique.push(raw.clone());
        }
    }

    println!(
        "Всего собрано: {}, уникальных по host:port: {}",
        all_configs.len(),
        unique.len()
    );

    if unique.len() > MAX_TOTAL_CANDIDATES {
        let from = unique.len();
        let mut rng = rng_cell.into_inner().unwrap();
        unique = py_sample(&mut rng, &unique, MAX_TOTAL_CANDIDATES);
        println!(
            "Превышен общий предохранитель — взята случайная выборка {} из {}",
            MAX_TOTAL_CANDIDATES, from
        );
    }

    unique.sort();

    let val: Vec<Value> = unique.iter().map(|s| Value::from(s.as_str())).collect();
    let text = dump_py(&Value::Array(val), 0, 0);
    let mut f = fs::File::create(&out_file).unwrap_or_else(|e| {
        eprintln!("не могу записать {}: {}", out_file.display(), e);
        exit(1);
    });
    f.write_all(text.as_bytes()).unwrap_or_else(|e| {
        eprintln!("не могу записать {}: {}", out_file.display(), e);
        exit(1);
    });

    if fixtures().is_none() {
        eprintln!(
            "Rust-порт collect_sources работает только в режиме фикстур (env COLLECT_SOURCES_FIXTURES); \
             в реальном режиме нужен TLS (волна 7) — передаю работу Python"
        );
        exit(1);
    }
    exit(0);
}
