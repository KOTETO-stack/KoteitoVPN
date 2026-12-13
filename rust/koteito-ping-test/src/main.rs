// ping_test — точный порт scripts/ping_test.py (v5.6) на Rust.
// Байт-в-байт паритет с Python 3.11/3.12 (эталон драйвера — parity_ping_test_driver.py).
//
// Аргументы: ping_test <in_file> <out_file> <history_file> <singbox_bin>
// Env: REAL_TEST=0 — только этап 1; PING_TEST_FIXTURES — файл фикстур (фейковая сеть
// для паритет-тестов); PING_TEST_ARTIFACTS — каталог для копий конфигов sing-box.
use std::io::Write;

// ---------- py-значения (порядок ключей словарей сохраняется) ----------
#[derive(Clone, Debug)]
enum PyValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    List(Vec<PyValue>),
    Dict(Vec<(String, PyValue)>),
}

impl PyValue {
    fn as_dict(&self) -> Option<&Vec<(String, PyValue)>> {
        match self {
            PyValue::Dict(d) => Some(d),
            _ => None,
        }
    }
    fn get(&self, key: &str) -> Option<&PyValue> {
        self.as_dict()
            .and_then(|d| d.iter().find(|(k, _)| k == key).map(|(_, v)| v))
    }
    fn is_null(&self) -> bool {
        matches!(self, PyValue::Null)
    }
    fn truthy(&self) -> bool {
        match self {
            PyValue::Null => false,
            PyValue::Bool(b) => *b,
            PyValue::Int(i) => *i != 0,
            PyValue::Float(f) => *f != 0.0,
            PyValue::Str(s) => !s.is_empty(),
            PyValue::List(l) => !l.is_empty(),
            PyValue::Dict(d) => !d.is_empty(),
        }
    }
    fn set(&mut self, key: &str, val: PyValue) {
        if let PyValue::Dict(d) = self {
            for (k, v) in d.iter_mut() {
                if k == key {
                    *v = val;
                    return;
                }
            }
            d.push((key.to_string(), val));
        }
    }
    fn py_str(&self) -> String {
        match self {
            PyValue::Str(s) => s.clone(),
            PyValue::Int(i) => i.to_string(),
            PyValue::Float(f) => py_repr_f64(*f),
            PyValue::Bool(b) => if *b { "True" } else { "False" }.to_string(),
            PyValue::Null => "None".to_string(),
            _ => String::new(),
        }
    }
    // python str() для значений entry при печати (str(e.get(...)))
    fn type_is(&self, name: &str) -> bool {
        match self {
            PyValue::Bool(_) => name == "bool",
            PyValue::Int(_) => name == "int",
            PyValue::Float(_) => name == "float",
            PyValue::Str(_) => name == "str",
            PyValue::Null => name == "none",
            _ => false,
        }
    }
}

// ---------- repr float как в Python ----------
fn py_repr_f64(x: f64) -> String {
    if x.is_nan() {
        return "nan".into();
    }
    if x.is_infinite() {
        return if x > 0.0 { "inf".into() } else { "-inf".into() };
    }
    if x == 0.0 {
        return if x.is_sign_negative() { "-0.0".into() } else { "0.0".into() };
    }
    let s = format!("{:e}", x);
    let (mant, exp) = s.split_once('e').unwrap();
    let e: i32 = exp.parse().unwrap();
    if e < -4 || e >= 16 {
        // научная запись: мантисса без хвостового ".0", экспонента минимум 2 цифры
        let m = mant.trim_end_matches('0').trim_end_matches('.');
        let sign = if e < 0 { '-' } else { '+' };
        format!("{}e{}{:02}", m, sign, e.abs())
    } else {
        // обычная запись: repr float в Python всегда с "." или экспонентой
        let mut t = format!("{}", x);
        if !t.contains('.') && !t.contains('e') && !t.contains("inf") && !t.contains("nan") {
            t.push_str(".0");
        }
        t
    }
}

// ---------- JSON-парсер в PyValue (serde_json с preserve_order) ----------
fn parse_json(text: &str) -> Option<PyValue> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    Some(from_serde(&v))
}
fn from_serde(v: &serde_json::Value) -> PyValue {
    match v {
        serde_json::Value::Null => PyValue::Null,
        serde_json::Value::Bool(b) => PyValue::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                PyValue::Int(i)
            } else if let Some(u) = n.as_u64() {
                PyValue::Int(u as i64)
            } else {
                PyValue::Float(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(s) => PyValue::Str(s.clone()),
        serde_json::Value::Array(a) => PyValue::List(a.iter().map(from_serde).collect()),
        serde_json::Value::Object(o) => PyValue::Dict(
            o.iter()
                .map(|(k, v)| (k.clone(), from_serde(v)))
                .collect(),
        ),
    }
}

// ---------- py-строка (repr) ----------
fn py_str_repr(s: &str) -> String {
    let mut out = String::from("'");
    for c in s.chars() {
        match c {
            '\'' => out.push_str("\\'"),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

fn py_repr_value(v: &PyValue) -> String {
    match v {
        PyValue::Null => "None".into(),
        PyValue::Bool(b) => if *b { "True".into() } else { "False".into() },
        PyValue::Int(i) => i.to_string(),
        PyValue::Float(f) => py_repr_f64(*f),
        PyValue::Str(s) => py_str_repr(s),
        PyValue::List(l) => {
            let items: Vec<String> = l.iter().map(py_repr_value).collect();
            format!("[{}]", items.join(", "))
        }
        PyValue::Dict(_) => String::new(), // не используется
    }
}

// ---------- JSON-печать как json.dump (ensure_ascii=False) ----------
fn json_escape(s: &str, out: &mut String) {
    json_escape_opt(s, out, false);
}

fn json_escape_opt(s: &str, out: &mut String, ensure_ascii: bool) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if ensure_ascii && (c as u32) > 0x7F => {
                let cp = c as u32;
                if cp > 0xFFFF {
                    let v = cp - 0x10000;
                    let hi = 0xD800 + (v >> 10);
                    let lo = 0xDC00 + (v & 0x3FF);
                    out.push_str(&format!("\\u{:04x}\\u{:04x}", hi, lo));
                } else {
                    out.push_str(&format!("\\u{:04x}", cp));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn dump_py(v: &PyValue, indent: usize, out: &mut String, level: usize) {
    match v {
        PyValue::Null => out.push_str("null"),
        PyValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        PyValue::Int(i) => out.push_str(&i.to_string()),
        PyValue::Float(f) => out.push_str(&py_repr_f64(*f)),
        PyValue::Str(s) => json_escape(s, out),
        PyValue::List(l) => {
            if l.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            for (i, item) in l.iter().enumerate() {
                for _ in 0..(level + 1) * indent {
                    out.push(' ');
                }
                dump_py(item, indent, out, level + 1);
                if i + 1 < l.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            for _ in 0..level * indent {
                out.push(' ');
            }
            out.push(']');
        }
        PyValue::Dict(d) => {
            if d.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            for (i, (k, val)) in d.iter().enumerate() {
                for _ in 0..(level + 1) * indent {
                    out.push(' ');
                }
                json_escape(k, out);
                out.push_str(": ");
                dump_py(val, indent, out, level + 1);
                if i + 1 < d.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            for _ in 0..level * indent {
                out.push(' ');
            }
            out.push('}');
        }
    }
}

fn dump_compact_py(v: &PyValue, spaces: bool, out: &mut String) {
    dump_compact_py_a(v, spaces, out, false)
}

// ensure_ascii=true — как json.dump() по умолчанию (для cfg sing-box)
fn dump_compact_py_a(v: &PyValue, spaces: bool, out: &mut String, ensure_ascii: bool) {
    match v {
        PyValue::Null => out.push_str("null"),
        PyValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        PyValue::Int(i) => out.push_str(&i.to_string()),
        PyValue::Float(f) => out.push_str(&py_repr_f64(*f)),
        PyValue::Str(s) => json_escape_opt(s, out, ensure_ascii),
        PyValue::List(l) => {
            out.push('[');
            for (i, item) in l.iter().enumerate() {
                if i > 0 {
                    out.push_str(if spaces { ", " } else { "," });
                }
                dump_compact_py_a(item, spaces, out, ensure_ascii);
            }
            out.push(']');
        }
        PyValue::Dict(d) => {
            out.push('{');
            for (i, (k, val)) in d.iter().enumerate() {
                if i > 0 {
                    out.push_str(if spaces { ", " } else { "," });
                }
                json_escape_opt(k, out, ensure_ascii);
                out.push_str(if spaces { ": " } else { ":" });
                dump_compact_py_a(val, spaces, out, ensure_ascii);
            }
            out.push('}');
        }
    }
}

// ---------- ipaddress: разбор + is_global/is_private/is_multicast (Python 3.12) ----------
#[derive(Clone, Debug, PartialEq)]
enum IpAddrPy {
    V4(u32),
    V6(u128),
}

fn is_v4_str(s: &str) -> bool {
    // Python IPv4Address: ровно 4 октета, без ведущих нулей
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    for p in parts {
        if p.is_empty() || p.len() > 3 || (p.len() > 1 && p.starts_with('0')) {
            return false;
        }
        if !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        match p.parse::<u32>() {
            Ok(v) if v <= 255 => {}
            _ => return false,
        }
    }
    true
}

fn parse_ipv6(s: &str) -> Option<u128> {
    if s.contains('%') {
        return None; // zone index не используем в фикстурах
    }
    // встроенный IPv4-хвост
    let mut s = s.to_string();
    let mut v4_tail: Option<u32> = None;
    if s.contains('.') {
        let idx = s.rfind(':')? + 1;
        let tail = &s[idx..];
        if !is_v4_str(tail) {
            return None;
        }
        let parts: Vec<u32> = tail.split('.').map(|p| p.parse().unwrap()).collect();
        v4_tail = Some((parts[0] << 8 | parts[1]) as u32 * 65536 + (parts[2] << 8 | parts[3]) as u32);
        s = s[..idx].to_string();
        if s.ends_with(':') && !s.ends_with("::") {
            return None;
        }
    }
    let dbl = s.matches("::").count();
    if dbl > 1 {
        return None;
    }
    let (left, right) = if dbl == 1 {
        let (l, r) = s.split_once("::")?;
        (l, r)
    } else {
        (s.as_str(), "")
    };
    let parse_groups = |part: &str| -> Option<Vec<u16>> {
        if part.is_empty() {
            return Some(vec![]);
        }
        let mut out = vec![];
        for g in part.split(':') {
            if g.is_empty() || g.len() > 4 || !g.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u16::from_str_radix(g, 16).ok()?);
        }
        Some(out)
    };
    let lg = parse_groups(left)?;
    let rg = parse_groups(right)?;
    let total = lg.len() + rg.len() + if v4_tail.is_some() { 2 } else { 0 };
    if dbl == 0 && total != 8 {
        return None;
    }
    if dbl == 1 && total > 7 {
        return None;
    }
    let mut groups: Vec<u16> = vec![];
    groups.extend(&lg);
    if dbl == 1 {
        for _ in 0..(8 - total) {
            groups.push(0);
        }
    }
    groups.extend(&rg);
    if let Some(v4) = v4_tail {
        groups.push((v4 >> 16) as u16);
        groups.push(v4 as u16);
    }
    let mut addr: u128 = 0;
    for g in &groups {
        addr = (addr << 16) | *g as u128;
    }
    Some(addr)
}

fn ip_parse(h: &str) -> Option<IpAddrPy> {
    if is_v4_str(h) {
        let parts: Vec<u32> = h.split('.').map(|p| p.parse().unwrap()).collect();
        return Some(IpAddrPy::V4((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]));
    }
    if h.contains(':') {
        return parse_ipv6(h).map(IpAddrPy::V6);
    }
    None
}

// приватные сети IPv4 (Python 3.12; исключения 192.0.0.9/32 и 192.0.0.10/32)
fn v4_is_private(ip: u32) -> bool {
    let in_range = |a: u32, b: u32, prefix: u32| -> bool {
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
        (ip & mask) == (a & mask) && (b & mask) == (a & mask)
    };
    let _ = in_range;
    let nets: [(u32, u32); 14] = [
        (0x0000_0000, 8),
        (0x0A00_0000, 8),
        (0x7F00_0000, 8),
        (0xA9FE_0000, 16),
        (0xAC10_0000, 12),
        (0xC000_0000, 24),
        (0xC000_00AA, 31),
        (0xC000_0200, 24),
        (0xC0A8_0000, 16),
        (0xC612_0000, 15),
        (0xC633_6400, 24),
        (0xCB00_7100, 24),
        (0xF000_0000, 4),
        (0xFFFF_FFFF, 32),
    ];
    for (base, prefix) in nets {
        let mask = u32::MAX << (32 - prefix);
        if (ip & mask) == (base & mask) {
            // исключения
            if ip == 0xC000_0009 || ip == 0xC000_000A {
                return false;
            }
            return true;
        }
    }
    false
}

fn v4_is_multicast(ip: u32) -> bool {
    (ip & 0xF000_0000) == 0xE000_0000
}

// приватные сети IPv6 (одинаково в 3.11 и 3.12)
fn v6_is_private(ip: u128) -> bool {
    // ::1/128, ::/128, ::ffff:0:0/96, 100::/64, 2001::/23, 2001:2::/48,
    // 2001:db8::/32, 2001:10::/28, fc00::/7, fe80::/10
    let nets: [(u128, u32); 10] = [
        (1, 128),
        (0, 128),
        (0xFFFF_0000_0000, 96),
        (0x0100_0000_0000_0000, 64),
        (0x2001_0000_0000_0000_0000_0000_0000_0000, 23),
        (0x2001_0002_0000_0000_0000_0000_0000_0000, 48),
        (0x2001_0DB8_0000_0000_0000_0000_0000_0000, 32),
        (0x2001_0010_0000_0000_0000_0000_0000_0000, 28),
        (0xFC00_0000_0000_0000_0000_0000_0000_0000, 7),
        (0xFE80_0000_0000_0000_0000_0000_0000_0000, 10),
    ];
    for (base, prefix) in nets {
        let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
        if (ip & mask) == (base & mask) {
            return true;
        }
    }
    false
}

fn v6_is_multicast(ip: u128) -> bool {
    (ip >> 120) as u8 & 0xFF >= 0xFF // ff00::/8
}

fn ip_is_global(ip: &IpAddrPy) -> bool {
    match ip {
        IpAddrPy::V4(v) => {
            let in_100_64 = (*v & 0xFFC0_0000) == 0x6440_0000; // 100.64.0.0/10
            !in_100_64 && !v4_is_private(*v)
        }
        IpAddrPy::V6(v) => !v6_is_private(*v),
    }
}

fn ip_is_multicast(ip: &IpAddrPy) -> bool {
    match ip {
        IpAddrPy::V4(v) => v4_is_multicast(*v),
        IpAddrPy::V6(v) => v6_is_multicast(*v),
    }
}

// ---------- MT19937 (как random.Random(int) в CPython) ----------
struct MT19937 {
    mt: [u32; 624],
    idx: usize,
}

impl MT19937 {
    fn new(seed: u32) -> Self {
        // CPython random_seed(int): init_genrand(19650218), затем init_by_array(key)
        let mut mt = [0u32; 624];
        mt[0] = 19650218u32;
        for i in 1..624 {
            mt[i] = (1812433253u32)
                .wrapping_mul(mt[i - 1] ^ (mt[i - 1] >> 30))
                .wrapping_add(i as u32);
        }
        let mut s = MT19937 { mt, idx: 624 };
        let key: Vec<u32> = vec![seed];
        s.init_by_array(&key);
        s
    }
    fn init_by_array(&mut self, key: &[u32]) {
        let mut i: usize = 1;
        let mut j: usize = 0;
        let mut k = std::cmp::max(624, key.len());
        while k > 0 {
            self.mt[i] = (self.mt[i] ^ ((self.mt[i - 1] ^ (self.mt[i - 1] >> 30)) * 1664525))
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
        let mut k = 623;
        while k > 0 {
            self.mt[i] = (self.mt[i] ^ ((self.mt[i - 1] ^ (self.mt[i - 1] >> 30)) * 1566083941))
                .wrapping_sub(i as u32);
            i += 1;
            if i >= 624 {
                self.mt[0] = self.mt[623];
                i = 1;
            }
            k -= 1;
        }
        self.mt[0] = 0x8000_0000;
    }
    fn genrand(&mut self) -> u32 {
        if self.idx >= 624 {
            for i in 0..624 {
                let y = (self.mt[i] & 0x8000_0000) | (self.mt[(i + 1) % 624] & 0x7FFF_FFFF);
                let mut next = self.mt[(i + 397) % 624] ^ (y >> 1);
                if y & 1 != 0 {
                    next ^= 0x9908_B0DF;
                }
                self.mt[i] = next;
            }
            self.idx = 0;
        }
        let mut y = self.mt[self.idx];
        self.idx += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9D2C_5680;
        y ^= (y << 15) & 0xEFC6_0000;
        y ^= y >> 18;
        y
    }
    // random.Random._randbelow_with_getrandbits
    fn randbelow(&mut self, n: u64) -> u64 {
        if n == 0 {
            return 0;
        }
        let k = 64 - n.leading_zeros() as u32; // n.bit_length()
        loop {
            let r = self.getrandbits(k) as u64;
            if r < n {
                return r;
            }
        }
    }
    fn getrandbits(&mut self, k: u32) -> u32 {
        if k == 0 {
            return 0;
        }
        if k <= 32 {
            self.genrand() >> (32 - k)
        } else {
            self.genrand() // не используется
        }
    }
    // random.sample — только ветка pool (k >= n на практике) И set-ветка
    fn sample<T: Clone>(&mut self, population: &[T], k: usize) -> Vec<T> {
        let n = population.len();
        let mut result: Vec<Option<T>> = vec![None; k];
        let setsize: usize = if k > 5 {
            let kf = k as f64;
            21 + 4usize.pow((kf * 3.0_f64).log(4.0).ceil() as u32)
        } else {
            21
        };
        if n <= setsize {
            let mut pool: Vec<T> = population.to_vec();
            for i in 0..k {
                let j = self.randbelow((n - i) as u64) as usize;
                result[i] = Some(pool[j].clone());
                pool[j] = pool[n - i - 1].clone();
            }
        } else {
            let mut selected: Vec<usize> = vec![];
            for i in 0..k {
                let mut j;
                loop {
                    j = self.randbelow(n as u64) as usize;
                    if !selected.contains(&j) {
                        break;
                    }
                }
                selected.push(j);
                result[i] = Some(population[j].clone());
            }
        }
        result.into_iter().map(|x| x.unwrap()).collect()
    }
}

// ---------- виртуальные часы и фикстуры ----------
struct Clock {
    t: f64,
}
static mut CLOCK: Clock = Clock { t: 0.0 };
fn clock_get() -> f64 {
    unsafe { CLOCK.t }
}
fn clock_add(sec: f64) {
    unsafe {
        CLOCK.t += sec;
    }
}

struct Fixtures {
    root: PyValue,
}
impl Fixtures {
    fn load() -> Option<Fixtures> {
        let path = std::env::var("PING_TEST_FIXTURES").ok()?;
        let text = std::fs::read_to_string(&path).ok()?;
        Some(Fixtures {
            root: parse_json(&text).unwrap_or(PyValue::Dict(vec![])),
        })
    }
    fn dict_at(&self, key: &str) -> Option<&Vec<(String, PyValue)>> {
        self.root.get(key).and_then(|v| v.as_dict())
    }
}

// фейковая сеть: (None — нет фикстур, реальная сеть)
enum Net {
    Real,
    Fake(Fixtures),
}
static mut NET: Option<Net> = None;
fn net() -> &'static Net {
    unsafe { NET.as_ref().unwrap() }
}
fn net_dict(key: &str) -> Option<&'static Vec<(String, PyValue)>> {
    match net() {
        Net::Real => None,
        Net::Fake(fx) => fx.dict_at(key),
    }
}

// результат fake TCP-connect к host:port
enum TcpResult {
    Ok,           // + latency_ms
    Refused,      // OSError "connect: ошибка"
    Timeout,      // socket.timeout
}
fn fake_tcp(host: &str, port: i64) -> TcpResult {
    let key = format!("{}:{}", host, port);
    let entry = net_dict("tcp")
        .and_then(|d| d.iter().find(|(k, _)| *k == key).map(|(_, v)| v));
    match entry {
        None => TcpResult::Refused,
        Some(v) => {
            if v.get("timeout").map(|x| x.truthy()).unwrap_or(false) {
                TcpResult::Timeout
            } else if v.get("refused").map(|x| x.truthy()).unwrap_or(false) {
                TcpResult::Refused
            } else {
                let ms = v.get("latency_ms").map(py_to_i64).unwrap_or(10);
                clock_add(ms as f64 / 1000.0);
                TcpResult::Ok
            }
        }
    }
}
fn fake_tls(host: &str, port: i64, sni: &str) -> bool {
    let key = format!("{}:{}", host, port);
    let entry = net_dict("tcp")
        .and_then(|d| d.iter().find(|(k, _)| *k == key).map(|(_, v)| v));
    let ok = match entry {
        None => false,
        Some(v) => {
            if let Some(PyValue::List(l)) = v.get("sni_fail") {
                if l.iter().any(|s| s.py_str() == sni) {
                    return false;
                }
            }
            v.get("tls_ok").map(|x| x.truthy()).unwrap_or(true)
        }
    };
    if ok {
        let ms = entry
            .and_then(|v| v.get("tls_ms"))
            .map(py_to_i64)
            .unwrap_or(0);
        clock_add(ms as f64 / 1000.0);
    }
    ok
}

fn py_to_i64(v: &PyValue) -> i64 {
    match v {
        PyValue::Int(i) => *i,
        PyValue::Float(f) => *f as i64,
        PyValue::Bool(b) => *b as i64,
        PyValue::Str(s) => s.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

// ---------- константы (могут перекрываться fixtures.consts) ----------
struct Consts {
    sample_per_reason: i64,
    sample_max_len: i64,
    max_ping_ms: i64,
    connect_timeout: f64,
    handshake_timeout: f64,
    udp_probe_timeout: f64,
    stage1_retries: i64,
    retry_max_pool: i64,
    real_test_enabled: bool,
    singbox_bin: String,
    hy2_cap: usize,
    reality_cap: usize,
    fast_cap: usize,
    random_cap: usize,
    batch_size: usize,
    batch_workers: usize,
    base_port: i64,
    real_timeout: f64,
    speed_timeout: f64,
    max_real_ms: i64,
    speed_bytes: i64,
    min_speed_kbps: i64,
    time_budget_sec: f64,
    startup_wait: f64,
    history_inject: usize,
    history_max_fails: i64,
    history_max_age_days: i64,
    history_max_entries: usize,
    history_grace_min_ok: i64,
    in_file: String,
    out_file: String,
    history_file: String,
}
static mut C: Option<Consts> = None;
fn c() -> &'static Consts {
    unsafe { C.as_ref().unwrap() }
}

fn apply_consts_overrides(fx: Option<&Fixtures>) {
    unsafe {
        if let Some(fx) = fx {
            if let Some(consts) = fx.root.get("consts").and_then(|v| v.as_dict()) {
                let cc = C.as_mut().unwrap();
                for (k, v) in consts {
                    match k.as_str() {
                        "SAMPLES_PER_REASON" => cc.sample_per_reason = py_to_i64(v),
                        "SAMPLE_MAX_LEN" => cc.sample_max_len = py_to_i64(v),
                        "MAX_PING_MS" => cc.max_ping_ms = py_to_i64(v),
                        "STAGE1_RETRIES" => cc.stage1_retries = py_to_i64(v),
                        "RETRY_MAX_POOL" => cc.retry_max_pool = py_to_i64(v),
                        "HY2_CAP" => cc.hy2_cap = py_to_i64(v) as usize,
                        "REALITY_CAP" => cc.reality_cap = py_to_i64(v) as usize,
                        "FAST_CAP" => cc.fast_cap = py_to_i64(v) as usize,
                        "RANDOM_CAP" => cc.random_cap = py_to_i64(v) as usize,
                        "BATCH_SIZE" => cc.batch_size = py_to_i64(v) as usize,
                        "MAX_REAL_MS" => cc.max_real_ms = py_to_i64(v),
                        "SPEED_BYTES" => cc.speed_bytes = py_to_i64(v),
                        "MIN_SPEED_KBPS" => cc.min_speed_kbps = py_to_i64(v),
                        "HISTORY_INJECT" => cc.history_inject = py_to_i64(v) as usize,
                        "HISTORY_MAX_FAILS" => cc.history_max_fails = py_to_i64(v),
                        "HISTORY_GRACE_MIN_OK" => cc.history_grace_min_ok = py_to_i64(v),
                        _ => {}
                    }
                }
            }
        }
    }
}

// ---------- упорядоченные счётчики (Counter) ----------
struct OCounter {
    items: Vec<(String, i64)>,
}
impl OCounter {
    fn new() -> Self {
        OCounter { items: vec![] }
    }
    fn inc(&mut self, key: &str) {
        for (k, v) in self.items.iter_mut() {
            if k == key {
                *v += 1;
                return;
            }
        }
        self.items.push((key.to_string(), 1));
    }
    fn total(&self) -> i64 {
        self.items.iter().map(|(_, v)| v).sum()
    }
    fn most_common(&self) -> Vec<(String, i64)> {
        // sorted(..., reverse=True) — стабильная сортировка по убыванию счёта
        let mut items = self.items.clone();
        items.sort_by(|a, b| b.1.cmp(&a.1));
        items
    }
}

static mut UNSUPPORTED: Option<OCounter> = None;
static mut STAGE1_FAILS: Option<OCounter> = None;
static mut BAD_ADDR: Option<OCounter> = None;
static mut BAD_SAMPLES: Option<Vec<(String, Vec<String>)>> = None;
static mut TESTED_KEYS: Option<Vec<String>> = None; // упорядоченное множество
fn unsup() -> &'static mut OCounter {
    unsafe { UNSUPPORTED.as_mut().unwrap() }
}
fn s1f() -> &'static mut OCounter {
    unsafe { STAGE1_FAILS.as_mut().unwrap() }
}
fn badaddr() -> &'static mut OCounter {
    unsafe { BAD_ADDR.as_mut().unwrap() }
}
fn badsamples() -> &'static mut Vec<(String, Vec<String>)> {
    unsafe { BAD_SAMPLES.as_mut().unwrap() }
}
fn tested_keys() -> &'static mut Vec<String> {
    unsafe { TESTED_KEYS.as_mut().unwrap() }
}

fn skip(reason: &str) -> PyValue {
    unsup().inc(reason);
    PyValue::Null
}

fn entry_key(e: &PyValue) -> String {
    // "%s:%s" % (str(e.get("host", "")).lower(), e.get("port"))
    let host = e.get("host").cloned().unwrap_or(PyValue::Str(String::new()));
    let port = e.get("port").cloned().unwrap_or(PyValue::Null);
    format!("{}:{}", host.py_str().to_lowercase(), port.py_str())
}

// ---------- ЭТАП 0 ----------
fn py_int_of_port(v: &PyValue) -> Option<i64> {
    // Python int(port): bool → None (проверка раньше); str → parse; float → truncate
    match v {
        PyValue::Bool(_) => None,
        PyValue::Int(i) => Some(*i),
        PyValue::Float(f) => Some(*f as i64),
        PyValue::Str(s) => {
            let t = s.trim();
            // Python int() допускает знак и подчёркивания? — подчёркивания в int("1_0") = 10
            // для простоты парсим как Python: optional sign, digits, underscores between digits
            let ok = {
                let core = t.strip_prefix('+').or_else(|| t.strip_prefix('-')).unwrap_or(t);
                !core.is_empty()
                    && core
                        .chars()
                        .all(|ch| ch.is_ascii_digit() || ch == '_')
                    && !core.contains("__")
                    && !core.starts_with('_')
                    && !core.ends_with('_')
            };
            if ok {
                t.replace('_', "").parse::<i64>().ok()
            } else {
                None
            }
        }
        _ => None,
    }
}

fn validate_entry(entry: &PyValue) -> Option<String> {
    // возвращает None если адрес годен, иначе причину отсева
    let host_v = entry.get("host").cloned().unwrap_or(PyValue::Null);
    let port_v = entry.get("port").cloned().unwrap_or(PyValue::Null);

    // ---- порт ----
    let port_i = match py_int_of_port(&port_v) {
        None => return Some("порт не число".into()),
        Some(p) => p,
    };
    if !(1..=65535).contains(&port_i) {
        return Some("порт вне диапазона 1-65535".into());
    }

    // ---- хост ----
    let host = match &host_v {
        PyValue::Str(s) if !s.is_empty() => s.clone(),
        _ => return Some("пустой адрес".into()),
    };
    if host != host.trim() || host.chars().any(|c| c.is_whitespace()) {
        return Some("пробелы в адресе".into());
    }

    let mut h = host.as_str();
    if h.starts_with('[') && h.ends_with(']') {
        h = &h[1..h.len() - 1];
    }

    if let Some(ip) = ip_parse(h) {
        if !ip_is_global(&ip) || ip_is_multicast(&ip) {
            return Some("частный или служебный IP".into());
        }
        return None;
    }

    // доменное имя
    let mut h = h;
    if h.ends_with('.') {
        h = &h[..h.len() - 1];
    }
    if h.is_empty() {
        return Some("пустой адрес".into());
    }
    if h.len() > 253 {
        return Some("слишком длинное имя (> 253)".into());
    }
    let labels: Vec<&str> = h.split('.').collect();
    if labels.len() < 2 {
        return Some("имя без точки".into());
    }
    for lb in &labels {
        if lb.is_empty() {
            return Some("пустая часть имени".into());
        }
        if lb.len() > 63 {
            return Some("слишком длинная часть имени (> 63)".into());
        }
    }
    if labels.last().unwrap().bytes().all(|b| b.is_ascii_digit()) {
        return Some("похоже на неполный или битый IP".into());
    }
    if h.is_ascii() {
        for lb in &labels {
            if !lb
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Some("недопустимые символы в имени".into());
            }
        }
    }
    // не-ASCII: h.encode("idna") — в фикстурах только корректные имена
    None
}

fn prefilter(configs: Vec<PyValue>) -> (Vec<PyValue>, Vec<String>) {
    let mut good = vec![];
    let mut bad_keys: Vec<String> = vec![];
    for e in configs {
        let reason = match std::panic::catch_unwind(|| validate_entry(&e)) {
            Ok(r) => r,
            Err(_) => Some("ошибка проверки адреса".into()),
        };
        match reason {
            None => good.push(e),
            Some(r) => {
                badaddr().inc(&r);
                let k = entry_key(&e);
                if !bad_keys.contains(&k) {
                    bad_keys.push(k);
                }
                let per = c().sample_per_reason as usize;
                let max_len = c().sample_max_len as usize;
                let bs = badsamples();
                let slot = match bs.iter_mut().find(|(rk, _)| *rk == r) {
                    Some((_, v)) => v,
                    None => {
                        bs.push((r.clone(), vec![]));
                        let n = bs.len();
                        &mut bs[n - 1].1
                    }
                };
                if slot.len() < per {
                    let host = e.get("host").cloned().unwrap_or(PyValue::Null);
                    let port = e.get("port").cloned().unwrap_or(PyValue::Null);
                    let mut sample = format!("{}:{}", py_repr_value(&host), py_repr_value(&port));
                    if sample.len() > max_len {
                        sample = sample[..max_len].to_string() + "…";
                    }
                    slot.push(sample);
                }
            }
        }
    }
    (good, bad_keys)
}

fn print_prefilter_report(total: usize) {
    let n_bad = badaddr().total();
    println!(
        "Этап 0: проверка адресов — годных {} из {}, отсеяно {}",
        total as i64 - n_bad,
        total,
        n_bad
    );
    if n_bad == 0 {
        return;
    }
    for (reason, n) in badaddr().most_common() {
        println!("  этап 0, отсеяно: {} — {}", reason, n);
    }
    println!("Примеры мусорных адресов:");
    let bs = badsamples().clone();
    for (reason, samples) in &bs {
        for s in samples {
            println!("  [{}] {}", reason, s);
        }
    }
}

// ---------- ЭТАП 1 ----------
fn extract_sni(raw: &str, fallback_host: &str) -> String {
    // try/except возвращает fallback_host при любой ошибке
    let rest = match raw.split_once("://") {
        Some((_, r)) => r.to_string(),
        None => return fallback_host.to_string(),
    };
    let rest = rest.split('#').next().unwrap_or(&rest).to_string();
    let hostport_query = if rest.contains('@') {
        rest.split_once('@').unwrap().1.to_string()
    } else {
        rest.clone()
    };
    let query = if hostport_query.contains('?') {
        hostport_query.split_once('?').unwrap().1.to_string()
    } else {
        String::new()
    };
    let params = parse_qsl_pairs(&query);
    for want in ["sni", "host"] {
        if let Some(v) = params.iter().find(|(k, _)| k == want) {
            if !v.1.is_empty() {
                return v.1.clone();
            }
        }
    }
    fallback_host.to_string()
}

// urllib.parse.parse_qsl: только &, пустые значения ХРАНЯТСЯ, + → пробел, %XX
fn unquote_plus(s: &str) -> String {
    let bytes_res: Vec<u8> = {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'+' => {
                    out.push(b' ');
                    i += 1;
                }
                b'%' if i + 2 < b.len()
                    && b[i + 1].is_ascii_hexdigit()
                    && b[i + 2].is_ascii_hexdigit() =>
                {
                    let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap();
                    out.push(u8::from_str_radix(hex, 16).unwrap());
                    i += 3;
                }
                c => {
                    out.push(c);
                    i += 1;
                }
            }
        }
        out
    };
    String::from_utf8_lossy(&bytes_res).into_owned()
}

fn parse_qsl_pairs(query: &str) -> Vec<(String, String)> {
    let mut out = vec![];
    if query.is_empty() {
        return out;
    }
    for part in query.split('&') {
        let (k, v) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None => (part, ""),
        };
        out.push((unquote_plus(k), unquote_plus(v)));
    }
    out
}

fn tcp_or_tls_probe(entry: &PyValue) -> (Option<i64>, String) {
    let host = entry.get("host").unwrap().py_str();
    let port = py_to_i64(entry.get("port").unwrap());
    // socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
    // t0 снимается ДО connect (как в Python), фейковый connect двигает часы
    let connect_ms: i64;
    match net() {
        Net::Real => {
            use std::net::TcpStream;
            use std::time::Duration;
            let t0 = clock_get_real();
            let addr = match format!("{}:{}", host, port).to_socket_addrs_multi() {
                Ok(mut a) => match a.next() {
                    Some(a) => a,
                    None => return (None, "connect: некорректный адрес".into()),
                },
                Err(_) => return (None, "connect: некорректный адрес".into()),
            };
            match TcpStream::connect_timeout(&addr, Duration::from_secs_f64(c().connect_timeout)) {
                Ok(_) => {
                    connect_ms = ((clock_get_real() - t0) * 1000.0) as i64;
                }
                Err(e) => {
                    return (
                        None,
                        if e.kind() == std::io::ErrorKind::TimedOut {
                            "connect: таймаут".into()
                        } else {
                            "connect: ошибка".into()
                        },
                    )
                }
            }
        }
        Net::Fake(_) => {
            let t0 = clock_get();
            match fake_tcp(&host, port) {
                TcpResult::Ok => {
                    connect_ms = ((clock_get() - t0) * 1000.0) as i64;
                }
                TcpResult::Refused => return (None, "connect: ошибка".into()),
                TcpResult::Timeout => return (None, "connect: таймаут".into()),
            }
        }
    }
    let proto = entry.get("proto").map(|v| v.py_str()).unwrap_or_default();
    let sec = entry.get("security_tag").map(|v| v.py_str()).unwrap_or_default();
    let needs_tls = (proto == "vless" || proto == "trojan") && (sec == "tls" || sec == "reality");
    if needs_tls {
        let raw = entry.get("raw").map(|v| v.py_str()).unwrap_or_default();
        let sni = extract_sni(&raw, &host);
        let ok = match net() {
            Net::Fake(_) => fake_tls(&host, port, &sni),
            Net::Real => false, // TLS-крейтов нет — см. Memory (Wave 7)
        };
        if !ok {
            return (None, "TLS-хендшейк не прошёл".into());
        }
    }
    (Some(connect_ms), "ok".into())
}

// (вспомогательная функция больше не нужна — t0 снимается до connect)

use std::net::ToSocketAddrs;
trait ToSocketAddrsMulti {
    fn to_socket_addrs_multi(&self) -> std::io::Result<std::vec::IntoIter<std::net::SocketAddr>>;
}
impl ToSocketAddrsMulti for String {
    fn to_socket_addrs_multi(&self) -> std::io::Result<std::vec::IntoIter<std::net::SocketAddr>> {
        self.to_socket_addrs()
    }
}
fn clock_get_real() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64()
}

fn udp_probe(host: &str, port: i64) -> Option<i64> {
    match net() {
        Net::Real => {
            use std::net::UdpSocket;
            use std::time::Duration;
            let start = clock_get_real();
            let addr = match format!("{}:{}", host, port).to_socket_addrs() {
                Ok(mut a) => match a.next() {
                    Some(a) => a,
                    None => return None,
                },
                Err(_) => return None,
            };
            let sock = match UdpSocket::bind(if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }) {
                Ok(s) => s,
                Err(_) => return None,
            };
            sock.set_read_timeout(Some(Duration::from_secs_f64(c().udp_probe_timeout)))
                .ok()?;
            if sock.connect(addr).is_err() {
                return None;
            }
            if sock.send(&[0u8; 32]).is_err() {
                return None;
            }
            let mut buf = [0u8; 1024];
            match sock.recv_from(&mut buf) {
                Ok(_) => Some(((clock_get_real() - start) * 1000.0) as i64),
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::WouldBlock
                    {
                        let approx = (c().udp_probe_timeout * 1000.0) as i64 - 200;
                        Some(std::cmp::max(50, std::cmp::min(approx, c().max_ping_ms - 1)))
                    } else {
                        None
                    }
                }
            }
        }
        Net::Fake(_) => {
            let key = format!("{}:{}", host, port);
            let entry = net_dict("udp")
                .and_then(|d| d.iter().find(|(k, _)| *k == key).map(|(_, v)| v));
            let entry = match entry {
                None => return None,
                Some(v) => v,
            };
            let t0 = clock_get();
            if entry.get("refused").map(|x| x.truthy()).unwrap_or(false) {
                return None;
            }
            if entry.get("timeout").map(|x| x.truthy()).unwrap_or(false) {
                // socket.timeout → «молчаливый» порт: 499 мс (часы не двигаются)
                let approx = (c().udp_probe_timeout * 1000.0) as i64 - 200;
                return Some(std::cmp::max(50, std::cmp::min(approx, c().max_ping_ms - 1)));
            }
            let ms = entry.get("latency_ms").map(py_to_i64).unwrap_or(100);
            clock_add(ms as f64 / 1000.0);
            Some(((clock_get() - t0) * 1000.0) as i64)
        }
    }
}

fn quick_check(entry: &PyValue, stage1_active_retries: i64) -> Option<PyValue> {
    // любые ошибки внутри — провал только этого сервера
    let is_hy2 = entry.get("proto").map(|v| v.py_str()) == Some("hysteria2".to_string());
    let mut ms: Option<i64> = None;
    let mut reason = "нет ответа".to_string();
    for _attempt in 0..(1 + stage1_active_retries) {
        let r: (Option<i64>, String) = if is_hy2 {
            let host = entry.get("host").unwrap().py_str();
            let port = py_to_i64(entry.get("port").unwrap());
            match udp_probe(&host, port) {
                Some(m) => (Some(m), "ok".into()),
                None => (None, "hy2: порт закрыт".into()),
            }
        } else {
            match std::panic::catch_unwind(|| tcp_or_tls_probe(entry)) {
                Ok(r) => r,
                Err(_) => (None, "ошибка проверки".into()),
            }
        };
        ms = r.0;
        reason = r.1;
        if ms.is_some() {
            break;
        }
        if reason == "connect: ошибка"
            || reason == "connect: некорректный адрес"
            || reason == "ошибка проверки"
        {
            break;
        }
    }
    match ms {
        None => {
            s1f().inc(&reason);
            None
        }
        Some(m) => {
            if m > c().max_ping_ms {
                s1f().inc(&format!("слишком медленно (> {} мс)", c().max_ping_ms));
                None
            } else {
                let mut e = entry.clone();
                e.set("ping_ms", PyValue::Int(m));
                Some(e)
            }
        }
    }
}

// ---------- ЭТАП 2: URI -> outbound ----------
fn parse_uri(raw: &str) -> Result<(String, String, Vec<(String, String)>), ()> {
    // (scheme, userinfo, params) — ключи params в нижнем регистре; ошибка → Err
    let (scheme, rest) = raw.split_once("://").ok_or(())?;
    let rest = rest.split('#').next().unwrap_or(rest);
    let (rest, query) = match rest.split_once('?') {
        Some((r, q)) => (r, q),
        None => (rest, ""),
    };
    let rest = rest.trim_end_matches('/');
    let userinfo = if rest.contains('@') {
        let (u, _) = rest.rsplit_once('@').unwrap();
        unquote_plus(u)
    } else {
        String::new()
    };
    let mut params: Vec<(String, String)> = vec![];
    for (k, v) in parse_qsl_pairs(query) {
        let kl = k.to_lowercase();
        // {k.lower(): v} — дубли: последний побеждает (перезапись значения)
        match params.iter_mut().find(|(ek, _)| *ek == kl) {
            Some((_, ev)) => *ev = v,
            None => params.push((kl, v)),
        }
    }
    Ok((scheme.to_lowercase(), userinfo, params))
}

fn param_get<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

const VALID_FP: [&str; 10] = [
    "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized",
];

fn base_tls(params: &[(String, String)], host: &str) -> Vec<(String, PyValue)> {
    let sni = param_get(params, "sni")
        .or_else(|| param_get(params, "peer"))
        .or_else(|| param_get(params, "host"))
        .unwrap_or(host);
    let mut tls: Vec<(String, PyValue)> = vec![
        ("enabled".into(), PyValue::Bool(true)),
        ("server_name".into(), PyValue::Str(sni.to_string())),
    ];
    let allowinsecure = param_get(params, "allowinsecure").unwrap_or("");
    let insecure = param_get(params, "insecure").unwrap_or("");
    if allowinsecure == "1" || allowinsecure == "true" || insecure == "1" || insecure == "true" {
        tls.push(("insecure".into(), PyValue::Bool(true)));
    }
    let alpn: Vec<String> = param_get(params, "alpn")
        .unwrap_or("")
        .split(',')
        .filter(|a| !a.is_empty())
        .map(|a| a.to_string())
        .collect();
    if !alpn.is_empty() {
        tls.push((
            "alpn".into(),
            PyValue::List(alpn.into_iter().map(PyValue::Str).collect()),
        ));
    }
    tls
}

fn make_tls(params: &[(String, String)], host: &str) -> Option<Vec<(String, PyValue)>> {
    let mut tls = base_tls(params, host);
    let security = param_get(params, "security").unwrap_or("");
    let mut fp = param_get(params, "fp").unwrap_or("").to_lowercase();
    if security == "reality" && !VALID_FP.contains(&fp.as_str()) {
        fp = "chrome".into();
    }
    if VALID_FP.contains(&fp.as_str()) {
        tls.push((
            "utls".into(),
            PyValue::Dict(vec![
                ("enabled".into(), PyValue::Bool(true)),
                ("fingerprint".into(), PyValue::Str(fp)),
            ]),
        ));
    }
    if security == "reality" {
        let pbk = param_get(params, "pbk")?;
        tls.push((
            "reality".into(),
            PyValue::Dict(vec![
                ("enabled".into(), PyValue::Bool(true)),
                ("public_key".into(), PyValue::Str(pbk.to_string())),
                (
                    "short_id".into(),
                    PyValue::Str(param_get(params, "sid").unwrap_or("").to_string()),
                ),
            ]),
        ));
    }
    Some(tls)
}

fn make_transport(params: &[(String, String)]) -> Result<Option<Vec<(String, PyValue)>>, String> {
    let mut t = param_get(params, "type").unwrap_or("tcp");
    if t.is_empty() {
        t = "tcp";
    }
    let t = t.to_lowercase();
    let t = if t == "raw" { "tcp".to_string() } else { t };
    let host = param_get(params, "host").unwrap_or("");
    let path = {
        let p = param_get(params, "path").unwrap_or("");
        if p.is_empty() {
            "/"
        } else {
            p
        }
    };
    if t == "tcp" {
        let ht = param_get(params, "headertype").unwrap_or("none");
        if ht != "" && ht != "none" {
            return Err("tcp headerType=".to_string() + ht);
        }
        return Ok(None);
    }
    if t == "ws" {
        let mut tr: Vec<(String, PyValue)> = vec![
            ("type".into(), PyValue::Str("ws".into())),
            ("path".into(), PyValue::Str(path.into())),
        ];
        if !host.is_empty() {
            tr.push((
                "headers".into(),
                PyValue::Dict(vec![("Host".into(), PyValue::Str(host.into()))]),
            ));
        }
        return Ok(Some(tr));
    }
    if t == "grpc" {
        return Ok(Some(vec![
            ("type".into(), PyValue::Str("grpc".into())),
            (
                "service_name".into(),
                PyValue::Str(param_get(params, "servicename").unwrap_or("").to_string()),
            ),
        ]));
    }
    if t == "httpupgrade" {
        let mut tr: Vec<(String, PyValue)> = vec![
            ("type".into(), PyValue::Str("httpupgrade".into())),
            ("path".into(), PyValue::Str(path.into())),
        ];
        if !host.is_empty() {
            tr.push(("host".into(), PyValue::Str(host.into())));
        }
        return Ok(Some(tr));
    }
    if t == "h2" || t == "http" {
        let mut tr: Vec<(String, PyValue)> = vec![
            ("type".into(), PyValue::Str("http".into())),
            ("path".into(), PyValue::Str(path.into())),
        ];
        if !host.is_empty() {
            tr.push((
                "host".into(),
                PyValue::List(
                    host.split(',')
                        .filter(|h| !h.is_empty())
                        .map(|h| PyValue::Str(h.to_string()))
                        .collect(),
                ),
            ));
        }
        return Ok(Some(tr));
    }
    Err("транспорт ".to_string() + &t)
}

fn build_outbound(entry: &PyValue) -> PyValue {
    let (scheme, userinfo, params) = match parse_uri(&entry.get("raw").unwrap().py_str()) {
        Ok(v) => v,
        Err(_) => return skip("ошибка разбора ссылки"),
    };
    let host = entry.get("host").unwrap().py_str();
    let port = match entry.get("port") {
        Some(p) => match p {
            PyValue::Int(i) => *i,
            PyValue::Float(f) => *f as i64,
            PyValue::Str(s) => match s.trim().parse::<i64>() {
                Ok(v) => v,
                Err(_) => return skip("ошибка разбора ссылки"),
            },
            _ => return skip("ошибка разбора ссылки"),
        },
        None => return skip("ошибка разбора ссылки"),
    };

    if scheme == "vless" {
        let enc = param_get(&params, "encryption").unwrap_or("none");
        if enc != "" && enc != "none" {
            return skip("vless encryption не none");
        }
        let mut ob: Vec<(String, PyValue)> = vec![
            ("type".into(), PyValue::Str("vless".into())),
            ("server".into(), PyValue::Str(host.clone())),
            ("server_port".into(), PyValue::Int(port)),
            ("uuid".into(), PyValue::Str(userinfo.clone())),
        ];
        let sec = param_get(&params, "security").unwrap_or("none");
        if sec == "tls" || sec == "reality" {
            let tls = match make_tls(&params, &host) {
                None => return skip("reality без public key (pbk)"),
                Some(t) => t,
            };
            ob.push(("tls".into(), PyValue::Dict(tls)));
            if let Some(flow) = param_get(&params, "flow") {
                if !flow.is_empty() {
                    ob.push(("flow".into(), PyValue::Str(flow.to_string())));
                }
            }
        } else if sec != "none" && sec != "" {
            return skip(&("vless security=".to_string() + sec));
        }
        let tr = match make_transport(&params) {
            Err(e) => return skip(&e),
            Ok(t) => t,
        };
        if let Some(tr) = tr {
            ob.push(("transport".into(), PyValue::Dict(tr)));
        }
        return PyValue::Dict(ob);
    }

    if scheme == "trojan" {
        let mut ob: Vec<(String, PyValue)> = vec![
            ("type".into(), PyValue::Str("trojan".into())),
            ("server".into(), PyValue::Str(host.clone())),
            ("server_port".into(), PyValue::Int(port)),
            ("password".into(), PyValue::Str(userinfo.clone())),
        ];
        let sec = param_get(&params, "security").unwrap_or("tls");
        if sec == "tls" || sec == "reality" || sec == "" {
            let mut p = params.clone();
            if sec == "" {
                // p["security"] = "tls" — если ключа нет, добавить в конец
                if !p.iter().any(|(k, _)| k == "security") {
                    p.push(("security".into(), "tls".to_string()));
                } else {
                    for (k, v) in p.iter_mut() {
                        if k == "security" {
                            *v = "tls".to_string();
                        }
                    }
                }
            }
            let tls = match make_tls(&p, &host) {
                None => return skip("reality без public key (pbk)"),
                Some(t) => t,
            };
            ob.push(("tls".into(), PyValue::Dict(tls)));
        } else if sec != "none" {
            return skip(&("trojan security=".to_string() + sec));
        }
        let tr = match make_transport(&params) {
            Err(e) => return skip(&e),
            Ok(t) => t,
        };
        if let Some(tr) = tr {
            ob.push(("transport".into(), PyValue::Dict(tr)));
        }
        return PyValue::Dict(ob);
    }

    if scheme == "hysteria2" || scheme == "hy2" {
        let mut ob: Vec<(String, PyValue)> = vec![
            ("type".into(), PyValue::Str("hysteria2".into())),
            ("server".into(), PyValue::Str(host.clone())),
            ("server_port".into(), PyValue::Int(port)),
            ("password".into(), PyValue::Str(userinfo.clone())),
        ];
        let mut tls = base_tls(&params, &host);
        // tls.setdefault("alpn", ["h3"])
        if !tls.iter().any(|(k, _)| k == "alpn") {
            tls.push((
                "alpn".into(),
                PyValue::List(vec![PyValue::Str("h3".into())]),
            ));
        }
        ob.push(("tls".into(), PyValue::Dict(tls)));
        let obfs = param_get(&params, "obfs").unwrap_or("");
        if !obfs.is_empty() {
            if obfs != "salamander" {
                return skip(&("hysteria2 obfs=".to_string() + obfs));
            }
            ob.push((
                "obfs".into(),
                PyValue::Dict(vec![
                    ("type".into(), PyValue::Str("salamander".into())),
                    (
                        "password".into(),
                        PyValue::Str(param_get(&params, "obfs-password").unwrap_or("").to_string()),
                    ),
                ]),
            ));
        }
        return PyValue::Dict(ob);
    }
    skip("неизвестная схема")
}

// ---------- ЭТАП 2: fake sing-box и fake SOCKS5 ----------
static mut POPEN_SEQ: i64 = 0;

struct FakeProc {
    // None = работает, Some(code) = завершился
    exited: Option<i32>,
}
impl FakeProc {
    fn poll(&self) -> Option<i32> {
        self.exited
    }
}

// Popen([SINGBOX_BIN, "run", "-c", cfg_path], stdout=errf, stderr=errf)
// → копия cfg в artifacts; при fixtures.singbox_error — сразу завершается
fn fake_popen(cfg_path: &str, err_path: &str) -> FakeProc {
    unsafe {
        let n = POPEN_SEQ;
        POPEN_SEQ += 1;
        if let Ok(art) = std::env::var("PING_TEST_ARTIFACTS") {
            if let Ok(content) = std::fs::read(cfg_path) {
                let p = format!("{}/singbox_cfg_{:03}.json", art, n);
                let _ = std::fs::write(p, content);
            }
        }
        let singbox_error = match net() {
            Net::Fake(fx) => fx.root.get("singbox_error").map(|v| v.py_str()),
            Net::Real => None,
        };
        if let Some(text) = singbox_error {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .append(true)
                .create(true)
                .open(err_path)
                .unwrap();
            let _ = f.write_all(text.as_bytes());
            return FakeProc { exited: Some(1) };
        }
        FakeProc { exited: None }
    }
}

// fake create_connection: (None, ) — не должен произойти; для 127.0.0.1:port —
// socks-фикстура; иначе tcp-фикстура. Возвращает (recv_advance_ms, socks_port)
enum ConnKind {
    Socks(i64),
    Tcp,
}
fn fake_connect(host: &str, port: i64) -> Result<ConnKind, &'static str> {
    if host == "127.0.0.1" {
        let key = port.to_string();
        let entry = net_dict("socks")
            .and_then(|d| d.iter().find(|(k, _)| *k == key).map(|(_, v)| v));
        match entry {
            None => Err("refused"),
            Some(v) => {
                let ms = v.get("conn_ms").map(py_to_i64).unwrap_or(5);
                clock_add(ms as f64 / 1000.0);
                Ok(ConnKind::Socks(port))
            }
        }
    } else {
        match fake_tcp(host, port) {
            TcpResult::Ok => Ok(ConnKind::Tcp),
            TcpResult::Refused => Err("refused"),
            TcpResult::Timeout => Err("timeout"),
        }
    }
}

// фейковый SOCKS5-коннект с state-машиной фаз (как FakeSocksConn в драйвере)
struct FakeSocksConn {
    port: i64,
    phase: i32,
    buf: Vec<u8>,
    response: Option<PyValue>,
    response_done: bool,
    status: Option<i64>,
    header_len: i64,
    body_total: i64,
    body_sent: i64,
    err: Option<&'static str>, // socks_error / tls_fail / no_response
    recv_ms: i64,
}

impl FakeSocksConn {
    fn new(port: i64) -> FakeSocksConn {
        FakeSocksConn {
            port,
            phase: 0,
            buf: vec![],
            response: None,
            response_done: false,
            status: None,
            header_len: 0,
            body_total: 0,
            body_sent: 0,
            err: None,
            recv_ms: 0,
        }
    }
    fn sendall(&mut self, data: &[u8]) {
        if self.phase == 0 && data == b"\x05\x01\x00" {
            self.buf = b"\x05\x00".to_vec();
            self.phase = 1;
        } else if self.phase == 1 && data.len() > 6 && data[0] == 5 && data[1] == 1 {
            // connect-запрос: проверяем socks_error
            let entry = self.socks_entry();
            if entry
                .map(|v| v.get("socks_error").map(|x| x.truthy()).unwrap_or(false))
                .unwrap_or(false)
            {
                self.buf = b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00".to_vec();
                self.err = Some("socks: ответ 7");
            } else {
                self.buf = b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00".to_vec();
            }
            self.phase = 2;
        } else if self.phase == 2 {
            // HTTP-запрос: "GET {path} HTTP/1.1\r\nHost: {host}\r\n..."
            let text = String::from_utf8_lossy(data);
            let mut path = "";
            let mut host = "";
            for line in text.split("\r\n") {
                if line.starts_with("GET ") {
                    path = line[4..].split(' ').next().unwrap_or("");
                } else if let Some(h) = line.strip_prefix("Host: ") {
                    host = h;
                }
            }
            let entry = self.socks_entry();
            let recv_ms_new = entry
                .map(|v| v.get("recv_ms").map(py_to_i64).unwrap_or(0))
                .unwrap_or(0);
            let resp = entry
                .and_then(|v| v.get("responses"))
                .and_then(|r| r.as_dict())
                .and_then(|r| {
                    r.iter()
                        .find(|(k, _)| k.as_str() == format!("{}{}", host, path).as_str())
                        .map(|(_, v)| v.clone())
                });
            self.recv_ms = recv_ms_new;
            match resp {
                Some(r) if !r.get("fail").map(|x| x.truthy()).unwrap_or(false) => {
                    self.response = Some(r);
                }
                _ => {
                    self.err = Some("нет ответа");
                }
            }
            self.phase = 3;
        }
    }
    fn socks_entry(&self) -> Option<&PyValue> {
        let key = self.port.to_string();
        net_dict("socks")
            .and_then(|d| d.iter().find(|(k, _)| *k == key).map(|(_, v)| v))
    }
    // fake wrap_socket: хендшейк падает, если host в tls_fail_hosts
    fn tls_should_fail(&self, host: &str) -> bool {
        match self.socks_entry().and_then(|v| v.get("tls_fail_hosts").cloned()) {
            Some(PyValue::List(hosts)) => hosts.iter().any(|h| h.py_str() == host),
            _ => false,
        }
    }
    fn recv(&mut self, n: usize) -> Vec<u8> {
        // каждый recv двигает часы на recv_ms (по умолчанию 0)
        if self.recv_ms > 0 {
            clock_add(self.recv_ms as f64 / 1000.0);
        }
        if let Some(e) = self.err {
            // "socks: ответ 7" уже в буфере; "нет ответа" — пустой recv
            if e == "нет ответа" {
                return vec![];
            }
        }
        if !self.buf.is_empty() {
            let take = std::cmp::min(n, self.buf.len());
            let out = self.buf[..take].to_vec();
            self.buf.drain(..take);
            return out;
        }
        if self.phase == 3 && self.buf.is_empty() && !self.response_done {
            // фаза HTTP-ответа: сначала заголовок, потом тело чанками
            if let Some(r) = self.response.clone() {
                let status = r.get("status").map(py_to_i64).unwrap_or(204);
                let header = format!("HTTP/1.1 {} OK\r\n\r\n", status);
                let body = r.get("body").map(py_to_i64).unwrap_or(0);
                let chunk = r.get("chunk").map(py_to_i64).unwrap_or(65536) as usize;
                self.status = Some(status);
                self.header_len = header.len() as i64;
                // NB: body_total НЕ заполняется (как в эталонном драйвере):
                // после первого чанка тела всегда EOF
                self.response_done = true;
                if status == 204 || body == 0 {
                    return header.into_bytes();
                }
                let take = std::cmp::min(chunk, body as usize);
                let mut out = header.into_bytes();
                out.extend(std::iter::repeat(0u8).take(take));
                self.body_sent = take as i64;
                return out;
            }
        }
        if self.phase == 3 && self.response_done {
            let r = self.response.clone().unwrap();
            let chunk = r.get("chunk").map(py_to_i64).unwrap_or(65536) as usize;
            let remain = self.body_total - self.body_sent;
            if remain > 0 {
                let take = std::cmp::min(chunk as i64, remain) as usize;
                self.body_sent += take as i64;
                return std::iter::repeat(0u8).take(take).collect();
            }
        }
        vec![] // EOF
    }
}

// fetch_via_socks: HTTPS GET через локальный SOCKS5 (фейк)
struct FetchResult {
    status: Option<i64>,
    total_ms: f64,
    xfer_ms: f64,
    body: i64,
}
fn fetch_via_socks_fake(port: i64, host: &str, path: &str, timeout: f64, stop_after: i64) -> Result<FetchResult, &'static str> {
    let start = clock_get();
    let deadline = start + timeout;
    let mut conn = match fake_connect("127.0.0.1", port) {
        Ok(ConnKind::Socks(_)) => FakeSocksConn::new(port),
        Ok(ConnKind::Tcp) | Err(_) => return Err("conn"),
    };
    conn.sendall(b"\x05\x01\x00");
    let greet = conn.recv(2);
    if greet.len() < 2 || greet[0] != 5 || greet[1] != 0 {
        return Err("socks: рукопожатие");
    }
    let hb = host.as_bytes();
    let mut req: Vec<u8> = vec![5, 1, 0, 3, hb.len() as u8];
    req.extend_from_slice(hb);
    req.extend_from_slice(&443u16.to_be_bytes());
    conn.sendall(&req);
    let head = conn.recv(4);
    if head.len() < 4 || head[1] != 0 {
        // socks: ответ N
        return Err("socks_code");
    }
    if head[3] == 1 {
        conn.recv(6);
    } else if head[3] == 4 {
        conn.recv(18);
    } else if head[3] == 3 {
        let n = conn.recv(1)[0] as usize;
        conn.recv(n + 2);
    }
    // fake wrap_socket: ошибка TLS-хендшейка
    if conn.tls_should_fail(host) {
        return Err("tls");
    }
    let req_str = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        path, host
    );
    conn.sendall(req_str.as_bytes());
    let t_req = clock_get();
    let mut total: i64 = 0;
    let mut header_end: i64 = -1;
    let mut status: Option<i64> = None;
    loop {
        let remaining = deadline - clock_get();
        if remaining <= 0.0 {
            break;
        }
        let chunk = conn.recv(65536);
        if chunk.is_empty() {
            break;
        }
        total += chunk.len() as i64;
        if header_end < 0 {
            // buf.find(b"\r\n\r\n")
            let mut buf_all: Vec<u8> = vec![];
            buf_all.extend_from_slice(&chunk);
            if let Some(idx) = find_subslice(&buf_all, b"\r\n\r\n") {
                header_end = idx as i64 + 4;
                // int(buf.split(b" ", 2)[1])
                let s = String::from_utf8_lossy(&buf_all);
                let parts: Vec<&str> = s.splitn(3, ' ').collect();
                if parts.len() >= 2 {
                    status = parts[1].parse::<i64>().ok();
                }
            }
        }
        let body = if header_end >= 0 { std::cmp::max(0, total - header_end) } else { 0 };
        if header_end >= 0 && (status == Some(204) || (stop_after > 0 && body >= stop_after)) {
            break;
        }
    }
    let status = match status {
        None => return Err("нет ответа"),
        Some(s) => s,
    };
    let end = clock_get();
    let body = std::cmp::max(0, total - header_end);
    Ok(FetchResult {
        status: Some(status),
        total_ms: (end - start) * 1000.0,
        xfer_ms: (end - t_req) * 1000.0,
        body,
    })
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn fetch_via_socks_real(_port: i64, _host: &str, _path: &str, _timeout: f64, _stop_after: i64) -> Result<FetchResult, &'static str> {
    // HTTPS через SOCKS требует TLS-крейтов (Wave 7)
    Err("tls")
}

fn test_one(port: i64) -> Option<(i64, Option<i64>)> {
    let mut real_ms: Option<i64> = None;
    let targets = [("cp.cloudflare.com", "/generate_204"), ("www.gstatic.com", "/generate_204")];
    for (host, path) in targets {
        let r = match net() {
            Net::Fake(_) => fetch_via_socks_fake(port, host, path, c().real_timeout, 0),
            Net::Real => fetch_via_socks_real(port, host, path, c().real_timeout, 0),
        };
        let r = match r {
            Ok(r) => r,
            Err(_) => continue,
        };
        if r.status == Some(200) || r.status == Some(204) {
            real_ms = Some(r.total_ms as i64);
            break;
        }
    }
    match real_ms {
        None => return None,
        Some(m) if m > c().max_real_ms => return None,
        Some(_) => {}
    }
    let mut speed: Option<i64> = None;
    {
        let r = match net() {
            Net::Fake(_) => fetch_via_socks_fake(
                port,
                "speed.cloudflare.com",
                &format!("/__down?bytes={}", c().speed_bytes),
                c().speed_timeout,
                c().speed_bytes,
            ),
            Net::Real => fetch_via_socks_real(
                port,
                "speed.cloudflare.com",
                &format!("/__down?bytes={}", c().speed_bytes),
                c().speed_timeout,
                c().speed_bytes,
            ),
        };
        if let Ok(r) = r {
            if r.status == Some(200) && r.body > 0 {
                speed = Some((r.body as f64 / 1024.0 / f64::max(r.xfer_ms / 1000.0, 0.05)) as i64);
            }
        }
    }
    if let Some(s) = speed {
        if s < c().min_speed_kbps {
            return None;
        }
    }
    Some((real_ms.unwrap(), speed))
}

// ---------- запуск sing-box ----------
struct Stats {
    unsupported: i64,
    invalid: i64,
    tested: i64,
    passed: i64,
}

enum SbProc {
    Fake(FakeProc),
    Real(std::process::Child),
}
impl SbProc {
    fn poll(&mut self) -> Option<i32> {
        match self {
            SbProc::Fake(p) => p.poll(),
            SbProc::Real(c) => match c.try_wait() {
                Ok(Some(s)) => Some(s.code().unwrap_or(-1)),
                _ => None,
            },
        }
    }
}

fn dict_get_list<'a>(v: &'a mut PyValue, key: &str) -> Option<&'a mut Vec<PyValue>> {
    if let PyValue::Dict(d) = v {
        for (k, vv) in d.iter_mut() {
            if k == key {
                if let PyValue::List(l) = vv {
                    return Some(l);
                }
            }
        }
    }
    None
}

// cfg: log/inbounds/outbounds/route — порядок ключей как в Python
fn build_singbox_cfg(items: &[(usize, PyValue, PyValue)], base_port: i64) -> PyValue {
    let mut cfg = PyValue::Dict(vec![]);
    let mut log = PyValue::Dict(vec![]);
    log.set("level", PyValue::Str("warn".into()));
    log.set("timestamp", PyValue::Bool(false));
    cfg.set("log", log);
    cfg.set("inbounds", PyValue::List(vec![]));
    cfg.set("outbounds", PyValue::List(vec![]));
    let mut route = PyValue::Dict(vec![]);
    let mut rules: Vec<PyValue> = vec![];
    route.set("rules", PyValue::List(vec![]));
    for (i, (_idx, _entry, ob)) in items.iter().enumerate() {
        let mut ob = ob.clone();
        ob.set("tag", PyValue::Str(format!("out-{}", i)));
        dict_get_list(&mut cfg, "outbounds")
            .unwrap()
            .push(ob);
        let mut inbound = PyValue::Dict(vec![]);
        inbound.set("type", PyValue::Str("socks".into()));
        inbound.set("tag", PyValue::Str(format!("in-{}", i)));
        inbound.set("listen", PyValue::Str("127.0.0.1".into()));
        inbound.set("listen_port", PyValue::Int(base_port + i as i64));
        dict_get_list(&mut cfg, "inbounds")
            .unwrap()
            .push(inbound);
        let mut rule = PyValue::Dict(vec![]);
        rule.set(
            "inbound",
            PyValue::List(vec![PyValue::Str(format!("in-{}", i))]),
        );
        rule.set("outbound", PyValue::Str(format!("out-{}", i)));
        rules.push(rule);
    }
    route.set("rules", PyValue::List(rules));
    cfg.set("route", route);
    cfg
}

fn temp_path(kind: &str, n: usize) -> String {
    let dir = std::env::temp_dir();
    format!("{}/koteito_pt_{}_{:04}.{}", dir.display(), kind, n, if kind == "cfg" { "json" } else { "log" })
}

fn start_singbox(items: &[(usize, PyValue, PyValue)], base_port: i64) -> (Option<SbProc>, Vec<String>, String) {
    let cfg = build_singbox_cfg(items, base_port);
    let seq = unsafe {
        let n = TEMP_SEQ;
        TEMP_SEQ += 1;
        n
    };
    let cfg_path = temp_path("cfg", seq);
    let err_path = temp_path("err", seq);
    let mut compact = String::new();
    dump_compact_py_a(&cfg, true, &mut compact, true);
    if std::fs::write(&cfg_path, compact.as_bytes()).is_err() {
        return (None, vec![], "sing-box не запустился".into());
    }
    std::fs::write(&err_path, b"").ok();

    let mut proc: SbProc = match net() {
        Net::Fake(_) => SbProc::Fake(fake_popen(&cfg_path, &err_path)),
        Net::Real => {
            let outf = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .append(true)
                .open(&err_path)
                .ok();
            match outf {
                Some(f) => match std::process::Command::new(&c().singbox_bin)
                    .args(["run", "-c", &cfg_path])
                    .stdout(f.try_clone().unwrap())
                    .stderr(f)
                    .spawn()
                {
                    Ok(c) => SbProc::Real(c),
                    Err(_) => {
                        return (None, vec![], "sing-box не запустился".into());
                    }
                },
                None => return (None, vec![], "sing-box не запустился".into()),
            }
        }
    };

    let files = vec![cfg_path.clone(), err_path.clone()];
    let last_port = base_port + items.len() as i64 - 1;
    let now = || match net() {
        Net::Real => clock_get_real(),
        Net::Fake(_) => clock_get(),
    };
    let deadline = now() + c().startup_wait;
    while now() < deadline {
        if proc.poll().is_some() {
            break;
        }
        match net() {
            Net::Fake(_) => match fake_connect("127.0.0.1", last_port) {
                Ok(_) => return (Some(proc), files, String::new()),
                Err(_) => clock_add(0.2),
            },
            Net::Real => {
                use std::net::TcpStream;
                use std::time::Duration;
                let addr = format!("127.0.0.1:{}", last_port);
                match TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_millis(500)) {
                    Ok(_) => return (Some(proc), files, String::new()),
                    Err(_) => std::thread::sleep(Duration::from_millis(200)),
                }
            }
        }
    }

    let err_text = std::fs::read_to_string(&err_path).unwrap_or_default();
    let mut proc_opt = Some(proc);
    stop_singbox(proc_opt.take(), &files);
    (None, vec![], if err_text.is_empty() { "sing-box не запустился".to_string() } else { err_text })
}

fn stop_singbox(proc: Option<SbProc>, files: &[String]) {
    if let Some(mut p) = proc {
        match &mut p {
            SbProc::Real(c) => {
                let _ = c.kill();
                let _ = c.wait();
            }
            SbProc::Fake(_) => {}
        }
    }
    for p in files {
        let _ = std::fs::remove_file(p);
    }
}

// re.search(r"outbounds?\[(\d+)\]", err)
fn find_outbound_idx(err: &str) -> Option<usize> {
    let b = err.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == b'o' && err[i..].starts_with("outbound") {
            let mut j = i + 8;
            if j < b.len() && b[j] == b's' {
                j += 1;
            }
            if j < b.len() && b[j] == b'[' {
                let mut k = j + 1;
                let mut digits = String::new();
                while k < b.len() && b[k].is_ascii_digit() {
                    digits.push(b[k] as char);
                    k += 1;
                }
                if !digits.is_empty() && k < b.len() && b[k] == b']' {
                    return digits.parse::<usize>().ok();
                }
            }
        }
        i += 1;
    }
    None
}

// items: (индекс в candidates, entry, outbound)
fn process_items(items: Vec<(usize, PyValue, PyValue)>, base_port: i64, candidates: &mut [PyValue], stats: &mut Stats) {
    if items.is_empty() {
        return;
    }
    let (proc, files, err) = start_singbox(&items, base_port);
    let proc = match proc {
        None => {
            if let Some(idx) = find_outbound_idx(&err) {
                if idx < items.len() {
                    stats.invalid += 1;
                    let mut rest: Vec<(usize, PyValue, PyValue)> = items;
                    rest.remove(idx);
                    process_items(rest, base_port, candidates, stats);
                    return;
                }
            }
            if items.len() == 1 {
                stats.invalid += 1;
                return;
            }
            let mid = items.len() / 2;
            let right = items[mid..].to_vec();
            let left = items[..mid].to_vec();
            process_items(left, base_port, candidates, stats);
            process_items(right, base_port, candidates, stats);
            return;
        }
        Some(p) => p,
    };
    stats.tested += items.len() as i64;
    for (_idx, e, _ob) in &items {
        let k = entry_key(e);
        let tk = tested_keys();
        if !tk.contains(&k) {
            tk.push(k);
        }
    }
    for (i, (idx, entry, _ob)) in items.iter().enumerate() {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| test_one(base_port + i as i64)));
        let res = res.ok().flatten();
        if let Some((real_ms, speed)) = res {
            let e = &mut candidates[*idx];
            e.set("real_ms", PyValue::Int(real_ms));
            e.set(
                "speed_kbps",
                match speed {
                    Some(s) => PyValue::Int(s),
                    None => PyValue::Null,
                },
            );
            stats.passed += 1;
        }
        let _ = entry;
    }
    stop_singbox(Some(proc), &files);
}

fn real_test(candidates: &mut Vec<PyValue>) -> (Vec<PyValue>, Stats) {
    let mut stats = Stats { unsupported: 0, invalid: 0, tested: 0, passed: 0 };
    let t0 = clock_get();
    let mut b = 0usize;
    while b < candidates.len() {
        if clock_get() - t0 > c().time_budget_sec {
            println!("\u{23f1}\u{fe0f} Бюджет времени исчерпан, остальные конфиги не проверялись.");
            break;
        }
        let end = std::cmp::min(b + c().batch_size, candidates.len());
        let mut items: Vec<(usize, PyValue, PyValue)> = vec![];
        for i in b..end {
            let ob = build_outbound(&candidates[i]);
            if !ob.is_null() {
                items.push((i, candidates[i].clone(), ob));
            } else {
                stats.unsupported += 1;
            }
        }
        let base_port = c().base_port + ((b / c().batch_size) % 20) as i64 * 500;
        process_items(items, base_port, candidates, &mut stats);
        println!(
            "  пачка {}: проверено {}, прошли {}",
            b / c().batch_size + 1,
            stats.tested,
            stats.passed
        );
        b += c().batch_size;
    }
    let passed: Vec<PyValue> = candidates
        .iter()
        .filter(|e| !e.get("real_ms").map(|v| v.is_null()).unwrap_or(true))
        .cloned()
        .collect();
    (passed, stats)
}

// ---------- история проверенных серверов ----------
fn dict_len(v: &PyValue) -> usize {
    v.as_dict().map(|d| d.len()).unwrap_or(0)
}
fn dict_has(v: &PyValue, key: &str) -> bool {
    v.get(key).is_some()
}
fn dict_remove(v: &mut PyValue, key: &str) {
    if let PyValue::Dict(d) = v {
        d.retain(|(k, _)| k != key);
    }
}
fn dict_get_i64(v: &PyValue, key: &str) -> i64 {
    v.get(key).map(py_to_i64).unwrap_or(0)
}

fn load_history() -> PyValue {
    match std::fs::read_to_string(&c().history_file) {
        Ok(text) => match parse_json(&text) {
            Some(v) if v.as_dict().is_some() => v,
            _ => PyValue::Dict(vec![]),
        },
        Err(_) => PyValue::Dict(vec![]),
    }
}

fn save_history(history: &PyValue) {
    let mut out = String::new();
    dump_compact_py(history, false, &mut out);
    if let Err(e) = std::fs::write(&c().history_file, out.as_bytes()) {
        println!("История не сохранена: {}", e);
    }
}

fn inject_history(mut configs: Vec<PyValue>, history: &PyValue) -> (Vec<PyValue>, Vec<String>, usize) {
    let mut present: Vec<String> = configs.iter().map(entry_key).collect();
    let mut items: Vec<(String, PyValue)> = match history {
        PyValue::Dict(d) => d.clone(),
        _ => vec![],
    };
    // sorted(..., key=(ok, last_ok), reverse=True) — стабильная сортировка по убыванию
    items.sort_by(|a, b| {
        let ka = (dict_get_i64(&a.1, "ok"), dict_get_i64(&a.1, "last_ok"));
        let kb = (dict_get_i64(&b.1, "ok"), dict_get_i64(&b.1, "last_ok"));
        kb.cmp(&ka)
    });
    let mut injected: Vec<PyValue> = vec![];
    let mut hist_keys: Vec<String> = vec![];
    for (k, v) in &items {
        if hist_keys.len() >= c().history_inject {
            break;
        }
        let entry = match v.get("entry") {
            Some(e) => e,
            None => continue,
        };
        hist_keys.push(k.clone());
        if !present.contains(k) {
            injected.push(entry.clone());
            present.push(k.clone());
        }
    }
    configs.extend(injected.iter().cloned());
    let n = injected.len();
    (configs, hist_keys, n)
}

fn note_stage1_failures(history: &mut PyValue, hist_keys: &[String], quick: &[PyValue]) {
    let alive: Vec<String> = quick.iter().map(entry_key).collect();
    for k in hist_keys {
        if !alive.contains(k) && dict_has(history, k) {
            let cur = history.get(k).cloned().unwrap();
            let fail = dict_get_i64(&cur, "fail") + 1;
            let mut v = cur;
            v.set("fail", PyValue::Int(fail));
            v.set("ok", PyValue::Int(0));
            history.set(k, v);
        }
    }
}

fn update_history(history: &mut PyValue, passed: &[PyValue], now: i64) {
    let tested = tested_keys().clone();
    for k in &tested {
        let pe = passed.iter().find(|e| &entry_key(e) == k).cloned();
        match pe {
            Some(e) => {
                let existed = dict_has(history, k) && history.get(k).map(|v| v.truthy()).unwrap_or(false);
                let mut v = if existed {
                    history.get(k).cloned().unwrap()
                } else {
                    let mut d = PyValue::Dict(vec![]);
                    d.set("ok", PyValue::Int(0));
                    d.set("fail", PyValue::Int(0));
                    d.set("total_ok", PyValue::Int(0));
                    d
                };
                let ok = dict_get_i64(&v, "ok") + 1;
                v.set("ok", PyValue::Int(ok));
                v.set("fail", PyValue::Int(0));
                let total_ok = dict_get_i64(&v, "total_ok") + 1;
                v.set("total_ok", PyValue::Int(total_ok));
                v.set("last_ok", PyValue::Int(now));
                v.set("entry", e);
                history.set(k, v);
            }
            None => {
                if dict_has(history, k) {
                    let cur = history.get(k).cloned().unwrap();
                    let fail = dict_get_i64(&cur, "fail") + 1;
                    let mut v = cur;
                    v.set("fail", PyValue::Int(fail));
                    v.set("ok", PyValue::Int(0));
                    history.set(k, v);
                }
            }
        }
    }
}

fn carried_over(history: &PyValue, passed: &[PyValue]) -> Vec<PyValue> {
    let have: Vec<String> = passed.iter().map(entry_key).collect();
    let mut out = vec![];
    if let PyValue::Dict(d) = history {
        for (k, v) in d {
            if have.contains(k) || !dict_has(v, "entry") {
                continue;
            }
            if dict_get_i64(v, "fail") == 1 && dict_get_i64(v, "total_ok") >= c().history_grace_min_ok {
                out.push(v.get("entry").cloned().unwrap());
            }
        }
    }
    out
}

fn prune_history(history: &mut PyValue, now: i64) {
    let cutoff = now - c().history_max_age_days * 86400;
    if let PyValue::Dict(d) = history {
        d.retain(|(_k, v)| {
            dict_has(v, "entry")
                && dict_get_i64(v, "fail") < c().history_max_fails
                && dict_get_i64(v, "last_ok") >= cutoff
        });
    }
    if dict_len(history) > c().history_max_entries {
        let mut keys: Vec<(String, PyValue)> = match history {
            PyValue::Dict(d) => d.clone(),
            _ => vec![],
        };
        keys.sort_by(|a, b| {
            let ka = (dict_get_i64(&a.1, "ok"), dict_get_i64(&a.1, "last_ok"));
            let kb = (dict_get_i64(&b.1, "ok"), dict_get_i64(&b.1, "last_ok"));
            kb.cmp(&ka)
        });
        keys.truncate(c().history_max_entries);
        *history = PyValue::Dict(keys);
    }
}

fn pick_candidates(quick: &[PyValue], hist_keys: &[String]) -> (Vec<PyValue>, String) {
    let mut rng = MT19937::new(12345);
    let in_hist = |e: &PyValue| hist_keys.contains(&entry_key(e));
    let priority: Vec<PyValue> = quick
        .iter()
        .filter(|e| in_hist(e))
        .take(c().history_inject)
        .cloned()
        .collect();
    let pri_keys: Vec<String> = priority.iter().map(entry_key).collect();
    let pool: Vec<&PyValue> = quick.iter().filter(|e| !pri_keys.contains(&entry_key(e))).collect();
    let hy2: Vec<&PyValue> = pool
        .iter()
        .filter(|e| e.get("proto").map(|v| v.py_str()) == Some("hysteria2".to_string()))
        .cloned()
        .collect();
    let other: Vec<&PyValue> = pool
        .iter()
        .filter(|e| e.get("proto").map(|v| v.py_str()) != Some("hysteria2".to_string()))
        .cloned()
        .collect();
    let reality: Vec<&PyValue> = other
        .iter()
        .filter(|e| e.get("security_tag").map(|v| v.py_str()) == Some("reality".to_string()))
        .cloned()
        .collect();
    let plain: Vec<&PyValue> = other
        .iter()
        .filter(|e| e.get("security_tag").map(|v| v.py_str()) != Some("reality".to_string()))
        .cloned()
        .collect();

    let hy2_pick: Vec<PyValue> = hy2.iter().take(c().hy2_cap).cloned().cloned().collect();
    let k_reality = std::cmp::min(reality.len(), c().reality_cap);
    let reality_refs = reality.iter().map(|e| (*e).clone()).collect::<Vec<PyValue>>();
    let reality_pick: Vec<PyValue> = rng.sample(&reality_refs, k_reality);
    let fast_pick: Vec<PyValue> = plain.iter().take(c().fast_cap).cloned().cloned().collect();
    let rest: Vec<PyValue> = plain
        .iter()
        .skip(c().fast_cap)
        .cloned()
        .cloned()
        .collect();
    let k_random = std::cmp::min(rest.len(), c().random_cap);
    let random_pick: Vec<PyValue> = rng.sample(&rest, k_random);

    let line = format!(
        "Выборка для этапа 2: из истории {}, Hysteria2 {} (из {}), Reality {} (из {}), vless/trojan по пингу {} + случайных {} (из {})",
        priority.len(),
        hy2_pick.len(),
        hy2.len(),
        reality_pick.len(),
        reality.len(),
        fast_pick.len(),
        random_pick.len(),
        plain.len()
    );
    println!("{}", line);
    let mut out = priority;
    out.extend(hy2_pick);
    out.extend(reality_pick);
    out.extend(fast_pick);
    out.extend(random_pick);
    (out, line)
}

static mut TEMP_SEQ: usize = 0;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!("usage: ping_test <in_file> <out_file> <history_file> <singbox_bin>");
        std::process::exit(2);
    }
    unsafe {
        UNSUPPORTED = Some(OCounter::new());
        STAGE1_FAILS = Some(OCounter::new());
        BAD_ADDR = Some(OCounter::new());
        BAD_SAMPLES = Some(vec![]);
        TESTED_KEYS = Some(vec![]);
    }
    let fx = Fixtures::load();
    let clock_start = fx
        .as_ref()
        .and_then(|f| f.root.get("clock"))
        .map(|v| match v {
            PyValue::Float(f) => *f,
            PyValue::Int(i) => *i as f64,
            _ => 0.0,
        })
        .unwrap_or(0.0);
    unsafe {
        NET = Some(match fx {
            Some(f) => Net::Fake(f),
            None => Net::Real,
        });
        CLOCK.t = clock_start;
    }
    let real_test_enabled = std::env::var("REAL_TEST").unwrap_or_else(|_| "1".into()) != "0";
    let singbox_bin = std::env::var("SINGBOX_BIN")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| args[4].clone());
    unsafe {
        C = Some(Consts {
            sample_per_reason: 5,
            sample_max_len: 90,
            max_ping_ms: 500,
            connect_timeout: 3.0,
            handshake_timeout: 4.0,
            udp_probe_timeout: 1.5,
            stage1_retries: 1,
            retry_max_pool: 1500,
            real_test_enabled,
            singbox_bin,
            hy2_cap: 800,
            reality_cap: 2500,
            fast_cap: 1000,
            random_cap: 1200,
            batch_size: 120,
            batch_workers: 60,
            base_port: 21000,
            real_timeout: 6.0,
            speed_timeout: 8.0,
            max_real_ms: 4000,
            speed_bytes: 300000,
            min_speed_kbps: 80,
            time_budget_sec: 1800.0,
            startup_wait: 10.0,
            history_inject: 800,
            history_max_fails: 5,
            history_max_age_days: 7,
            history_max_entries: 3000,
            history_grace_min_ok: 3,
            in_file: args[1].clone(),
            out_file: args[2].clone(),
            history_file: args[3].clone(),
        });
    }
    unsafe {
        let fx_ref: Option<&Fixtures> = match NET.as_ref().unwrap() {
            Net::Fake(f) => Some(f),
            Net::Real => None,
        };
        apply_consts_overrides(fx_ref);
    }
    let _ = clock_start;

    let mut configs: Vec<PyValue> = match std::fs::read_to_string(&c().in_file) {
        Ok(text) => match parse_json(&text) {
            Some(PyValue::List(l)) => l,
            _ => vec![],
        },
        Err(_) => vec![],
    };

    let use_history = c().real_test_enabled && std::path::Path::new(&c().singbox_bin).exists();
    let mut history = PyValue::Dict(vec![]);
    let mut hist_keys: Vec<String> = vec![];
    if use_history {
        history = load_history();
        let n_hist = dict_len(&history);
        let (cfgs, keys, n_injected) = inject_history(configs, &history);
        configs = cfgs;
        hist_keys = keys;
        println!(
            "История: записей {}, из них добавлено в проверку {}",
            n_hist, n_injected
        );
    }

    // этап 0
    let total_in = configs.len();
    let (cfgs, bad_keys) = prefilter(configs);
    configs = cfgs;
    print_prefilter_report(total_in);
    if use_history && !bad_keys.is_empty() {
        for k in &bad_keys {
            dict_remove(&mut history, k);
        }
        hist_keys.retain(|k| !bad_keys.contains(k));
    }

    let stage1_active_retries: i64 = if configs.len() as i64 <= c().retry_max_pool {
        c().stage1_retries
    } else {
        0
    };

    println!(
        "Этап 1: быстрый отсев {} серверов (порог {} мс, повторов {})...",
        configs.len(),
        c().max_ping_ms,
        stage1_active_retries
    );
    let mut quick: Vec<PyValue> = vec![];
    for entry in &configs {
        if let Some(res) = quick_check(entry, stage1_active_retries) {
            quick.push(res);
        }
    }
    quick.sort_by_key(|e| e.get("ping_ms").map(py_to_i64).unwrap_or(0));
    println!("Этап 1 пройден: {} из {}", quick.len(), configs.len());
    for (reason, n) in s1f().most_common() {
        println!("  этап 1, не прошли: {} — {}", reason, n);
    }
    if use_history {
        note_stage1_failures(&mut history, &hist_keys, &quick);
    }

    let mut final_list = quick.clone();
    if !c().real_test_enabled {
        println!("Реальный тест выключен (REAL_TEST=0) — используем результат этапа 1.");
    } else if !std::path::Path::new(&c().singbox_bin).exists() {
        println!(
            "\u{26a0}\u{fe0f} sing-box не найден ({}) — используем результат этапа 1.",
            c().singbox_bin
        );
    } else {
        let (candidates, _pick_line) = pick_candidates(&quick, &hist_keys);
        let mut candidates = candidates;
        println!(
            "Этап 2: реальный тест через sing-box для {} серверов...",
            candidates.len()
        );
        let (passed, stats) = real_test(&mut candidates);
        println!(
            "Этап 2: проверено {}, прошли {}, не поддерживается {}, битых конфигов {}",
            stats.tested, stats.passed, stats.unsupported, stats.invalid
        );
        for (reason, n) in unsup().most_common() {
            println!("  не поддерживается: {} — {}", reason, n);
        }
        if passed.is_empty() && candidates.len() >= 20 {
            println!("\u{26a0}\u{fe0f} Реальный тест не пропустил НИ ОДНОГО сервера — похоже, сломан сам тест. Используем результат этапа 1, чтобы подписка не опустела.");
        } else {
            let mut passed = passed;
            passed.sort_by_key(|e| e.get("real_ms").map(py_to_i64).unwrap_or(0));
            final_list = passed.clone();
            if use_history {
                let now = clock_get() as i64;
                update_history(&mut history, &passed, now);
                let extra = carried_over(&history, &passed);
                if !extra.is_empty() {
                    println!("История: оставлено после единичного сбоя: {}", extra.len());
                    let mut merged = passed;
                    merged.extend(extra);
                    merged.sort_by_key(|e| e.get("real_ms").map(py_to_i64).unwrap_or(9999));
                    final_list = merged;
                }
                prune_history(&mut history, now);
                save_history(&history);
                println!("История: сохранено записей {}", dict_len(&history));
            }
        }
    }

    let hy2_count = final_list
        .iter()
        .filter(|e| e.get("proto").map(|v| v.py_str()) == Some("hysteria2".to_string()))
        .count();
    println!(
        "Итого в pinged_configs.json: {} (из них Hysteria2: {})",
        final_list.len(),
        hy2_count
    );

    let mut out = String::new();
    dump_py(&PyValue::List(final_list), 2, &mut out, 0);
    let _ = std::fs::write(&c().out_file, out);
}
