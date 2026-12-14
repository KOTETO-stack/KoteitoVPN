// -*- coding: utf-8 -*-
//! collect_telegram — Rust-порт scripts/collect_telegram.py (волна 3).
//!
//! Собирает vless/trojan/hysteria2/hy2 конфиги из публичных Telegram-каналов через
//! их открытую веб-страницу https://t.me/s/<канал>. Каналы — из telegram_channels.txt,
//! результат — output/telegram_configs.txt (его подхватывает collect_sources).
//!
//! Сеть: реальный режим требует TLS-крейтов (волна 7) — без фикстур бинарь печатает
//! подсказку в stderr и завершается кодом 1, подстраховка в workflow запускает Python.
//! Фикстуры: env COLLECT_TELEGRAM_FIXTURES — путь к JSON:
//!   {url: body-строка | {"__http_error__": {code,msg}} | {"__error__": str}}
//!
//! Точные аналоги Python: URI_RE/VALID_RE/POST_ID_RE (finditer/match/findall),
//! normalize_channel, rstrip(TRAILING), html.unescape (числовые + основные именные
//! сущности — см. документированное отличие), decode utf-8 errors='replace' (U+FFFD
//! по максимальной невалидной подпоследовательности), dict-setdefault-дедуп по
//! ссылке без #имени.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::exit;

const PAGES_PER_CHANNEL: usize = 5;
const TIMEOUT: u64 = 20; // как в collect_telegram.py (в фикстурах не используется)
const TIME_BUDGET_SEC: u64 = 420;
const MAX_LINES: usize = 20000;
const USER_AGENT: &str = "Mozilla/5.0 (compatible; KoteitoVPN-collector/1.0)";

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

/// Посимвольный lower с сохранением выравнивания 1:1 (to_lowercase целой строки
/// может расширять символы и ломать индексы). Для ASCII совпадает с Python re.IGNORECASE.
fn lc_char(c: char) -> char {
    let mut it = c.to_lowercase();
    if it.len() == 1 {
        it.next().unwrap()
    } else {
        c
    }
}

// ---------- bytes.decode("utf-8", errors="replace") ----------
// CPython: каждая МАКСИМАЛЬНАЯ невалидная подпоследовательность -> ОДИН U+FFFD;
// обрыв последовательности в конце -> один U+FFFD. Невалидный старт-байт или
// байт-продолжение, не подошедшее после проверки границ, — своя U+FFFD (skip 1).

fn cont(b: u8) -> bool {
    (0x80..=0xbf).contains(&b)
}

fn py_decode_utf8_replace(data: &[u8]) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(data.len());
    let fffd: [u8; 3] = [0xef, 0xbf, 0xbd];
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
            out.extend_from_slice(&fffd);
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
                out.extend_from_slice(&fffd); // обрыв на 4-м байте
                i += 3;
                continue;
            }
            out.extend_from_slice(&fffd); // обрыв на 3-м байте
            i += 2;
            continue;
        }
        out.extend_from_slice(&fffd); // старт-байт не начал валидную последовательность
        i += 1;
    }
    String::from_utf8(out).unwrap_or_default()
}

// ---------- URI_RE: (?:vless|trojan|hysteria2|hy2)://[^\s<>"'`]+ ----------

const ALTS: [&str; 4] = ["vless", "trojan", "hysteria2", "hy2"];

fn alt_at(lower: &[char], i: usize) -> Option<usize> {
    for alt in ALTS {
        let alt_c: Vec<char> = alt.chars().collect();
        if i + alt_c.len() <= lower.len() && lower[i..i + alt_c.len()] == alt_c[..] {
            if i + alt_c.len() + 3 <= lower.len()
                && lower[i + alt_c.len()] == ':'
                && lower[i + alt_c.len() + 1] == '/'
                && lower[i + alt_c.len() + 2] == '/'
            {
                return Some(alt_c.len() + 3);
            }
        }
    }
    None
}

/// findall URI_RE, IGNORECASE. Возвращает (совпадение, стартовая позиция).
fn uri_finditer(text: &str) -> Vec<(String, usize)> {
    let lower: Vec<char> = text.chars().map(lc_char).collect();
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        match alt_at(&lower, i) {
            Some(plen) => {
                let mut j = i + plen;
                while j < chars.len() {
                    let c = chars[j];
                    if re_ws(c)
                        || c == '<'
                        || c == '>'
                        || c == '"'
                        || c == '\''
                        || c == '`'
                    {
                        break;
                    }
                    j += 1;
                }
                if j > i + plen {
                    out.push((chars[i..j].iter().collect(), i));
                    i = j;
                } else {
                    i += 1;
                }
            }
            None => i += 1,
        }
    }
    out
}

/// VALID_RE.match: `^(?:vless|trojan|hysteria2|hy2)://[^@\s]+@(?:\[[0-9a-fA-F:]+\]|[^:/?#\s]+):\d{1,5}`
fn valid_re_match(uri: &str) -> bool {
    let chars: Vec<char> = uri.chars().collect();
    let lower: Vec<char> = uri.chars().map(lc_char).collect();
    let Some(plen) = alt_at(&lower, 0) else {
        return false;
    };
    let mut i = plen;
    // [^@\s]+ — жадный до @ или \s (обратный ход не нужен: @ и \s исключены)
    let user_start = i;
    while i < chars.len() && chars[i] != '@' && !re_ws(chars[i]) {
        i += 1;
    }
    if i == user_start || i >= chars.len() || chars[i] != '@' {
        return false;
    }
    i += 1;
    // Порт после хоста: ':' затем 1..5 цифр (match, без якоря конца)
    let try_port = |pos: usize| -> bool {
        if pos >= chars.len() || chars[pos] != ':' {
            return false;
        }
        let mut cnt = 0usize;
        while pos + 1 + cnt < chars.len() && chars[pos + 1 + cnt].is_ascii_digit() && cnt < 5 {
            cnt += 1;
        }
        cnt > 0
    };
    // Альтернатива 1: \[[0-9a-fA-F:]+\] (если после неё нет ':цифр' — Python
    // откатывается на альтернативу 2, поэтому это не ветка, а первая попытка)
    if i < chars.len() && chars[i] == '[' {
        let mut j = i + 1;
        while j < chars.len() && (chars[j].is_ascii_hexdigit() || chars[j] == ':') {
            j += 1;
        }
        if j > i + 1 && j < chars.len() && chars[j] == ']' && try_port(j + 1) {
            return true;
        }
    }
    // Альтернатива 2: [^:/?#\s]+ с бэктрекингом (жадный ход до конца класса,
    // затем поиск позиции ':' внутри, от самой длинной к короткой)
    let host_start = i;
    let mut e = i;
    while e < chars.len()
        && !(chars[e] == ':' || chars[e] == '/' || chars[e] == '?' || chars[e] == '#' || re_ws(chars[e]))
    {
        e += 1;
    }
    let mut p = e;
    while p > host_start {
        if try_port(p) {
            return true;
        }
        p -= 1;
    }
    false
}

/// POST_ID_RE.findall: `data-post="[^"/]+/(\d+)"` — возвращает группы \d+.
fn post_id_findall(page: &str) -> Vec<String> {
    let marker = "data-post=\"";
    let mut out = Vec::new();
    let b = page.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = page[pos..].find(marker) {
        let start = pos + rel + marker.len();
        // [^"/]+ затем '/' затем (\d+) затем '"'
        let mut i = start;
        while i < b.len() && b[i] != b'"' && b[i] != b'/' {
            i += 1;
        }
        if i < b.len() && b[i] == b'/' && i > start {
            let mut j = i + 1;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 1 && j < b.len() && b[j] == b'"' {
                out.push(normalize_id(&page[i + 1..j]));
            }
        }
        pos = start;
    }
    out
}

/// str(int(x)): убираем ведущие нули; за пределами i128 порядок сохраняем посимвольно.
fn normalize_id(digits: &str) -> String {
    let stripped = digits.trim_start_matches('0');
    if stripped.is_empty() {
        return "0".to_string();
    }
    match stripped.parse::<i128>() {
        Ok(v) => v.to_string(),
        Err(_) => stripped.to_string(),
    }
}

fn id_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    let (a, b) = (
        if a.is_empty() { "0" } else { a },
        if b.is_empty() { "0" } else { b },
    );
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

// ---------- TRAILING rstrip ----------

const TRAILING: [char; 13] = ['.', ',', ';', ':', '!', '?', ')', ']', '}', '>', '»', '\u{201c}', '\u{201d}', ];

fn rstrip_trailing(s: &str) -> &str {
    s.trim_end_matches(|c| TRAILING.contains(&c) || c == '\u{2018}' || c == '\u{2019}')
}

// ---------- html.unescape — точный порт CPython Lib/html/__init__.py ----------
// regex: &(#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[^\t\n\f <&#;]{1,32};?)

fn invalid_charref(num: u64) -> Option<&'static str> {
    let v = match num {
        0x00 => "\u{fffd}",
        0x0d => "\r",
        0x80 => "\u{20ac}",
        0x81 => "\u{81}",
        0x82 => "\u{201a}",
        0x83 => "\u{192}",
        0x84 => "\u{201e}",
        0x85 => "\u{2026}",
        0x86 => "\u{2020}",
        0x87 => "\u{2021}",
        0x88 => "\u{2c6}",
        0x89 => "\u{2030}",
        0x8a => "\u{160}",
        0x8b => "\u{2039}",
        0x8c => "\u{152}",
        0x8d => "\u{8d}",
        0x8e => "\u{17d}",
        0x8f => "\u{8f}",
        0x90 => "\u{90}",
        0x91 => "\u{2018}",
        0x92 => "\u{2019}",
        0x93 => "\u{201c}",
        0x94 => "\u{201d}",
        0x95 => "\u{2022}",
        0x96 => "\u{2013}",
        0x97 => "\u{2014}",
        0x98 => "\u{2dc}",
        0x99 => "\u{2122}",
        0x9a => "\u{161}",
        0x9b => "\u{203a}",
        0x9c => "\u{153}",
        0x9d => "\u{9d}",
        0x9e => "\u{17e}",
        0x9f => "\u{178}",
        _ => return None,
    };
    Some(v)
}

fn is_invalid_codepoint(num: u64) -> bool {
    (0x1..=0x8).contains(&num)
        || num == 0xb
        || (0xe..=0x1f).contains(&num)
        || (0x7f..=0x9f).contains(&num)
        || (0xfdd0..=0xfdef).contains(&num)
        || (num >= 0xfffe && num <= 0x10ffff && (num & 0xfffe) == 0xfffe)
}

fn numeric_charref(num: u64) -> String {
    if let Some(r) = invalid_charref(num) {
        return r.to_string();
    }
    if (0xd800..=0xdfff).contains(&num) || num > 0x10ffff {
        return "\u{fffd}".to_string();
    }
    if is_invalid_codepoint(num) {
        return String::new();
    }
    char::from_u32(num as u32)
        .unwrap_or('\u{fffd}')
        .to_string()
}

include!("../ct_html5_table.rs"); // ВАЖНО: таблица живёт в src/, НЕ в src/bin/ (файл там = отдельный бинарь -> E0601)

fn html5_get(s: &str) -> Option<&'static str> {
    HTML5
        .binary_search_by(|(k, _)| (*k).cmp(s))
        .ok()
        .map(|i| HTML5[i].1)
}

/// _replace_charref для именной ссылки: s — текст без ведущего '&', возможно с ';'.
fn named_replace(s: &str) -> String {
    if let Some(v) = html5_get(s) {
        return v.to_string();
    }
    // for x in range(len(s)-1, 1, -1): if s[:x] in _html5: return _html5[s[:x]] + s[x:]
    let bounds: Vec<usize> = s
        .char_indices()
        .map(|(i, _)| i)
        .chain(std::iter::once(s.len()))
        .collect();
    let n = bounds.len() - 1; // число символов
    let mut x = n as isize - 1;
    while x >= 2 {
        let xb = bounds[x as usize];
        if let Some(v) = html5_get(&s[..xb]) {
            return format!("{}{}", v, &s[xb..]);
        }
        x -= 1;
    }
    format!("&{}", s)
}

fn html_unescape(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] != b'&' {
            let ch_len = utf8_len(b[i]);
            let end = (i + ch_len).min(b.len());
            out.push_str(&text[i..end]);
            i = end;
            continue;
        }
        let rest = &text[i + 1..];
        let mut replacement: Option<String> = None;
        let mut new_i = i + 1;
        if let Some(r) = rest.bytes().next() {
            if r == b'#' && rest.len() > 1 {
                // #[0-9]+;? или #[xX][0-9a-fA-F]+;? — цифр БЕЗ ОГРАНИЧЕНИЯ
                let (radix, digits_start) = if (rest.as_bytes()[1] | 32) == b'x' {
                    (16u64, 2usize)
                } else {
                    (10u64, 1usize)
                };
                let ds = &rest[digits_start..];
                let n_digits = ds
                    .bytes()
                    .take_while(|c| {
                        if radix == 16 {
                            c.is_ascii_hexdigit()
                        } else {
                            c.is_ascii_digit()
                        }
                    })
                    .count();
                if n_digits > 0 {
                    let mut acc: u64 = 0;
                    let mut big = false;
                    for c in ds.bytes().take(n_digits) {
                        let d = (c as char).to_digit(radix as u32).unwrap() as u64;
                        match acc.checked_mul(radix).and_then(|v| v.checked_add(d)) {
                            Some(v) => acc = v,
                            None => {
                                big = true;
                                break;
                            }
                        }
                    }
                    replacement = Some(if big {
                        "\u{fffd}".to_string()
                    } else {
                        numeric_charref(acc)
                    });
                    let after = i + 1 + digits_start + n_digits;
                    new_i = after + if after < b.len() && b[after] == b';' { 1 } else { 0 };
                }
            } else if r.is_ascii_alphabetic() {
                // именная: [^\t\n\f <&#;]{1,32};? — до 32 СИМВОЛОВ, затем необязательная ';'
                let mut cnt = 0usize;
                let mut end = i + 1;
                for (off, ch) in rest.char_indices() {
                    if cnt == 32 {
                        break;
                    }
                    if matches!(ch, '\t' | '\n' | '\u{c}' | ' ' | '<' | '&' | '#' | ';') {
                        break;
                    }
                    cnt += 1;
                    end = i + 1 + off + ch.len_utf8();
                }
                let has_semi = end < b.len() && b[end] == b';';
                let stop = if has_semi { end + 1 } else { end };
                let sref = &text[i + 1..stop];
                replacement = Some(named_replace(sref));
                new_i = stop;
            }
        }
        match replacement {
            Some(r) => {
                out.push_str(&r);
                i = new_i;
            }
            None => {
                out.push('&');
                i += 1;
            }
        }
    }
    out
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

// ---------- page_text: HTML -> текст ----------

/// re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", page)
fn strip_script_style(page: &str) -> String {
    let chars: Vec<char> = page.chars().collect();
    let lchars: Vec<char> = page.chars().map(lc_char).collect();
    let mut out = String::with_capacity(page.len());
    let mut i = 0usize;
    'outer: while i < chars.len() {
        for tag in ["<script", "<style"] {
            let t: Vec<char> = tag.chars().collect();
            if i + t.len() <= lchars.len() && lchars[i..i + t.len()] == t[..] {
                // \b: следующий символ не [a-zA-Z0-9_]
                let after = i + t.len();
                if after < lchars.len()
                    && !lchars[after].is_ascii_alphanumeric()
                    && lchars[after] != '_'
                {
                    // </\1> — backreference + литерал '>' (IGNORECASE)
                    let close = format!("</{}", &tag[1..]);
                    let c: Vec<char> = close.chars().collect();
                    let mut j = after;
                    while j < lchars.len() {
                        if j + c.len() < lchars.len() && lchars[j..j + c.len()] == c[..] {
                            if lchars[j + c.len()] == '>' {
                                out.push(' ');
                                i = j + c.len() + 1;
                                continue 'outer;
                            }
                        }
                        j += 1;
                    }
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// re.sub(r"(?i)<br\s*/?>|</(div|p|code|pre|li)>", "\n", page)
fn br_and_closing_to_nl(page: &str) -> String {
    let chars: Vec<char> = page.chars().collect();
    let lchars: Vec<char> = page.chars().map(lc_char).collect();
    let mut out = String::with_capacity(page.len());
    let mut i = 0usize;
    'outer: while i < chars.len() {
        if lchars[i] == '<' {
            // <br\s*/?>
            if i + 3 <= lchars.len() && lchars[i + 1] == 'b' && lchars[i + 2] == 'r' {
                let mut j = i + 3;
                while j < lchars.len() && re_ws(lchars[j]) {
                    j += 1;
                }
                if j < lchars.len() && lchars[j] == '/' {
                    j += 1;
                }
                if j < lchars.len() && lchars[j] == '>' {
                    out.push('\n');
                    i = j + 1;
                    continue 'outer;
                }
            }
            // </(div|p|code|pre|li)>
            if i + 2 <= lchars.len() && lchars[i + 1] == '/' {
                for tag in ["div", "p", "code", "pre", "li"] {
                    let t: Vec<char> = tag.chars().collect();
                    if i + 2 + t.len() < lchars.len()
                        && lchars[i + 2..i + 2 + t.len()] == t[..]
                        && lchars[i + 2 + t.len()] == '>'
                    {
                        out.push('\n');
                        i = i + 2 + t.len() + 1;
                        continue 'outer;
                    }
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// re.sub(r"<[^>]+>", "", page)
fn strip_tags(page: &str) -> String {
    let mut out = String::with_capacity(page.len());
    let mut rest = page;
    while let Some(p) = rest.find('<') {
        // [^>]+ затем '>' — минимум один символ, не '>'
        if let Some(g) = rest[p + 1..].find('>') {
            if g > 0 {
                out.push_str(&rest[..p]);
                rest = &rest[p + 1 + g + 1..];
                continue;
            }
        }
        // '<' не начал валидный тег — копируем и идём дальше
        out.push_str(&rest[..p + 1]);
        rest = &rest[p + 1..];
    }
    out.push_str(rest);
    out
}

fn page_text(page: &str) -> String {
    let p = strip_script_style(page);
    let p = br_and_closing_to_nl(&p);
    let p = strip_tags(&p);
    html_unescape(&p)
}

// ---------- normalize_channel ----------

fn normalize_channel(line: &str) -> String {
    let mut s = py_trim(line).to_string();
    if s.is_empty() || s.starts_with('#') {
        return String::new();
    }
    // re.sub(r"^https?://t\.me/(s/)?", "", s, IGNORECASE)
    let lower: String = s.chars().map(lc_char).collect();
    if lower.starts_with("http://t.me/") || lower.starts_with("https://t.me/") {
        let after = lower.find("t.me/").unwrap() + 5;
        let rest = &s[after..];
        let rest_lower = &lower[after..];
        if rest_lower.starts_with("s/") {
            s = rest[2..].to_string();
        } else {
            s = rest.to_string();
        }
    }
    // lstrip("@") — срезает ВСЕ ведущие '@'
    let s = s.trim_start_matches('@').to_string();
    let s = s.splitn(2, '?').next().unwrap_or("").to_string();
    let s = s.trim_matches(|c| c == '/' || c == ' ').to_string();
    // fullmatch [A-Za-z0-9_]{3,64}
    let n = s.chars().count();
    if (3..=64).contains(&n)
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        s
    } else {
        String::new()
    }
}

fn load_channels(path: &PathBuf) -> Vec<String> {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return vec![], // OSError -> []
    };
    let mut seen: HashSet<String> = HashSet::new();
    let mut result = Vec::new();
    for ln in content.split('\n') {
        let n = normalize_channel(ln);
        if !n.is_empty() {
            let low = n.to_lowercase();
            if !seen.contains(&low) {
                seen.insert(low);
                result.push(n);
            }
        }
    }
    result
}

// ---------- транспорт ----------

/// Класс ошибки как в Python: HttpError -> URLError/OSError (ловится per-channel),
/// Other -> непредвиденная (ловится внешним except).
#[derive(PartialEq)]
enum FetchErr {
    Http(String),
    Other(String),
}

fn fixtures() -> &'static Option<serde_json::Map<String, serde_json::Value>> {
    use std::sync::OnceLock;
    static FIX: OnceLock<Option<serde_json::Map<String, serde_json::Value>>> = OnceLock::new();
    FIX.get_or_init(|| match env::var("COLLECT_TELEGRAM_FIXTURES") {
        Ok(p) if !p.is_empty() => {
            let text = fs::read_to_string(&p).unwrap_or_default();
            match serde_json::from_str::<serde_json::Value>(&text) {
                Ok(serde_json::Value::Object(m)) => Some(m),
                _ => Some(serde_json::Map::new()),
            }
        }
        _ => None,
    })
}

fn fetch(url: &str) -> Result<String, FetchErr> {
    match fixtures() {
        Some(fix) => {
            let v = match fix.get(url) {
                Some(v) => v.clone(),
                None => return Err(FetchErr::Http(format!("нет фикстуры: {}", url))),
            };
            match v {
                serde_json::Value::String(body) => Ok(py_decode_utf8_replace(body.as_bytes())),
                serde_json::Value::Object(m) => {
                    if let Some(he) = m.get("__http_error__") {
                        let code = he.get("code").and_then(serde_json::Value::as_i64).unwrap_or(0);
                        let msg = he.get("msg").and_then(serde_json::Value::as_str).unwrap_or("");
                        return Err(FetchErr::Http(format!("HTTP Error {}: {}", code, msg)));
                    }
                    if let Some(e) = m.get("__error__") {
                        let s = match e {
                            serde_json::Value::String(s) => s.clone(),
                            other => serde_json::to_string(other).unwrap_or_default(),
                        };
                        return Err(FetchErr::Other(s));
                    }
                    Err(FetchErr::Http("объектная фикстура без маркеров не поддерживается".into()))
                }
                _ => Err(FetchErr::Http(format!("нет фикстуры: {}", url))),
            }
        }
        None => Err(FetchErr::Other(format!(
            "HTTPS недоступен без TLS-крейтов (timeout={}s, UA={}): передаю работу Python",
            TIMEOUT, USER_AGENT
        ))),
    }
}

// ---------- извлечение ----------

fn extract_configs(text: &str) -> Vec<String> {
    let mut configs = Vec::new();
    for (m, _) in uri_finditer(text) {
        let uri = rstrip_trailing(&m);
        if valid_re_match(uri) {
            configs.push(uri.to_string());
        }
    }
    configs
}

fn parse_page(page: &str) -> (Vec<String>, Vec<String>) {
    let ids = post_id_findall(page);
    (extract_configs(&page_text(page)), ids)
}

/// (конфиги, число страниц) | Err — как исключение в Python: Http (URLError/OSError)
/// ловится per-channel, Other (непредвиденная) уходит во внешний except.
fn collect_channel(name: &str, deadline: f64) -> Result<(Vec<String>, usize), FetchErr> {
    let mut found: Vec<String> = Vec::new();
    let mut before: Option<String> = None;
    let mut pages = 0usize;
    for _ in 0..PAGES_PER_CHANNEL {
        if now() > deadline {
            break;
        }
        let url = match &before {
            Some(b) => format!("https://t.me/s/{}?before={}", name, b),
            None => format!("https://t.me/s/{}", name),
        };
        let page = fetch(&url)?;
        pages += 1;
        let (configs, ids) = parse_page(&page);
        found.extend(configs);
        match ids.iter().min_by(|a, b| id_cmp(a, b)) {
            None => break,
            Some(b) => {
                let done = id_cmp(b, "1") != std::cmp::Ordering::Greater;
                before = Some(b.clone());
                if done {
                    break;
                }
            }
        }
    }
    Ok((found, pages))
}

fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn main() {
    let root = root_dir();
    let channels_file = root.join("telegram_channels.txt");
    let out_file = root.join("output").join("telegram_configs.txt");

    // Реальный режим без TLS-крейтов -> подстраховка Python.
    // (проверяем ПОСЛЕ чтения каналов, как в Python порядок неважен — но fixture None
    // означает сеть; при пустом списке каналов Python тоже ничего не качает)
    let channels = load_channels(&channels_file);
    if channels.is_empty() {
        println!("telegram_channels.txt пуст или не найден — ничего не собираю.");
        exit(0);
    }

    if fixtures().is_none() {
        eprintln!(
            "Rust-порт collect_telegram работает только в режиме фикстур (env COLLECT_TELEGRAM_FIXTURES); \
             в реальном режиме нужен TLS (волна 7) — передаю работу Python"
        );
        exit(1);
    }

    println!("Каналов в списке: {}", channels.len());
    let deadline = now() + TIME_BUDGET_SEC as f64;
    // dict setdefault: ключ — ссылка без #имени
    let mut unique_keys: Vec<String> = Vec::new();
    let mut unique_vals: Vec<String> = Vec::new();

    for name in &channels {
        if now() > deadline {
            println!("⏱ Бюджет времени исчерпан, остальные каналы пропущены.");
            break;
        }
        let (configs, pages) = match collect_channel(name, deadline) {
            Ok(v) => v,
            Err(FetchErr::Http(e)) => {
                // except (URLError, OSError, ValueError): print(...) -> stdout
                println!("[skip] @{} -> {}", name, e);
                continue;
            }
            Err(FetchErr::Other(e)) => {
                // внешний except Exception в __main__
                println!("collect_telegram: непредвиденная ошибка ({}).", e);
                exit(0);
            }
        };
        if pages > 0 && configs.is_empty() {
            println!("[ok]   @{} -> 0 configs (страниц: {})", name, pages);
        } else {
            println!(
                "[ok]   @{} -> {} configs (страниц: {})",
                name,
                configs.len(),
                pages
            );
        }
        for uri in configs {
            let key = uri.splitn(2, '#').next().unwrap_or("").to_string();
            if !unique_keys.contains(&key) {
                unique_keys.push(key);
                unique_vals.push(uri);
            }
        }
    }

    let lines: Vec<String> = unique_vals.into_iter().take(MAX_LINES).collect();
    println!("Всего собрано уникальных конфигов: {}", lines.len());
    if lines.is_empty() {
        println!("Ничего не найдено, старый файл не перезаписываю.");
        exit(0);
    }

    let _ = fs::create_dir_all(root.join("output"));
    match fs::File::create(&out_file).and_then(|mut f| {
        f.write_all((lines.join("\n") + "\n").as_bytes())
    }) {
        Ok(_) => println!("Записано в {}", out_file.display()),
        Err(e) => {
            // OSError при записи в Python: внешний except не ловит (уже за main try? нет —
            // внутри main без try) -> непредвиденная ошибка
            println!("collect_telegram: непредвиденная ошибка ({}).", e);
            exit(0);
        }
    }
    exit(0);
}
