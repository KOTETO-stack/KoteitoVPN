// -*- coding: utf-8 -*-
//! geo_flag — Rust-версия (пилот переписи Python → Rust, волна 2).
//!
//! Определяет страну, город и сеть (ASN) каждого сервера и задаёт display_name
//! «флаг страна город» (имена ТОЛЬКО на русском: словари CITY_RU / COUNTRY_RU,
//! для неизвестных названий — транслитерация с выводом в лог).
//! Порт scripts/geo_flag.py.
//!
//! Транспорт (отличия от Python, задокументированы):
//!   - ip-api.com batch — обычный HTTP: реализован на std::net (TcpStream), как в Python;
//!   - HTTPS ipwho.is per-IP — без крейтов TLS недоступен. В реальном режиме
//!     одиночные HTTPS-запросы не выполняются: печатается "[https geo error] ..."
//!     и адрес уходит в batch-путь (как fail в Python). Для офлайн-проверки логики
//!     транспорт подменяется фиксатурами: env GEO_HTTPS_FIXTURES / GEO_BATCH_FIXTURES
//!     — путь к JSON {ip: ответ | null}; HTTPS-фикстуры в ПРЕОБРАЗОВАННОМ виде
//!     (как их возвращает geo_lookup_https), batch — как элементы ответа ip-api.
//!
//! Решение владельца (Memory.md п.36): исключение Украины (countryCode == "UA")
//! применяется ВЕЗДЕ — кэш, HTTPS, batch. В Python код "UA" отсеивался только
//! в batch-пути (баг). В Rust UA-запись не попадает в результат и не сохраняется
//! в кэш ни одним путём.
//!
//! Прочие отличия от Python (конвейер не роняем):
//!   - вход не читается / не массив → печать + запись "[]" + exit 0 (Python упал бы);
//!   - entry без строкового "host" или не-объект → пропускается (Python упал бы);
//!   - DNS-резолв — аналог socket.gethostbyname: только первый IPv4-адрес;
//!   - _strip_accents: NFKD-декомпозиция приближена таблицей Latin-1 Supplement
//!     и Latin Extended-A (для гео-названий этого достаточно).
//!
//! Запуск: geo_flag [in] [out] [asn_out]
//!   по умолчанию: <корень>/dns_checked_configs.json → <корень>/geo_configs.json,
//!   ASN-кэш: <корень>/output/asn_info.json; корень — KOTEITO_ROOT из env, иначе CWD.

use serde_json::{Map, Value};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::exit;
use std::time::Duration;

const BATCH_URL: &str =
    "http://ip-api.com/batch?lang=ru&fields=status,countryCode,country,city,query,as,asname,isp,hosting";
const BATCH_SIZE: usize = 100;
const HTTPS_SLEEP_EVERY: usize = 20; // пауза каждые N одиночных HTTPS-запросов
const GEO_KEYS: [&str; 7] = ["countryCode", "country", "city", "as", "asname", "isp", "hosting"];

// ---------- русские названия ----------

const CITY_RU: &[(&str, &str)] = &[
    ("offenbach am main", "Оффенбах-на-Майне"),
    ("frankfurt am main", "Франкфурт-на-Майне"),
    ("teterboro", "Тетерборо"),
    ("secaucus", "Секокус"),
    ("longjing", "Лунцзин"),
    ("fo tan", "Фо Тан"),
    ("falkenstein", "Фалькенштайн"),
    ("nuremberg", "Нюрнберг"),
    ("nurnberg", "Нюрнберг"),
    ("ashburn", "Эшберн"),
    ("roubaix", "Рубе"),
    ("gravelines", "Гравлин"),
    ("beauharnois", "Бохарнуа"),
    ("council bluffs", "Каунсил-Блафс"),
    ("the dalles", "Те-Далс"),
    ("piscataway", "Пискатауэй"),
    ("newark", "Ньюарк (Нью-Джерси)"),
    ("las vegas", "Лас-Вегас"),
    ("new york", "Нью-Йорк"),
    ("los angeles", "Лос-Анджелес"),
    ("san jose", "Сан-Хосе"),
    ("san francisco", "Сан-Франциско"),
    ("hong kong", "Гонконг"),
    ("singapore", "Сингапур"),
    ("tokyo", "Токио"),
    ("seoul", "Сеул"),
    ("amsterdam", "Амстердам"),
    ("london", "Лондон"),
    ("paris", "Париж"),
    ("frankfurt", "Франкфурт"),
    ("stockholm", "Стокгольм"),
    ("warsaw", "Варшава"),
    ("moscow", "Москва"),
    ("saint petersburg", "Санкт-Петербург"),
    ("st petersburg", "Санкт-Петербург"),
];

const COUNTRY_RU: &[(&str, &str)] = &[
    ("AE", "ОАЭ"), ("AM", "Армения"), ("AT", "Австрия"), ("AU", "Австралия"), ("AZ", "Азербайджан"),
    ("BE", "Бельгия"), ("BG", "Болгария"), ("BR", "Бразилия"), ("BY", "Беларусь"), ("CA", "Канада"),
    ("CH", "Швейцария"), ("CL", "Чили"), ("CN", "Китай"), ("CY", "Кипр"), ("CZ", "Чехия"),
    ("DE", "Германия"), ("DK", "Дания"), ("EE", "Эстония"), ("ES", "Испания"), ("FI", "Финляндия"),
    ("FR", "Франция"), ("GB", "Великобритания"), ("GE", "Грузия"), ("GR", "Греция"),
    ("HK", "Гонконг"), ("HR", "Хорватия"), ("HU", "Венгрия"), ("ID", "Индонезия"), ("IE", "Ирландия"),
    ("IL", "Израиль"), ("IN", "Индия"), ("IS", "Исландия"), ("IT", "Италия"), ("JP", "Япония"),
    ("KG", "Киргизия"), ("KR", "Южная Корея"), ("KZ", "Казахстан"), ("LT", "Литва"),
    ("LU", "Люксембург"), ("LV", "Латвия"), ("MD", "Молдова"), ("MN", "Монголия"), ("MO", "Макао"),
    ("MX", "Мексика"), ("MY", "Малайзия"), ("NL", "Нидерланды"), ("NO", "Норвегия"),
    ("NZ", "Новая Зеландия"), ("PL", "Польша"), ("PT", "Португалия"), ("RO", "Румыния"),
    ("RS", "Сербия"), ("RU", "Россия"), ("SA", "Саудовская Аравия"), ("SC", "Сейшелы"),
    ("SE", "Швеция"), ("SG", "Сингапур"), ("SI", "Словения"), ("SK", "Словакия"), ("TH", "Таиланд"),
    ("TR", "Турция"), ("TW", "Тайвань"), ("US", "США"), ("UZ", "Узбекистан"), ("VN", "Вьетнам"),
    ("ZA", "ЮАР"),
];

/// Правила транслитерации, отсортированные по убыванию длины (stable sort):
/// tsch(4); sch, tch(3); затем пары в исходном порядке.
const TL_RULES: &[(&str, &str)] = &[
    ("tsch", "ч"),
    ("sch", "ш"), ("tch", "ч"),
    ("sh", "ш"), ("ch", "ч"), ("zh", "ж"), ("kh", "х"), ("ts", "ц"), ("tz", "ц"),
    ("ph", "ф"), ("th", "т"), ("ck", "к"), ("qu", "кв"), ("ee", "и"), ("oo", "у"),
    ("ou", "у"), ("ai", "ай"), ("ay", "ей"), ("ey", "ей"), ("oy", "ой"), ("ie", "и"),
    ("ei", "ай"), ("au", "ау"), ("ya", "я"), ("yu", "ю"), ("yo", "ё"),
];

fn tl_single(c: char) -> Option<&'static str> {
    Some(match c {
        'a' => "а", 'b' => "б", 'c' => "к", 'd' => "д", 'e' => "е", 'f' => "ф",
        'g' => "г", 'h' => "х", 'i' => "и", 'j' => "дж", 'k' => "к", 'l' => "л",
        'm' => "м", 'n' => "н", 'o' => "о", 'p' => "п", 'q' => "к", 'r' => "р",
        's' => "с", 't' => "т", 'u' => "у", 'v' => "в", 'w' => "в", 'x' => "кс",
        'y' => "и", 'z' => "з",
        _ => return None,
    })
}

const TL_SPECIAL: &[(&str, &str)] = &[
    ("ß", "ss"), ("ø", "o"), ("æ", "ae"), ("œ", "oe"), ("ł", "l"), ("đ", "d"),
];

/// Название, которое пришлось транслитерировать (аналог Counter TRANSLITERATED).
#[derive(Default)]
struct State {
    translit: Vec<((String, String), usize)>,
}

fn translit_log(state: &mut State, src: String, dst: String) {
    match state.translit.iter_mut().find(|(k, _)| k.0 == src && k.1 == dst) {
        Some((_, n)) => *n += 1,
        None => state.translit.push(((src, dst), 1)),
    }
}

fn is_combining(c: char) -> bool {
    ('\u{300}'..='\u{36F}').contains(&c)
}

/// Приближение unicodedata NFKD + отбрасывание диакритики для латиницы
/// (Latin-1 Supplement и Latin Extended-A: базовая буква без combining-метки).
fn nfkd_base(c: char) -> Option<&'static str> {
    Some(match c {
        'À' | 'Á' | 'Â' | 'Ã' | 'Ä' | 'Å' => "A",
        'Ç' => "C",
        'È' | 'É' | 'Ê' | 'Ë' => "E",
        'Ì' | 'Í' | 'Î' | 'Ï' => "I",
        'Ñ' => "N",
        'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ö' => "O",
        'Ù' | 'Ú' | 'Û' | 'Ü' => "U",
        'Ý' => "Y",
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' => "a",
        'ç' => "c",
        'è' | 'é' | 'ê' | 'ë' => "e",
        'ì' | 'í' | 'î' | 'ï' => "i",
        'ñ' => "n",
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' => "o",
        'ù' | 'ú' | 'û' | 'ü' => "u",
        'ý' | 'ÿ' => "y",
        // Latin Extended-A
        'Ā' | 'Ă' | 'Ą' => "A", 'ā' | 'ă' | 'ą' => "a",
        'Ć' | 'Ĉ' | 'Ċ' | 'Č' => "C", 'ć' | 'ĉ' | 'ċ' | 'č' => "c",
        'Ď' => "D", 'ď' => "d",
        'Ē' | 'Ĕ' | 'Ė' | 'Ę' | 'Ě' => "E", 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => "e",
        'Ĝ' | 'Ğ' | 'Ġ' | 'Ģ' => "G", 'ĝ' | 'ğ' | 'ġ' | 'ģ' => "g",
        'Ĥ' => "H", 'ĥ' => "h",
        'Ĩ' | 'Ī' | 'Ĭ' | 'Į' => "I", 'ĩ' | 'ī' | 'ĭ' | 'į' => "i",
        'İ' => "I", 'ı' => "i",
        'Ĳ' => "IJ", 'ĳ' => "ij",
        'Ĵ' => "J", 'ĵ' => "j",
        'Ķ' => "K", 'ķ' => "k",
        'Ĺ' | 'Ļ' | 'Ľ' => "L", 'ĺ' | 'ļ' | 'ľ' => "l",
        'Ń' | 'Ņ' | 'Ň' => "N", 'ń' | 'ņ' | 'ň' | 'ŉ' => "n",
        'Ō' | 'Ŏ' | 'Ő' => "O", 'ō' | 'ŏ' | 'ő' => "o",
        'Ŕ' | 'Ŗ' | 'Ř' => "R", 'ŕ' | 'ŗ' | 'ř' => "r",
        'Ś' | 'Ŝ' | 'Ş' | 'Š' => "S", 'ś' | 'ŝ' | 'ş' | 'š' => "s",
        'Ţ' | 'Ť' => "T", 'ţ' | 'ť' => "t",
        'Ũ' | 'Ū' | 'Ŭ' | 'Ů' | 'Ű' | 'Ų' => "U", 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => "u",
        'Ŵ' => "W", 'ŵ' => "w",
        'Ŷ' | 'Ÿ' => "Y", 'ŷ' => "y",
        'Ź' | 'Ż' | 'Ž' => "Z", 'ź' | 'ż' | 'ž' => "z",
        _ => return None,
    })
}

fn strip_accents(text: &str) -> String {
    let mut s = text.to_string();
    for (k, v) in TL_SPECIAL {
        s = s.replace(k, v).replace(&k.to_uppercase(), &v.to_uppercase());
    }
    s.chars()
        .map(|c| nfkd_base(c).map(|b| b.to_string()).unwrap_or_else(|| c.to_string()))
        .collect::<Vec<_>>()
        .join("")
        .chars()
        .filter(|c| !is_combining(*c))
        .collect()
}

fn translit_word(word: &str) -> String {
    let low = strip_accents(word).to_lowercase();
    let chars: Vec<char> = low.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let mut matched = false;
        for (src, dst) in TL_RULES {
            let mut j = 0;
            let mut ok = true;
            for sc in src.chars() {
                if i + j >= chars.len() || chars[i + j] != sc {
                    ok = false;
                    break;
                }
                j += 1;
            }
            if ok {
                out.push_str(dst);
                i += j;
                matched = true;
                break;
            }
        }
        if matched {
            continue;
        }
        let ch = chars[i];
        if ch == 'c' && i + 1 < chars.len() && "eiy".contains(chars[i + 1]) {
            out.push('с');
        } else if let Some(m) = tl_single(ch) {
            out.push_str(m);
        } else {
            out.push(ch);
        }
        i += 1;
    }
    // Слово с заглавной буквы → результат тоже с заглавной.
    let upper_first = word.chars().next().map(|c| c.is_uppercase()).unwrap_or(false);
    if upper_first && !out.is_empty() {
        let mut cs = out.chars();
        let head: String = cs.next().unwrap().to_uppercase().collect();
        out = format!("{}{}", head, cs.collect::<String>());
    }
    out
}

/// Латиница → кириллица; разделители (пробел, дефис) сохраняются.
fn transliterate(text: &str) -> String {
    let mut out = String::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_whitespace() || ch == '-' {
            if !cur.is_empty() {
                out.push_str(&translit_word(&cur));
                cur.clear();
            }
            out.push(ch);
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push_str(&translit_word(&cur));
    }
    out
}

fn has_latin(text: &str) -> bool {
    text.chars()
        .any(|c| c.is_ascii_alphabetic() || ('\u{C0}'..='\u{24F}').contains(&c))
}

/// Буквы не латиницей и не кириллицей (китайский, арабский и т.п.).
fn has_other_script(text: &str) -> bool {
    text.chars().any(|c| {
        c.is_alphabetic()
            && !(c.is_ascii_alphabetic()
                || ('\u{C0}'..='\u{24F}').contains(&c)
                || ('\u{400}'..='\u{4FF}').contains(&c))
    })
}

fn city_ru_lookup(key: &str) -> Option<&'static str> {
    CITY_RU.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
}

fn country_ru_lookup(code: &str) -> Option<&'static str> {
    COUNTRY_RU.iter().find(|(k, _)| *k == code).map(|(_, v)| *v)
}

fn russian_city(city_raw: &str, state: &mut State) -> String {
    let city = city_raw.trim();
    if city.is_empty() {
        return String::new();
    }
    if has_other_script(city) {
        return String::new(); // иероглифы и т.п. в имя не берём
    }
    if !has_latin(city) {
        return city.to_string(); // уже по-русски
    }
    let key = strip_accents(city).to_lowercase().replace('-', " ");
    let key: String = key.split_whitespace().collect::<Vec<_>>().join(" ");
    if let Some(v) = city_ru_lookup(&key) {
        return v.to_string();
    }
    let result = transliterate(city);
    translit_log(state, city.to_string(), result.clone());
    result
}

fn russian_country(code: &str, name_raw: &str, state: &mut State) -> String {
    let name = name_raw.trim();
    if !name.is_empty() && !has_latin(name) && !has_other_script(name) {
        return name.to_string();
    }
    if let Some(v) = country_ru_lookup(code) {
        return v.to_string();
    }
    if has_other_script(name) {
        return String::new();
    }
    if name.is_empty() {
        return String::new();
    }
    let result = transliterate(name);
    translit_log(state, name.to_string(), result.clone());
    result
}

// ---------- гео ----------

fn flag_emoji(country_code: &str) -> String {
    let cc = country_code.to_uppercase();
    let chars: Vec<char> = cc.chars().collect();
    if chars.len() != 2 || !chars.iter().all(|c| c.is_alphabetic()) {
        return String::new();
    }
    chars
        .iter()
        .map(|c| char::from_u32(*c as u32 - 'A' as u32 + 0x1F1E6).unwrap_or('\u{FFFD}'))
        .collect()
}

/// Аналог socket.gethostbyname: литеральный IP → как есть, иначе первый IPv4.
fn resolve_ip(host: &str) -> Option<String> {
    if host.parse::<IpAddr>().is_ok() {
        return Some(host.to_string());
    }
    match (host, 0u16).to_socket_addrs() {
        Ok(addrs) => {
            for a in addrs {
                if let IpAddr::V4(_) = a.ip() {
                    return Some(a.ip().to_string());
                }
            }
            None
        }
        Err(_) => None,
    }
}

/// Python-семантика истинности (для bool(g.get("hosting")) и т.п.).
fn py_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(true),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// Минимальный HTTP/1.1 POST на std::net (только http://, без TLS).
fn http_post(url: &str, body: &str) -> Result<Vec<u8>, String> {
    let err = |m: &str| -> String { format!("{} ({})", m, url) };
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| err("поддерживается только http://"))?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| err("некорректный порт"))?),
        None => (hostport, 80u16),
    };
    let mut stream = TcpStream::connect((host, port)).map_err(|e| format!("[Errno] {}", e))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .map_err(|e| e.to_string())?;
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nUser-Agent: KoteitoVPN-geo\r\nConnection: close\r\n\r\n{}",
        path, hostport, body.len(), body
    );
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).map_err(|e| e.to_string())?;
    let sep = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| err("нет конца заголовков"))?;
    let head = String::from_utf8_lossy(&resp[..sep]).to_lowercase();
    let body_bytes = resp[sep + 4..].to_vec();
    let status_ok = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .map(|c| (200..300).contains(&c))
        .unwrap_or(false);
    if !status_ok {
        return Err(err("не 2xx ответ"));
    }
    if head.contains("transfer-encoding: chunked") {
        Ok(dechunk(&body_bytes))
    } else {
        Ok(body_bytes)
    }
}

fn dechunk(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let line_end = match data.windows(2).position(|w| w == b"\r\n") {
            Some(i) => i,
            None => break,
        };
        let size_str = String::from_utf8_lossy(&data[..line_end]);
        let size_str = size_str.split(';').next().unwrap_or("").trim();
        let n = match usize::from_str_radix(size_str, 16) {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
        let start = line_end + 2;
        if start + n > data.len() {
            break;
        }
        out.extend_from_slice(&data[start..start + n]);
        data = &data[(start + n + 2).min(data.len())..];
    }
    out
}

/// HTTPS-гео: в реальном режиме недоступно (нет TLS без крейтов);
/// с фиксатурами — тихий поиск по ip (как в эталонном драйвере Python).
fn geo_lookup_https(ip: &str, https_fix: Option<&Value>) -> Option<Value> {
    match https_fix {
        Some(fix) => match fix.get(ip) {
            Some(v) if py_truthy(v) => Some(v.clone()),
            _ => None,
        },
        None => {
            println!(
                "[https geo error] {} -> HTTPS-гео недоступно в Rust-порте (нет TLS без крейтов)",
                ip
            );
            None
        }
    }
}

fn geo_lookup_batch(ips: &[String], batch_fix: Option<&Value>) -> Result<Vec<Value>, String> {
    if let Some(fix) = batch_fix {
        return Ok(ips
            .iter()
            .map(|ip| fix.get(ip).cloned().unwrap_or(Value::Null))
            .collect());
    }
    let body = serde_json::to_string(&ips).map_err(|e| e.to_string())?;
    let resp = http_post(BATCH_URL, &body)?;
    let v: Value = serde_json::from_slice(&resp).map_err(|e| e.to_string())?;
    match v {
        Value::Array(a) => Ok(a),
        _ => Err("ответ batch не массив".to_string()),
    }
}

/// Сеть сервера из ответа гео-сервиса: ASN, название, провайдер, датацентр.
fn net_fields(g: &Value) -> (String, String, String, bool) {
    let as_str = g
        .get("as")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let asn = if as_str.to_uppercase().starts_with("AS") {
        as_str.split_whitespace().next().unwrap_or("").to_string()
    } else {
        String::new()
    };
    let asname = g
        .get("asname")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let name = if !asname.is_empty() {
        asname
    } else {
        as_str.split_whitespace().skip(1).collect::<Vec<_>>().join(" ")
    };
    let isp = g
        .get("isp")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let hosting = g.get("hosting").map(py_truthy).unwrap_or(false);
    (asn, name, isp, hosting)
}

fn load_geo_cache(path: &Path) -> Map<String, Value> {
    match fs::read_to_string(path)
        .ok()
        .and_then(|d| serde_json::from_str::<Value>(&d).ok())
    {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    }
}

fn cached_geo(cache: &Map<String, Value>, host: &str, ip: &str) -> Option<Value> {
    let e = cache.get(host)?.as_object()?;
    if e.get("ip").and_then(Value::as_str) != Some(ip) {
        return None;
    }
    let g = e.get("geo")?.as_object()?;
    if g.get("countryCode")
        .and_then(Value::as_str)
        .map(|s| !s.is_empty())
        .unwrap_or(false)
    {
        Some(Value::Object(g.clone()))
    } else {
        None
    }
}

fn apply_geo(entry: &mut Value, g: &Value, ip: &str, state: &mut State) {
    let cc = g.get("countryCode").and_then(Value::as_str).unwrap_or("");
    let country_ru =
        russian_country(cc, g.get("country").and_then(Value::as_str).unwrap_or(""), state);
    let city_ru = russian_city(g.get("city").and_then(Value::as_str).unwrap_or(""), state);
    let flag = flag_emoji(cc);
    let display = [flag.as_str(), country_ru.as_str(), city_ru.as_str()]
        .iter()
        .filter(|p| !p.is_empty())
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    let (asn, name, isp, hosting) = net_fields(g);
    let obj = entry.as_object_mut().expect("entry не объект");
    obj.insert("country_ru".into(), Value::String(country_ru));
    obj.insert("city_ru".into(), Value::String(city_ru));
    obj.insert("flag".into(), Value::String(flag));
    obj.insert("country_code".into(), Value::String(cc.to_string()));
    obj.insert("display_name".into(), Value::String(display));
    obj.insert("net_ip".into(), Value::String(ip.to_string()));
    obj.insert("net_asn".into(), Value::String(asn));
    obj.insert("net_name".into(), Value::String(name));
    obj.insert("net_isp".into(), Value::String(isp));
    obj.insert("net_hosting".into(), Value::Bool(hosting));
}

fn store_geo(cache: &mut Map<String, Value>, entry: &Value, g: &Value) {
    let host = entry
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if host.is_empty() {
        return;
    }
    let (asn, name, isp, hosting) = net_fields(g);
    let mut geo = Map::new();
    for k in GEO_KEYS {
        geo.insert(k.to_string(), g.get(k).cloned().unwrap_or(Value::Null));
    }
    let mut e = Map::new();
    e.insert("ip".into(), entry.get("_ip").cloned().unwrap_or(Value::Null));
    e.insert("asn".into(), Value::String(asn));
    e.insert("name".into(), Value::String(name));
    e.insert("isp".into(), Value::String(isp));
    e.insert("hosting".into(), Value::Bool(hosting));
    e.insert("geo".into(), Value::Object(geo));
    cache.insert(host, Value::Object(e));
}

/// Аналог json.dump(..., ensure_ascii=False, indent=N): UTF-8 без экранирования
/// не-ASCII, элементы с новой строки и отступом indent*(уровень+1).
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
                        serde_json::to_string(k).unwrap_or_else(|_| "\"\"".into()),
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
        other => serde_json::to_string(other).unwrap_or_else(|_| "null".into()),
    }
}

fn bump(cnt: &mut Vec<((String, String), usize)>, key: (String, String)) {
    match cnt.iter_mut().find(|(k, _)| *k == key) {
        Some((_, n)) => *n += 1,
        None => cnt.push((key, 1)),
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let root = env::var("KOTEITO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let in_path = args
        .get(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("dns_checked_configs.json"));
    let out_path = args
        .get(2)
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("geo_configs.json"));
    let asn_path = args
        .get(3)
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("output").join("asn_info.json"));

    // Фикстуры транспорта (офлайн-проверка логики; в реальном режиме не заданы).
    let https_fix: Option<Value> = env::var("GEO_HTTPS_FIXTURES")
        .ok()
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|d| serde_json::from_str(&d).ok());
    let batch_fix: Option<Value> = env::var("GEO_BATCH_FIXTURES")
        .ok()
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|d| serde_json::from_str(&d).ok());
    let fixtures_mode = https_fix.is_some() || batch_fix.is_some();

    let data = match fs::read_to_string(&in_path) {
        Ok(d) => d,
        Err(e) => {
            println!(
                "dns_checked_configs.json не читается ({}): записываю пустой результат",
                e
            );
            let _ = fs::write(&out_path, "[]");
            exit(0);
        }
    };
    let mut configs: Vec<Value> = match serde_json::from_str(&data) {
        Ok(Value::Array(a)) => a,
        Err(e) => {
            println!(
                "dns_checked_configs.json не читается ({}): записываю пустой результат",
                e
            );
            let _ = fs::write(&out_path, "[]");
            exit(0);
        }
        _ => {
            println!(
                "dns_checked_configs.json не читается (не массив JSON): записываю пустой результат"
            );
            let _ = fs::write(&out_path, "[]");
            exit(0);
        }
    };
    let total = configs.len();

    // Резолв: каждому конфигу — _ip (нет → null). Entry не-объект остаётся как есть.
    for c in configs.iter_mut() {
        let ip = c.get("host").and_then(Value::as_str).and_then(resolve_ip);
        if let Some(obj) = c.as_object_mut() {
            obj.insert("_ip".into(), ip.map(Value::String).unwrap_or(Value::Null));
        }
    }

    let resolvable: Vec<Value> = configs
        .iter()
        .filter(|c| c.get("_ip").and_then(Value::as_str).is_some())
        .cloned()
        .collect();
    println!("Резолвится в IP: {} из {}", resolvable.len(), total);

    let mut cache = load_geo_cache(&asn_path);
    let mut state = State::default();
    let mut results: Vec<Value> = Vec::new();
    let mut pending: Vec<Value> = Vec::new();
    for c in resolvable {
        let host = c
            .get("host")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_lowercase();
        let ip = c
            .get("_ip")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        match cached_geo(&cache, &host, &ip) {
            Some(g) => {
                // Фикс владельца (Memory.md п.36): UA-исключение везде (в Python
                // кэш-путь багованно пропускал Украину).
                if g.get("countryCode").and_then(Value::as_str) == Some("UA") {
                    continue;
                }
                let mut e = c;
                apply_geo(&mut e, &g, &ip, &mut state);
                results.push(e);
            }
            None => pending.push(c),
        }
    }
    println!(
        "Гео из кэша: {}, запрашиваем по HTTPS: {}",
        results.len(),
        pending.len()
    );

    let mut failed: Vec<Value> = Vec::new();
    for (i, c) in pending.iter().enumerate() {
        let ip = c.get("_ip").and_then(Value::as_str).unwrap_or("").to_string();
        match geo_lookup_https(&ip, https_fix.as_ref()) {
            Some(g) => {
                // UA-исключение везде (решение владельца): в Python HTTPS-путь
                // багованно пропускал Украину в результаты и кэш.
                if g.get("countryCode").and_then(Value::as_str) == Some("UA") {
                    continue;
                }
                let mut e = c.clone();
                apply_geo(&mut e, &g, &ip, &mut state);
                store_geo(&mut cache, &e, &g);
                results.push(e);
            }
            None => failed.push(c.clone()),
        }
        if !fixtures_mode && (i + 1) % HTTPS_SLEEP_EVERY == 0 {
            std::thread::sleep(Duration::from_millis(1000));
        }
    }

    let failed_len = failed.len();
    for (ci, chunk) in failed.chunks(BATCH_SIZE).enumerate() {
        let ips: Vec<String> = chunk
            .iter()
            .map(|c| {
                c.get("_ip")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string()
            })
            .collect();
        let geo: Vec<Value> = match geo_lookup_batch(&ips, batch_fix.as_ref()) {
            Ok(g) => g,
            Err(e) => {
                println!("[geo batch error] {} -> fallback", e);
                chunk
                    .iter()
                    .map(|c| {
                        let ip = c.get("_ip").and_then(Value::as_str).unwrap_or("");
                        geo_lookup_https(ip, https_fix.as_ref()).unwrap_or(Value::Null)
                    })
                    .collect()
            }
        };
        for (entry, mut g) in chunk.iter().zip(geo.into_iter()) {
            let ip = entry
                .get("_ip")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if !py_truthy(&g) || g.get("status").and_then(Value::as_str) != Some("success") {
                match geo_lookup_https(&ip, https_fix.as_ref()) {
                    Some(v) => g = v,
                    None => continue,
                }
            }
            let cc = g.get("countryCode").and_then(Value::as_str).unwrap_or("");
            if cc.is_empty() || cc == "UA" {
                continue;
            }
            let mut e = entry.clone();
            apply_geo(&mut e, &g, &ip, &mut state);
            store_geo(&mut cache, &e, &g);
            results.push(e);
        }
        if !fixtures_mode && (ci + 1) * BATCH_SIZE < failed_len {
            std::thread::sleep(Duration::from_millis(4200));
        }
    }

    println!("С определённой страной (без Украины): {}", results.len());

    if !state.translit.is_empty() {
        println!("Названия латиницей, которых нет в словаре (транслитерация, можно дописать в CITY_RU):");
        let mut v = state.translit.clone();
        v.sort_by(|a, b| b.1.cmp(&a.1)); // stable: равные счётчики сохраняют порядок вставки
        for ((src, dst), n) in v.iter().take(30) {
            println!("  {} -> {} (серверов: {})", src, dst, n);
        }
    }

    // Сети серверов: файл для следующего шага (он же кэш гео) и сводка в лог.
    let info = Value::Object(cache.clone());
    if let Some(parent) = asn_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let write_res = fs::create_dir_all(asn_path.parent().unwrap_or_else(|| Path::new(".")))
        .and_then(|_| fs::write(&asn_path, dump_py(&info, 1, 0)));
    if let Err(e) = write_res {
        println!("[asn] файл не записан: {}", e);
    }

    let known = results
        .iter()
        .filter(|e| {
            e.get("net_asn")
                .and_then(Value::as_str)
                .map(|s| !s.is_empty())
                .unwrap_or(false)
        })
        .count();
    let hosting = results
        .iter()
        .filter(|e| e.get("net_hosting").map(py_truthy).unwrap_or(false))
        .count();
    println!(
        "Сети (ASN): определено у {} из {}, из них датацентров: {}.",
        known,
        results.len(),
        hosting
    );
    let mut cnt: Vec<((String, String), usize)> = Vec::new();
    for e in &results {
        let asn = e.get("net_asn").and_then(Value::as_str).unwrap_or("");
        let asn = if asn.is_empty() { "?" } else { asn };
        let name = e.get("net_name").and_then(Value::as_str).unwrap_or("");
        bump(&mut cnt, (asn.to_string(), name.to_string()));
    }
    cnt.sort_by(|a, b| b.1.cmp(&a.1)); // stable, как Counter.most_common
    for ((asn, name), n) in cnt.iter().take(15) {
        println!("  {} {}: {}", asn, name, n);
    }

    let out = dump_py(&Value::Array(results), 2, 0);
    let _ = fs::write(&out_path, out);
}
