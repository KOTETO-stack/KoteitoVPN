// -*- coding: utf-8 -*-
//! build_ad_block_rules — Rust-порт scripts/build_ad_block_rules.py (волна 4).
//!
//! Собирает рулсет блокировки рекламы из ТРЁХ источников (OISD small + AdGuard Base +
//! AdGuard Mobile) и выдаёт ЧИСТЫЕ файлы:
//!   output/ad_block_rules.txt — строки «+.домен» (Karing и большинство клиентов);
//!   output/ad_block_rules.srs — родной бинарный рулсет sing-box (если утилита есть).
//!
//! Точный порт Python-семантики:
//!   RE_ADGUARD_BLOCK ^\|\|([a-z0-9.*-]+)\^, RE_ADGUARD_EXC ^@@\|\|([a-z0-9.-]+)\^,
//!   RE_HOSTS ^(?:0\.0\.0\.0|127\.0\.0\.1)\s+\*?\.?([a-z0-9.-]+)  (\s — как в Python re),
//!   RE_DOMAIN ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$,
//!   line.strip() (isspace: White_Space + \x1c-\x1f), str.splitlines(),
//!   set-семантика blocked/exceptions, prune (родители/исключения/белый список),
//!   sorted() строк, лимиты MIN_DOMAINS/MAX_DOMAINS, exit 0 всегда.
//!
//! Сеть: реальный режим без TLS-крейтов (волна 7) — подсказка в stderr + exit 1,
//! подстраховка в workflow запускает Python. Фикстуры: env ADBLOCK_FIXTURES
//! (путь к JSON: {url: body | {"__http_error__": {code,msg}} | {"__error__": str}}).

use serde_json::{Map, Value};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

const TIMEOUT: u64 = 60; // как в build_ad_block_rules.py (в фикстурах не используется)
const UA: &str = "KoteitoVPN-adblock";
const MIN_DOMAINS: usize = 500;
const MAX_DOMAINS: usize = 120000;

const SOURCES: &[(&str, &str)] = &[
    ("OISD small", "https://small.oisd.nl/"),
    (
        "AdGuard Base",
        "https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/BaseFilter/sections/adservers.txt",
    ),
    (
        "AdGuard Mobile",
        "https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/MobileFilter/sections/adservers.txt",
    ),
];

// Домены, которые нельзя блокировать даже если какой-то источник их занёс.
const WHITELIST: &[&str] = &[
    "github.com",
    "githubusercontent.com",
    "github.io",
    "telegram.org",
    "t.me",
    "telegram.me",
    "apple.com",
    "icloud.com",
    "adguard.com",
    "oisd.nl",
    "sing-box.org",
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

// ---------- \s из Python re (тот же набор символов) ----------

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
            '\n' | '\u{0b}' | '\u{0c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}' | '\u{2028}'
            | '\u{2029}' => {
                out.push(cur.clone());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

// ---------- классы символов регулярных выражений ----------

fn is_alnum_lower(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

// [a-z0-9.*-] — RE_ADGUARD_BLOCK
fn is_block_class(c: char) -> bool {
    is_alnum_lower(c) || c == '.' || c == '*' || c == '-'
}

// [a-z0-9.-] — RE_ADGUARD_EXC и RE_HOSTS
fn is_dom_class(c: char) -> bool {
    is_alnum_lower(c) || c == '.' || c == '-'
}

/// Класс-char run с позиции i (как жадный `[класс]+`), возвращает длину.
fn class_run(s: &[char], i: usize, f: fn(char) -> bool) -> usize {
    let mut j = i;
    while j < s.len() && f(s[j]) {
        j += 1;
    }
    j - i
}

/// RE_ADGUARD_BLOCK: ^\|\|([a-z0-9.*-]+)\^ — жадный класс, затем литерал '^'.
/// Бэктрекинг не нужен: '^' не входит в класс, поэтому группа — максимально
/// длинный run, и за ним обязан стоять '^' (иначе match нет).
fn re_adguard_block(line: &str) -> Option<String> {
    let chars: Vec<char> = line.chars().collect();
    if chars.len() < 3 || chars[0] != '|' || chars[1] != '|' {
        return None;
    }
    let run = class_run(&chars, 2, is_block_class);
    if run == 0 || 2 + run >= chars.len() || chars[2 + run] != '^' {
        return None;
    }
    Some(chars[2..2 + run].iter().collect())
}

/// RE_ADGUARD_EXC: ^@@\|\|([a-z0-9.-]+)\^
fn re_adguard_exc(line: &str) -> Option<String> {
    let chars: Vec<char> = line.chars().collect();
    if chars.len() < 5 || chars[0] != '@' || chars[1] != '@' || chars[2] != '|' || chars[3] != '|'
    {
        return None;
    }
    let run = class_run(&chars, 4, is_dom_class);
    if run == 0 || 4 + run >= chars.len() || chars[4 + run] != '^' {
        return None;
    }
    Some(chars[4..4 + run].iter().collect())
}

/// RE_HOSTS: ^(?:0\.0\.0\.0|127\.0\.0\.1)\s+\*?\.?([a-z0-9.-]+)
fn re_hosts(line: &str) -> Option<String> {
    let chars: Vec<char> = line.chars().collect();
    // "0.0.0.0" — 7 символов, "127.0.0.1" — 9 (грубая ошибка с 6 стоила нам всех hosts-правил)
    let host_end = if chars.starts_with(&['0', '.', '0', '.', '0', '.', '0']) {
        7
    } else if chars.starts_with(&['1', '2', '7', '.', '0', '.', '0', '.', '1']) {
        9
    } else {
        return None;
    };
    let mut i = host_end;
    let ws_start = i;
    while i < chars.len() && re_ws(chars[i]) {
        i += 1;
    }
    if i == ws_start {
        return None; // \s+ требует хотя бы один пробел
    }
    // \*?\.?([a-z0-9.-]+) с бэктрекингом как в Python re: точка ВХОДИТ в класс группы,
    // поэтому порядок попыток: (звезда,точка) -> (звезда) -> (ничего) -> (ничего, и точка
    // съедается группой). Если '*' съедена, а группы нет — откат \*? бесполезен ('*'
    // не в классе),	matchа нет.
    let mut i = i;
    if i < chars.len() && chars[i] == '*' {
        i += 1;
    }
    if i < chars.len() && chars[i] == '.' {
        let run = class_run(&chars, i + 1, is_dom_class);
        if run > 0 {
            return Some(chars[i + 1..i + 1 + run].iter().collect());
        }
    }
    let run = class_run(&chars, i, is_dom_class);
    if run > 0 {
        return Some(chars[i..i + run].iter().collect());
    }
    // Если '*' съедена, а группы нет — откат \*? бесполезен ('*' не в классе группы).
    None
}

/// RE_DOMAIN: ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$
/// Метки разделены точками (точка не входит в тело метки) — разбор однозначный.
fn re_domain_fullmatch(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    if chars.is_empty() {
        return false;
    }
    let labels: Vec<&[char]> = chars.split(|&c| c == '.').collect();
    if labels.len() < 2 {
        return false;
    }
    for lab in labels {
        if lab.is_empty() {
            return false;
        }
        if !is_alnum_lower(lab[0]) {
            return false;
        }
        if lab.len() > 1 {
            // последний символ обязан быть [a-z0-9], середина — [a-z0-9-]
            if !is_alnum_lower(lab[lab.len() - 1]) {
                return false;
            }
            for &c in &lab[1..lab.len() - 1] {
                if !is_alnum_lower(c) && c != '-' {
                    return false;
                }
            }
        }
    }
    true
}

/// valid_domain: d непуст, len(d) <= 253 (символов, как len(str) в Python) и RE_DOMAIN.
fn valid_domain(d: &str) -> bool {
    !d.is_empty() && d.chars().count() <= 253 && re_domain_fullmatch(d)
}

// ---------- transport ----------

fn fixtures() -> &'static Option<Map<String, Value>> {
    static FIX: OnceLock<Option<Map<String, Value>>> = OnceLock::new();
    FIX.get_or_init(|| {
        match env::var("ADBLOCK_FIXTURES") {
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

/// fetch: Ok(тело) | Err(строка ошибки как str(e) в Python).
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

// ---------- разбор ----------

/// parse_lines: разбирает правила AdGuard/hosts; мусор и сложные правила молча пропускает.
/// Возвращает число добавленных доменов (n из Python).
fn parse_lines(text: &str, blocked: &mut HashSet<String>, exceptions: &mut HashSet<String>, src_name: &str) -> usize {
    let mut n = 0usize;
    for raw in py_splitlines(text) {
        let line = py_trim(&raw);
        if line.is_empty() {
            continue;
        }
        let first = line.chars().next().unwrap();
        if first == '!' || first == '#' || first == '[' {
            continue;
        }
        if line.contains('$') || line.contains('/') {
            continue; // модификаторы и path-правила клиенты читают плохо — пропускаем
        }
        if let Some(d) = re_adguard_exc(line) {
            if valid_domain(&d) {
                exceptions.insert(d);
            }
            continue;
        }
        if let Some(d) = re_adguard_block(line) {
            if d.contains('*') {
                continue;
            }
            if valid_domain(&d) {
                blocked.insert(d);
                n += 1;
            }
            continue;
        }
        if let Some(d) = re_hosts(line) {
            if valid_domain(&d) {
                blocked.insert(d);
                n += 1;
            }
        }
    }
    println!("[adblock] {}: добавлено доменов {}", src_name, n);
    n
}

/// parents: a.b.c.com -> b.c.com -> c.com -> com.
fn parents(d: &str) -> Vec<String> {
    let parts: Vec<&str> = d.split('.').collect();
    (1..parts.len()).map(|i| parts[i..].join(".")).collect()
}

fn in_whitelist(d: &str) -> bool {
    WHITELIST.iter().any(|w| d == *w) || WHITELIST.iter().any(|w| d.ends_with(&format!(".{}", w)))
}

/// prune_domains: убирает поддомены заблокированных родителей, исключения и белый список.
fn prune_domains(blocked: &HashSet<String>, exceptions: &HashSet<String>) -> HashSet<String> {
    let mut result = HashSet::new();
    for d in blocked {
        if in_whitelist(d) {
            continue;
        }
        if exceptions.contains(d)
            || exceptions.iter().any(|e| d.ends_with(&format!(".{}", e)))
        {
            continue;
        }
        // родитель уже заблокирован — поддомен лишний
        if parents(d)
            .iter()
            .any(|p| blocked.contains(p) && !exceptions.contains(p))
        {
            continue;
        }
        result.insert(d.clone());
    }
    result
}

// ---------- вывод ----------

fn write_txt(out_txt: &Path, domains: &[String]) {
    let mut lines: Vec<String> = vec![
        "# KoteitoVPN — рулсет блокировки рекламы (обновляется каждый час)".to_string(),
        "# Источники: OISD small + AdGuard Base + AdGuard Mobile.".to_string(),
        "# Формат: +.домен — блокирует домен и все его поддомены.".to_string(),
        "# ЧЕСТНО: реклама внутри приложения YouTube (googlevideo.com) не отличима".to_string(),
        "# от самих роликов на уровне DNS — для неё нужен локальный фильтратор (AdGuard).".to_string(),
        format!("# Доменов: {}", domains.len()),
        String::new(),
    ];
    for d in domains {
        lines.push(format!("+.{}", d));
    }
    let text = format!("{}\n", lines.join("\n"));
    let mut f = fs::File::create(out_txt).unwrap_or_else(|e| {
        println!("[adblock] непредвиденная ошибка (сборка не падает): не могу записать {}: {}", out_txt.display(), e);
        std::process::exit(0);
    });
    f.write_all(text.as_bytes()).unwrap_or_else(|e| {
        println!("[adblock] непредвиденная ошибка (сборка не падает): запись: {}", e);
        std::process::exit(0);
    });
    println!("[adblock] {}: {} правил", out_txt.display(), domains.len());
}

/// shutil.which("sing-box") — поиск исполняемого файла в PATH.
fn which_singbox() -> Option<PathBuf> {
    let path = env::var("PATH").unwrap_or_default();
    for dir in path.split(':') {
        if dir.is_empty() {
            continue;
        }
        let cand = Path::new(dir).join("sing-box");
        if let Ok(md) = fs::metadata(&cand) {
            if md.is_file() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if md.permissions().mode() & 0o111 != 0 {
                        return Some(cand);
                    }
                }
                #[cfg(not(unix))]
                {
                    return Some(cand);
                }
            }
        }
    }
    None
}

fn write_srs(out_srs: &Path, domains: &[String]) {
    let sb = match which_singbox() {
        Some(p) => p,
        None => {
            println!("[adblock] sing-box не найден — .srs пропущен (текстовый рулсет готов)");
            return;
        }
    };
    let mut rules = Map::new();
    rules.insert(
        "domain_suffix".to_string(),
        Value::Array(domains.iter().map(|d| Value::from(d.as_str())).collect()),
    );
    let payload = serde_json::json!({"version": 1, "rules": [Value::Object(rules)]});
    let tmp = env::temp_dir().join(format!(
        "koteito_adblock_{}.json",
        std::process::id()
    ));
    if let Err(e) = fs::write(&tmp, serde_json::to_string(&payload).unwrap_or_default()) {
        println!("[adblock] непредвиденная ошибка (сборка не падает): tmp: {}", e);
        return;
    }
    let ok = Command::new(&sb)
        .arg("rule-set")
        .arg("compile")
        .arg(&tmp)
        .arg("-o")
        .arg(out_srs)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let _ = fs::remove_file(&tmp);
    if ok {
        let size = fs::metadata(out_srs).map(|m| m.len()).unwrap_or(0);
        println!("[adblock] {}: скомпилирован ({} байт)", out_srs.display(), size);
    } else {
        // Python: subprocess.run(check=True) бросил бы CalledProcessError — ловится в main
        // через общий except и печатается непредвиденная ошибка; конвейер не падает.
        println!("[adblock] непредвиденная ошибка (сборка не падает): sing-box rule-set compile завершился с ошибкой");
        std::process::exit(0);
    }
}

fn selftest() -> bool {
    // ADBLOCK_SELFTEST=<файл со строками> — построчный разбор для парити-фузза.
    match env::var("ADBLOCK_SELFTEST") {
        Ok(p) if !p.is_empty() => {
            let data = fs::read_to_string(&p).unwrap_or_default();
            for raw in py_splitlines(&data) {
                let line = py_trim(&raw);
                let b = re_adguard_block(line);
                let e = re_adguard_exc(line);
                let h = re_hosts(line);
                let v = |x: &Option<String>| x.as_ref().map(|d| valid_domain(d)).unwrap_or(false);
                println!("{}\t{:?}\t{}\t{:?}\t{}\t{:?}\t{}",
                         line,
                         b.is_some(), v(&b),
                         e.is_some(), v(&e),
                         h.is_some(), v(&h));
            }
            return true;
        }
        _ => false,
    }
}

fn main() {
    if selftest() {
        std::process::exit(0);
    }
    let base = root_dir().join("output");
    let out_txt = base.join("ad_block_rules.txt");
    let out_srs = base.join("ad_block_rules.srs");

    // Реальный режим (без фикстур) — TLS-крейтов ещё нет (волна 7): отдаём работу Python.
    if fixtures().is_none() {
        eprintln!(
            "Rust-порт build_ad_block_rules работает только в режиме фикстур (env ADBLOCK_FIXTURES); \
             в реальном режиме нужен TLS (волна 7) — передаю работу Python"
        );
        std::process::exit(1);
    }

    let _ = fs::create_dir_all(&base);
    let mut blocked: HashSet<String> = HashSet::new();
    let mut exceptions: HashSet<String> = HashSet::new();
    for (name, url) in SOURCES {
        match fetch_body(url) {
            Ok(text) => {
                parse_lines(&text, &mut blocked, &mut exceptions, name);
            }
            Err(e) => {
                println!("[adblock] {}: недоступен ({}) — пропущен", name, e);
            }
        }
    }
    let mut domains: Vec<String> = prune_domains(&blocked, &exceptions).into_iter().collect();
    domains.sort();
    domains.truncate(MAX_DOMAINS);
    println!("[adblock] итог: {} доменов", domains.len());
    if domains.len() < MIN_DOMAINS {
        println!("[adblock] слишком мало доменов — старые файлы не трогаем");
        std::process::exit(0);
    }
    write_txt(&out_txt, &domains);
    write_srs(&out_srs, &domains);
    std::process::exit(0);
}
