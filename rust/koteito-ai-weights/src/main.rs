// -*- coding: utf-8 -*-
//! ai_weights — тестовый CLI для байт-в-байт паритета с Python-модулем.
//! В Python ai_weights.py — библиотека (без main); здесь CLI-надстройка:
//!
//!   ai_weights describe <uri>                 — JSON признаков URI
//!   ai_weights batch <uris_file> [advice ...] — по строке на URI:
//!                                               "<describe>|<score1> <score2> ...",
//!                                               затем "RULES|<rules json>" на каждый advice
//!   ai_weights rules <advice_path>            — правила после валидации
//!
//! Форматы совпадают с тем, что выдаёт Python-харнесс (см. rust/parity_ai_weights.sh).

use koteito_ai_weights::{describe, load_rules, score_with};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::exit;

fn rules_to_json(rules: &[koteito_ai_weights::Rule]) -> String {
    let arr: Vec<_> = rules
        .iter()
        .map(|r| json!([r.field, r.value, r.weight]))
        .collect();
    serde_json::to_string(&arr).unwrap_or_else(|_| "[]".into())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("describe") => {
            let uri = args.get(2).map(|s| s.as_str()).unwrap_or("");
            println!("{}", describe(uri));
        }
        Some("rules") => {
            let path = args.get(2).map(|s| PathBuf::from(s)).unwrap_or_else(|| {
                eprintln!("usage: ai_weights rules <advice_path>");
                exit(2);
            });
            println!("{}", rules_to_json(&load_rules(&path)));
        }
        Some("batch") => {
            let uris_file = args.get(2).map(|s| PathBuf::from(s)).unwrap_or_else(|| {
                eprintln!("usage: ai_weights batch <uris_file> [advice ...]");
                exit(2);
            });
            let advice = &args[3..];
            let data = match fs::read_to_string(&uris_file) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("не читается {}: {}", uris_file.display(), e);
                    exit(2);
                }
            };
            let uris: Vec<&str> = data.lines().collect();
            let all_rules: Vec<_> = advice.iter().map(|p| load_rules(Path::new(p))).collect();
            for uri in uris {
                let d = describe(uri);
                let scores: Vec<String> = all_rules
                    .iter()
                    .map(|rl| score_with(rl, uri).to_string())
                    .collect();
                println!("{}|{}", d, scores.join(" "));
            }
            for rl in &all_rules {
                println!("RULES|{}", rules_to_json(rl));
            }
        }
        _ => {
            eprintln!("usage: ai_weights describe|batch|rules ...");
            exit(2);
        }
    }
}
