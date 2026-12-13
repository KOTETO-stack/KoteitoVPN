//! Rust-порт scripts/raw_to_json.py
//!
//! Читает output/raw_servers.txt (относительно cwd, как Python),
//! убирает пустые строки и пишет raw_configs.json — JSON-список строк
//! (json.dump с ensure_ascii=False: элементы через ", ").
use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let root = env::var("KOTEITO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let in_file = root.join("output").join("raw_servers.txt");
    let out_file = root.join("raw_configs.json");

    let data = match fs::read_to_string(&in_file) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("raw_to_json: не читается {}: {}", in_file.display(), e);
            std::process::exit(0); // как Python-конвейер: не роняем workflow
        }
    };

    let lines: Vec<&str> = data
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect();

    // json.dump(lines, ensure_ascii=False) — компактный список: ["a", "b"]
    let mut out = String::from("[");
    for (i, l) in lines.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&serde_json::to_string(l).unwrap_or_else(|_| "\"\"".into()));
    }
    out.push(']');

    if fs::write(&out_file, out.as_bytes()).is_err() {
        eprintln!("raw_to_json: не записать {}", out_file.display());
        std::process::exit(0);
    }

    let in_name = "output/raw_servers.txt";
    let out_name = "raw_configs.json";
    println!("Перенесено {} строк из {} в {}", lines.len(), in_name, out_name);
}
