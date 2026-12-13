// Rust-порт scripts/build_raw_list.py
// dns_checked_configs.json → output/raw_servers.txt (по строке «raw» на сервер)
use serde_json::Value;
use std::env;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

fn main() {
    let root = env::var("KOTEITO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let in_file = root.join("dns_checked_configs.json");
    // как в Python: OUT_FILE = dirname(__file__) + "/../output/raw_servers.txt",
    // и PathBuf НЕ нормализует «..» — печатается тот же вид «scripts/../output/...»
    let out_file = root
        .join("scripts")
        .join("..")
        .join("output")
        .join("raw_servers.txt");
    let out_dir = out_file.parent().unwrap_or(&out_file).to_path_buf();

    if fs::create_dir_all(&out_dir).is_err() {
        eprintln!("build_raw_list: не создать {}", out_dir.display());
        std::process::exit(0);
    }

    let configs: Vec<Value> = match fs::read_to_string(&in_file) {
        Ok(d) => serde_json::from_str(&d).unwrap_or_default(),
        Err(e) => {
            eprintln!("build_raw_list: не читается {}: {}", in_file.display(), e);
            std::process::exit(0);
        }
    };

    // с "w" файла каждый write дописывается как есть; python open("w") — тоже
    let mut f = match fs::File::create(&out_file) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("build_raw_list: не записать {}: {}", out_file.display(), e);
            std::process::exit(0);
        }
    };
    for c in &configs {
        let raw = c.get("raw").and_then(|v| v.as_str()).unwrap_or("");
        let _ = writeln!(f, "{}", raw);
    }

    println!("Записано {} рабочих серверов в {}", configs.len(), out_file.display());
}
