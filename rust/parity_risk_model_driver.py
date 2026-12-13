#!/usr/bin/env python3
"""Эталонный драйвер паритета risk_model: настоящий scripts/risk_model.py
с путями из argv и выключенными ИИ-каналами (детерминизм)."""
import builtins
import os
import sys


def _naive_sum(iterable, start=0):
    """Эмуляция Python 3.11 (продакшен): builtin sum() — наивный left-fold.
    В Python 3.12+ builtin sum() для float использует компенсированное
    суммирование Ноймайера, из-за чего появляются ULP-расхождения с Rust."""
    acc = start
    for x in iterable:
        acc = acc + x
    return acc


builtins.sum = _naive_sum

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

for k in ("CF_ACCOUNT_ID", "CF_API_TOKEN", "GROQ_API_KEY",
          "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"):
    os.environ.pop(k, None)

import risk_model as rm  # noqa: E402


def main():
    a = sys.argv[1:4]
    if len(a) < 3:
        print("мало аргументов", file=sys.stderr)
        sys.exit(2)
    root, out_dir, data_dir = a

    rm.ROOT = root
    rm.OUT_DIR = out_dir
    rm.DATA_DIR = data_dir
    rm.RKN_SEEN_FILE = os.path.join(data_dir, "rkn_seen.json")
    rm.PROBE_FILE = os.path.join(out_dir, "ru_probe.json")
    rm.LTE_ARCHIVE_FILE = os.path.join(data_dir, "lte_results_archive.txt")
    rm.ASN_FILE = os.path.join(out_dir, "asn_info.json")
    rm.SIGNALS_FILE = os.path.join(out_dir, "network_signals.json")
    rm.WEIGHTS_FILE = os.path.join(data_dir, "risk_weights.json")
    rm.SCORES_FILE = os.path.join(out_dir, "risk_scores.json")
    rm.REPORT_FILE = os.path.join(out_dir, "risk_ai_report.txt")
    rm.ALERT_STATE_FILE = os.path.join(data_dir, "risk_alert_state.json")

    try:
        rm.main()
    except Exception as e:  # noqa: BLE001
        print("risk_model: непредвиденная ошибка (%s), сборка не падает." % e)


if __name__ == "__main__":
    main()
