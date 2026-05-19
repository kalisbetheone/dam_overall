#!/usr/bin/env python3
import json
import argparse
import os
from datetime import datetime, timezone
from collections import defaultdict, Counter

MATCH_WINDOW_SEC = 120

TARGETS = {
    "Precision":              60.0,
    "Recall":                 90.0,
    "F1-Score":               70.0,
    "SQL Injection Recall":   80.0,
}

CATEGORY_RULE_MAP = {
    "reconnaissance":          ["reconnaissance"],
    "sensitive_column_access": ["sensitive_column_access"],
    "select_star_sensitive":   ["select_star_sensitive"],
    "data_export":             ["data_export"],
    "privilege_escalation":    ["privilege_grant", "user_management"],
    "destructive_ops":         ["destructive_ddl", "delete_operation"],
    "sql_injection_attempt":   ["sql_injection", "ast_obfuscation"],
    "brute_force":             ["query_burst"],
    "off_hours_access":        ["off_hours_access"],
    "root_login":              ["root_login"],
}

SQL_INJECTION_CATEGORIES = {"sql_injection_attempt"}

def parse_ts(ts_str: str) -> float:
    if not ts_str:
        return 0.0
    try:
        clean = ts_str.rstrip("Z").split(".")[0]
        dt = datetime.strptime(clean, "%Y-%m-%dT%H:%M:%S")
        return dt.replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return 0.0

def load_ground_truth(path: str) -> list:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, list):
        return data
    return data.get("anomalies", [])

def load_alerts(path: str) -> list:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data.get("alerts", [])

def load_risk_scores(path: str) -> list:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data.get("risk_scores", [])

def get_expected_rules(gt_entry: dict) -> list:
    er = gt_entry.get("expected_rule")
    if er:
        return [er] if isinstance(er, str) else er
    cat = gt_entry.get("category", "")
    return CATEGORY_RULE_MAP.get(cat, [cat])

def match(ground_truth: list, alerts: list) -> dict:
    alert_index: dict[tuple, list] = defaultdict(list)
    for a in alerts:
        key = (a.get("user", ""), a.get("rule", ""))
        alert_index[key].append({
            "ts":      parse_ts(a.get("timestamp", "")),
            "alert":   a,
            "matched": False,
        })

    tp_list = []
    fn_list = []

    for gt in ground_truth:
        gt_ts    = parse_ts(gt.get("timestamp", ""))
        gt_user  = gt.get("user", "")
        exp_rules = get_expected_rules(gt)

        candidates = []
        for rule in exp_rules:
            key = (gt_user, rule)
            for c in alert_index.get(key, []):
                if not c["matched"]:
                    dt = abs(c["ts"] - gt_ts)
                    if dt <= MATCH_WINDOW_SEC:
                        candidates.append((dt, c))

        if candidates:
            candidates.sort(key=lambda x: x[0])
            latency, best = candidates[0]
            best["matched"] = True
            tp_list.append((gt, best["alert"], latency))
        else:
            fn_list.append(gt)

    fp_list = [
        c["alert"]
        for entries in alert_index.values()
        for c in entries
        if not c["matched"] and not c["alert"].get("is_chain", False)
    ]

    return {"tp": tp_list, "fp": fp_list, "fn": fn_list}

def prf(tp: int, fp: int, fn: int) -> dict:
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall    = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1        = (2 * precision * recall / (precision + recall)
                 if (precision + recall) > 0 else 0.0)
    return {
        "tp":        tp,
        "fp":        fp,
        "fn":        fn,
        "precision": round(precision * 100, 1),
        "recall":    round(recall    * 100, 1),
        "f1":        round(f1        * 100, 1),
    }

def per_category_metrics(tp_list, fp_list, fn_list) -> dict:
    cats = set()
    for gt, _, _ in tp_list: cats.add(gt.get("category", "?"))
    for gt in fn_list:        cats.add(gt.get("category", "?"))
    result = {}
    for cat in sorted(cats):
        tp = sum(1 for gt, _, _ in tp_list if gt.get("category") == cat)
        fn = sum(1 for gt in fn_list      if gt.get("category") == cat)
        exp_rules_for_cat = set(CATEGORY_RULE_MAP.get(cat, [cat]))
        fp = sum(1 for a in fp_list if a.get("rule", "") in exp_rules_for_cat)
        result[cat] = prf(tp, fp, fn)
    return result

def per_rule_fp(fp_list: list) -> dict:
    counter = Counter(a.get("rule", "?") for a in fp_list)
    total   = len(fp_list)
    return {
        rule: {
            "fp_count": cnt,
            "fp_pct":   round(cnt / total * 100, 1) if total > 0 else 0.0,
        }
        for rule, cnt in counter.most_common()
    }

def detection_latency(tp_list: list) -> dict:
    latencies = [lat for _, _, lat in tp_list]
    if not latencies:
        return {"count": 0, "mean": 0.0, "median": 0.0, "max": 0.0}
    latencies.sort()
    n = len(latencies)
    return {
        "count":  n,
        "mean":   round(sum(latencies) / n, 2),
        "median": round(latencies[n // 2], 2),
        "max":    round(max(latencies), 2),
        "unit":   "seconds",
    }

def sql_injection_recall(per_cat: dict):
    tp_total = sum(per_cat[c]["tp"] for c in SQL_INJECTION_CATEGORIES if c in per_cat)
    fn_total = sum(per_cat[c]["fn"] for c in SQL_INJECTION_CATEGORIES if c in per_cat)
    if tp_total + fn_total == 0:
        return None
    return round(tp_total / (tp_total + fn_total) * 100, 1)

def build_report(ground_truth, alerts, risk_scores) -> dict:
    result  = match(ground_truth, alerts)
    tp_list = result["tp"]
    fp_list = result["fp"]
    fn_list = result["fn"]

    overall  = prf(len(tp_list), len(fp_list), len(fn_list))
    per_cat  = per_category_metrics(tp_list, fp_list, fn_list)
    sqli_rec = sql_injection_recall(per_cat)
    latency  = detection_latency(tp_list)
    fp_rules = per_rule_fp(fp_list)

    goals = {
        "Precision":            (overall["precision"],    TARGETS["Precision"]),
        "Recall":               (overall["recall"],       TARGETS["Recall"]),
        "F1-Score":             (overall["f1"],           TARGETS["F1-Score"]),
        "SQL Injection Recall": (sqli_rec,                TARGETS["SQL Injection Recall"]),
    }
    goal_results = {}
    for name, (actual, target) in goals.items():
        if actual is None:
            goal_results[name] = {"achieved": None, "target": target,
                                  "pass": None, "skipped": True}
        else:
            goal_results[name] = {"achieved": actual, "target": target,
                                  "pass": actual >= target}

    return {
        "generated_at":           datetime.now().isoformat(),
        "match_window_sec":       MATCH_WINDOW_SEC,
        "counts": {
            "ground_truth_total": len(ground_truth),
            "alerts_total":       len(alerts),
            "tp":                 len(tp_list),
            "fp":                 len(fp_list),
            "fn":                 len(fn_list),
        },
        "overall":                overall,
        "sql_injection_recall":   sqli_rec,
        "per_category":           per_cat,
        "fp_by_rule":             fp_rules,
        "detection_latency":      latency,
        "goal_check":             goal_results,
        "fp_detail":              fp_list[:50],
        "fn_detail":              fn_list[:50],
    }

def print_report(r: dict):
    o = r["overall"]
    c = r["counts"]

    print(f"\n{'═'*62}")
    print(f"  [STATS]  DAM EVALUATOR  –  Kết quả đánh giá")
    print(f"{'═'*62}")
    print(f"  Ground truth events : {c['ground_truth_total']}")
    print(f"  Alerts generated    : {c['alerts_total']}")
    print(f"  TP={c['tp']}  FP={c['fp']}  FN={c['fn']}")
    print()
    print(f"  {'Precision':<22} {o['precision']:>6.1f}%")
    print(f"  {'Recall':<22} {o['recall']:>6.1f}%")
    print(f"  {'F1-Score':<22} {o['f1']:>6.1f}%")
    sqli = r['sql_injection_recall']
    sqli_str = f"{sqli:>6.1f}%" if sqli is not None else "   N/A"
    print(f"  {'SQL Inj. Recall':<22} {sqli_str}")

    lat = r["detection_latency"]
    if lat["count"] > 0:
        print(f"\n  Detection Latency    mean={lat['mean']}s  "
              f"median={lat['median']}s  max={lat['max']}s")

    print(f"\n{'─'*62}")
    print(f"  Per Category  "
          f"{'P%':>6} {'R%':>6} {'F1%':>6} {'TP':>4} {'FP':>4} {'FN':>4}")
    print(f"{'─'*62}")
    for cat, m in r["per_category"].items():
        print(f"  {cat:<28} {m['precision']:>6.1f} {m['recall']:>6.1f} "
              f"{m['f1']:>6.1f} {m['tp']:>4} {m['fp']:>4} {m['fn']:>4}")

    print(f"\n{'─'*62}")
    print(f"  False Positive by Rule")
    print(f"{'─'*62}")
    for rule, info in r["fp_by_rule"].items():
        bar = "█" * min(info["fp_count"], 30)
        print(f"  {rule:<30} FP={info['fp_count']:>3}  ({info['fp_pct']:>5.1f}%)  {bar}")

    print(f"\n{'─'*62}")
    print(f"  Goal Check")
    print(f"{'─'*62}")
    for metric, g in r["goal_check"].items():
        if g.get("skipped"):
            print(f"  {metric:<26}    N/A / {g['target']:.0f}%  [SKIP] SKIP (no gt)")
            continue
        status = "[OK] PASS" if g["pass"] else "[FAIL] FAIL"
        print(f"  {metric:<26} {g['achieved']:>6.1f}% / {g['target']:.0f}%  {status}")

    print(f"{'═'*62}\n")

    if r["fn_detail"]:
        print(f"  FN Examples (bị bỏ sót — {len(r['fn_detail'])} đầu):")
        for gt in r["fn_detail"][:5]:
            print(f"    [{gt['severity']}] {gt['category']} | {gt['user']} | "
                  f"{gt['query'][:60]}")
        print()

def _eval_one(truth_path, report_path, label, debug=False):
    if not os.path.exists(truth_path):
        print(f"[X]  [{label}] Ground truth không tìm thấy: {truth_path}")
        return None
    if not os.path.exists(report_path):
        print(f"[X]  [{label}] Engine report không tìm thấy: {report_path}")
        return None
    gt    = load_ground_truth(truth_path)
    alts  = load_alerts(report_path)
    risk  = load_risk_scores(report_path)
    print(f"[DIR]  [{label}] GT={len(gt)} alerts={len(alts)}")
    if debug:
        os.makedirs("logs", exist_ok=True)
        with open(f"logs/debug_eval_{label}.log", "w", encoding="utf-8") as f:
            json.dump({"truth": truth_path, "report": report_path,
                       "gt": len(gt), "alerts": len(alts)},
                      f, ensure_ascii=False, indent=2)
    return build_report(gt, alts, risk)

def _print_compare(dev_r, test_r):
    print(f"\n{'═'*62}")
    print(f"  [STATS]  HOLD-OUT COMPARISON  (Dev → Test generalization)")
    print(f"{'═'*62}")
    print(f"  {'Metric':<22} {'Dev':>10} {'Test':>10} {'Δ':>8}")
    print(f"  {'-'*22} {'-'*10} {'-'*10} {'-'*8}")
    for k in ("precision", "recall", "f1"):
        d = dev_r["overall"][k]
        t = test_r["overall"][k]
        print(f"  {k:<22} {d:>9.1f}% {t:>9.1f}% {t-d:>+7.1f}")
    d = dev_r["sql_injection_recall"]
    t = test_r["sql_injection_recall"]
    d_s = f"{d:>9.1f}%" if d is not None else "      N/A"
    t_s = f"{t:>9.1f}%" if t is not None else "      N/A"
    delta = f"{t-d:>+7.1f}" if (d is not None and t is not None) else "       –"
    print(f"  {'SQLi Recall':<22} {d_s} {t_s} {delta}")
    print(f"{'═'*62}\n")

def main():
    global MATCH_WINDOW_SEC
    parser = argparse.ArgumentParser(description="DAM Evaluator — Precision/Recall/F1")
    parser.add_argument("--truth",  default="logs/ground_truth.json",
                        help="Ground truth file (default: logs/ground_truth.json)")
    parser.add_argument("--report", default="dam_report.json",
                        help="Engine report file (default: dam_report.json)")
    parser.add_argument("--output", default="logs/eval_report.json",
                        help="Output eval report (default: logs/eval_report.json)")
    parser.add_argument("--window", type=int, default=MATCH_WINDOW_SEC,
                        help=f"Match window seconds (default: {MATCH_WINDOW_SEC})")
    parser.add_argument("--holdout", action="store_true",
                        help="Hold-out mode: đánh giá 2 cặp dev/test và so sánh. "
                             "Mặc định dùng dam_report_dev.json + dam_report_test.json "
                             "+ logs/ground_truth_{dev,test}.json")
    parser.add_argument("--debug", action="store_true",
                        help="Ghi logs/debug_eval_<label>.log")
    args = parser.parse_args()

    MATCH_WINDOW_SEC = args.window

    if args.holdout:
        dev = _eval_one("logs/ground_truth_dev.json",
                        "dam_report_dev.json", "dev", args.debug)
        test = _eval_one("logs/ground_truth_test.json",
                         "dam_report_test.json", "test", args.debug)
        if dev:
            print("\n────────── DEV SET ──────────")
            print_report(dev)
            with open("logs/eval_report_dev.json", "w", encoding="utf-8") as f:
                json.dump(dev, f, ensure_ascii=False, indent=2)
        if test:
            print("\n────────── TEST SET ──────────")
            print_report(test)
            with open("logs/eval_report_test.json", "w", encoding="utf-8") as f:
                json.dump(test, f, ensure_ascii=False, indent=2)
        if dev and test:
            _print_compare(dev, test)
            with open("logs/eval_compare.json", "w", encoding="utf-8") as f:
                json.dump({"dev": dev["overall"],
                           "test": test["overall"],
                           "sqli_recall_dev":  dev["sql_injection_recall"],
                           "sqli_recall_test": test["sql_injection_recall"]},
                          f, ensure_ascii=False, indent=2)
            print("[FILE]  Hold-out compare: logs/eval_compare.json")
        return

    report = _eval_one(args.truth, args.report, "single", args.debug)
    if not report:
        return
    print_report(report)
    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"[FILE]  Eval report: {args.output}")

if __name__ == "__main__":
    main()
