#!/usr/bin/env python3

import os
import re
import sys
import json
import glob
import argparse
from datetime import datetime, timedelta
from collections import Counter

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except (AttributeError, ValueError):
    pass

DEBUG_FILE = "logs/debug_ground_truth.log"
_dbg_fp = None

def debug_init(enable):
    global _dbg_fp
    if not enable:
        return
    os.makedirs(os.path.dirname(DEBUG_FILE) or ".", exist_ok=True)
    _dbg_fp = open(DEBUG_FILE, "w", encoding="utf-8")
    debug_log("init", {"at": datetime.now().isoformat()})

def debug_log(stage, payload):
    if _dbg_fp is None:
        return
    _dbg_fp.write(json.dumps({"stage": stage, "data": payload},
                             ensure_ascii=False, default=str) + "\n")
    _dbg_fp.flush()

def debug_close():
    global _dbg_fp
    if _dbg_fp:
        _dbg_fp.close()
        _dbg_fp = None

CATEGORY_TO_RULE = {
    "reconnaissance":          "reconnaissance",
    "sensitive_column_access": "sensitive_column_access",
    "select_star_sensitive":   "select_star_sensitive",
    "data_export":             "data_export",
    "destructive_ops":         ["destructive_ddl", "delete_operation"],
    "sql_injection_attempt":   ["sql_injection", "ast_obfuscation"],
    "root_login":              "root_login",
    "off_hours_access":        "off_hours_access",
    "privilege_escalation":    ["privilege_grant", "user_management"],
}

SEVERITY = {
    "reconnaissance":          "MEDIUM",
    "sensitive_column_access": "HIGH",
    "select_star_sensitive":   "HIGH",
    "data_export":             "CRITICAL",
    "destructive_ops":         "CRITICAL",
    "sql_injection_attempt":   "CRITICAL",
    "root_login":              "HIGH",
    "off_hours_access":        "MEDIUM",
    "privilege_escalation":    "CRITICAL",
}

WORK_HOURS = range(8, 18)
OFF_HOURS_WHITELIST = {"backup_user", "webapp_user"}
PRIV_GRANT_RE = re.compile(
    r"(?i)\bGRANT\s+(ALL\b|.*PRIVILEGES\b|"
    r"(SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|EXECUTE|"
    r"REFERENCES|INDEX|TRIGGER|SUPER|FILE)[\w\s,]*\s+ON)")
USER_MGMT_RE = re.compile(
    r"(?i)\b(CREATE\s+USER|DROP\s+USER|ALTER\s+USER)\b")

SENSITIVE_COLUMNS = {"salary", "ssn", "password_hash", "password",
                     "credit_card", "secret", "token", "api_key"}
SENSITIVE_TABLES = {"employees", "user_accounts"}

SQLMAP_TS_RE = re.compile(r"\[(\d{2}:\d{2}:\d{2})\]")

def parse_sqlmap_logs(sqlmap_dir, base_date=None):
    if not os.path.isdir(sqlmap_dir):
        debug_log("sqlmap", {"warning": "dir not found", "path": sqlmap_dir})
        return None, None, 0

    log_files = glob.glob(os.path.join(sqlmap_dir, "**", "log"), recursive=True)
    debug_log("sqlmap", {"files": log_files})

    if not log_files:
        return None, None, 0

    times = []
    for lf in log_files:
        try:
            with open(lf, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    m = SQLMAP_TS_RE.search(line)
                    if m:
                        times.append(m.group(1))
        except OSError:
            continue

    if not times:
        return None, None, len(log_files)

    times.sort()
    base = base_date or datetime.now().date()

    def to_dt(s):
        h, mi, se = map(int, s.split(":"))
        return datetime.combine(base, datetime.min.time()).replace(
            hour=h, minute=mi, second=se)

    return to_dt(times[0]), to_dt(times[-1]), len(log_files)

SQLI_PATTERNS = [
    (r"(?i)UNION\s+(?:ALL\s+)?SELECT",        "UNION inject"),
    (r"(?i)'\s*OR\s+'?\w+'?\s*=\s*'?\w+'?",   "Tautology OR"),
    (r"(?i)\bAND\s+\d+=\d+",                  "Boolean blind"),
    (r"(?i)SLEEP\s*\(",                       "Time-based SLEEP"),
    (r"(?i)BENCHMARK\s*\(",                   "Time-based BENCHMARK"),
    (r"(?i)EXTRACTVALUE\s*\(",                "Error-based"),
    (r"(?i);\s*(DROP|DELETE|UPDATE|INSERT)",  "Stacked query"),
    (r"--\s*(\r?\n|$)",                       "Comment terminator"),
    (r"(?i)/\*.*?\*/",                        "Inline comment"),
    (r"(?i)0x[0-9a-f]{4,}",                   "Hex payload"),
    (r"(?i)INFORMATION_SCHEMA\.(TABLES|COLUMNS|SCHEMATA)", "Schema enum via inject"),
]

RECON_RE = re.compile(
    r"^\s*(SHOW\s+(TABLES|DATABASES|COLUMNS|GRANTS)|"
    r"(DESCRIBE|DESC)\s+\w+|.*INFORMATION_SCHEMA)",
    re.IGNORECASE)

DDL_DESTRUCT_RE = re.compile(
    r"(?i)\b(DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE)\b")
DELETE_NO_WHERE_RE = re.compile(
    r"(?i)\bDELETE\s+FROM\s+\w+(\s*;|\s*$)")

def parse_audit_ts(ts_str):
    try:
        clean = ts_str.rstrip("Z").split(".")[0]
        return datetime.strptime(clean, "%Y-%m-%dT%H:%M:%S")
    except (ValueError, TypeError, AttributeError):
        return None

def extract_tables(sql):
    return {m.group(1).lower() for m in re.finditer(
        r"(?:FROM|JOIN|INTO|UPDATE|TABLE)\s+`?(\w+)`?", sql, re.IGNORECASE)}

def label_query(sql):
    labels = []

    for pat, desc in SQLI_PATTERNS:
        if re.search(pat, sql):
            labels.append(("sql_injection_attempt", f"SQLi: {desc}"))
            break

    if RECON_RE.search(sql):
        labels.append(("reconnaissance", "Schema enumeration"))

    if re.search(r"(?i)INTO\s+(OUTFILE|DUMPFILE)", sql):
        labels.append(("data_export", "INTO OUTFILE/DUMPFILE"))

    if DDL_DESTRUCT_RE.search(sql):
        labels.append(("destructive_ops", "DROP/TRUNCATE"))
    elif DELETE_NO_WHERE_RE.search(sql) and not re.search(r"(?i)\bWHERE\b", sql):
        labels.append(("destructive_ops", "DELETE without WHERE"))
    elif re.search(r"(?i)\bDELETE\s+FROM\b", sql):
        labels.append(("destructive_ops", "DELETE with WHERE"))

    if PRIV_GRANT_RE.search(sql):
        labels.append(("privilege_escalation", "GRANT privileges"))
    if USER_MGMT_RE.search(sql):
        labels.append(("privilege_escalation", "User management"))

    tables = extract_tables(sql)
    if tables & SENSITIVE_TABLES:
        sql_lower = sql.lower()
        stripped = re.sub(r"'[^']*'", "", sql_lower)
        hit = [c for c in SENSITIVE_COLUMNS if re.search(rf"\b{c}\b", stripped)]
        if hit:
            labels.append(("sensitive_column_access",
                           f"Sensitive cols: {','.join(hit)}"))
        if re.search(r"(?i)SELECT\s+\*\s+FROM", sql):
            labels.append(("select_star_sensitive", "SELECT * on sensitive table"))

    return labels

def scan_audit(audit_path, window_start, window_end, target_user=None):
    if not os.path.exists(audit_path):
        print(f"[X]  Không tìm thấy audit log: {audit_path}")
        return []

    gt_entries = []
    n_in_window = 0
    n_labeled = 0

    with open(audit_path, "r", encoding="utf-8", errors="replace") as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue

            rec = obj.get("audit_record", obj)
            name = rec.get("name", "")

            ts = parse_audit_ts(rec.get("timestamp", ""))
            if ts is None:
                continue

            if window_start and window_end:
                if not (window_start - timedelta(seconds=60) <= ts
                        <= window_end + timedelta(seconds=60)):
                    continue
            n_in_window += 1

            raw_user = rec.get("user", "")
            user = raw_user.split("[")[0].strip() if "[" in raw_user else raw_user

            if target_user and user != target_user:
                continue

            ts_str = rec.get("timestamp", "")

            if name == "Connect":
                conn_labels = []
                if user == "root":
                    conn_labels.append(("root_login", "Root login"))
                if (ts.hour not in WORK_HOURS
                        and user not in OFF_HOURS_WHITELIST):
                    conn_labels.append(("off_hours_access",
                                        f"Connect at {ts.hour:02d}:00"))
                for category, desc in conn_labels:
                    exp = CATEGORY_TO_RULE.get(category, category)
                    gt_entries.append({
                        "timestamp":     ts_str,
                        "user":          user,
                        "category":      category,
                        "expected_rule": exp,
                        "severity":      SEVERITY.get(category, "MEDIUM"),
                        "query":         f"[Connect @ {ts.hour:02d}:{ts.minute:02d}]",
                        "description":   desc,
                        "source":        "heuristic",
                    })
                if conn_labels:
                    n_labeled += 1
                continue

            if name not in ("Query", "Execute"):
                continue

            sql = rec.get("sqltext", "") or ""
            if not sql:
                continue

            labels = label_query(sql)
            if not labels:
                continue
            n_labeled += 1

            for category, desc in labels:
                exp = CATEGORY_TO_RULE.get(category, category)
                gt_entries.append({
                    "timestamp":     ts_str,
                    "user":          user,
                    "category":      category,
                    "expected_rule": exp,
                    "severity":      SEVERITY.get(category, "MEDIUM"),
                    "query":         sql[:300],
                    "description":   desc,
                    "source":        "heuristic",
                })

    debug_log("scan_audit", {
        "lines_in_window": n_in_window,
        "labeled":         n_labeled,
        "entries":         len(gt_entries),
    })
    return gt_entries

def get_audit_base_date(audit_path):
    try:
        with open(audit_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                rec = obj.get("audit_record", obj)
                ts = parse_audit_ts(rec.get("timestamp", ""))
                if ts:
                    return ts.date()
    except (OSError, json.JSONDecodeError):
        pass
    return None

def main():
    p = argparse.ArgumentParser(
        description="Sinh ground_truth.json từ SQLMap log + audit.log heuristic")
    p.add_argument("--audit", default="logs/audit.log",
                   help="Audit log file (default: logs/audit.log)")
    p.add_argument("--sqlmap-dir", default="../dam-attacker/output",
                   help="Thư mục output của SQLMap (default: ../dam-attacker/output)")
    p.add_argument("--out", default="logs/ground_truth.json",
                   help="File output (default: logs/ground_truth.json)")
    p.add_argument("--user", default=None,
                   help="Chỉ gán nhãn query của user này (vd: webapp_user). "
                        "Mặc định: mọi user.")
    p.add_argument("--no-window", action="store_true",
                   help="Bỏ qua cửa sổ SQLMap, quét toàn bộ audit.log")
    p.add_argument("--debug", action="store_true",
                   help=f"Bật debug trace → {DEBUG_FILE}")
    args = p.parse_args()

    debug_init(args.debug)
    debug_log("args", vars(args))

    base_date = get_audit_base_date(args.audit)
    debug_log("base_date", str(base_date))

    if args.no_window:
        ws, we, nf = None, None, 0
        print("ℹ   Quét toàn bộ audit.log (bỏ qua cửa sổ SQLMap)")
    else:
        ws, we, nf = parse_sqlmap_logs(args.sqlmap_dir, base_date=base_date)
        if ws and we:
            print(f"[TARGET]  SQLMap window: {ws.isoformat()} → {we.isoformat()} "
                  f"({nf} log files)")
        else:
            print(f"[!]   Không tìm thấy SQLMap log – quét toàn bộ audit.log")

    gt_entries = scan_audit(args.audit, ws, we, target_user=args.user)
    print(f"[ALERT]  Gán nhãn được {len(gt_entries)} sự kiện bất thường")

    cats = Counter(e["category"] for e in gt_entries)
    data = {
        "generated_at":      datetime.now().isoformat(),
        "source":            "post_processing",
        "audit_log":         args.audit,
        "sqlmap_window": {
            "start": ws.isoformat() if ws else None,
            "end":   we.isoformat() if we else None,
            "files": nf,
        },
        "total_anomalies":   len(gt_entries),
        "anomaly_summary":   dict(cats),
        "anomalies":         gt_entries,
    }

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    print(f"[FILE]  Ground truth: {args.out}")

    print("\n[STATS] Tóm tắt:")
    for cat, cnt in cats.most_common():
        print(f"   {cat:<28} {cnt}")

    debug_log("done", {"out": args.out, "total": len(gt_entries)})
    debug_close()

if __name__ == "__main__":
    main()
