#!/usr/bin/env python3
import re
import sys
import json
import os
from datetime import datetime, timedelta
from collections import Counter, defaultdict

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except (AttributeError, ValueError):
    pass

try:
    import sqlparse
    import sqlparse.tokens as T
    HAS_SQLPARSE = True
except ImportError:
    HAS_SQLPARSE = False

DEBUG_ENABLED = os.environ.get("DAM_DEBUG", "0") == "1"
DEBUG_FILE = "logs/debug_engine.log"
_debug_fp = None

def debug_init(path=DEBUG_FILE):
    global _debug_fp
    if not DEBUG_ENABLED:
        return
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    _debug_fp = open(path, "w", encoding="utf-8")
    debug_log("init", {"started_at": datetime.now().isoformat()})

def debug_log(stage: str, payload):

    if not DEBUG_ENABLED or _debug_fp is None:
        return
    try:
        _debug_fp.write(json.dumps({"stage": stage, "data": payload},
                                   ensure_ascii=False, default=str) + "\n")
        _debug_fp.flush()
    except Exception:
        pass

def debug_close():
    global _debug_fp
    if _debug_fp:
        _debug_fp.close()
        _debug_fp = None

_CLAUSE_KEYWORDS = {
    "SELECT": "select",
    "FROM": "from",
    "WHERE": "where",
    "JOIN": "from",
    "INNER JOIN": "from",
    "LEFT JOIN": "from",
    "RIGHT JOIN": "from",
    "UPDATE": "from",
    "INTO": "into",
    "SET": "set",
    "GROUP": "groupby",
    "ORDER": "orderby",
    "HAVING": "having",
    "VALUES": "values",
}

_SQL_FUNCTIONS = {
    "COUNT", "SUM", "AVG", "MIN", "MAX", "NOW", "CURRENT_USER", "USER",
    "DATABASE", "VERSION", "CONCAT", "SUBSTRING", "SUBSTR", "LENGTH",
    "LOWER", "UPPER", "TRIM", "DATE_SUB", "DATE_ADD", "IF", "IFNULL",
    "COALESCE", "CAST", "CONVERT", "CHAR", "UNHEX", "HEX", "ASCII",
    "ORD", "FROM_BASE64", "TO_BASE64", "SLEEP", "BENCHMARK", "WAITFOR",
    "PG_SLEEP", "EXTRACTVALUE", "UPDATEXML", "FLOOR", "RAND",
}

def ast_analyze(sql: str) -> dict:

    result = {
        "parse_ok": False,
        "select_star": False,
        "select_columns": set(),
        "tables": set(),
        "where_columns": set(),
        "all_identifiers": set(),
        "keywords": [],
        "has_into_outfile": False,
        "has_into_dumpfile": False,
        "anomaly_score": 0,
        "findings": [],
        "method": "ast",
    }

    if not sql or not HAS_SQLPARSE:
        result["method"] = "ast_fallback"
        return result

    try:
        statements = sqlparse.parse(sql)
    except Exception as e:
        debug_log("ast", {"error": str(e), "sql": sql[:120]})
        result["method"] = "ast_fallback"
        return result

    if not statements:
        return result

    result["parse_ok"] = True
    clause = None
    after_into = False

    for stmt in statements:
        for token in stmt.flatten():
            ttype = token.ttype
            val = token.value
            up = val.upper().strip()

            if ttype in (T.Whitespace, T.Newline) or up == "":
                continue

            if ttype in (T.Comment, T.Comment.Single, T.Comment.Multiline):
                result["anomaly_score"] += 2
                result["findings"].append("comment")
                continue
            if ttype in (T.String, T.String.Single, T.String.Symbol,
                         T.Literal.String, T.Literal.String.Single,
                         T.Literal.String.Symbol):
                continue

            if (ttype in (T.Number.Hexadecimal,)
                    or (val.lower().startswith("0x") and len(val) >= 4)):
                result["anomaly_score"] += 3
                result["findings"].append("hex literal")
                continue

            if ttype in (T.Keyword, T.Keyword.DML, T.Keyword.DDL,
                         T.Keyword.CTE, T.Keyword.TZCast,
                         T.Name, T.Name.Builtin):
                if up in ("SLEEP", "BENCHMARK", "WAITFOR", "PG_SLEEP"):
                    result["anomaly_score"] += 4
                    result["findings"].append(f"{up}()")
                elif up in ("UNHEX", "FROM_BASE64"):
                    result["anomaly_score"] += 3
                    result["findings"].append(f"{up}() encoding")
                elif up in ("ORD", "ASCII"):
                    result["anomaly_score"] += 2
                    result["findings"].append(f"{up}() encoding")
                elif up == "CHAR" and ttype in (T.Name, T.Name.Builtin):
                    result["anomaly_score"] += 2
                    result["findings"].append("CHAR() encoding")

            if ttype in (T.Keyword, T.Keyword.DML, T.Keyword.DDL,
                         T.Keyword.CTE, T.Keyword.TZCast):
                result["keywords"].append(up)

                if up in _CLAUSE_KEYWORDS:
                    clause = _CLAUSE_KEYWORDS[up]
                    if up == "INTO":
                        after_into = True
                    continue

                if after_into and up in ("OUTFILE", "DUMPFILE"):
                    if up == "OUTFILE":
                        result["has_into_outfile"] = True
                    else:
                        result["has_into_dumpfile"] = True
                    after_into = False
                    continue
                after_into = False

                if up == "CONCAT":
                    result["anomaly_score"] += 1
                    result["findings"].append("CONCAT")
                continue

            if ttype is T.Wildcard:
                if clause == "select":
                    result["select_star"] = True
                continue

            if ttype in (T.Name, T.Name.Builtin):
                name = val.strip("`\"' ").lower()
                if not name or name in (",", ".", "(", ")", ";"):
                    continue
                if name.upper() in _SQL_FUNCTIONS:
                    continue
                if name.replace(".", "").isdigit():
                    continue
                if not re.match(r"^[a-z_][a-z0-9_]*$", name):
                    continue

                result["all_identifiers"].add(name)

                if clause == "select":
                    result["select_columns"].add(name)
                elif clause == "from" or clause == "into":
                    result["tables"].add(name)
                elif clause == "where":
                    result["where_columns"].add(name)
                continue

    debug_log("ast", {
        "sql": sql[:120],
        "tables": list(result["tables"]),
        "select_cols": list(result["select_columns"]),
        "select_star": result["select_star"],
        "into_outfile": result["has_into_outfile"],
        "anomaly_score": result["anomaly_score"],
    })
    return result

def ast_for_entry(entry: dict) -> dict:
    if "_ast" not in entry:
        entry["_ast"] = ast_analyze(entry.get("argument", "") or "")
    return entry["_ast"]

_BASE_CONFIDENCE = {
    "CRITICAL": 0.85,
    "HIGH":     0.70,
    "MEDIUM":   0.55,
    "LOW":      0.40,
}

def calc_confidence(severity: str, method: str = "regex",
                    ast_score: int = 0) -> float:

    base = _BASE_CONFIDENCE.get(severity, 0.5)
    if method == "ast":
        base += 0.10
    elif method == "context":
        base += 0.15
    if ast_score > 0:
        base += min(ast_score * 0.02, 0.10)
    return round(min(base, 1.0), 2)

def parse_audit_log(filepath):

    entries = []
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    rec = obj.get("audit_record", obj)

                    name = rec.get("name", "")
                    if name in ("Audit", "NoAudit", "Ping", "Quit"):
                        continue

                    raw_user = rec.get("user", "")
                    user = raw_user.split("[")[0].strip() if "[" in raw_user else raw_user

                    host = rec.get("ip", "") or rec.get("host", "")

                    entries.append({
                        "line":      line_num,
                        "timestamp": rec.get("timestamp", ""),
                        "thread_id": int(rec.get("connection_id", 0)),
                        "command":   name,
                        "argument":  rec.get("sqltext", ""),
                        "user":      user,
                        "host":      host,
                        "database":  rec.get("db", ""),
                        "status":    int(rec.get("status", 0)),
                    })
                except (json.JSONDecodeError, ValueError):
                    continue
    except FileNotFoundError:
        print(f"[X]  Không tìm thấy file log: {filepath}")
        sys.exit(1)
    return entries

def classify_query(query):
    q = query.strip().upper()
    if q.startswith("SELECT"):                                  return "SELECT"
    if q.startswith("INSERT"):                                  return "INSERT"
    if q.startswith("UPDATE"):                                  return "UPDATE"
    if q.startswith("DELETE"):                                  return "DELETE"
    if q.startswith(("CREATE", "ALTER", "DROP", "TRUNCATE")):   return "DDL"
    if q.startswith(("GRANT", "REVOKE")):                       return "DCL"
    if q.startswith("SHOW"):                                    return "SHOW"
    if q.startswith(("DESCRIBE", "DESC", "EXPLAIN")):           return "RECON"
    if q.startswith("SET"):                                     return "SET"
    return "OTHER"

def extract_tables(query):

    NOT_TABLE = {"outfile", "dumpfile"}
    tables = set()
    for m in re.finditer(
        r"(?:FROM|JOIN|INTO|UPDATE|TABLE)\s+`?(\w+)`?(?:\.`?(\w+)`?)?",
        query, re.IGNORECASE
    ):
        schema, tbl = m.group(1), m.group(2)
        name = (tbl or schema).lower()
        if name in NOT_TABLE:
            continue
        tables.add(name)
    if re.match(r"^\s*SHOW\s+TABLES\b", query, re.IGNORECASE):
        m = re.search(r"FROM\s+`?(\w+)`?", query, re.IGNORECASE)
        if m:
            tables.discard(m.group(1).lower())
    return tables

def parse_ts(ts_str):
    if not ts_str:
        return None
    try:
        clean = ts_str.rstrip("Z").split(".")[0]
        return datetime.strptime(clean, "%Y-%m-%dT%H:%M:%S")
    except (ValueError, TypeError):
        return None

def is_query_command(cmd):
    return cmd.lower() in ("query", "execute")

class DetectionContext:
    def __init__(self):
        self.sensitive_columns = {
            "salary", "ssn", "password_hash", "password",
            "credit_card", "secret", "token", "api_key"
        }
        self.sensitive_tables = {"employees", "user_accounts"}
        self.admin_users      = {"root", "admin_user"}
        self.system_users     = {"app_user", "webapp_user", "report_user", "backup_user"}
        self.work_hours       = range(8, 18)

        self.user_query_times = defaultdict(list)

        self.last_burst_alert = {}

def rule_sql_injection(entry, ctx):
    if not is_query_command(entry["command"]):
        return []
    q = entry["argument"]
    if not q:
        return []

    patterns = [
        (r"(?i)UNION\s+(?:ALL\s+)?SELECT",                     "UNION-based injection"),
        (r"(?i)'\s*OR\s+'1'\s*=\s*'1'",                        "Tautology OR '1'='1'"),
        (r"(?i)'\s*OR\s+1\s*=\s*1",                            "Tautology OR 1=1"),
        (r"(?i)'\s*OR\s+'\w+'\s*=\s*'\w+'",                    "Tautology string comparison"),
        (r"(?i)\bOR\s+\d+\s*=\s*\d+\b",                        "Tautology OR num=num"),
        (r"(?i)\bOR\s+'(\w+)'\s*=\s*'\1'",                     "Tautology OR 'x'='x'"),
        (r"(?i)\bOR\s+\"(\w+)\"\s*=\s*\"\1\"",                 "Tautology OR \"x\"=\"x\""),
        (r"(?i)\bAND\s+\d+=\d+\b",                             "Boolean-based blind (AND num=num)"),
        (r"(?i)SLEEP\s*\(\s*\d+\s*\)",                         "Time-based blind (SLEEP)"),
        (r"(?i)BENCHMARK\s*\(",                                 "Time-based blind (BENCHMARK)"),
        (r"(?i)EXTRACTVALUE\s*\(",                              "Error-based (EXTRACTVALUE)"),
        (r"(?i);\s*(DROP|DELETE|UPDATE|INSERT|CREATE)\s+",      "Stacked / piggy-backed query"),
        (r"(?i)INTO\s+(OUTFILE|DUMPFILE)",                      "File write via injection"),
        (r"(?i)/\*.*?\*/",                                      "Inline comment obfuscation"),
        (r"--\s*(\r?\n|$)",                                     "Comment terminator (--)"),
        (r"(?i)#\s*(\r?\n|$)",                                  "Comment terminator (#)"),
        (r"(?i)0x[0-9a-f]{4,}",                                "Hex-encoded payload"),
        (r"(?i)CHAR\s*\(\s*\d+",                                "CHAR() encoding evasion"),
        (r"(?i)UNHEX\s*\(\s*['\"]?[0-9a-f]{4,}",                "UNHEX() encoding evasion"),
        (r"(?i)FROM_BASE64\s*\(",                               "FROM_BASE64() encoding evasion"),
        (r"(?i)INFORMATION_SCHEMA\.(TABLES|COLUMNS|SCHEMATA)",  "Schema enumeration via injection"),
        (r"(?i)'\s*;\s*--",                                     "Classic quote-semicolon-comment"),
    ]
    for pattern, desc in patterns:
        if re.search(pattern, q):
            return [{"rule": "sql_injection", "severity": "CRITICAL",
                     "description": f"SQL Injection – {desc}",
                     "detail": f"Pattern khớp: {desc}"}]
    return []

def rule_sensitive_column(entry, ctx):
    if not is_query_command(entry["command"]):
        return []
    if not entry["argument"]:
        return []

    ast = ast_for_entry(entry)
    tables = ast["tables"]

    if not ast["parse_ok"]:
        q_lower = entry["argument"].lower()
        tables = extract_tables(entry["argument"])
        if not (tables & ctx.sensitive_tables):
            return []
        found = [c for c in ctx.sensitive_columns if c in q_lower]
        if not found:
            return []
        return [{"rule": "sensitive_column_access", "severity": "HIGH",
                 "method": "regex_fallback",
                 "description": f"Truy vấn cột nhạy cảm: {', '.join(found)}",
                 "detail": f"AST parse fail – fallback regex | Cột: {', '.join(found)}"}]

    if not (tables & ctx.sensitive_tables):
        return []

    found = ctx.sensitive_columns & (ast["select_columns"] | ast["where_columns"]
                                      | ast["all_identifiers"])
    if not found:
        return []

    return [{"rule": "sensitive_column_access", "severity": "HIGH",
             "method": "ast",
             "description": f"Truy vấn cột nhạy cảm: {', '.join(sorted(found))}",
             "detail": f"Bảng: {', '.join(tables & ctx.sensitive_tables)} | "
                       f"Cột: {', '.join(sorted(found))}"}]

def rule_select_star(entry, ctx):
    if not is_query_command(entry["command"]):
        return []
    if not entry["argument"]:
        return []

    ast = ast_for_entry(entry)

    if not ast["parse_ok"]:
        if not re.search(r"(?i)SELECT\s+\*\s+FROM", entry["argument"]):
            return []
        tables = extract_tables(entry["argument"])
        if tables & ctx.sensitive_tables:
            return [{"rule": "select_star_sensitive", "severity": "HIGH",
                     "method": "regex_fallback",
                     "description": f"SELECT * trên bảng nhạy cảm: "
                                    f"{', '.join(tables & ctx.sensitive_tables)}",
                     "detail": "AST parse fail – fallback regex"}]
        return []

    if not ast["select_star"]:
        return []
    sensitive_hit = ast["tables"] & ctx.sensitive_tables
    if not sensitive_hit:
        return []
    return [{"rule": "select_star_sensitive", "severity": "HIGH",
             "method": "ast",
             "description": f"SELECT * trên bảng nhạy cảm: {', '.join(sorted(sensitive_hit))}",
             "detail": "Có thể leak toàn bộ dữ liệu bao gồm cột nhạy cảm"}]

def rule_data_export(entry, ctx):
    if not is_query_command(entry["command"]):
        return []
    if not entry["argument"]:
        return []

    if entry.get("user") == "backup_user":
        return []

    ast = ast_for_entry(entry)

    if not ast["parse_ok"]:
        if re.search(r"(?i)INTO\s+(OUTFILE|DUMPFILE)", entry["argument"]):
            return [{"rule": "data_export", "severity": "CRITICAL",
                     "method": "regex_fallback",
                     "description": "Export dữ liệu ra file (INTO OUTFILE/DUMPFILE)",
                     "detail": "AST parse fail – fallback regex"}]
        return []

    if ast["has_into_outfile"] or ast["has_into_dumpfile"]:
        kind = "OUTFILE" if ast["has_into_outfile"] else "DUMPFILE"
        return [{"rule": "data_export", "severity": "CRITICAL",
                 "method": "ast",
                 "description": f"Export dữ liệu ra file (INTO {kind})",
                 "detail": "Hành vi exfiltration dữ liệu"}]
    return []

def rule_destructive(entry, ctx):
    if not is_query_command(entry["command"]):
        return []
    q = entry["argument"]
    if re.search(r"(?i)\b(DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE)\b", q):
        return [{"rule": "destructive_ddl", "severity": "CRITICAL",
                 "description": "Thao tác DDL phá hủy (DROP / TRUNCATE)",
                 "detail": "Nguy cơ mất dữ liệu vĩnh viễn"}]
    if re.search(r"(?i)\bDELETE\s+FROM\b", q):
        sev = "CRITICAL" if not re.search(r"(?i)\bWHERE\b", q) else "MEDIUM"
        desc = "DELETE không có WHERE (xóa toàn bộ)" if sev == "CRITICAL" else "DELETE dữ liệu"
        return [{"rule": "delete_operation", "severity": sev,
                 "description": desc, "detail": "Kiểm tra điều kiện WHERE"}]
    return []

def rule_privilege_change(entry, ctx):
    if not is_query_command(entry["command"]):
        return []
    q = entry["argument"]
    user = entry.get("user", "unknown")
    if re.search(r"(?i)\bGRANT\s+(ALL\b|.*PRIVILEGES\b|"
                 r"(SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|EXECUTE|"
                 r"REFERENCES|INDEX|TRIGGER|SUPER|FILE)[\w\s,]*\s+ON)", q):
        sev = "CRITICAL" if user not in ctx.admin_users else "HIGH"
        return [{"rule": "privilege_grant", "severity": sev,
                 "description": f"Cấp quyền GRANT bởi '{user}'",
                 "detail": "Privilege escalation tiềm ẩn" if sev == "CRITICAL" else "Admin operation"}]
    if re.search(r"(?i)\b(CREATE\s+USER|DROP\s+USER|ALTER\s+USER)\b", q):
        return [{"rule": "user_management", "severity": "HIGH",
                 "description": f"Thao tác quản lý user bởi '{user}'",
                 "detail": "Tạo / Xóa / Sửa tài khoản MySQL"}]
    return []

def rule_root_login(entry, ctx):
    if entry["command"].lower() != "connect":
        return []
    if entry.get("user") == "root":
        return [{"rule": "root_login", "severity": "HIGH",
                 "description": f"Root login từ {entry.get('host', 'unknown')}",
                 "detail": "Root chỉ nên dùng cho maintenance"}]
    return []

def rule_off_hours(entry, ctx):
    if entry["command"].lower() != "connect":
        return []
    ts = parse_ts(entry["timestamp"])
    if ts is None:
        return []
    if entry.get("user") in ("backup_user", "webapp_user"):
        return []
    if ts.hour not in ctx.work_hours:
        return [{"rule": "off_hours_access", "severity": "MEDIUM",
                 "description": f"Đăng nhập ngoài giờ ({ts.hour:02d}:00) bởi '{entry.get('user')}'",
                 "detail": f"Giờ làm việc: {ctx.work_hours.start}h–{ctx.work_hours.stop}h"}]
    return []

def rule_query_burst(entry, ctx):
    if not is_query_command(entry["command"]):
        return []
    user = entry.get("user", "unknown")
    ts = parse_ts(entry["timestamp"])
    if ts is None:
        return []

    ctx.user_query_times[user].append(ts)
    cutoff = ts - timedelta(seconds=60)
    ctx.user_query_times[user] = [
        t for t in ctx.user_query_times[user] if t >= cutoff
    ]

    count = len(ctx.user_query_times[user])
    if count > 50:
        last = ctx.last_burst_alert.get(user)
        if last and (ts - last).total_seconds() < 120:
            return []
        ctx.last_burst_alert[user] = ts
        ctx.user_query_times[user] = []
        return [{"rule": "query_burst", "severity": "HIGH",
                 "description": f"Query burst: {count} queries/phút bởi '{user}'",
                 "detail": "Khả năng brute force / automated attack / data scraping"}]
    return []

def rule_reconnaissance(entry, ctx):
    if not is_query_command(entry["command"]):
        return []
        
    q = entry["argument"].upper().strip()
    
    recon_patterns = [
        r"^\s*SHOW\s+(TABLES|DATABASES|COLUMNS|GRANTS)",
        r"^\s*(DESCRIBE|DESC)\s+\w+",           
        r"INFORMATION_SCHEMA",
    ]
    
    if any(re.search(p, q, re.IGNORECASE) for p in recon_patterns):
        user = entry.get("user", "unknown")
        return [{"rule": "reconnaissance", "severity": "MEDIUM",
                 "description": f"Schema reconnaissance bởi '{user}'",
                 "detail": "Thăm dò cấu trúc DB – thường là bước đầu tấn công"}]
    return []

def rule_ast_obfuscation(entry, ctx):
    if not HAS_SQLPARSE:
        return []
    if not is_query_command(entry["command"]):
        return []
    if not entry.get("argument"):
        return []

    ast = ast_for_entry(entry)
    score = ast["anomaly_score"]
    if score < 3:
        return []

    unique = list(dict.fromkeys(ast["findings"]))
    return [{"rule": "ast_obfuscation", "severity": "HIGH",
             "method": "ast",
             "ast_score": score,
             "description": f"Payload obfuscation (AST score={score}): {', '.join(unique)}",
             "detail": "sqlparse phát hiện kỹ thuật làm rối câu lệnh SQL"}]

ALL_RULES = [
    rule_sql_injection,
    rule_sensitive_column,
    rule_select_star,
    rule_data_export,
    rule_destructive,
    rule_privilege_change,
    rule_root_login,
    rule_off_hours,
    rule_query_burst,
    rule_reconnaissance,
    rule_ast_obfuscation,
]

CHAIN_DEFINITIONS = {
    "data_exfiltration_chain": {
        "steps":   {"reconnaissance", "sensitive_column_access", "data_export"},
        "window":  30,
        "severity": "CRITICAL",
        "description": "Chuỗi tấn công: Recon → Sensitive Access → Data Export",
    },
    "privilege_escalation_chain": {
        "steps":   {"reconnaissance", "privilege_grant"},
        "window":  30,
        "severity": "CRITICAL",
        "description": "Chuỗi tấn công: Recon → Privilege Escalation",
    },
    "cover_tracks_chain": {
        "steps":   {"sensitive_column_access", "delete_operation"},
        "window":  20,
        "severity": "HIGH",
        "description": "Chuỗi tấn công: Sensitive Access → Cover Tracks (DELETE)",
    },
}

class CorrelationEngine:
    def __init__(self):
        self.user_rule_history: dict[str, dict[str, list]] = defaultdict(
            lambda: defaultdict(list)
        )
        self.last_chain_alert: dict[tuple, datetime] = {}

    def record(self, user: str, rule_name: str, ts: datetime | None) -> list:
        if ts is None:
            return []

        history = self.user_rule_history[user]
        history[rule_name].append(ts)

        chain_alerts = []
        for chain_name, chain_def in CHAIN_DEFINITIONS.items():
            window_td = timedelta(minutes=chain_def["window"])

            step_times = []
            all_present = True
            for step in chain_def["steps"]:
                recent = [t for t in history.get(step, []) if ts - t <= window_td]
                if not recent:
                    all_present = False
                    break
                step_times.extend(recent)

            if not all_present:
                continue

            key = (user, chain_name)
            last = self.last_chain_alert.get(key)
            if last and (ts - last).total_seconds() < 1800:
                continue

            self.last_chain_alert[key] = ts

            for step in chain_def["steps"]:
                history[step] = []

            chain_alerts.append({
                "rule":        chain_name,
                "severity":    chain_def["severity"],
                "description": chain_def["description"],
                "detail":      f"User '{user}' hoàn thành chuỗi tấn công trong {chain_def['window']} phút",
                "is_chain":    True,
            })

        return chain_alerts

SEVERITY_WEIGHTS = {
    "CRITICAL": 10,
    "HIGH":      5,
    "MEDIUM":    2,
    "LOW":       1,
}

RISK_THRESHOLDS = {
    "CRITICAL": 40,
    "HIGH":     20,
    "MEDIUM":    8,
}

def score_to_level(score: float) -> str:
    if score >= RISK_THRESHOLDS["CRITICAL"]:  return "CRITICAL"
    if score >= RISK_THRESHOLDS["HIGH"]:      return "HIGH"
    if score >= RISK_THRESHOLDS["MEDIUM"]:    return "MEDIUM"
    return "LOW"

class RiskScorer:
    def __init__(self):
        self.scores: dict[str, float] = defaultdict(float)

    def add_alert(self, user: str, severity: str, is_chain: bool = False):
        weight = SEVERITY_WEIGHTS.get(severity, 1)
        multiplier = 2.0 if is_chain else 1.0
        self.scores[user] += weight * multiplier

    def get_report(self) -> list[dict]:
        result = []
        for user, score in sorted(self.scores.items(), key=lambda x: -x[1]):
            result.append({
                "user":  user,
                "score": round(score, 1),
                "level": score_to_level(score),
            })
        return result

def analyze(entries):
    ctx         = DetectionContext()
    correlation = CorrelationEngine()
    risk        = RiskScorer()
    alerts      = []

    stats = {
        "total_entries":   len(entries),
        "commands":        Counter(),
        "query_types":     Counter(),
        "users":           Counter(),
        "hourly_activity": defaultdict(int),
        "tables_accessed": Counter(),
        "user_details":    defaultdict(lambda: {
            "queries": 0, "tables": set(), "types": Counter()
        }),
    }

    for entry in entries:
        user = entry.get("user", "unknown") or "unknown"
        stats["commands"][entry["command"]] += 1
        stats["users"][user] += 1

        if is_query_command(entry["command"]):
            qtype = classify_query(entry["argument"])
            stats["query_types"][qtype] += 1
            stats["user_details"][user]["queries"] += 1
            stats["user_details"][user]["types"][qtype] += 1
            for t in extract_tables(entry["argument"]):
                stats["tables_accessed"][t] += 1
                stats["user_details"][user]["tables"].add(t)

        if entry["timestamp"]:
            try:
                stats["hourly_activity"][entry["timestamp"][11:13]] += 1
            except (IndexError, ValueError):
                pass

        ts = parse_ts(entry["timestamp"])

        for rule_fn in ALL_RULES:
            for alert in rule_fn(entry, ctx):
                method = alert.get("method", "regex")
                ast_sc = alert.get("ast_score", 0)
                alert["confidence"] = calc_confidence(alert["severity"],
                                                     method=method,
                                                     ast_score=ast_sc)
                alert.update({
                    "timestamp":     entry["timestamp"],
                    "thread_id":     entry["thread_id"],
                    "user":          user,
                    "query_preview": entry["argument"][:200],
                    "is_chain":      False,
                })
                alerts.append(alert)
                debug_log("rule", {"rule": alert["rule"], "user": user,
                                   "sev": alert["severity"],
                                   "conf": alert["confidence"],
                                   "method": method,
                                   "ts": entry["timestamp"]})

                chain_alerts = correlation.record(user, alert["rule"], ts)
                for ca in chain_alerts:
                    ca["confidence"] = calc_confidence(ca["severity"],
                                                      method="context")
                    ca.update({
                        "timestamp":     entry["timestamp"],
                        "thread_id":     entry["thread_id"],
                        "user":          user,
                        "query_preview": "",
                    })
                    alerts.append(ca)
                    debug_log("correlation", {"chain": ca["rule"], "user": user,
                                              "ts": entry["timestamp"]})
                    risk.add_alert(user, ca["severity"], is_chain=True)

                risk.add_alert(user, alert["severity"], is_chain=False)
                debug_log("risk", {"user": user, "delta": alert["severity"],
                                   "total": risk.scores[user]})

    stats["alerts"] = alerts
    stats["alert_summary"] = {
        sev: len([a for a in alerts if a["severity"] == sev])
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    }
    stats["chain_alerts"] = [a for a in alerts if a.get("is_chain")]
    stats["risk_scores"]  = risk.get_report()

    for u in stats["user_details"]:
        ud = stats["user_details"][u]
        ud["tables"] = sorted(ud["tables"])
        ud["types"]  = dict(ud["types"])

    return stats

def export_report(stats, filepath="dam_report.json"):
    report = {
        "generated_at": datetime.now().isoformat(),
        "summary": {
            "total_entries":  stats["total_entries"],
            "total_alerts":   len(stats["alerts"]),
            "chain_alerts":   len(stats["chain_alerts"]),
            "alert_severity": stats["alert_summary"],
        },
        "commands":        dict(stats["commands"]),
        "query_types":     dict(stats["query_types"]),
        "users":           dict(stats["users"]),
        "hourly_activity": dict(sorted(stats["hourly_activity"].items())),
        "tables_accessed": dict(stats["tables_accessed"].most_common(20)),
        "user_details":    dict(stats["user_details"]),
        "risk_scores":     stats["risk_scores"],
        "chain_alerts":    stats["chain_alerts"],
        "alerts":          stats["alerts"],
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"[FILE]  Báo cáo: {filepath}")
    return report

def print_summary(stats):
    s = stats["alert_summary"]
    print(f"\n{'═'*60}")
    print(f"  [STATS]  DAM ENGINE  –  Kết quả phân tích")
    print(f"{'═'*60}")
    print(f"  Tổng log entries : {stats['total_entries']:,}")
    print(f"  Tổng cảnh báo    : {len(stats['alerts'])}"
          f"  (trong đó {len(stats['chain_alerts'])} chain alerts)")
    print(f"    [!] CRITICAL : {s['CRITICAL']}")
    print(f"    [!] HIGH     : {s['HIGH']}")
    print(f"    [~] MEDIUM   : {s['MEDIUM']}")
    print(f"    [ ] LOW      : {s['LOW']}")

    print(f"\n  Risk Scores (top users):")
    for r in stats["risk_scores"][:6]:
        bar = "█" * min(int(r["score"] // 5), 20)
        print(f"    {r['user']:<20} {r['level']:<8} {r['score']:>6.1f}  {bar}")

    print(f"\n  Top users by entries:")
    for user, cnt in stats["users"].most_common(6):
        print(f"    {user:<22} {cnt:>6} entries")
    print(f"\n  Query types:")
    for qtype, cnt in stats["query_types"].most_common():
        print(f"    {qtype:<14} {cnt:>6}")
    print(f"{'═'*60}\n")

if __name__ == "__main__":
    import argparse as _ap
    p = _ap.ArgumentParser(description="DAM Engine v2 – Hybrid AST + Rules")
    p.add_argument("logfile", nargs="?", default="logs/audit.log")
    p.add_argument("--output", default="dam_report.json",
                   help="File output report (default: dam_report.json)")
    p.add_argument("--debug", action="store_true",
                   help="Bật debug trace → logs/debug_engine.log")
    args = p.parse_args()

    if args.debug:
        DEBUG_ENABLED = True
        os.environ["DAM_DEBUG"] = "1"
    globals()["DEBUG_ENABLED"] = os.environ.get("DAM_DEBUG", "0") == "1"
    debug_init()

    log_file = args.logfile
    print(f"[SCAN]  Đọc log: {log_file}")
    debug_log("parse", {"file": log_file})
    entries = parse_audit_log(log_file)
    print(f"  Parsed:  {len(entries):,} entries")
    debug_log("parse", {"entries": len(entries),
                        "sample": [e["argument"][:80] for e in entries[:3]]})
    stats = analyze(entries)
    debug_log("output", {"alerts": len(stats["alerts"]),
                         "chains": len(stats["chain_alerts"])})
    print_summary(stats)
    export_report(stats, args.output)
    debug_close()
    if globals().get("DEBUG_ENABLED"):
        print(f"[DBG]  Debug trace: {DEBUG_FILE}")
