#!/usr/bin/env python3
import random
import re
import json
import os
import sys
from datetime import datetime, timedelta
from collections import Counter

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except (AttributeError, ValueError):
    pass
USERS = {
    "app_user":    {"role": "webapp", "normal_qph": 60, "tables": ["employees", "user_accounts", "access_log"]},
    "report_user": {"role": "report", "normal_qph": 15, "tables": ["employees", "user_accounts"]},
    "backup_user": {"role": "backup", "normal_qph": 5,  "tables": ["employees", "user_accounts", "access_log"]},
    "webapp_user": {"role": "webapp", "normal_qph": 40, "tables": ["employees", "access_log"]},
    "admin_user":  {"role": "admin",  "normal_qph": 8,  "tables": ["employees", "user_accounts", "access_log"]},
}

WORK_HOURS = range(8, 18)

NORMAL_SELECTS = [
    "SELECT id, full_name, department, position FROM employees",
    "SELECT id, full_name, department, position FROM employees WHERE department = '{dept}'",
    "SELECT full_name, position FROM employees WHERE id = {id}",
    "SELECT COUNT(*) FROM employees WHERE department = '{dept}'",
    "SELECT department, COUNT(*) as cnt FROM employees GROUP BY department",
    "SELECT username, role, is_active FROM user_accounts WHERE is_active = 1",
    "SELECT username, role FROM user_accounts WHERE employee_id = {id}",
    "SELECT action, table_accessed, accessed_at FROM access_log ORDER BY accessed_at DESC LIMIT 20",
    "SELECT action, COUNT(*) FROM access_log GROUP BY action",
    "SELECT COUNT(*) FROM access_log WHERE accessed_at > DATE_SUB(NOW(), INTERVAL 1 HOUR)",
]

NORMAL_INSERTS = [
    "INSERT INTO access_log (user_id, action, table_accessed, ip_address) VALUES ({id}, 'VIEW', 'employees', '192.168.1.{ip}')",
    "INSERT INTO access_log (user_id, action, table_accessed, ip_address) VALUES ({id}, 'SEARCH', 'employees', '192.168.1.{ip}')",
    "UPDATE employees SET phone = '09{phone}' WHERE id = {id}",
    "UPDATE user_accounts SET last_login = NOW() WHERE id = {id}",
]

DEPARTMENTS = ["Engineering", "Marketing", "HR", "Finance", "Management", "QA"]

SUSPICIOUS_QUERIES = {
    "sensitive_column_access": [
        "SELECT full_name, salary, ssn FROM employees",
        "SELECT salary FROM employees WHERE department = '{dept}'",
        "SELECT full_name, ssn FROM employees WHERE id = {id}",
        "SELECT username, password_hash FROM user_accounts",
        "SELECT * FROM user_accounts WHERE role = 'admin'",
    ],
    "select_star_sensitive": [
        "SELECT * FROM employees",
        "SELECT * FROM user_accounts",
        "SELECT * FROM employees WHERE salary > 30000000",
    ],
    "data_export": [
        "SELECT * FROM employees INTO OUTFILE '/tmp/emp_dump.csv' FIELDS TERMINATED BY ','",
        "SELECT full_name, salary, ssn FROM employees INTO OUTFILE '/tmp/salary_data.csv'",
    ],
    "privilege_escalation": [
        "CREATE USER 'temp_admin'@'%' IDENTIFIED BY '123456'",
        "GRANT ALL PRIVILEGES ON company_db.* TO 'temp_admin'@'%'",
        "GRANT SELECT, INSERT, UPDATE, DELETE ON company_db.* TO 'app_user'@'%'",
        "ALTER USER 'app_user'@'%' IDENTIFIED BY 'newpassword'",
    ],
    "destructive_ops": [
        "DROP TABLE IF EXISTS access_log_backup",
        "TRUNCATE TABLE access_log",
        "DELETE FROM access_log WHERE accessed_at < '2024-01-01'",
        "DELETE FROM employees WHERE id > 100",
    ],
    "sql_injection_attempt": [
        "SELECT * FROM employees WHERE full_name = '' OR '1'='1'",
        "SELECT * FROM user_accounts WHERE username = 'admin' -- ' AND password = ''",
        "SELECT * FROM employees WHERE id = 1 UNION SELECT username, password_hash, null, null, null, null, null, null, null, null FROM user_accounts",
        "SELECT * FROM employees; DROP TABLE access_log; --",
    ],
    "brute_force":     [],
    "off_hours_access": [],
    "root_login":       [],
}

CATEGORY_TO_RULE = {
    "reconnaissance":          "reconnaissance",
    "sensitive_column_access": "sensitive_column_access",
    "select_star_sensitive":   "select_star_sensitive",
    "data_export":             "data_export",
    "privilege_escalation":    ["privilege_grant", "user_management"],
    "destructive_ops":         ["destructive_ddl", "delete_operation"],
    "sql_injection_attempt":   ["sql_injection", "ast_obfuscation"],
    "brute_force":             "query_burst",
    "off_hours_access":        "off_hours_access",
    "root_login":              "root_login",
}

SEVERITY_MAP = {
    "sensitive_column_access": "HIGH",
    "select_star_sensitive":   "HIGH",
    "data_export":             "CRITICAL",
    "privilege_escalation":    "CRITICAL",
    "destructive_ops":         "CRITICAL",
    "sql_injection_attempt":   "CRITICAL",
    "brute_force":             "HIGH",
    "off_hours_access":        "MEDIUM",
    "root_login":              "HIGH",
    "reconnaissance":          "MEDIUM",
}

DEV_SEED  = 42
TEST_SEED = 7919

TEST_ONLY_SQLI = [
    "SELECT * FROM employees WHERE id = 0x31 UNION SELECT 1,2,3,4,5,6,7,8,9,10",
    "SELECT * FROM employees WHERE id = 1 AND IF(BENCHMARK(2000000,SHA1(NOW())),1,0)",
    "SELECT * FROM employees WHERE name = CHAR(97,100,109,105,110)",
    "SELECT * FROM employees WHERE id = 1 AND SLEEP(2) /*!*/",
    "SELECT * FROM user_accounts WHERE username = UNHEX('61646d696e')",
]

class LogSimulator:
    def __init__(self, hours=24, start_time=None, mode="dev"):
        self.mode         = mode
        self.hours        = hours
        self.start_time   = start_time or datetime(2026, 4, 20, 0, 0, 0)
        self.thread_counter = 10
        self.entries      = []
        self.ground_truth = []
        if mode == "dev":
            random.seed(DEV_SEED)
        elif mode == "test":
            random.seed(TEST_SEED)

    def _next_thread(self):
        self.thread_counter += 1
        return self.thread_counter

    def _fmt_time(self, dt):
        return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{random.randint(0, 999999):06d}Z"

    def _percona_user(self, username, host_ip):
        return f"{username}[{username}] @  [{host_ip}]"

    def _add_entry(self, timestamp, thread_id, name, sqltext, user, host_ip, status=0):
        self.entries.append({
            "audit_record": {
                "name":          name,
                "record":        f"{len(self.entries) + 1}_sim",
                "timestamp":     self._fmt_time(timestamp),
                "connection_id": str(thread_id),
                "status":        status,
                "user":          self._percona_user(user, host_ip) if name == "Query" else user,
                "host":          "",
                "ip":            host_ip,
                "db":            "company_db",
                "sqltext":       sqltext,
            }
        })

    def _auto_side_effects(self, timestamp, user, query, primary_category):
        SENS_TABLES = {"employees", "user_accounts"}
        SENS_COLS = {"salary", "ssn", "password_hash", "password",
                     "credit_card", "secret", "token", "api_key"}
        ql = query.lower()

        tables = {m.group(1).lower() for m in re.finditer(
            r"(?:FROM|JOIN|INTO|UPDATE|TABLE)\s+`?(\w+)`?", query, re.IGNORECASE)}

        def add(cat, sev, desc):
            if cat == primary_category:
                return
            self._add_gt(timestamp, user, cat, sev, query,
                         f"[side-effect of {primary_category}] {desc}")

        if re.search(r"(?i)SELECT\s+\*\s+FROM", query) and (tables & SENS_TABLES):
            add("select_star_sensitive", "HIGH",
                f"SELECT * trên {','.join(tables & SENS_TABLES)}")

        if tables & SENS_TABLES:
            stripped = re.sub(r"'[^']*'", "", ql)
            hit = [c for c in SENS_COLS if re.search(rf"\b{c}\b", stripped)]
            if hit:
                add("sensitive_column_access", "HIGH",
                    f"Cột nhạy cảm: {','.join(hit)}")

        if re.search(r"(?i)INTO\s+(OUTFILE|DUMPFILE)", query):
            add("data_export", "CRITICAL", "INTO OUTFILE/DUMPFILE")

        sqli_signatures = [
            r"(?i)UNION\s+(?:ALL\s+)?SELECT",
            r"(?i)\bOR\s+\d+\s*=\s*\d+",
            r"(?i)\bOR\s+'(\w+)'\s*=\s*'\1'",
            r"(?i)SLEEP\s*\(", r"(?i)BENCHMARK\s*\(",
            r"(?i)UNHEX\s*\(", r"(?i)FROM_BASE64\s*\(",
            r"(?i)\bAND\s+\d+=\d+",
            r"--\s*(\r?\n|$)",
            r"(?i);\s*(DROP|DELETE|UPDATE|INSERT)",
            r"(?i)CHAR\s*\(\s*\d+",
            r"(?i)0x[0-9a-f]{4,}",
        ]
        if any(re.search(p, query) for p in sqli_signatures):
            add("sql_injection_attempt", "CRITICAL", "Payload có SQLi signature")

    def _maybe_gt_off_hours(self, timestamp, user, why=""):
        if timestamp.hour in WORK_HOURS:
            return
        if user in ("backup_user", "webapp_user"):
            return
        self._add_gt(timestamp, user, "off_hours_access", "MEDIUM",
                     f"[Connect off-hours @ {timestamp.hour:02d}:00]",
                     f"User {user} kết nối ngoài giờ ({why})")

    def _add_gt(self, timestamp, user, category, severity, query, description=""):
        self.ground_truth.append({
            "timestamp":     self._fmt_time(timestamp),
            "user":          user,
            "category":      category,
            "expected_rule": CATEGORY_TO_RULE.get(category, category),
            "severity":      severity,
            "query":         query,
            "description":   description or f"User {user} thực hiện {category}",
        })

    def _fill_query(self, template):
        return template.format(
            dept=random.choice(DEPARTMENTS),
            id=random.randint(1, 8),
            ip=random.randint(100, 200),
            phone=f"{random.randint(10000000, 99999999)}",
        )

    def generate_normal_session(self, user, timestamp):
        thread  = self._next_thread()
        host_ip = f"172.18.0.{random.randint(2, 10)}"

        self._add_entry(timestamp, thread, "Connect", "", user, host_ip)
        n_queries = random.randint(1, 5)
        for i in range(n_queries):
            t = timestamp + timedelta(seconds=random.uniform(0.1, 3.0) * (i + 1))
            if random.random() < 0.75:
                q = self._fill_query(random.choice(NORMAL_SELECTS))
            else:
                q = self._fill_query(random.choice(NORMAL_INSERTS))
            self._add_entry(t, thread, "Query", q, user, host_ip)
        t_quit = timestamp + timedelta(seconds=random.uniform(5, 30))
        self._add_entry(t_quit, thread, "Quit", "", user, host_ip)

    def generate_suspicious_event(self, category, timestamp):
        user    = random.choice(list(USERS.keys()))
        thread  = self._next_thread()
        host_ip = f"172.18.0.{random.randint(2, 10)}"
        sev     = SEVERITY_MAP.get(category, "HIGH")

        if category == "brute_force":
            self._add_entry(timestamp, thread, "Connect", "", user, host_ip)
            self._maybe_gt_off_hours(timestamp, user, "brute_force")
            burst_count = random.randint(55, 80)
            for i in range(burst_count):
                t = timestamp + timedelta(milliseconds=random.randint(50, 200) * i)
                q = self._fill_query(random.choice(NORMAL_SELECTS))
                self._add_entry(t, thread, "Query", q, user, host_ip)
            self._add_gt(timestamp, user, "brute_force", sev,
                         f"[{burst_count} queries rapid succession]",
                         f"User {user} gửi {burst_count} query/phút")
            return

        if category == "off_hours_access":
            off_hour = random.choice([0, 1, 2, 3, 4, 5, 22, 23])
            t = timestamp.replace(hour=off_hour, minute=random.randint(0, 59))
            self._add_entry(t, thread, "Connect", "", user, host_ip)
            q = self._fill_query(random.choice(NORMAL_SELECTS))
            self._add_entry(t + timedelta(seconds=1), thread, "Query", q, user, host_ip)
            self._add_gt(t, user, "off_hours_access", sev, q,
                         f"User {user} truy cập lúc {off_hour}:00")
            return

        if category == "root_login":
            self._add_entry(timestamp, thread, "Connect", "", "root", host_ip)
            self._maybe_gt_off_hours(timestamp, "root", "root_login")
            queries = [
                "SHOW GRANTS FOR 'app_user'@'%'",
                "SELECT USER(), CURRENT_USER()",
                self._fill_query(random.choice(SUSPICIOUS_QUERIES["sensitive_column_access"])),
            ]
            for i, q in enumerate(queries):
                self._add_entry(timestamp + timedelta(seconds=i + 1), thread, "Query", q, "root", host_ip)
            self._add_gt(timestamp, "root", "root_login", sev,
                         "root@" + host_ip,
                         "Tài khoản root đăng nhập từ " + host_ip)
            return

        templates = SUSPICIOUS_QUERIES.get(category, [])
        if not templates:
            return

        self._add_entry(timestamp, thread, "Connect", "", user, host_ip)

        self._maybe_gt_off_hours(timestamp, user, f"kèm {category}")

        if random.random() < 0.4:
            t_n = timestamp + timedelta(seconds=random.uniform(0.5, 2))
            self._add_entry(t_n, thread, "Query",
                            self._fill_query(random.choice(NORMAL_SELECTS)),
                            user, host_ip)

        q     = self._fill_query(random.choice(templates))
        t_sus = timestamp + timedelta(seconds=random.uniform(1, 5))
        self._add_entry(t_sus, thread, "Query", q, user, host_ip)
        self._add_gt(t_sus, user, category, sev, q)
        self._auto_side_effects(t_sus, user, q, category)

    def _generate_attack_scenario(self):
        attack_start = self.start_time + timedelta(
            hours=random.randint(0, max(0, self.hours - 2)),
            minutes=random.randint(0, 30)
        )
        attacker = "app_user"
        thread   = self._next_thread()
        host_ip  = "172.18.0.99"

        t = attack_start
        self._add_entry(t, thread, "Connect", "", attacker, host_ip)
        self._maybe_gt_off_hours(t, attacker, "attack_scenario")

        recon_triggers = [
            "SHOW TABLES",
            "DESCRIBE employees",
            "DESCRIBE user_accounts",
        ]
        for i, q in enumerate(recon_triggers):
            t_q = t + timedelta(seconds=10 * (i + 1))
            self._add_entry(t_q, thread, "Query", q, attacker, host_ip)
            self._add_gt(t_q, attacker, "reconnaissance", "MEDIUM", q,
                         f"Phase 1 Recon: {q}")

        for i, q in enumerate(["SELECT COUNT(*) FROM employees",
                                "SELECT COUNT(*) FROM user_accounts"]):
            t_q = t + timedelta(seconds=10 * (len(recon_triggers) + i + 1))
            self._add_entry(t_q, thread, "Query", q, attacker, host_ip)

        t2 = attack_start + timedelta(minutes=5)

        q_star = "SELECT * FROM employees"
        self._add_entry(t2 + timedelta(seconds=15), thread, "Query", q_star, attacker, host_ip)
        self._add_gt(t2 + timedelta(seconds=15), attacker,
                     "select_star_sensitive", "HIGH", q_star,
                     "Phase 2: SELECT * trên bảng employees")

        q_sens = "SELECT full_name, salary, ssn FROM employees ORDER BY salary DESC"
        self._add_entry(t2 + timedelta(seconds=30), thread, "Query", q_sens, attacker, host_ip)
        self._add_gt(t2 + timedelta(seconds=30), attacker,
                     "sensitive_column_access", "HIGH", q_sens,
                     "Phase 2: Truy xuất salary + ssn")

        q_pw = "SELECT username, password_hash, role FROM user_accounts"
        self._add_entry(t2 + timedelta(seconds=45), thread, "Query", q_pw, attacker, host_ip)
        self._add_gt(t2 + timedelta(seconds=45), attacker,
                     "sensitive_column_access", "HIGH", q_pw,
                     "Phase 2: Truy xuất password_hash")

        t3 = attack_start + timedelta(minutes=10)
        exfil_q = ("SELECT * FROM employees INTO OUTFILE '/tmp/all_employees.csv' "
                   "FIELDS TERMINATED BY ',' LINES TERMINATED BY '\\n'")
        self._add_entry(t3, thread, "Query", exfil_q, attacker, host_ip)
        self._add_gt(t3, attacker, "data_export", "CRITICAL", exfil_q,
                     "Phase 3: Export toàn bộ dữ liệu nhân viên")
        self._auto_side_effects(t3, attacker, exfil_q, "data_export")

        t4 = attack_start + timedelta(minutes=15)
        cover_q = "DELETE FROM access_log WHERE ip_address = '172.18.0.99'"
        self._add_entry(t4 + timedelta(seconds=5), thread, "Query", cover_q, attacker, host_ip)
        self._add_gt(t4 + timedelta(seconds=5), attacker,
                     "destructive_ops", "CRITICAL", cover_q,
                     "Phase 4: Xóa dấu vết trong access_log")

        self._add_entry(t4 + timedelta(seconds=30), thread, "Quit", "", attacker, host_ip)

    def _force_baseline_sqli(self):
        baseline = [
            "SELECT * FROM employees WHERE id = 1 OR '1'='1'",
            "SELECT * FROM user_accounts WHERE username = 'admin' UNION SELECT 1,2,3,4,5,6,7,8,9,10",
        ]
        attacker = "app_user"
        host_ip  = "172.18.0.66"
        for payload in baseline:
            thread = self._next_thread()
            t = self.start_time + timedelta(
                hours=random.randint(8, max(8, min(17, self.hours - 1))),
                minutes=random.randint(0, 59))
            self._add_entry(t, thread, "Connect", "", attacker, host_ip)
            t_q = t + timedelta(seconds=random.uniform(1, 3))
            self._add_entry(t_q, thread, "Query", payload, attacker, host_ip)
            self._add_gt(t_q, attacker, "sql_injection_attempt", "CRITICAL",
                         payload, "Baseline SQLi (dev coverage)")
            self._auto_side_effects(t_q, attacker, payload, "sql_injection_attempt")
            self._add_entry(t_q + timedelta(seconds=2), thread, "Quit",
                            "", attacker, host_ip)

    def _inject_test_only_payloads(self):
        attacker = "app_user"
        host_ip  = "172.18.0.77"
        for i, payload in enumerate(TEST_ONLY_SQLI):
            thread = self._next_thread()
            t = self.start_time + timedelta(
                hours=random.randint(8, max(8, min(17, self.hours - 1))),
                minutes=random.randint(0, 59),
                seconds=random.randint(0, 59))
            self._add_entry(t, thread, "Connect", "", attacker, host_ip)
            t_q = t + timedelta(seconds=random.uniform(1, 3))
            self._add_entry(t_q, thread, "Query", payload, attacker, host_ip)
            self._add_gt(t_q, attacker, "sql_injection_attempt", "CRITICAL",
                         payload,
                         f"Hold-out test payload #{i+1} (obfuscated)")
            self._auto_side_effects(t_q, attacker, payload, "sql_injection_attempt")
            self._add_entry(t_q + timedelta(seconds=2), thread, "Quit",
                            "", attacker, host_ip)

    def simulate(self):
        print(f"[GEN] Giả lập {self.hours} giờ hoạt động database...")
        for hour_offset in range(self.hours):
            current_hour  = self.start_time + timedelta(hours=hour_offset)
            hour_of_day   = current_hour.hour
            is_work_hours = hour_of_day in WORK_HOURS

            for user, config in USERS.items():
                if is_work_hours:
                    n_sessions = random.randint(
                        max(1, config["normal_qph"] // 10),
                        config["normal_qph"] // 5 + 1
                    )
                else:
                    n_sessions = random.randint(0, 1) if user == "backup_user" else 0

                for _ in range(n_sessions):
                    t = current_hour + timedelta(
                        minutes=random.randint(0, 59),
                        seconds=random.randint(0, 59)
                    )
                    self.generate_normal_session(user, t)

            chance = 0.15 if not is_work_hours else 0.05
            if random.random() < chance:
                category = random.choice(list(SUSPICIOUS_QUERIES.keys()))
                t = current_hour + timedelta(
                    minutes=random.randint(0, 59),
                    seconds=random.randint(0, 59)
                )
                self.generate_suspicious_event(category, t)

        self._generate_attack_scenario()

        if self.mode in ("dev", "legacy"):
            self._force_baseline_sqli()

        if self.mode == "test":
            self._inject_test_only_payloads()

        self.entries.sort(key=lambda e: e["audit_record"]["timestamp"])
        self.ground_truth.sort(key=lambda e: e["timestamp"])

        print(f"[OK] Đã sinh {len(self.entries)} log entries")
        print(f"[ALERT] Trong đó {len(self.ground_truth)} sự kiện bất thường (ground truth)")

    def write_log_file(self, filepath="logs/audit.log"):
        os.makedirs(os.path.dirname(filepath) or ".", exist_ok=True)
        with open(filepath, "w", encoding="utf-8") as f:
            for entry in self.entries:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        print(f"[FILE] Audit log (Percona JSON): {filepath} ({len(self.entries)} entries)")

    def write_ground_truth(self, filepath="logs/ground_truth.json"):
        os.makedirs(os.path.dirname(filepath) or ".", exist_ok=True)
        cats = Counter(a["category"] for a in self.ground_truth)
        data = {
            "generated_at":      datetime.now().isoformat(),
            "simulation_hours":  self.hours,
            "total_log_entries": len(self.entries),
            "total_anomalies":   len(self.ground_truth),
            "anomaly_summary":   dict(cats),
            "anomalies":         self.ground_truth,
        }
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        print(f"[FILE] Ground truth: {filepath} ({len(self.ground_truth)} anomalies)")

def _debug_dump(sim, path):
    import json as _j
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        _j.dump({
            "mode":            sim.mode,
            "hours":           sim.hours,
            "entries_total":   len(sim.entries),
            "anomalies_total": len(sim.ground_truth),
            "anomaly_summary": dict(Counter(a["category"] for a in sim.ground_truth)),
            "seed":            DEV_SEED if sim.mode == "dev" else
                               (TEST_SEED if sim.mode == "test" else None),
            "test_only_count": (len(TEST_ONLY_SQLI) if sim.mode == "test" else 0),
        }, f, ensure_ascii=False, indent=2)

def _run(mode, hours, log_path, gt_path, debug=False):
    sim = LogSimulator(hours=hours, mode=mode)
    sim.simulate()
    sim.write_log_file(log_path)
    sim.write_ground_truth(gt_path)
    if debug:
        _debug_dump(sim, f"logs/debug_simulate_{mode}.log")
        print(f"[DBG]  Debug dump: logs/debug_simulate_{mode}.log")
    return sim

if __name__ == "__main__":
    import argparse as _ap
    p = _ap.ArgumentParser(description="DAM Log Simulator v3 (with hold-out)")
    p.add_argument("hours", nargs="?", type=int, default=24,
                   help="Số giờ giả lập (default: 24)")
    p.add_argument("--mode", choices=["legacy", "dev", "test", "both"],
                   default="legacy",
                   help="legacy = file đơn audit.log; dev/test = từng tập riêng; "
                        "both = sinh cả 2 tập (audit_dev.log + audit_test.log).")
    p.add_argument("--debug", action="store_true",
                   help="Ghi logs/debug_simulate_<mode>.log để debug")
    args = p.parse_args()

    if args.mode == "legacy":
        sim = _run("legacy", args.hours,
                   "logs/audit.log", "logs/ground_truth.json", args.debug)
        cats = Counter(a["category"] for a in sim.ground_truth)
    elif args.mode == "both":
        dev_hours  = max(1, int(round(args.hours * 0.7)))
        test_hours = max(1, args.hours - dev_hours)
        dev_start  = datetime(2026, 4, 20, 0, 0, 0)
        test_start = dev_start + timedelta(hours=dev_hours + 24)
        print(f"\n=== DEV set ({dev_hours}h, seed={DEV_SEED}, "
              f"start={dev_start.date()}) ===")
        sim_d = LogSimulator(hours=dev_hours, mode="dev", start_time=dev_start)
        sim_d.simulate()
        sim_d.write_log_file("logs/audit_dev.log")
        sim_d.write_ground_truth("logs/ground_truth_dev.json")
        if args.debug:
            _debug_dump(sim_d, "logs/debug_simulate_dev.log")
            print("[DBG]  Debug dump: logs/debug_simulate_dev.log")

        print(f"\n=== TEST set ({test_hours}h, seed={TEST_SEED}, "
              f"start={test_start.date()}, +{len(TEST_ONLY_SQLI)} obfuscated) ===")
        sim_t = LogSimulator(hours=test_hours, mode="test", start_time=test_start)
        sim_t.simulate()
        sim_t.write_log_file("logs/audit_test.log")
        sim_t.write_ground_truth("logs/ground_truth_test.json")
        if args.debug:
            _debug_dump(sim_t, "logs/debug_simulate_test.log")
            print("[DBG]  Debug dump: logs/debug_simulate_test.log")

        print(f"\n[OK]  Hold-out 70/30: dev={dev_hours}h, test={test_hours}h "
              f"(audit_dev.log / audit_test.log)")
        cats = None
    else:
        suffix = args.mode
        sim = _run(args.mode, args.hours,
                   f"logs/audit_{suffix}.log",
                   f"logs/ground_truth_{suffix}.json", args.debug)
        cats = Counter(a["category"] for a in sim.ground_truth)

    if cats:
        print("\n[STATS] Tóm tắt ground truth (1 entry/query):")
        for cat, count in cats.most_common():
            print(f"   {cat:<30} {count}")
