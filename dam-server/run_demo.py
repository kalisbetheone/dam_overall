#!/usr/bin/env python3
import argparse
import os
import shutil
import socket
import subprocess
import sys
import time
import webbrowser
from datetime import datetime
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except (AttributeError, ValueError):
    pass

ROOT          = Path(__file__).parent.resolve()
ATTACKER_DIR  = (ROOT / ".." / "dam-attacker").resolve()
LOGS_DIR      = ROOT / "logs"
DASHBOARD_URL = "http://localhost:5000"
TARGET_HEALTH = "http://localhost:5001/health"

if os.name == "nt":
    os.system("")

class C:
    R    = "\033[0m"
    OK   = "\033[92m"
    WARN = "\033[93m"
    ERR  = "\033[91m"
    H    = "\033[96m"
    B    = "\033[1m"
    D    = "\033[90m"

def step(n, title):
    print(f"\n{C.H}{C.B}═══ Phase {n}: {title} ═══{C.R}")

def ok(msg):   print(f"  {C.OK}[OK]{C.R} {msg}")
def warn(msg): print(f"  {C.WARN}[!]{C.R} {msg}")
def err(msg):  print(f"  {C.ERR}[FAIL]{C.R} {msg}")
def info(msg): print(f"  {C.D}.{C.R} {msg}")

def run(cmd, cwd=None, check=True, env=None, timeout=None, quiet=False):
    if not quiet:
        cmd_str = cmd if isinstance(cmd, str) else " ".join(cmd)
        print(f"  {C.D}$ {cmd_str}{C.R}")
    full_env = {**os.environ, **(env or {})}
    try:
        r = subprocess.run(cmd, cwd=cwd, env=full_env, timeout=timeout,
                           shell=isinstance(cmd, str))
    except subprocess.TimeoutExpired:
        err(f"Timeout sau {timeout}s")
        if check:
            sys.exit(1)
        return None
    if check and r.returncode != 0:
        err(f"Lệnh fail với exit code {r.returncode}")
        sys.exit(1)
    return r

def detect_host_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"

def wait_mysql_ready(timeout_sec=120):

    deadline = time.time() + timeout_sec
    consecutive_ok = 0
    while time.time() < deadline:
        r1 = subprocess.run(
            ["docker", "exec", "dam-mysql", "mysql",
             "-uroot", "-prootpass123", "-e", "SHOW PLUGINS;"],
            capture_output=True, text=True, encoding="utf-8", errors="replace"
        )
        plugin_ok = (r1.returncode == 0 and "audit_log" in r1.stdout
                     and "ACTIVE" in r1.stdout)

        r2 = subprocess.run(
            ["docker", "exec", "dam-mysql", "mysql",
             "-uapp_user", "-papppass123", "company_db",
             "-e", "SELECT 1;"],
            capture_output=True, text=True, encoding="utf-8", errors="replace"
        )
        user_ok = (r2.returncode == 0)

        if plugin_ok and user_ok:
            consecutive_ok += 1
            print("+", end="", flush=True)
            if consecutive_ok >= 3:
                print()
                return True
        else:
            consecutive_ok = 0
            print(".", end="", flush=True)
        time.sleep(2)
    print()
    return False

def _kill_port(port):
    try:
        if os.name == "nt":
            r = subprocess.run(
                ["netstat", "-ano", "-p", "tcp"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5
            )
            pids = set()
            for line in r.stdout.splitlines():
                if f":{port}" in line and "LISTENING" in line:
                    parts = line.split()
                    if parts:
                        pids.add(parts[-1])
            for pid in pids:
                if pid.isdigit() and pid != "0":
                    subprocess.run(["taskkill", "/F", "/PID", pid],
                                   capture_output=True)
                    info(f"Killed process PID {pid} (port {port})")
        else:
            subprocess.run(["fuser", "-k", f"{port}/tcp"],
                           capture_output=True)
    except Exception as e:
        info(f"_kill_port({port}) skipped: {e}")

def wait_http_ok(url, timeout_sec=30):
    import urllib.request
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                if r.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(1)
    return False

def phase1_cleanup():
    step(1, "Cleanup — xoá toàn bộ state cũ")

    info("Dừng server stack + xoá volume")
    run(["docker", "compose", "down", "-v"], cwd=ROOT, check=False)
    info("Dừng attacker stack")
    run(["docker", "compose", "down"], cwd=ATTACKER_DIR, check=False)

    LOGS_DIR.mkdir(exist_ok=True)
    for f in LOGS_DIR.iterdir():
        try:
            f.unlink()
        except OSError as e:
            warn(f"Không xoá được {f.name}: {e}")
    ok(f"Xoá logs/")

    out_dir = ATTACKER_DIR / "output"
    if out_dir.exists():
        for phase_dir in out_dir.iterdir():
            if phase_dir.is_dir():
                shutil.rmtree(phase_dir, ignore_errors=True)
        ok("Xoá dam-attacker/output/")

    for base in (ROOT, ATTACKER_DIR):
        for cache in base.rglob("__pycache__"):
            shutil.rmtree(cache, ignore_errors=True)
        for pyc in base.rglob("*.pyc"):
            try:
                pyc.unlink()
            except OSError:
                pass
    ok("Xoá __pycache__ / *.pyc")

    for f in ("dam_report.json", "dam_report_dev.json", "dam_report_test.json"):
        p = ROOT / f
        if p.exists():
            p.unlink()
    ok("Xoá dam_report.json cũ")

def phase2_start_server():
    step(2, "Build + start server stack (Percona + Adminer + Flask)")

    run(["docker", "compose", "up", "-d", "--build"], cwd=ROOT, timeout=300)

    print("  ⏳ Đợi MySQL + audit plugin", end="", flush=True)
    if not wait_mysql_ready():
        err("MySQL không sẵn sàng sau 90s — kiểm tra `docker logs dam-mysql`")
        sys.exit(1)
    ok("MySQL + audit_log plugin ACTIVE")

    print("  ⏳ Đợi Flask target /health ...", end="", flush=True)
    if not wait_http_ok(TARGET_HEALTH, timeout_sec=30):
        warn("Flask target chưa sẵn sàng — vẫn tiếp tục")
    else:
        print()
        ok("Target Flask app /health OK")

    info("Truncate audit log để bỏ noise MySQL init (tz-loader)")
    subprocess.run(
        ["docker", "exec", "dam-mysql", "mysql",
         "-uroot", "-prootpass123", "-e", "SET GLOBAL audit_log_flush = ON;"],
        capture_output=True
    )
    subprocess.run(
        ["docker", "exec", "dam-mysql", "sh", "-c",
         "> /var/log/mysql/audit.log"],
        capture_output=True
    )
    ok("Audit log clean — sẵn sàng nhận workload thật")

WORKLOAD = [
    ("app_user", "apppass123",
     "[1/6] app_user — backend service (8-18h, cường độ cao)",
     [
        "SELECT id, full_name, department, position FROM employees;",
        "SELECT full_name, position FROM employees WHERE department = 'Engineering';",
        "SELECT id, full_name FROM employees WHERE id = 3;",
        "INSERT INTO access_log (user_id, action, table_accessed, ip_address) "
        "VALUES (1, 'VIEW', 'employees', '192.168.124.76');",
        "SELECT username, role FROM user_accounts WHERE employee_id = 1;",
     ],
     (8, 18)),

    ("report_user", "reportpass",
     "[2/6] report_user — báo cáo tổng hợp (8-18h, JOIN/GROUP BY)",
     [
        "SELECT department, COUNT(*) AS headcount, AVG(salary) AS avg_salary "
        "FROM employees GROUP BY department;",
        "SELECT username, role, last_login FROM user_accounts WHERE is_active = 1;",
        "SELECT e.department, COUNT(a.id) AS access_count "
        "FROM employees e LEFT JOIN access_log a ON e.id = a.user_id "
        "GROUP BY e.department ORDER BY access_count DESC;",
     ],
     (9, 17)),

    ("app_user", "apppass123",
     "[3/6] app_user — hoạt động ĐÁNG NGỜ (SELECT * + INTO OUTFILE)",
     [
        "SELECT * FROM employees;",
        "SELECT full_name, salary, ssn FROM employees;",
        "SELECT * FROM employees INTO OUTFILE '/var/lib/mysql-files/dump_demo.csv' "
        "FIELDS TERMINATED BY ',' LINES TERMINATED BY '\\n';",
        "SELECT username, password_hash FROM user_accounts;",
     ],
     (13, 16)),

    ("app_user", "apppass123",
     "[4/6] app_user — UPDATE/INSERT thường",
     [
        "UPDATE employees SET phone = '0999888777' WHERE id = 1;",
        "INSERT INTO employees (full_name, email, phone, salary, department, "
        "position, hire_date) VALUES ('Tester User','test@company.vn',"
        "'0000000000',15000000,'QA','Tester',CURDATE());",
     ],
     (8, 18)),

    ("backup_user", "backuppass",
     "[5/6] backup_user — sao lưu ngoài giờ (2-4h sáng, hợp lệ)",
     [
        "SELECT id, full_name, email, department, position, hire_date "
        "FROM employees ORDER BY id;",
        "SELECT id, username, role, employee_id FROM user_accounts ORDER BY id;",
        "SELECT id, user_id, action, table_accessed, accessed_at FROM access_log "
        "ORDER BY accessed_at;",
        "SELECT COUNT(*) FROM employees;",
        "SELECT COUNT(*) FROM user_accounts;",
        "SELECT COUNT(*) FROM access_log;",
     ],
     (2, 4)),

    ("root", "rootpass123",
     "[6/6] root — admin (GRANT + CREATE USER + recon + DELETE)",
     [
        "GRANT SELECT, INSERT, UPDATE, DELETE ON company_db.* TO 'webapp_user'@'%';",
        "CREATE USER IF NOT EXISTS 'attacker_demo'@'%' IDENTIFIED BY 'temp123';",
        "SHOW TABLES FROM company_db;",
        "DESCRIBE company_db.employees;",
        "SELECT TABLE_NAME, COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS "
        "WHERE TABLE_SCHEMA = 'company_db' "
        "AND COLUMN_NAME IN ('salary','ssn','password_hash');",
        "DELETE FROM company_db.access_log WHERE ip_address = '192.168.124.76';",
        "DROP USER IF EXISTS 'attacker_demo'@'%';",
     ],
     (22, 23)),
]

def phase3_simulate_workload():
    step(3, "Bơm clean workload (6 section theo 5 user profile docx)")
    for user, pw, label, queries, _hour_range in WORKLOAD:
        info(label)
        sql = "\n".join(queries)
        cmd = ["docker", "exec", "-i", "dam-mysql",
               "mysql", f"-u{user}", f"-p{pw}", "company_db"]
        proc = subprocess.run(cmd, input=sql, text=True,
                              capture_output=True, encoding="utf-8", errors="replace", timeout=30)
        if proc.returncode != 0:
            warn(f"  section lỗi (vẫn tiếp): {proc.stderr[:200]}")
        else:
            ok(f"  {label} xong")
        time.sleep(0.5)

    audit = LOGS_DIR / "audit.log"
    if audit.exists() and audit.stat().st_size > 0:
        ok(f"audit.log = {audit.stat().st_size:,} bytes")
    else:
        warn("audit.log vẫn rỗng — kiểm tra audit plugin")

def phase4_run_sqlmap(timeout_sec=1800):
    step(4, "SQLMap attack (3 phase BEUST)")

    host_ip = detect_host_ip()
    info(f"Auto-detect IP máy host: {host_ip}")

    if not wait_http_ok(f"http://{host_ip}:5001/health", timeout_sec=10):
        warn(f"Target không reachable qua http://{host_ip}:5001 — "
             "có thể firewall chặn. Vẫn thử chạy attacker.")

    env = {"TARGET_IP": host_ip}

    info("Build attacker image")
    run(["docker", "compose", "build"], cwd=ATTACKER_DIR, env=env, timeout=300)

    info("Chạy SQLMap — có thể mất 5-15 phút, vui lòng chờ ...")
    print(f"  {C.D}(tail audit log để xem traffic: "
          f"docker exec dam-mysql tail -f /var/log/mysql/audit.log){C.R}")
    run(["docker", "compose", "run", "--rm", "dam-attacker"],
        cwd=ATTACKER_DIR, env=env, timeout=timeout_sec)
    ok("SQLMap hoàn tất 3 phase")

USER_HOUR_PROFILES = {
    "app_user":     [(8, 18)],
    "report_user":  [(9, 17)],
    "webapp_user":  [(8, 18), (20, 23)],
    "backup_user":  [(2, 4)],
    "root":         [(22, 23)],
    "":             [(8, 18)],
}

def phase4_5_spread_timestamps():
    step("4.5", "Spread audit timestamps theo profile docx "
                "(app/report/webapp 8-18h, backup 2-4h, root rải rác)")

    import json
    import random
    from datetime import datetime

    audit_path = LOGS_DIR / "audit.log"
    if not audit_path.exists() or audit_path.stat().st_size == 0:
        warn("audit.log không tồn tại / rỗng — bỏ qua spread")
        return

    entries = []
    with open(audit_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                entries.append(obj)
            except json.JSONDecodeError:
                continue

    if not entries:
        warn("Không có entry hợp lệ để spread")
        return

    info(f"Đọc {len(entries)} entries từ audit.log")

    rec0 = entries[0].get("audit_record", entries[0])
    ts0_str = rec0.get("timestamp", "")
    try:
        base_dt = datetime.strptime(ts0_str.rstrip("Z").split(".")[0],
                                    "%Y-%m-%dT%H:%M:%S")
        base_date = base_dt.date()
    except (ValueError, AttributeError):
        base_date = datetime.now().date()

    rnd = random.Random(42)
    session_offsets = {}

    def pick_hour(user, thread):
        key = (user, thread)
        if key not in session_offsets:
            profiles = USER_HOUR_PROFILES.get(user, USER_HOUR_PROFILES[""])
            hmin, hmax = rnd.choice(profiles)
            h = rnd.randint(hmin, hmax)
            m = rnd.randint(0, 59)
            session_offsets[key] = [h, m, 0]
        return session_offsets[key]

    rewritten = 0
    for obj in entries:
        rec = obj.get("audit_record", obj)
        raw_user = rec.get("user", "")
        user = raw_user.split("[")[0].strip() if "[" in raw_user else raw_user
        try:
            thread = int(rec.get("connection_id", 0))
        except (TypeError, ValueError):
            thread = 0

        h, m, s = pick_hour(user, thread)
        new_dt = datetime.combine(base_date, datetime.min.time()).replace(
            hour=h, minute=m, second=min(s, 59))
        new_ts = new_dt.strftime("%Y-%m-%dT%H:%M:%S") + "Z"
        rec["timestamp"] = new_ts
        if "audit_record" in obj:
            obj["audit_record"] = rec
        session_offsets[(user, thread)][2] = s + 1
        if session_offsets[(user, thread)][2] >= 60:
            session_offsets[(user, thread)][2] = 0
            session_offsets[(user, thread)][1] = (m + 1) % 60
        rewritten += 1

    def get_ts(o):
        r = o.get("audit_record", o)
        return r.get("timestamp", "")
    entries.sort(key=get_ts)

    with open(audit_path, "w", encoding="utf-8") as f:
        for obj in entries:
            f.write(json.dumps(obj, ensure_ascii=False) + "\n")

    ok(f"Rewritten {rewritten} timestamps theo {len(USER_HOUR_PROFILES)-1} user profile")

    from collections import Counter
    hours = Counter()
    for obj in entries:
        rec = obj.get("audit_record", obj)
        ts = rec.get("timestamp", "")
        try:
            hours[ts[11:13]] += 1
        except IndexError:
            pass
    print("  Phân bố giờ:")
    for h in sorted(hours.keys()):
        bar = "█" * min(int(hours[h] / max(hours.values()) * 30), 30)
        print(f"    {h}:00  {hours[h]:>5}  {bar}")

def phase5_ground_truth():
    step(5, "Sinh ground_truth.json (heuristic + SQLMap log)")
    run([sys.executable, "process_ground_truth.py",
         "--audit", "logs/audit.log",
         "--sqlmap-dir", "../dam-attacker/output",
         "--out", "logs/ground_truth.json",
         "--debug"], cwd=ROOT)
    gt = LOGS_DIR / "ground_truth.json"
    if gt.exists():
        ok(f"ground_truth.json = {gt.stat().st_size:,} bytes")

def phase6_engine():
    step(6, "DAM Engine phân tích audit.log")
    run([sys.executable, "dam_engine.py",
         "logs/audit.log",
         "--output", "dam_report.json",
         "--debug"], cwd=ROOT)

def phase7_evaluate():
    step(7, "Evaluate Precision/Recall/F1")
    run([sys.executable, "evaluate.py",
         "--truth", "logs/ground_truth.json",
         "--report", "dam_report.json",
         "--debug"], cwd=ROOT)

def phase_realtime(interval=3, no_browser=False, spread_baseline=True):
    step("RT", f"Realtime mode (re-engine mỗi {interval}s)")

    if spread_baseline:
        info("Spread timestamps baseline (workload Phase 3) theo profile docx")
        phase4_5_spread_timestamps()

    info("Engine pass đầu (baseline)")
    subprocess.run(
        [sys.executable, "dam_engine.py",
         "logs/audit.log", "--output", "dam_report.json"],
        cwd=ROOT, capture_output=True
    )

    _kill_port(5000)

    info(f"Khởi động dashboard SSE: {DASHBOARD_URL}")
    dash_log_path = LOGS_DIR / "dashboard_stdout.log"
    dash_log = open(dash_log_path, "w", encoding="utf-8", buffering=1)
    dash_env = {**os.environ, "PYTHONIOENCODING": "utf-8",
                "PYTHONUTF8": "1"}
    dash_proc = subprocess.Popen(
        [sys.executable, "-u", "dashboard.py",
         "--report", "dam_report.json",
         "--audit", "logs/audit.log"],
        cwd=ROOT,
        stdout=dash_log, stderr=subprocess.STDOUT,
        bufsize=1,
        env=dash_env,
    )
    info(f"Dashboard PID: {dash_proc.pid} (log: logs/dashboard_stdout.log)")

    started = False
    deadline = time.time() + 30
    while time.time() < deadline:
        if dash_proc.poll() is not None:
            err(f"Dashboard exited sớm với code {dash_proc.returncode}")
            break
        try:
            with open(dash_log_path, encoding="utf-8", errors="replace") as f:
                content = f.read()
            if "Running on http" in content:
                started = True
                break
        except Exception:
            pass
        time.sleep(0.5)

    if started and wait_http_ok(DASHBOARD_URL, timeout_sec=10):
        ok("Dashboard sống")
        if not no_browser:
            try: webbrowser.open(DASHBOARD_URL)
            except Exception: pass
    else:
        warn(f"Dashboard chưa response — xem logs/dashboard_stdout.log để debug")
        try:
            with open(dash_log_path, encoding="utf-8", errors="replace") as f:
                content = f.read()
            if content.strip():
                print(f"  {C.D}── dashboard stdout (full) ──{C.R}")
                for line in content.splitlines()[-30:]:
                    print(f"  {C.D}| {line}{C.R}")
            else:
                print(f"  {C.D}(log file rỗng — dashboard chưa kịp ghi){C.R}")
        except Exception as e:
            print(f"  {C.D}Không đọc được log: {e}{C.R}")

    host_ip = detect_host_ip()
    print()
    print(f"  {C.B}{C.OK}HƯỚNG DẪN DEMO REALTIME{C.R}")
    print(f"  {C.D}─────────────────────────────────────────{C.R}")
    print(f"  1. {C.B}Mở terminal mới{C.R} và chạy SQLMap:")
    print(f"     {C.H}cd C:\\Users\\Admin\\Desktop\\dam-2\\dam-attacker{C.R}")
    print(f"     {C.H}$env:TARGET_IP=\"{host_ip}\"{C.R}")
    print(f"     {C.H}docker compose run --rm dam-attacker{C.R}")
    print()
    print(f"  2. Hoặc tự gửi traffic bằng curl:")
    print(f"     {C.H}curl \"http://{host_ip}:5001/search?name=test'%20OR%20'1'='1\"{C.R}")
    print()
    print(f"  3. Dashboard: {C.B}{DASHBOARD_URL}{C.R}")
    print(f"     - Auto re-engine mỗi {interval}s")
    print(f"     - SSE push update không cần F5")
    print()
    print(f"  {C.WARN}Nhấn Ctrl+C để dừng.{C.R}")
    print()

    iteration = 0
    import json as _j
    try:
        while True:
            iteration += 1
            subprocess.run(
                ["docker", "exec", "dam-mysql", "mysql",
                 "-uroot", "-prootpass123", "-e",
                 "SET GLOBAL audit_log_flush = ON;"],
                capture_output=True, timeout=5
            )

            audit_path = LOGS_DIR / "audit_live.log"
            with open(audit_path, "wb") as out:
                subprocess.run(
                    ["docker", "exec", "dam-mysql", "cat",
                     "/var/log/mysql/audit.log"],
                    stdout=out, stderr=subprocess.DEVNULL, timeout=15
                )
            container_size = audit_path.stat().st_size if audit_path.exists() else 0

            proc = subprocess.run(
                [sys.executable, "dam_engine.py",
                 "logs/audit_live.log", "--output", "dam_report.json"],
                cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
            )

            try:
                rep = _j.load(open(ROOT / "dam_report.json", encoding="utf-8"))
                s = rep.get("summary", {})
                sev = s.get("alert_severity", {})
                print(f"  [{iteration:>3}] audit(container)={container_size:>8,}B  "
                      f"entries={s.get('total_entries',0):>5}  "
                      f"alerts={s.get('total_alerts',0):>4}  "
                      f"(C={sev.get('CRITICAL',0)} "
                      f"H={sev.get('HIGH',0)} "
                      f"M={sev.get('MEDIUM',0)})  "
                      f"chains={s.get('chain_alerts',0)}")
            except Exception as e:
                warn(f"Engine error: {e}")
                if proc.stderr:
                    print(f"  {C.D}stderr: {proc.stderr[:200]}{C.R}")

            time.sleep(interval)
    except KeyboardInterrupt:
        print()
        info("Dừng realtime loop ...")
    finally:
        dash_proc.terminate()
        try: dash_proc.wait(timeout=5)
        except subprocess.TimeoutExpired: dash_proc.kill()
        ok("Dashboard đã tắt")

def phase8_dashboard(no_browser=False):
    step(8, "Khởi động Dashboard SSE")
    info(f"URL: {DASHBOARD_URL}")
    proc = subprocess.Popen(
        [sys.executable, "dashboard.py",
         "--report", "dam_report.json",
         "--audit", "logs/audit.log"],
        cwd=ROOT
    )
    time.sleep(3)
    if wait_http_ok(DASHBOARD_URL, timeout_sec=10):
        ok("Dashboard sống")
        if not no_browser:
            try:
                webbrowser.open(DASHBOARD_URL)
                ok("Đã mở browser")
            except Exception:
                pass
    else:
        warn("Dashboard chưa response — kiểm tra log của process")

    print(f"\n  {C.B}Dashboard PID: {proc.pid}{C.R}")
    print(f"  {C.D}Nhấn Ctrl+C để dừng dashboard và thoát.{C.R}")
    try:
        proc.wait()
    except KeyboardInterrupt:
        info("Đang dừng dashboard ...")
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

def banner():
    print(f"{C.B}{C.H}")
    print("╔══════════════════════════════════════════════════════════╗")
    print("║       DAM Pipeline Demo  –  Auto Orchestrator            ║")
    print("║  Cleanup → Server → Workload → SQLMap → Engine →         ║")
    print("║  Evaluate → Dashboard                                    ║")
    print(f"║  Start: {datetime.now().isoformat(timespec='seconds'):<48}║")
    print("╚══════════════════════════════════════════════════════════╝")
    print(f"{C.R}")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--skip-cleanup", action="store_true",
                   help="Giữ state cũ, không docker down -v + xoá logs.")
    p.add_argument("--no-sqlmap", action="store_true",
                   help="Bỏ qua Phase 4 (SQLMap). Chỉ dùng workload từ phase 3.")
    p.add_argument("--no-browser", action="store_true",
                   help="Không tự mở browser ở phase 8.")
    p.add_argument("--no-spread", action="store_true",
                   help="Bỏ qua Phase 4.5 (spread timestamps). "
                        "Activity by Hour sẽ chỉ có 1 cột.")
    p.add_argument("--realtime", action="store_true",
                   help="Realtime demo: chạy server + dashboard + auto "
                        "re-engine. User tự trigger SQLMap ở terminal khác. "
                        "Bỏ qua phase 4 (SQLMap) và 4.5 (spread).")
    p.add_argument("--rt-interval", type=int, default=3,
                   help="Realtime: chu kỳ re-engine (giây). Default 3.")
    p.add_argument("--sqlmap-timeout", type=int, default=1800,
                   help="Timeout SQLMap (giây). Default 1800 = 30 phút.")
    args = p.parse_args()

    banner()

    try:
        if not args.skip_cleanup:
            phase1_cleanup()
        else:
            info("Bỏ qua Phase 1 (cleanup)")

        phase2_start_server()
        phase3_simulate_workload()

        if args.realtime:
            info("Realtime mode — user sẽ tự trigger SQLMap ở terminal khác")
            phase_realtime(interval=args.rt_interval,
                           no_browser=args.no_browser,
                           spread_baseline=not args.no_spread)
            return

        if not args.no_sqlmap:
            phase4_run_sqlmap(timeout_sec=args.sqlmap_timeout)
        else:
            info("Bỏ qua Phase 4 (SQLMap)")

        if not args.no_spread:
            phase4_5_spread_timestamps()
        else:
            info("Bỏ qua Phase 4.5 (spread timestamps)")

        phase5_ground_truth()
        phase6_engine()
        phase7_evaluate()
        phase8_dashboard(no_browser=args.no_browser)

    except KeyboardInterrupt:
        print()
        warn("Đã ngắt bởi user (Ctrl+C)")
        sys.exit(130)
    except Exception as e:
        err(f"Pipeline lỗi: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    main()
