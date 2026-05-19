#!/usr/bin/env python3
import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import time
from collections import Counter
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

def step(n, title):
    print(f"\n=== Step {n}: {title} ===")

def ok(msg):   print(f"  [OK] {msg}")
def warn(msg): print(f"  [!] {msg}")
def info(msg): print(f"  . {msg}")

def run(cmd, **kw):
    kw.setdefault("text", True)
    kw.setdefault("encoding", "utf-8")
    kw.setdefault("errors", "replace")
    print(f"  $ {' '.join(cmd) if isinstance(cmd, list) else cmd}")
    return subprocess.run(cmd, **kw)

def detect_host_ip():
    import socket
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"

def container_running(name):
    r = run(["docker", "ps", "-q", "-f", f"name={name}"],
            capture_output=True)
    return bool(r.stdout.strip())

def wait_mysql_ready(timeout=120):
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = subprocess.run(
            ["docker", "exec", "dam-mysql", "mysql",
             "-uroot", "-prootpass123", "-e", "SHOW PLUGINS;"],
            capture_output=True, text=True,
            encoding="utf-8", errors="replace"
        )
        if r.returncode == 0 and "audit_log" in (r.stdout or "") and "ACTIVE" in r.stdout:
            r2 = subprocess.run(
                ["docker", "exec", "dam-mysql", "mysql",
                 "-uapp_user", "-papppass123", "company_db",
                 "-e", "SELECT 1;"],
                capture_output=True, text=True,
                encoding="utf-8", errors="replace"
            )
            if r2.returncode == 0:
                return True
        time.sleep(2)
        print(".", end="", flush=True)
    print()
    return False

def step1_simulate(hours):
    step(1, f"Sinh script tĩnh — simulate_logs.py {hours}h --mode both")
    r = run([sys.executable, "simulate_logs.py", str(hours),
             "--mode", "both", "--debug"], cwd=ROOT)
    if r.returncode != 0:
        warn(f"simulate_logs fail (code {r.returncode})")
        sys.exit(1)
    ok(f"audit_dev.log, audit_test.log, ground_truth_dev.json, _test.json đã sinh")

def step2_run_sqlmap(timeout=1800, rounds=1, target_anomalies=None):

    step(2, f"Docker stack + SQLMap {rounds} round(s) (audit thật)")

    r = run(["docker", "version"], capture_output=True)
    if r.returncode != 0:
        warn("Docker không chạy. Hãy bật Docker Desktop trước.")
        sys.exit(1)

    if not container_running("dam-mysql"):
        info("Khởi động server stack (dùng image đã cache, không rebuild)")
        r = run(["docker", "compose", "up", "-d"], cwd=ROOT, timeout=120)
        if r.returncode != 0:
            warn("docker compose up fail. Có thể chưa build image. "
                 "Thử thủ công: docker compose up -d --build (cần internet).")
            sys.exit(1)
        print("  . Đợi MySQL ready", end="", flush=True)
        if not wait_mysql_ready():
            warn("MySQL không sẵn sàng — thử lại")
            sys.exit(1)
        ok("MySQL ready")
    else:
        info("Server stack đã chạy")

    host_ip = detect_host_ip()
    info(f"Auto-detect IP: {host_ip}")
    env = {**os.environ, "TARGET_IP": host_ip}

    info("Skip build attacker (dùng image đã cache)")

    sqlmap_audit = LOGS_DIR / "audit_sqlmap.log"
    if sqlmap_audit.exists():
        sqlmap_audit.unlink()
    open(sqlmap_audit, "wb").close()

    for rnd in range(1, rounds + 1):
        info(f"───── Round {rnd}/{rounds} ─────")

        run(["docker", "exec", "dam-mysql", "mysql",
             "-uroot", "-prootpass123", "-e",
             "SET GLOBAL audit_log_flush = ON;"], capture_output=True)
        run(["docker", "exec", "dam-mysql", "sh", "-c",
             "> /var/log/mysql/audit.log"], capture_output=True)

        info(f"Chạy SQLMap round {rnd} (timeout {timeout}s)")
        r = run(["docker", "compose", "run", "--rm", "dam-attacker"],
                cwd=ATTACKER_DIR, env=env, timeout=timeout)
        if r.returncode != 0:
            warn(f"  SQLMap round {rnd} exit code {r.returncode}")

        run(["docker", "exec", "dam-mysql", "mysql",
             "-uroot", "-prootpass123", "-e",
             "SET GLOBAL audit_log_flush = ON;"], capture_output=True)
        time.sleep(1)
        round_audit = LOGS_DIR / f"audit_sqlmap_round{rnd}.log"
        with open(round_audit, "wb") as out:
            subprocess.run(["docker", "exec", "dam-mysql", "cat",
                            "/var/log/mysql/audit.log"],
                           stdout=out, stderr=subprocess.DEVNULL, timeout=30)
        round_size = round_audit.stat().st_size

        with open(sqlmap_audit, "ab") as out:
            with open(round_audit, "rb") as inp:
                out.write(inp.read())

        total_size = sqlmap_audit.stat().st_size
        info(f"  Round {rnd}: +{round_size:,}B  → total {total_size:,}B")

        if target_anomalies:
            anom_count = _quick_count_anomalies(sqlmap_audit)
            info(f"  Anomalies ước tính sau round {rnd}: ~{anom_count}")
            if anom_count >= target_anomalies:
                ok(f"  Đạt mục tiêu {target_anomalies} anomalies → dừng sớm")
                break

    ok(f"audit_sqlmap.log = {sqlmap_audit.stat().st_size:,} bytes "
       f"(sau {rnd}/{rounds} rounds)")
    return sqlmap_audit

def _quick_count_anomalies(audit_path):

    if not audit_path.exists(): return 0
    count = 0
    patterns = ["UNION", "SLEEP", "BENCHMARK", "EXTRACTVALUE",
                "password_hash", "salary", "ssn", " OR ", " AND "]
    with open(audit_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            for p in patterns:
                if p in line:
                    count += 1
                    break
    return count

def step3_gt_sqlmap():
    step(3, "Sinh ground_truth_sqlmap.json (heuristic + SQLMap log)")
    r = run([sys.executable, "process_ground_truth.py",
             "--audit", "logs/audit_sqlmap.log",
             "--sqlmap-dir", "../dam-attacker/output",
             "--out", "logs/ground_truth_sqlmap.json",
             "--no-window",
             "--debug"], cwd=ROOT)
    if r.returncode != 0:
        warn(f"process_ground_truth fail")
        sys.exit(1)
    ok("ground_truth_sqlmap.json đã sinh")

def _is_sqlmap_entry(entry):

    rec = entry.get("audit_record", entry)
    raw_user = rec.get("user", "")
    user = raw_user.split("[")[0].strip() if "[" in raw_user else raw_user
    ip = rec.get("ip", "") or rec.get("host", "")
    return user == "webapp_user" and ip.startswith(("172.", "10."))

def _is_sqlmap_gt(gt):

    src = gt.get("source", "")
    if src in ("heuristic", "sqlmap", "post_processing"):
        return True
    if gt.get("user") == "webapp_user":
        return True
    return False

def _gt_breakdown(path, label):
    if not path.exists():
        info(f"  [{label}] (file không tồn tại)")
        return
    gt = json.load(open(path, encoding="utf-8"))
    anoms = gt.get("anomalies", [])
    by_cat = Counter(a.get("category", "?") for a in anoms)
    by_src = Counter(a.get("source", "(no source)") for a in anoms)
    by_user = Counter(a.get("user", "?") for a in anoms)
    print(f"  [{label}] total={len(anoms)}")
    print(f"    by category: {dict(by_cat.most_common())}")
    print(f"    by source:   {dict(by_src)}")
    print(f"    by user:     {dict(by_user.most_common())}")

def step4_merge(dev_ratio=0.7, seed=42):
    step(4, f"Merge SQLMap entries vào dev/test (ratio {dev_ratio:.0%}/{1-dev_ratio:.0%})")

    rnd = random.Random(seed)

    info("GT TRƯỚC cleanup:")
    _gt_breakdown(LOGS_DIR / "ground_truth_dev.json", "dev")
    _gt_breakdown(LOGS_DIR / "ground_truth_test.json", "test")

    for suffix in ("dev", "test"):
        path = LOGS_DIR / f"audit_{suffix}.log"
        if not path.exists(): continue
        kept = []
        removed = 0
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line: continue
                try:
                    e = json.loads(line)
                    if _is_sqlmap_entry(e):
                        removed += 1
                        continue
                    kept.append(e)
                except json.JSONDecodeError:
                    continue
        if removed:
            with open(path, "w", encoding="utf-8") as f:
                for e in kept:
                    f.write(json.dumps(e, ensure_ascii=False) + "\n")
            info(f"Dọn {removed:,} SQLMap entries cũ khỏi audit_{suffix}.log")

    for suffix in ("dev", "test"):
        path = LOGS_DIR / f"ground_truth_{suffix}.json"
        if not path.exists(): continue
        gt = json.load(open(path, encoding="utf-8"))
        old = gt.get("anomalies", [])
        kept = [g for g in old if not _is_sqlmap_gt(g)]
        removed = len(old) - len(kept)
        if removed:
            gt["anomalies"] = kept
            gt["total_anomalies"] = len(kept)
            gt["anomaly_summary"] = dict(Counter(a.get("category", "?") for a in kept))
            with open(path, "w", encoding="utf-8") as f:
                json.dump(gt, f, ensure_ascii=False, indent=2)
            info(f"Dọn {removed} SQLMap GT cũ khỏi ground_truth_{suffix}.json")

    sqlmap_audit = LOGS_DIR / "audit_sqlmap.log"
    sqlmap_entries = []
    with open(sqlmap_audit, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                sqlmap_entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    info(f"SQLMap audit entries: {len(sqlmap_entries):,}")

    sessions = {}
    for e in sqlmap_entries:
        rec = e.get("audit_record", e)
        cid = rec.get("connection_id", "0")
        sessions.setdefault(cid, []).append(e)
    info(f"SQLMap sessions: {len(sessions)}")

    cids = list(sessions.keys())
    rnd.shuffle(cids)
    cut = int(len(cids) * dev_ratio)
    dev_cids = set(cids[:cut])
    test_cids = set(cids[cut:])

    dev_sqlmap = [e for cid in dev_cids for e in sessions[cid]]
    test_sqlmap = [e for cid in test_cids for e in sessions[cid]]
    info(f"SQLMap split: dev={len(dev_sqlmap):,}  test={len(test_sqlmap):,}")

    gt_sqlmap_path = LOGS_DIR / "ground_truth_sqlmap.json"
    gt_sqlmap = {"anomalies": []}
    if gt_sqlmap_path.exists():
        gt_sqlmap = json.load(open(gt_sqlmap_path, encoding="utf-8"))

    cid_by_sig = {}
    for e in sqlmap_entries:
        rec = e.get("audit_record", e)
        if rec.get("name") not in ("Query", "Execute"):
            continue
        sig = (rec.get("timestamp", ""), (rec.get("sqltext", "") or "")[:120])
        cid_by_sig[sig] = str(rec.get("connection_id", "0"))

    dev_sqlmap_gt, test_sqlmap_gt, orphan = [], [], 0
    for g in gt_sqlmap.get("anomalies", []):
        sig = (g.get("timestamp", ""), (g.get("query", "") or "")[:120])
        cid = cid_by_sig.get(sig)
        if cid is None:
            ts = g.get("timestamp", "")
            in_dev = any(e.get("audit_record", e).get("timestamp", "") == ts
                         for e in dev_sqlmap)
            in_test = any(e.get("audit_record", e).get("timestamp", "") == ts
                          for e in test_sqlmap)
            if in_dev and not in_test: dev_sqlmap_gt.append(g)
            elif in_test and not in_dev: test_sqlmap_gt.append(g)
            elif in_dev:
                dev_sqlmap_gt.append(g)
            else:
                orphan += 1
        elif cid in dev_cids:
            dev_sqlmap_gt.append(g)
        elif cid in test_cids:
            test_sqlmap_gt.append(g)
        else:
            orphan += 1
    info(f"SQLMap GT split: dev={len(dev_sqlmap_gt)}  test={len(test_sqlmap_gt)}  "
         f"orphan={orphan}")

    info("GT SAU cleanup (chỉ còn script tĩnh):")
    _gt_breakdown(LOGS_DIR / "ground_truth_dev.json", "dev")
    _gt_breakdown(LOGS_DIR / "ground_truth_test.json", "test")

    for sqlmap_part, suffix in [(dev_sqlmap, "dev"), (test_sqlmap, "test")]:
        audit_path = LOGS_DIR / f"audit_{suffix}.log"
        old_entries = []
        if audit_path.exists():
            with open(audit_path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line: continue
                    try:
                        old_entries.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        all_entries = old_entries + sqlmap_part

        def get_ts(o):
            r = o.get("audit_record", o)
            return r.get("timestamp", "")
        all_entries.sort(key=get_ts)

        with open(audit_path, "w", encoding="utf-8") as f:
            for e in all_entries:
                f.write(json.dumps(e, ensure_ascii=False) + "\n")
        ok(f"audit_{suffix}.log: {len(old_entries):,} cũ + {len(sqlmap_part):,} SQLMap "
           f"= {len(all_entries):,} entries")

    for sqlmap_gt, suffix in [(dev_sqlmap_gt, "dev"), (test_sqlmap_gt, "test")]:
        gt_path = LOGS_DIR / f"ground_truth_{suffix}.json"
        if not gt_path.exists():
            warn(f"{gt_path.name} không tồn tại, bỏ qua merge GT")
            continue
        gt = json.load(open(gt_path, encoding="utf-8"))
        old_n = len(gt.get("anomalies", []))
        gt.setdefault("anomalies", []).extend(sqlmap_gt)
        gt["anomalies"].sort(key=lambda g: g.get("timestamp", ""))
        gt["total_anomalies"] = len(gt["anomalies"])
        gt["anomaly_summary"] = dict(Counter(a.get("category", "?")
                                             for a in gt["anomalies"]))
        for a in gt["anomalies"]:
            a.setdefault("source", "script_static")
        for a in sqlmap_gt:
            for g in gt["anomalies"]:
                if g.get("timestamp") == a.get("timestamp") and \
                   g.get("query") == a.get("query"):
                    g["source"] = "sqlmap"
                    break

        with open(gt_path, "w", encoding="utf-8") as f:
            json.dump(gt, f, ensure_ascii=False, indent=2)
        ok(f"ground_truth_{suffix}.json: {old_n} cũ + {len(sqlmap_gt)} SQLMap "
           f"= {len(gt['anomalies'])} anomalies")

    info("GT SAU KHI APPEND SQLMap:")
    _gt_breakdown(LOGS_DIR / "ground_truth_dev.json", "dev")
    _gt_breakdown(LOGS_DIR / "ground_truth_test.json", "test")

    return {
        "sqlmap_total": len(sqlmap_entries),
        "sqlmap_dev_entries": len(dev_sqlmap),
        "sqlmap_test_entries": len(test_sqlmap),
        "sqlmap_dev_gt": len(dev_sqlmap_gt),
        "sqlmap_test_gt": len(test_sqlmap_gt),
    }

def _entry_signature(e):

    rec = e.get("audit_record", e)
    raw = rec.get("user", "")
    user = raw.split("[")[0].strip() if "[" in raw else raw
    return (rec.get("timestamp", ""), user,
            (rec.get("sqltext", "") or "")[:120])

def _gt_signature(g):
    return (g.get("timestamp", ""), g.get("user", ""),
            (g.get("query", "") or "")[:120])

def step4_5_balance(target_anomaly_ratio=0.28, mode="downsample", seed=42):

    if mode == "none":
        info("Bỏ qua cân bằng tỷ lệ (mode=none)")
        return

    step("4.5", f"Cân bằng tỷ lệ Normal/Anomaly "
                f"(target {target_anomaly_ratio:.0%} anomaly, mode={mode})")
    rnd = random.Random(seed)

    for suffix in ("dev", "test"):
        audit_path = LOGS_DIR / f"audit_{suffix}.log"
        gt_path = LOGS_DIR / f"ground_truth_{suffix}.json"
        if not (audit_path.exists() and gt_path.exists()):
            continue

        entries = []
        with open(audit_path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line: continue
                try: entries.append(json.loads(line))
                except json.JSONDecodeError: pass
        gt = json.load(open(gt_path, encoding="utf-8"))
        gt_anoms = gt.get("anomalies", [])

        gt_sigs = {_gt_signature(g) for g in gt_anoms}

        anomaly_entries = []
        normal_entries = []
        partial_set = {(s[0], s[1]) for s in gt_sigs}
        for e in entries:
            sig = _entry_signature(e)
            if sig in gt_sigs or (sig[0], sig[1]) in partial_set:
                anomaly_entries.append(e)
            else:
                normal_entries.append(e)

        n_gt = len(gt_anoms)
        n_anom_related = len(anomaly_entries)
        n_norm = len(normal_entries)
        n_total = n_anom_related + n_norm
        cur_ratio = n_gt / max(1, n_total)
        info(f"[{suffix}] hiện: GT={n_gt}  anomaly-related={n_anom_related}  "
             f"normal={n_norm}  total={n_total}  ratio(GT/total)={cur_ratio:.1%}")

        if mode == "downsample":
            target_total = int(n_gt / target_anomaly_ratio)
            min_achievable = n_gt / max(1, n_anom_related)

            if target_anomaly_ratio < min_achievable:
                warn(f"[{suffix}] target {target_anomaly_ratio:.0%} không đạt được "
                     f"(min khả thi {min_achievable:.0%} do {n_anom_related} "
                     f"anomaly-related entries). Sẽ giữ tối đa anomaly_related.")
                target_normal = 0
            else:
                target_normal = max(0, target_total - n_anom_related)

            if target_normal < n_norm:
                rnd.shuffle(normal_entries)
                normal_entries = normal_entries[:target_normal]
                info(f"[{suffix}] downsample: keep {target_normal} normal "
                     f"(bỏ {n_norm - target_normal})")
            new_entries = anomaly_entries + normal_entries
        elif mode == "inflate":
            target_anom = int(n_norm * target_anomaly_ratio / (1 - target_anomaly_ratio))
            need = target_anom - n_anom
            if need > 0 and anomaly_entries:
                from datetime import datetime as _dt, timedelta as _td
                clones = []
                clones_gt = []
                next_thread = max((int(e.get("audit_record", e).get("connection_id", 0) or 0)
                                   for e in entries), default=0) + 1000
                for i in range(need):
                    src = rnd.choice(anomaly_entries)
                    new_e = json.loads(json.dumps(src))
                    rec = new_e.get("audit_record", new_e)
                    rec["connection_id"] = str(next_thread + i)
                    ts_old = rec.get("timestamp", "")
                    try:
                        dt = _dt.strptime(ts_old.rstrip("Z").split(".")[0],
                                          "%Y-%m-%dT%H:%M:%S")
                        dt += _td(seconds=rnd.randint(1, 300) - 150)
                        rec["timestamp"] = dt.strftime("%Y-%m-%dT%H:%M:%S") + "Z"
                    except (ValueError, AttributeError):
                        pass
                    clones.append(new_e)
                    src_sig = _entry_signature(src)
                    for g in gt_anoms:
                        if _gt_signature(g) == src_sig:
                            ng = dict(g)
                            ng["timestamp"] = rec["timestamp"]
                            ng["source"] = "inflated"
                            clones_gt.append(ng)
                            break
                anomaly_entries.extend(clones)
                gt_anoms.extend(clones_gt)
                info(f"[{suffix}] inflate: thêm {len(clones)} anomaly clones "
                     f"(+{len(clones_gt)} GT)")
            new_entries = anomaly_entries + normal_entries
        else:
            warn(f"mode '{mode}' không hỗ trợ")
            return

        def get_ts(o):
            return o.get("audit_record", o).get("timestamp", "")
        new_entries.sort(key=get_ts)
        with open(audit_path, "w", encoding="utf-8") as f:
            for e in new_entries:
                f.write(json.dumps(e, ensure_ascii=False) + "\n")

        if mode == "inflate":
            gt_anoms.sort(key=lambda g: g.get("timestamp", ""))
            gt["anomalies"] = gt_anoms
            gt["total_anomalies"] = len(gt_anoms)
            gt["anomaly_summary"] = dict(Counter(a.get("category", "?")
                                                 for a in gt_anoms))
            with open(gt_path, "w", encoding="utf-8") as f:
                json.dump(gt, f, ensure_ascii=False, indent=2)

        new_total = len(new_entries)
        new_ratio = len(anomaly_entries) / max(1, new_total)
        ok(f"[{suffix}] sau cân bằng: total={new_total}  "
           f"anomaly={len(anomaly_entries)}  normal={n_norm if mode=='inflate' else target_normal}  "
           f"ratio={new_ratio:.1%}")

def step5_summary(merge_stats):
    step(5, "Tổng kết dataset")

    def count_entries(path):
        if not path.exists(): return 0
        with open(path, encoding="utf-8", errors="replace") as f:
            return sum(1 for line in f if line.strip())

    def count_gt(path):
        if not path.exists(): return 0, Counter()
        gt = json.load(open(path, encoding="utf-8"))
        cats = Counter(a.get("category", "?") for a in gt.get("anomalies", []))
        return len(gt.get("anomalies", [])), cats

    dev_entries = count_entries(LOGS_DIR / "audit_dev.log")
    test_entries = count_entries(LOGS_DIR / "audit_test.log")
    total = dev_entries + test_entries

    dev_gt_total, dev_gt_cats = count_gt(LOGS_DIR / "ground_truth_dev.json")
    test_gt_total, test_gt_cats = count_gt(LOGS_DIR / "ground_truth_test.json")

    dev_normal = dev_entries - dev_gt_total
    test_normal = test_entries - test_gt_total

    dev_sqlmap_n = merge_stats.get("sqlmap_dev_entries", 0)
    test_sqlmap_n = merge_stats.get("sqlmap_test_entries", 0)
    dev_script = dev_entries - dev_sqlmap_n
    test_script = test_entries - test_sqlmap_n

    print()
    print(f"| Tập dữ liệu | Số sự kiện | Tỷ lệ | Hợp lệ | Bất thường | Script tĩnh | SQLMap |")
    print(f"|---|---:|---:|---:|---:|---:|---:|")
    print(f"| Development Set | {dev_entries:,} | {dev_entries*100/total:.0f}% | "
          f"{dev_normal:,} | {dev_gt_total:,} | {dev_script:,} | {dev_sqlmap_n:,} |")
    print(f"| Hold-out Test Set | {test_entries:,} | {test_entries*100/total:.0f}% | "
          f"{test_normal:,} | {test_gt_total:,} | {test_script:,} | {test_sqlmap_n:,} |")
    print(f"| Tổng cộng | {total:,} | 100% | "
          f"{dev_normal+test_normal:,} | {dev_gt_total+test_gt_total:,} | "
          f"{dev_script+test_script:,} | {dev_sqlmap_n+test_sqlmap_n:,} |")
    print()

    print("Phân bố category (Dev):")
    for cat, n in dev_gt_cats.most_common():
        print(f"  {cat:<30} {n:>4}")
    print()
    print("Phân bố category (Test):")
    for cat, n in test_gt_cats.most_common():
        print(f"  {cat:<30} {n:>4}")

    summary = {
        "generated_at": datetime.now().isoformat(),
        "totals": {
            "entries": total,
            "anomalies": dev_gt_total + test_gt_total,
            "normal": dev_normal + test_normal,
        },
        "dev": {
            "entries": dev_entries,
            "anomalies": dev_gt_total,
            "normal": dev_normal,
            "script_static": dev_script,
            "sqlmap": dev_sqlmap_n,
            "categories": dict(dev_gt_cats),
        },
        "test": {
            "entries": test_entries,
            "anomalies": test_gt_total,
            "normal": test_normal,
            "script_static": test_script,
            "sqlmap": test_sqlmap_n,
            "categories": dict(test_gt_cats),
        },
        "merge_stats": merge_stats,
    }
    with open(LOGS_DIR / "dataset_summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    ok("dataset_summary.json đã ghi")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--hours", type=int, default=192,
                   help="Tổng số giờ cho simulate_logs (default 192 ~ 10K events). "
                        "240 ~ 12.5K events.")
    p.add_argument("--no-sqlmap", action="store_true",
                   help="Bỏ qua SQLMap hoàn toàn (chỉ script tĩnh).")
    p.add_argument("--skip-sim", action="store_true",
                   help="Bỏ qua simulate, dùng audit_dev/test.log đã có.")
    p.add_argument("--skip-sqlmap-run", action="store_true",
                   help="Bỏ qua chạy SQLMap docker, dùng audit_sqlmap.log "
                        "đã có (nhanh hơn nếu chỉ muốn re-merge).")
    p.add_argument("--sqlmap-timeout", type=int, default=1800,
                   help="Timeout SQLMap (giây). Default 1800.")
    p.add_argument("--sqlmap-rounds", type=int, default=1,
                   help="Số lượt chạy SQLMap liên tiếp (default 1). "
                        "Mỗi round ~5-15 phút. 5 rounds cho ~7K SQLMap entries.")
    p.add_argument("--target-anomalies", type=int, default=None,
                   help="Dừng SQLMap loop sớm khi đạt số anomaly mục tiêu. "
                        "Vd: 3000 cho dataset 28/72.")
    p.add_argument("--balance", choices=["downsample", "inflate", "none"],
                   default="downsample",
                   help="Cân bằng tỷ lệ anomaly/normal. "
                        "downsample: bỏ bớt normal (total nhỏ hơn). "
                        "inflate: clone anomaly (total ~12K). "
                        "none: giữ nguyên (default downsample).")
    p.add_argument("--target-anomaly-ratio", type=float, default=0.28,
                   help="Tỷ lệ anomaly mục tiêu (default 0.28 = 28 percent). "
                        "Áp dụng cho cả downsample và inflate.")
    args = p.parse_args()

    LOGS_DIR.mkdir(exist_ok=True)
    print("=" * 60)
    print("  BUILD DATASET — Option A (script + SQLMap merge)")
    print("  Bắt đầu:", datetime.now().isoformat(timespec="seconds"))
    print("=" * 60)

    if not args.skip_sim:
        step1_simulate(args.hours)
    else:
        info("Bỏ qua Step 1 (simulate)")

    if not args.no_sqlmap:
        if args.skip_sqlmap_run:
            info("Bỏ qua Step 2 (SQLMap run) — dùng audit_sqlmap.log đã có")
        else:
            step2_run_sqlmap(timeout=args.sqlmap_timeout,
                             rounds=args.sqlmap_rounds,
                             target_anomalies=args.target_anomalies)
        step3_gt_sqlmap()
        merge_stats = step4_merge()
    else:
        info("Bỏ qua SQLMap (Steps 2-4)")
        merge_stats = {"sqlmap_dev_entries": 0, "sqlmap_test_entries": 0,
                       "sqlmap_dev_gt": 0, "sqlmap_test_gt": 0,
                       "sqlmap_total": 0}

    step4_5_balance(target_anomaly_ratio=args.target_anomaly_ratio,
                    mode=args.balance)

    step5_summary(merge_stats)

    print()
    print("=" * 60)
    print("  DONE. Kế tiếp:")
    print("    python dam_engine.py logs/audit_dev.log  --output dam_report_dev.json")
    print("    python dam_engine.py logs/audit_test.log --output dam_report_test.json")
    print("    python evaluate.py --holdout --debug")
    print("=" * 60)

if __name__ == "__main__":
    main()
