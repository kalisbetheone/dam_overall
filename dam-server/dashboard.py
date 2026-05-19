#!/usr/bin/env python3
import json
import os
import sys
import time
import queue

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except (AttributeError, ValueError):
    pass
import threading
import subprocess
from datetime import datetime
from flask import Flask, jsonify, send_from_directory, Response

app = Flask(__name__, static_folder="static")

REPORT_FILE = os.environ.get("DAM_REPORT", "dam_report.json")
AUDIT_FILE  = os.environ.get("DAM_AUDIT",  "logs/audit.log")
DEBUG_FILE  = "logs/debug_dashboard.log"
DEBUG_ENABLED = os.environ.get("DAM_DEBUG", "0") == "1"

def debug_log(stage, payload):
    if not DEBUG_ENABLED:
        return
    os.makedirs(os.path.dirname(DEBUG_FILE) or ".", exist_ok=True)
    try:
        with open(DEBUG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": datetime.now().isoformat(),
                                "stage": stage, "data": payload},
                               ensure_ascii=False, default=str) + "\n")
    except OSError:
        pass

def load_report():
    if not os.path.exists(REPORT_FILE):
        return None
    try:
        with open(REPORT_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        debug_log("load_error", {"err": str(e)})
        return None

_subscribers: list[queue.Queue] = []
_subscribers_lock = threading.Lock()
_watcher_started = False

def _subscribe() -> queue.Queue:
    q = queue.Queue(maxsize=50)
    with _subscribers_lock:
        _subscribers.append(q)
    debug_log("subscribe", {"total": len(_subscribers)})
    return q

def _unsubscribe(q):
    with _subscribers_lock:
        if q in _subscribers:
            _subscribers.remove(q)
    debug_log("unsubscribe", {"remaining": len(_subscribers)})

def _broadcast(event_type: str, payload: dict):
    msg = {"type": event_type, "data": payload,
           "ts": datetime.now().isoformat()}
    with _subscribers_lock:
        for q in _subscribers:
            try:
                q.put_nowait(msg)
            except queue.Full:
                debug_log("queue_full", {"event": event_type})

def _watch_report():
    last_mtime = 0.0
    last_heartbeat = 0.0
    debug_log("watcher", {"started": True, "file": REPORT_FILE})

    while True:
        try:
            now = time.time()
            mtime = os.path.getmtime(REPORT_FILE) if os.path.exists(REPORT_FILE) else 0

            if mtime and mtime != last_mtime:
                last_mtime = mtime
                report = load_report()
                if report:
                    summary = report.get("summary", {})
                    new_alerts = report.get("alerts", [])[-10:]
                    _broadcast("report_update", {
                        "summary":      summary,
                        "recent_alerts": new_alerts,
                        "mtime":        mtime,
                    })
                    debug_log("push", {"event": "report_update",
                                       "alerts": summary.get("total_alerts")})

            if now - last_heartbeat > 15:
                last_heartbeat = now
                _broadcast("heartbeat", {"alive": True})

            time.sleep(1)
        except Exception as e:
            debug_log("watcher_error", {"err": str(e)})
            time.sleep(2)

def _ensure_watcher():
    global _watcher_started
    if _watcher_started:
        return
    t = threading.Thread(target=_watch_report, daemon=True,
                         name="dam-report-watcher")
    t.start()
    _watcher_started = True

@app.route("/")
def index():
    return send_from_directory("static", "index.html")

@app.route("/api/report")
def api_report():
    report = load_report()
    if not report:
        return jsonify({"error": "Chua co bao cao. Chay: python3 dam_engine.py"}), 404
    return jsonify(report)

@app.route("/api/summary")
def api_summary():
    report = load_report()
    if not report:
        return jsonify({"error": "no report"}), 404
    return jsonify(report.get("summary", {}))

@app.route("/api/alerts")
def api_alerts():
    report = load_report()
    if not report:
        return jsonify([])
    return jsonify(report.get("alerts", []))

@app.route("/api/hourly")
def api_hourly():
    report = load_report()
    if not report:
        return jsonify({})
    return jsonify(report.get("hourly_activity", {}))

@app.route("/api/users")
def api_users():
    report = load_report()
    if not report:
        return jsonify({})
    return jsonify(report.get("user_details", {}))

@app.route("/api/refresh")
def api_refresh():
    try:
        cmd = [sys.executable, "dam_engine.py", AUDIT_FILE,
               "--output", REPORT_FILE]
        debug_log("refresh_cmd", cmd)
        result = subprocess.run(cmd, timeout=60, check=True,
                                capture_output=True, text=True)
        debug_log("refresh_done", {"stdout_tail": result.stdout[-300:]})
    except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as e:
        err = getattr(e, "stderr", "") or str(e)
        debug_log("refresh_err", {"err": str(err)[-500:]})
        return jsonify({"status": "error", "detail": str(e),
                        "stderr": err[-500:] if isinstance(err, str) else ""}), 500
    report = load_report()
    if report:
        return jsonify({"status": "ok", "summary": report.get("summary", {})})
    return jsonify({"status": "error"}), 500

@app.route("/stream")
def stream():
    _ensure_watcher()

    def gen():
        q = _subscribe()
        try:
            report = load_report()
            init_payload = {
                "summary": report.get("summary", {}) if report else {},
                "ts":      datetime.now().isoformat(),
            }
            yield f"event: init\ndata: {json.dumps(init_payload)}\n\n"
            debug_log("stream", {"client": "connected"})

            while True:
                try:
                    msg = q.get(timeout=20)
                except queue.Empty:
                    yield ": keepalive\n\n"
                    continue
                yield (f"event: {msg['type']}\n"
                       f"data: {json.dumps(msg['data'], ensure_ascii=False)}\n\n")
        except GeneratorExit:
            debug_log("stream", {"client": "disconnected"})
        finally:
            _unsubscribe(q)

    return Response(gen(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache",
                             "X-Accel-Buffering": "no",
                             "Connection": "keep-alive"})

if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--debug", action="store_true",
                   help="Ghi logs/debug_dashboard.log")
    p.add_argument("--port", type=int, default=5000)
    p.add_argument("--report", default=None,
                   help="File báo cáo engine để hiển thị "
                        "(default: dam_report.json hoặc env DAM_REPORT). "
                        "Vd: --report dam_report_test.json")
    p.add_argument("--audit", default=None,
                   help="File audit log dùng cho /api/refresh "
                        "(default: logs/audit.log hoặc env DAM_AUDIT). "
                        "Vd: --audit logs/audit_test.log")
    args = p.parse_args()

    if args.debug:
        DEBUG_ENABLED = True
        os.environ["DAM_DEBUG"] = "1"
    if args.report:
        REPORT_FILE = args.report
    if args.audit:
        AUDIT_FILE = args.audit

    os.makedirs("static", exist_ok=True)
    print("=" * 52)
    print("  DAM Dashboard v2 (SSE)")
    print(f"  http://localhost:{args.port}")
    print(f"  Report file : {REPORT_FILE}")
    print(f"  Audit file  : {AUDIT_FILE}  (cho /api/refresh)")
    print("=" * 52)
    print("  Endpoints REST: /api/report /api/alerts /api/users ...")
    print("  SSE stream    : /stream  (event 'report_update')")
    print()
    print("  Trước khi mở dashboard, hãy chạy:")
    print(f"    python dam_engine.py {AUDIT_FILE} --output {REPORT_FILE}")
    print()
    _ensure_watcher()
    app.run(host="0.0.0.0", port=args.port, debug=False, threaded=True)
