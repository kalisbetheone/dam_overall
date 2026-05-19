# DAM Pipeline — Database Activity Monitoring

Hệ thống giám sát hoạt động cơ sở dữ liệu với hybrid engine (AST + Rules + Correlation),
dashboard SSE realtime, và pipeline đánh giá Precision/Recall/F1.

## Pipeline tổng thể

```mermaid
flowchart TB
    subgraph ATTACKER["Attacker — dam-attacker"]
        SQLMAP["SQLMap 1.10<br/>3 phase BEUST<br/>level=3 risk=2"]
    end

    subgraph SERVER["Server stack — dam-server"]
        FLASK["dam-target<br/>Flask :5001<br/>3 endpoint dính SQLi"]
        MYSQL["dam-mysql<br/>Percona 8.0<br/>Audit Plugin JSON"]
        ADMINER["dam-adminer<br/>Web UI :8080"]
        AUDIT["/var/log/mysql/audit.log"]
        FLASK -->|webapp_user| MYSQL
        MYSQL --> AUDIT
        ADMINER -.-> MYSQL
    end

    subgraph WORKLOAD["Workload — script tĩnh"]
        SIM["simulate_logs.py<br/>5 user profile<br/>script tĩnh"]
        ACT["simulate_activity<br/>docker exec mysql<br/>workload baseline"]
    end

    subgraph ANALYSIS["Analysis pipeline"]
        GT["process_ground_truth.py<br/>SQLMap log + heuristic<br/>→ ground_truth.json"]
        ENGINE["dam_engine.py<br/>Module 1: AST Parser 11 rules<br/>Module 2: Correlation 3 chains<br/>Module 3: Risk Scorer"]
        REPORT[("dam_report.json")]
        EVAL["evaluate.py<br/>Greedy match GT ↔ alerts<br/>Precision/Recall/F1"]
    end

    subgraph DASHBOARD["Dashboard — Flask + SSE"]
        WATCHER["File watcher<br/>mtime detect"]
        SSE["/stream<br/>Server-Sent Events"]
        UI["5 tabs<br/>Overview · Alerts · Chains<br/>Users · Evaluation"]
        WATCHER --> SSE --> UI
    end

    SQLMAP -->|HTTP injection| FLASK
    ACT -->|SQL commands| MYSQL
    SIM -.->|generate offline| AUDIT
    AUDIT --> GT
    AUDIT --> ENGINE
    GT --> EVAL
    ENGINE --> REPORT
    REPORT --> EVAL
    REPORT --> WATCHER

    classDef container fill:#e1f5fe,stroke:#01579b
    classDef analysis fill:#f3e5f5,stroke:#4a148c
    classDef ui fill:#fff9c4,stroke:#f57f17
    class FLASK,MYSQL,ADMINER,SQLMAP container
    class GT,ENGINE,EVAL,REPORT analysis
    class WATCHER,SSE,UI ui
```

## Quick Start

### 1. Yêu cầu

- Docker Desktop running
- Python 3.10+
- 2 cổng trống: `5000` (dashboard), `5001` (target), `3306` (MySQL), `8080` (Adminer)

### 2. Lấy IP máy host

```cmd
ipconfig | findstr IPv4
```

Ghi nhớ IP của adapter Wi-Fi hoặc Ethernet đang dùng. Ví dụ `192.168.1.7`.

### 3. Cập nhật IP vào attacker config

Mở file `dam-attacker/docker-compose.yml`, sửa giá trị `TARGET_IP`:

```yaml
services:
  dam-attacker:
    environment:
      TARGET_IP: "${TARGET_IP:-192.168.1.7}"
      TARGET_PORT: "${TARGET_PORT:-5001}"
```

Hoặc set qua biến môi trường khi chạy (PowerShell):

```powershell
$env:TARGET_IP="192.168.1.7"
```

### 4. Chạy demo

```cmd
cd dam-server
python run_demo.py
```

Pipeline tự động:
1. Cleanup state cũ (docker down, xoá logs)
2. Build + start server stack
3. Bơm workload 5 user (app_user, report_user, webapp_user, backup_user, root)
4. Chạy SQLMap 3 phase tấn công target
5. Spread timestamps theo profile docx
6. Sinh ground truth + chạy engine + evaluate
7. Mở dashboard `http://localhost:5000` tự động

## run_demo.py — các chế độ

| Lệnh | Mục đích |
|---|---|
| `python run_demo.py` | Full pipeline batch (workload + SQLMap + analyze + dashboard) |
| `python run_demo.py --realtime` | Mode realtime: vừa attack vừa xem dashboard update |
| `python run_demo.py --no-sqlmap` | Bỏ qua SQLMap (test nhanh) |
| `python run_demo.py --no-browser` | Không tự mở browser |
| `python run_demo.py --skip-cleanup` | Giữ state cũ |
| `python run_demo.py --rt-interval 5` | Realtime: re-engine mỗi 5 giây (default 3) |
| `python run_demo.py --sqlmap-timeout 900` | Timeout SQLMap (default 1800s) |

### Demo realtime — vừa tấn công vừa xem

```cmd
python run_demo.py --realtime
```

Terminal 1 sẽ chạy server + dashboard + auto re-engine loop. Mở terminal 2 để tấn công:

```powershell
cd C:\Users\Admin\Desktop\dam-2\dam-attacker
$env:TARGET_IP="192.168.1.7"
docker compose run --rm dam-attacker
```

Hoặc bắn curl thử:

```cmd
curl "http://192.168.1.7:5001/search?name=test' OR '1'='1"
```

Dashboard `http://localhost:5000` sẽ update mỗi 3-5 giây.

## Cấu trúc thư mục

```
dam-2/
├── dam-server/
│   ├── docker-compose.yml
│   ├── mysql/Dockerfile             # Custom image nhúng my-custom.cnf
│   ├── my-custom.cnf                # Percona audit plugin config
│   ├── init-sql/init.sql            # Schema + seed data
│   ├── target-app/                  # Flask API cố ý dính SQLi
│   │   ├── Dockerfile
│   │   └── app.py
│   ├── static/index.html            # Dashboard frontend
│   ├── logs/                        # audit.log + ground_truth + reports
│   ├── dam_engine.py                # Hybrid engine (AST + rules + correlation)
│   ├── dashboard.py                 # Flask SSE dashboard
│   ├── simulate_logs.py             # Sinh dataset offline
│   ├── simulate_activity.sh         # Bơm workload qua docker exec
│   ├── process_ground_truth.py      # Auto-label SQLMap log + audit
│   ├── evaluate.py                  # Precision/Recall/F1
│   ├── build_dataset.py             # Orchestrator dataset đầy đủ
│   ├── run_demo.py                  # Auto orchestrator demo
│   └── reset_all.py                 # Reset toàn bộ state
└── dam-attacker/
    ├── docker-compose.yml           # ← Sửa TARGET_IP ở đây
    ├── attacker/
    │   ├── Dockerfile
    │   └── run_sqlmap.sh            # 3 phase SQLMap
    └── output/                      # Kết quả SQLMap phase{1,2,3}
```

## Build dataset cỡ báo cáo

Pipeline mặc định sinh ~1000 events. Để có dataset cỡ báo cáo (~12K events) cho
đánh giá nghiêm túc:

```cmd
cd dam-server
python build_dataset.py --hours 192 --sqlmap-rounds 5 --balance none
```

| Flag | Ý nghĩa |
|---|---|
| `--hours N` | Số giờ mô phỏng workload (default 192) |
| `--sqlmap-rounds N` | Số lượt chạy SQLMap (mỗi lượt ~5-15 phút) |
| `--balance downsample` | Bỏ bớt normal để đạt tỷ lệ mục tiêu |
| `--balance inflate` | Clone anomaly để cân bằng |
| `--target-anomaly-ratio 0.28` | Tỷ lệ anomaly mong muốn (default 0.28) |
| `--target-anomalies 3000` | Dừng SQLMap loop khi đạt số anomaly mục tiêu |
| `--skip-sim` | Bỏ qua simulate, dùng audit_dev/test.log đã có |
| `--skip-sqlmap-run` | Bỏ qua chạy SQLMap, dùng audit_sqlmap.log đã có |

Sau khi build, chạy pipeline phân tích:

```cmd
python dam_engine.py logs/audit_dev.log  --output dam_report_dev.json
python dam_engine.py logs/audit_test.log --output dam_report_test.json
python evaluate.py --holdout --debug
```

## Reset toàn bộ

```cmd
python reset_all.py
```

Xoá: containers + volumes, logs/, output/, __pycache__, dam_report*.json.

## Kết quả mong đợi (target docx 6.5)

| Metric | Target | Đạt được |
|---|---|---|
| Precision | ≥ 60% | 91-95% |
| Recall | ≥ 90% | 100% |
| F1-Score | ≥ 70% | 95-97% |
| SQL Injection Recall | ≥ 80% | 100% |

## Các thành phần chính

| File | Vai trò |
|---|---|
| `dam_engine.py` | 11 detection rules + AST parser + 3 correlation chains + risk scoring |
| `dashboard.py` | Flask web UI + SSE realtime push, 5 tabs |
| `simulate_logs.py` | Sinh audit log offline + ground truth 70/30 hold-out |
| `process_ground_truth.py` | Heuristic gán nhãn audit log từ luồng demo |
| `evaluate.py` | Greedy 1-1 matching → Precision/Recall/F1 + Detection Latency |
| `build_dataset.py` | Orchestrator: simulate + SQLMap rounds + balance |
| `run_demo.py` | One-command demo (batch hoặc realtime) |

## Endpoints

| URL | Mô tả |
|---|---|
| `http://localhost:5000` | Dashboard SSE |
| `http://localhost:5000/api/report` | REST snapshot báo cáo |
| `http://localhost:5000/api/refresh` | Trigger engine re-run |
| `http://localhost:5000/stream` | Server-Sent Events |
| `http://localhost:5001/search?name=` | Target Flask (SQLi GET) |
| `http://localhost:5001/employee/<id>` | Target Flask (SQLi URI) |
| `http://localhost:5001/login` | Target Flask (SQLi POST JSON) |
| `http://localhost:8080` | Adminer DB UI |
