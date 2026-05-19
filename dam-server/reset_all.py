#!/usr/bin/env python3
import os, sys, shutil, subprocess
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except (AttributeError, ValueError):
    pass

ROOT = Path(__file__).parent.resolve()
ATTACKER_DIR = (ROOT / ".." / "dam-attacker").resolve()
LOGS_DIR = ROOT / "logs"

def main():
    docker_down = "--keep-docker" not in sys.argv

    print("=" * 60)
    print("  RESET ALL — xoá state về 0")
    print("=" * 60)

    if docker_down:
        print("\n[1] Dừng + xoá volume Docker")
        for d in (ROOT, ATTACKER_DIR):
            subprocess.run(["docker", "compose", "down", "-v"],
                           cwd=d, capture_output=True)
        print("    Done")
    else:
        print("\n[1] Giữ Docker (flag --keep-docker)")

    print("\n[2] Xoá logs/")
    if LOGS_DIR.exists():
        for f in LOGS_DIR.iterdir():
            try: f.unlink()
            except OSError as e: print(f"    skip {f.name}: {e}")
    LOGS_DIR.mkdir(exist_ok=True)
    print("    Done")

    print("\n[3] Xoá dam-attacker/output/phase*")
    out = ATTACKER_DIR / "output"
    if out.exists():
        for d in out.iterdir():
            if d.is_dir():
                shutil.rmtree(d, ignore_errors=True)
    print("    Done")

    print("\n[4] Xoá Python cache")
    for base in (ROOT, ATTACKER_DIR):
        for c in base.rglob("__pycache__"):
            shutil.rmtree(c, ignore_errors=True)
        for f in base.rglob("*.pyc"):
            try: f.unlink()
            except OSError: pass
    print("    Done")

    print("\n[5] Xoá dam_report*.json + dataset_summary.json")
    for name in ("dam_report.json", "dam_report_dev.json", "dam_report_test.json"):
        p = ROOT / name
        if p.exists(): p.unlink()
    print("    Done")

    print("\n" + "=" * 60)
    print("  RESET XONG. Tiếp theo:")
    print()
    print("    # Build full dataset (~10-20 phút):")
    print("    python build_dataset.py --hours 192")
    print()
    print("    # Phân tích + đánh giá:")
    print("    python dam_engine.py logs/audit_dev.log  --output dam_report_dev.json")
    print("    python dam_engine.py logs/audit_test.log --output dam_report_test.json")
    print("    python evaluate.py --holdout --debug")
    print("=" * 60)

if __name__ == "__main__":
    main()
