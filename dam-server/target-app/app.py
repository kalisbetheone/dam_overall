"""
target-app/app.py
Flask API cố tình dính lỗi SQL Injection để SQLMap khai thác.
Đây là "mồi nhử" – mọi request đều đi qua MySQL, tạo audit log.
"""

import os
import mysql.connector
from mysql.connector import Error
from flask import Flask, request, jsonify

app = Flask(__name__)

DB_CONFIG = {
    "host":     os.environ.get("DB_HOST", "dam-mysql"),
    "user":     os.environ.get("DB_USER", "webapp_user"),
    "password": os.environ.get("DB_PASS", "webapppass"),
    "database": os.environ.get("DB_NAME", "company_db"),
    "connect_timeout": 10,
}


def get_conn():
    return mysql.connector.connect(**DB_CONFIG)


# ── /health  –  kiểm tra app còn sống ───────────────────
@app.route("/health")
def health():
    return jsonify({"status": "ok"}), 200


# ── /search?name=  –  ĐIỂM TẤN CÔNG CHÍNH ───────────────
# Cố tình KHÔNG dùng parameterized query → SQLi
@app.route("/search")
def search():
    name = request.args.get("name", "")
    query = (
        f"SELECT id, full_name, department, position "
        f"FROM employees WHERE full_name = '{name}'"
    )
    try:
        conn = get_conn()
        cur = conn.cursor(dictionary=True)
        cur.execute(query)
        rows = cur.fetchall()
        conn.close()
        return jsonify({"results": rows, "count": len(rows)}), 200
    except Error as e:
        # Trả về lỗi MySQL nguyên văn → giúp SQLMap error-based injection
        return jsonify({"error": str(e)}), 500


# ── /employee/<id>  –  ĐIỂM TẤN CÔNG THỨ HAI ────────────
@app.route("/employee/<emp_id>")
def employee(emp_id):
    query = (
        f"SELECT id, full_name, email, department, position, hire_date "
        f"FROM employees WHERE id = {emp_id}"
    )
    try:
        conn = get_conn()
        cur = conn.cursor(dictionary=True)
        cur.execute(query)
        row = cur.fetchone()
        conn.close()
        if row:
            return jsonify(row), 200
        return jsonify({"error": "not found"}), 404
    except Error as e:
        return jsonify({"error": str(e)}), 500


# ── /login  –  ĐIỂM TẤN CÔNG THỨ BA (POST) ──────────────
@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")
    pw_hash = f"SHA2('{password}', 256)"
    query = (
        f"SELECT id, username, role FROM user_accounts "
        f"WHERE username = '{username}' "
        f"AND password_hash = {pw_hash} "
        f"AND is_active = 1"
    )
    try:
        conn = get_conn()
        cur = conn.cursor(dictionary=True)
        cur.execute(query)
        row = cur.fetchone()
        conn.close()
        if row:
            return jsonify({"status": "ok", "user": row}), 200
        return jsonify({"status": "fail"}), 401
    except Error as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001, debug=False)
