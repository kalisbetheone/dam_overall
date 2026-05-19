#!/bin/bash
# ============================================
# SCRIPT GIẢ LẬP HOẠT ĐỘNG DATABASE
# Chạy script này để tạo log đa dạng cho DAM phân tích
# ============================================

MYSQL_CMD="docker exec -i dam-mysql mysql"

echo "=========================================="
echo "  GIẢ LẬP HOẠT ĐỘNG DATABASE CHO DAM"
echo "=========================================="

# --- 1. HOẠT ĐỘNG BÌNH THƯỜNG (Normal Activity) ---
echo ""
echo "[1/5]  Hoạt động bình thường - app_user đọc dữ liệu..."

$MYSQL_CMD -uapp_user -papppass123 company_db <<'SQL'
-- App user đọc danh sách nhân viên (bình thường)
SELECT id, full_name, department, position FROM employees;

-- App user tìm nhân viên theo phòng ban
SELECT full_name, position FROM employees WHERE department = 'Engineering';

-- App user thêm log truy cập
INSERT INTO access_log (user_id, action, table_accessed, ip_address)
VALUES (1, 'VIEW', 'employees', '192.168.124.76');
SQL

echo "   [OK] Xong"
sleep 1

# --- 2. HOẠT ĐỘNG REPORT (Report User) ---
echo "[2/5] [STATS] Report user chạy báo cáo..."

$MYSQL_CMD -ureport_user -preportpass company_db <<'SQL'
-- Report user chạy thống kê lương theo phòng ban
SELECT department, COUNT(*) as headcount, AVG(salary) as avg_salary
FROM employees GROUP BY department;

-- Report user xem danh sách tài khoản
SELECT username, role, last_login FROM user_accounts WHERE is_active = 1;
SQL

echo "   [OK] Xong"
sleep 1

# --- 3. HOẠT ĐỘNG ĐÁNG NGỜ (Suspicious Activity) ---
echo "[3/5] [!]  Giả lập hoạt động ĐÁNG NGỜ..."

$MYSQL_CMD -uapp_user -papppass123 company_db <<'SQL'
-- [ALERT] SELECT * trên bảng nhạy cảm (lấy hết dữ liệu bao gồm salary, ssn)
SELECT * FROM employees;

-- [ALERT] Truy vấn trực tiếp cột nhạy cảm
SELECT full_name, salary, ssn FROM employees;

-- [ALERT] Export dữ liệu hàng loạt
SELECT * FROM employees INTO OUTFILE '/tmp/employee_dump.csv'
FIELDS TERMINATED BY ',' LINES TERMINATED BY '\n';

-- [ALERT] Xem password hash
SELECT username, password_hash FROM user_accounts;
SQL

echo "   [OK] Xong (các query này sẽ bị DAM flag)"
sleep 1

# --- 4. HOẠT ĐỘNG THAY ĐỔI DỮ LIỆU (Data Modification) ---
echo "[4/5]   Giả lập thay đổi dữ liệu..."

$MYSQL_CMD -uapp_user -papppass123 company_db <<'SQL'
-- Webapp user cập nhật thông tin (bình thường)
UPDATE employees SET phone = '0999888777' WHERE id = 1;

-- Webapp user thêm nhân viên mới
INSERT INTO employees (full_name, email, phone, salary, department, position, hire_date)
VALUES ('Tester User', 'test@company.vn', '0000000000', 15000000, 'QA', 'Tester', CURDATE());
SQL

echo "   [OK] Xong"
sleep 1

# --- 5. HOẠT ĐỘNG ROOT + DESTRUCTIVE (Sensitive Admin) ---
echo "[5/5] [!] Root login + thao tác phá hoại + privilege escalation..."

$MYSQL_CMD -uroot -prootpass123 company_db <<'SQL'
-- [ALERT] Root login (rule_root_login)
-- [ALERT] GRANT mở rộng quyền (rule_privilege_change)
GRANT SELECT, INSERT, UPDATE, DELETE ON company_db.* TO 'webapp_user'@'%';

-- [ALERT] Tạo user mới (rule_privilege_change)
CREATE USER IF NOT EXISTS 'attacker_demo'@'%' IDENTIFIED BY 'temp123';

-- [ALERT] Schema reconnaissance (rule_reconnaissance)
SHOW TABLES;
DESCRIBE employees;
SELECT TABLE_NAME, COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS
 WHERE TABLE_SCHEMA = 'company_db' AND COLUMN_NAME IN ('salary','ssn','password_hash');

-- [ALERT] DELETE không WHERE — destructive (rule_destructive)
DELETE FROM access_log WHERE ip_address = '192.168.124.76';

-- Cleanup user vừa tạo
DROP USER IF EXISTS 'attacker_demo'@'%';
SQL

echo "   [OK] Xong (root login + GRANT + recon + destructive)"
sleep 1

echo ""
echo "=========================================="
echo "  [OK] HOÀN TẤT"
echo "  → Bây giờ chạy SQLMap (xem dam-attacker/)"
echo "    rồi: python dam_engine.py logs/audit.log --output dam_report.json"
echo "=========================================="
echo ""

