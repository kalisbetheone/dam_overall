-- ============================================================
-- DAM Project  –  Database khởi tạo
-- Hệ thống quản lý nhân sự giả lập (mồi nhử SQLMap)
-- ============================================================

USE company_db;

-- ── Bảng nhân viên (chứa dữ liệu nhạy cảm) ──────────────
CREATE TABLE employees (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    full_name   VARCHAR(100) NOT NULL,
    email       VARCHAR(100) UNIQUE NOT NULL,
    phone       VARCHAR(20),
    salary      DECIMAL(12,2),
    ssn         VARCHAR(20),
    department  VARCHAR(50),
    position    VARCHAR(100),
    hire_date   DATE,
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ── Bảng tài khoản đăng nhập ────────────────────────────
CREATE TABLE user_accounts (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    username      VARCHAR(50) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role          ENUM('admin', 'manager', 'employee') DEFAULT 'employee',
    employee_id   INT,
    last_login    TIMESTAMP NULL,
    is_active     BOOLEAN DEFAULT TRUE,
    FOREIGN KEY (employee_id) REFERENCES employees(id)
);

-- ── Bảng log truy cập nội bộ ────────────────────────────
CREATE TABLE access_log (
    id             INT AUTO_INCREMENT PRIMARY KEY,
    user_id        INT,
    action         VARCHAR(50),
    table_accessed VARCHAR(100),
    query_text     TEXT,
    ip_address     VARCHAR(45),
    accessed_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ── Dữ liệu mẫu  (ASCII only, no diacritics) ────────────
INSERT INTO employees
    (full_name, email, phone, salary, ssn, department, position, hire_date)
VALUES
    ('Nguyen Van An',   'an.nv@company.vn',   '0901234567', 25000000, '079-123-4567', 'Engineering', 'Senior Developer',   STR_TO_DATE('15/03/20','%d/%m/%y')),
    ('Tran Thi Bich',   'bich.tt@company.vn',  '0912345678', 30000000, '079-234-5678', 'Engineering', 'Tech Lead',           STR_TO_DATE('10/01/19','%d/%m/%y')),
    ('Le Hoang Cuong',  'cuong.lh@company.vn', '0923456789', 20000000, '079-345-6789', 'Marketing',   'Marketing Executive', STR_TO_DATE('01/06/21','%d/%m/%y')),
    ('Pham Minh Duc',   'duc.pm@company.vn',   '0934567890', 45000000, '079-456-7890', 'Management',  'Department Manager',  STR_TO_DATE('20/07/18','%d/%m/%y')),
    ('Vo Thi Em',       'em.vt@company.vn',    '0945678901', 18000000, '079-567-8901', 'HR',          'HR Specialist',       STR_TO_DATE('15/01/22','%d/%m/%y')),
    ('Hoang Van Phuc',  'phuc.hv@company.vn',  '0956789012', 22000000, '079-678-9012', 'Engineering', 'Junior Developer',    STR_TO_DATE('01/02/23','%d/%m/%y')),
    ('Dang Thi Giang',  'giang.dt@company.vn', '0967890123', 28000000, '079-789-0123', 'Finance',     'Accountant',          STR_TO_DATE('10/11/20','%d/%m/%y')),
    ('Bui Quoc Hung',   'hung.bq@company.vn',  '0978901234', 50000000, '079-890-1234', 'Management',  'CTO',                 STR_TO_DATE('01/04/17','%d/%m/%y'));

INSERT INTO user_accounts (username, password_hash, role, employee_id) VALUES
    ('an.nv',    SHA2('password123', 256), 'employee', 1),
    ('bich.tt',  SHA2('password123', 256), 'manager',  2),
    ('cuong.lh', SHA2('password123', 256), 'employee', 3),
    ('duc.pm',   SHA2('password123', 256), 'manager',  4),
    ('em.vt',    SHA2('password123', 256), 'employee', 5),
    ('phuc.hv',  SHA2('password123', 256), 'employee', 6),
    ('giang.dt', SHA2('password123', 256), 'employee', 7),
    ('hung.bq',  SHA2('password123', 256), 'admin',    8);

-- ── MySQL users cho nhiều nguồn truy cập ────────────────
CREATE USER IF NOT EXISTS 'report_user'@'%'  IDENTIFIED BY 'reportpass';
CREATE USER IF NOT EXISTS 'backup_user'@'%'  IDENTIFIED BY 'backuppass';
CREATE USER IF NOT EXISTS 'webapp_user'@'%'  IDENTIFIED BY 'webapppass';

GRANT SELECT                            ON company_db.* TO 'report_user'@'%';
GRANT SELECT, LOCK TABLES, SHOW VIEW   ON company_db.* TO 'backup_user'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE   ON company_db.* TO 'webapp_user'@'%';

-- Cấp FILE privilege cho app_user (do MYSQL_USER env tạo) để simulate_activity
-- có thể chạy SELECT … INTO OUTFILE và tạo audit entry data_export thật.
-- Lưu ý: ở môi trường thật không bao giờ cấp FILE; ở đây chỉ để demo.
GRANT FILE ON *.* TO 'app_user'@'%';

FLUSH PRIVILEGES;

SELECT 'company_db initialized OK' AS status;
