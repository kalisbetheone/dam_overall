# ============================================================
# dam-mysql custom image
# Nhúng my-custom.cnf trực tiếp vào image để tránh vấn đề
# "World-writable config file ignored" khi bind mount từ Windows.
# ============================================================
FROM percona/percona-server:8.0

USER root

# Copy config với owner mysql + permission 0644 (an toàn cho MySQL).
COPY my-custom.cnf /etc/my.cnf.d/audit.cnf
RUN chown mysql:mysql /etc/my.cnf.d/audit.cnf \
 && chmod 0644 /etc/my.cnf.d/audit.cnf

# Trở lại user mysql để giữ behavior gốc của image.
USER mysql
