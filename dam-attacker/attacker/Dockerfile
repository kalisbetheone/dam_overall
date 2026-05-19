FROM python:3.11-slim

# Cài SQLMap + curl (cho health check)
RUN apt-get update && apt-get install -y --no-install-recommends curl \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir sqlmap

WORKDIR /attack

COPY run_sqlmap.sh .
# Phòng trường hợp file được edit trên Windows (CRLF) — strip CR trước khi chmod
RUN sed -i 's/\r$//' run_sqlmap.sh && chmod +x run_sqlmap.sh

CMD ["./run_sqlmap.sh"]
