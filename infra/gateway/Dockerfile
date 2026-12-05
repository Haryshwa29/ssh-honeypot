# The "internet" the honeypot sessions see. Runs on the internal network only; never connects out.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends iptables iproute2 openssl \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir paramiko
COPY gateway.py /app/gateway.py
CMD ["python3", "-u", "/app/gateway.py"]
