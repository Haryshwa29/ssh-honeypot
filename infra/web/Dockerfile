# Public web decoy (fictional Brightwave Logistics portal). Standard library only.
# Runs read-only, unprivileged, on a network with NO route to the internet (see deploy/start_web.sh).
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -r -u 10002 -s /usr/sbin/nologin web \
 && mkdir -p /app /logs \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -keyout /app/key.pem -out /app/cert.pem \
      -subj "/C=GB/O=Brightwave Logistics Ltd/CN=portal.bwl.example" 2>/dev/null \
 && chown -R web /app /logs && chmod 600 /app/key.pem
COPY web.py /app/web.py
USER web
CMD ["python3", "-u", "/app/web.py"]
