# What an attacker "lands in": a believable Ubuntu app server (web-prod-01) for a fictional company.
# The manager is the SSH server; this container only runs commands via `docker exec`.
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      bash curl wget ca-certificates iproute2 iputils-ping net-tools procps nano less file \
      python3 git openssh-client netcat-openbsd mysql-client-core-8.0 lsb-release libcap2-bin openssl \
 && setcap -r /usr/bin/ping 2>/dev/null; \
    chmod u-s /bin/su /bin/mount /bin/umount 2>/dev/null; \
    rm -rf /var/lib/apt/lists/* \
 && useradd -m -u 1000 -s /bin/bash -G adm ubuntu \
 && useradd -m -u 1001 -s /bin/bash deploy \
 && useradd -m -u 1002 -s /bin/bash marcus \
 && chmod 750 /home/deploy /home/marcus

COPY bin/ /usr/local/bin/
COPY seed/ /opt/seed/
COPY init.sh /opt/seed/init.sh
COPY gen_persona.py /tmp/gen_persona.py
RUN chmod 755 /usr/local/bin/* /opt/seed/init.sh \
 && python3 /tmp/gen_persona.py && rm -f /tmp/gen_persona.py \
 && ln -sf /usr/local/bin/busybox /bin/busybox \
 && echo web-prod-01 > /etc/hostname \
 && find /opt/seed/home /opt/seed/root /home/deploy /home/marcus -exec touch -h -d '2024-11-20 09:30' {} + 2>/dev/null || true

USER ubuntu
WORKDIR /home/ubuntu
CMD ["sleep", "infinity"]
