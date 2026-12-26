# Заменяет коммутатор и компьютер: клиент 802.1X и клиент RADIUS.
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends eapoltest freeradius-utils openssl python3 \
 && rm -rf /var/lib/apt/lists/*
COPY client.sh /usr/local/bin/client
COPY switch.py /usr/local/bin/switch.py
ENTRYPOINT ["client"]
