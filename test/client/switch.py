#!/usr/bin/env python3
"""Отвечает на запросы отключения вместо коммутатора: switch.py <секрет>. Пишет в /tmp/requests вид запроса и MAC."""
import hashlib, socket, struct, sys

secret = sys.argv[1].encode()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("", 3799))
while True:
    p, peer = s.recvfrom(4096)
    if hashlib.md5(p[:4] + bytes(16) + p[20:] + secret).digest() != p[4:20]:
        continue
    attrs, rest = {}, p[20:]
    while rest:
        attrs[rest[0]], rest = rest[2 : rest[1]], rest[rest[1] :]
    with open("/tmp/requests", "a") as f:
        print({40: "disconnect", 43: "bounce"}[p[0]], attrs[31].decode(), file=f)
    head = struct.pack("!BBH", p[0] + 1, p[1], 20)
    s.sendto(head + hashlib.md5(head + p[4:20] + secret).digest(), peer)
