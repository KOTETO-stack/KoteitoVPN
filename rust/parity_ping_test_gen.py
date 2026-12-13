#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
parity_ping_test_gen.py — генератор входов/фикстур для паритет-сценариев ping_test.

Использование: python3 parity_ping_test_gen.py <имя> <in.json> <hist.json> <fx.json>
"""
import json
import sys

CLOCK0 = 1765000000.0
NOW_INT = 1765000000  # int(clock) — now для истории


def uuid(i):
    return "11111111-2222-3333-4444-%012d" % i


def vless_tls(host, port, sni="www.example.com", n=1):
    return {
        "raw": "vless://%s@%s:%d?security=tls&sni=%s&fp=chrome&type=tcp" % (uuid(n), host, port, sni),
        "proto": "vless", "security_tag": "tls", "host": host, "port": port,
    }


def vless_reality(host, port, n=1):
    return {
        "raw": "vless://%s@%s:%d?security=reality&pbk=PUBKEY%s&sni=www.example.com&fp=chrome&type=tcp" % (uuid(n), host, port, n),
        "proto": "vless", "security_tag": "reality", "host": host, "port": port,
    }


def vless_plain(host, port, n=1):
    return {
        "raw": "vless://%s@%s:%d?security=none&type=tcp" % (uuid(n), host, port),
        "proto": "vless", "security_tag": "none", "host": host, "port": port,
    }


def hy2(host, port, n=1, obfs=False, scheme="hysteria2"):
    q = "?sni=www.example.com"
    if obfs:
        q += "&obfs=salamander&obfs-password=obfspass%d" % n
    return {
        "raw": "%s://%s@%s:%d/%s" % (scheme, uuid(n), host, port, q),
        "proto": "hysteria2", "security_tag": "tls", "host": host, "port": port,
    }


def tcpfx(host, port, latency=20, **kw):
    e = {"latency_ms": latency}
    e.update(kw)
    return ("%s:%d" % (host, port), e)


SPEED_RES = {"status": 200, "body": 300000, "chunk": 100000}


def socks_ok(recv_ms, speed_body=300000, speed_chunk=100000):
    return {
        "conn_ms": 5,
        "recv_ms": recv_ms,
        "responses": {
            "cp.cloudflare.com/generate_204": {"status": 204},
            "www.gstatic.com/generate_204": {"status": 204},
            "speed.cloudflare.com/__down?bytes=300000": {
                "status": 200, "body": speed_body, "chunk": speed_chunk,
            },
        },
    }


CASES = {}


def case(name):
    def deco(fn):
        CASES[name] = fn
        return fn
    return deco


@case("osnovnoy")
def osnovnoy():
    e1 = vless_tls("srv-ok1.example.com", 443, n=1)
    e2 = vless_tls("srv-ok2.example.com", 443, n=2)
    e3 = vless_reality("srv-reality.example.com", 443, n=3)
    e4 = vless_plain("srv-plain.example.com", 80, n=4)
    e5 = hy2("hy1.example.com", 443, n=5)
    e6 = hy2("hy-timeout.example.com", 443, n=6)
    e7 = hy2("hy-refused.example.com", 443, n=7)
    e8 = vless_tls("tlsfail.example.com", 443, n=8)
    e9 = vless_tls("conn-refused.example.com", 443, n=9)
    e10 = vless_tls("conn-timeout.example.com", 443, n=10)
    carried = vless_tls("carried.example.com", 8443, n=11)
    dead5 = vless_tls("dead-fail5.example.com", 443, n=12)
    old = vless_tls("old.example.com", 443, n=13)
    configs = [
        e1, e2, e3, e4, e5, e6, e7, e8, e9, e10, carried, dead5, old,
        {"raw": "vless://%s@192.168.1.5:443" % uuid(14), "proto": "vless",
         "security_tag": "tls", "host": "192.168.1.5", "port": 443},
        {"raw": "vless://%s@localhost:443" % uuid(15), "proto": "vless",
         "security_tag": "tls", "host": "localhost", "port": 443},
        {"raw": "vless://%s@x y.example.com:443" % uuid(16), "proto": "vless",
         "security_tag": "tls", "host": "x y.example.com", "port": 443},
        {"raw": "vless://%s@ok-port.example.com:443" % uuid(17), "proto": "vless",
         "security_tag": "tls", "host": "ok-port.example.com", "port": True},
        {"raw": "vless://%s@ok-port2.example.com:443" % uuid(18), "proto": "vless",
         "security_tag": "tls", "host": "ok-port2.example.com", "port": 70000},
    ]
    tcp = dict([
        tcpfx("srv-ok1.example.com", 443, 20),
        tcpfx("srv-ok2.example.com", 443, 40),
        tcpfx("srv-reality.example.com", 443, 60),
        tcpfx("srv-plain.example.com", 80, 80),
        tcpfx("carried.example.com", 8443, 25),
        tcpfx("dead-fail5.example.com", 443, 30, refused=True),
        tcpfx("old.example.com", 443, 30, refused=True),
        tcpfx("tlsfail.example.com", 443, 30, tls_ok=False),
        tcpfx("conn-refused.example.com", 443, 30, refused=True),
        tcpfx("conn-timeout.example.com", 443, 30, timeout=True),
    ])
    udp = dict([
        tcpfx("hy1.example.com", 443, 50),
        tcpfx("hy-timeout.example.com", 443, 50, timeout=True),
        tcpfx("hy-refused.example.com", 443, 50, refused=True),
    ])
    socks = {
        "21000": socks_ok(12),
        "21002": {"conn_ms": 5, "socks_error": True},
        "21003": socks_ok(20),
        "21004": {
            "conn_ms": 5,
            "tls_fail_hosts": ["cp.cloudflare.com", "www.gstatic.com", "speed.cloudflare.com"],
        },
        "21005": {
            "conn_ms": 5,
            "recv_ms": 0,
            "responses": {
                "cp.cloudflare.com/generate_204": {"status": 204},
            },
        },
    }
    hist = {
        "srv-ok1.example.com:443": {
            "ok": 7, "fail": 0, "total_ok": 7, "last_ok": 1764990000,
            "entry": dict(e1, ping_ms=20, real_ms=100, speed_kbps=900),
        },
        "hy-timeout.example.com:443": {
            "ok": 1, "fail": 1, "total_ok": 4, "last_ok": 1764990000,
            "entry": dict(e6, ping_ms=499, real_ms=200, speed_kbps=800),
        },
        "carried.example.com:8443": {
            "ok": 3, "fail": 0, "total_ok": 4, "last_ok": 1764990000,
            "entry": dict(carried, ping_ms=25, real_ms=300, speed_kbps=700),
        },
        "dead-fail5.example.com:443": {
            "ok": 0, "fail": 5, "total_ok": 5, "last_ok": 1764990000,
            "entry": dict(dead5, ping_ms=30),
        },
        "old.example.com:443": {
            "ok": 2, "fail": 0, "total_ok": 2, "last_ok": 1764000000,
            "entry": dict(old, ping_ms=35),
        },
        "192.168.1.9:443": {
            "ok": 1, "fail": 0, "total_ok": 1, "last_ok": 1764990000,
            "entry": {"raw": "vless://x@192.168.1.9:443", "proto": "vless",
                      "security_tag": "tls", "host": "192.168.1.9", "port": 443},
        },
        "noentry.example.com:443": {"ok": 1, "fail": 0, "total_ok": 1, "last_ok": 1764990000},
    }
    return configs, hist, {"clock": CLOCK0, "tcp": tcp, "udp": udp, "socks": socks}


@case("vyborka")
def vyborka():
    configs = []
    for i in range(100):
        configs.append(vless_reality("r%03d.reality.example.com" % i, 443, n=i + 1))
    for i in range(6):
        configs.append(hy2("h%02d.hy.example.com" % i, 443, n=100 + i))
    for i in range(8):
        configs.append(vless_tls("p%02d.plain.example.com" % i, 443, n=200 + i))
    tcp = {}
    udp = {}
    for i in range(100):
        k, v = tcpfx("r%03d.reality.example.com" % i, 443, 30 + (i % 7))
        tcp[k] = v
    for i in range(6):
        k, v = tcpfx("h%02d.hy.example.com" % i, 443, 40 + i)
        udp[k] = v
    for i in range(8):
        k, v = tcpfx("p%02d.plain.example.com" % i, 443, 50 + i)
        tcp[k] = v
    socks = {}
    for i in range(17):
        socks[str(21000 + i)] = socks_ok(5 + 3 * i)
    consts = {"HY2_CAP": 3, "REALITY_CAP": 6, "FAST_CAP": 2, "RANDOM_CAP": 6}
    return configs, {}, {"clock": CLOCK0, "tcp": tcp, "udp": udp, "socks": socks, "consts": consts}


@case("realny")
def realny():
    configs = [
        vless_tls("batch1.example.com", 443, n=1),
        vless_tls("batch2.example.com", 443, n=2),
        vless_reality("batch3.example.com", 443, n=3),
        vless_tls("batch4.example.com", 443, n=4),
        hy2("batch5.example.com", 443, n=5),
        vless_tls("batch6.example.com", 443, n=6),
        vless_plain("batch7.example.com", 80, n=7),
    ]
    tcp = dict([
        tcpfx("batch1.example.com", 443, 10),
        tcpfx("batch2.example.com", 443, 20),
        tcpfx("batch3.example.com", 443, 30),
        tcpfx("batch4.example.com", 443, 40),
        tcpfx("batch6.example.com", 443, 60),
        tcpfx("batch7.example.com", 80, 70),
    ])
    udp = dict([tcpfx("batch5.example.com", 443, 50)])
    socks = {
        "21000": socks_ok(10),
        "21001": socks_ok(25),
        "21500": socks_ok(15),
        "21501": socks_ok(35),
        # 21002 (batch3), 21502 (batch6) и 22000 (batch7) — реальный тест не прошёл
        "21502": {"conn_ms": 5},
    }
    consts = {"BATCH_SIZE": 3}
    return configs, {}, {
        "clock": CLOCK0, "tcp": tcp, "udp": udp, "socks": socks, "consts": consts,
    }


@case("bez_real")
def bez_real():
    configs = [
        vless_tls("no-real1.example.com", 443, n=1),
        hy2("no-real2.example.com", 443, n=2),
        vless_tls("no-real3.example.com", 443, n=3),
    ]
    tcp = dict([
        tcpfx("no-real1.example.com", 443, 15),
        tcpfx("no-real3.example.com", 443, 45),
    ])
    udp = dict([tcpfx("no-real2.example.com", 443, 55)])
    hist = {
        "untouched.example.com:443": {"ok": 1, "fail": 0, "total_ok": 1,
                                      "last_ok": 1764990000, "entry": dict(configs[0], ping_ms=15)},
    }
    return configs, hist, {"clock": CLOCK0, "tcp": tcp, "udp": udp}


@case("net_singbox")
def net_singbox():
    configs = [
        vless_tls("no-sb1.example.com", 443, n=1),
        hy2("no-sb2.example.com", 443, n=2),
        vless_tls("no-sb3.example.com", 443, n=3),
    ]
    tcp = dict([
        tcpfx("no-sb1.example.com", 443, 12),
        tcpfx("no-sb3.example.com", 443, 42),
    ])
    udp = dict([tcpfx("no-sb2.example.com", 443, 52)])
    return configs, {}, {"clock": CLOCK0, "tcp": tcp, "udp": udp}


@case("singbox_error")
def singbox_error():
    configs = [
        vless_tls("err1.example.com", 443, n=1),
        vless_tls("err2.example.com", 443, n=2),
        hy2("err3.example.com", 443, n=3),
        vless_reality("err4.example.com", 443, n=4),
    ]
    tcp = dict([
        tcpfx("err1.example.com", 443, 10),
        tcpfx("err2.example.com", 443, 20),
        tcpfx("err4.example.com", 443, 40),
    ])
    udp = dict([tcpfx("err3.example.com", 443, 30)])
    return configs, {}, {
        "clock": CLOCK0, "tcp": tcp, "udp": udp,
        "singbox_error": "FATAL decode: outbounds[9]: unknown field",
    }


@case("pustoy")
def pustoy():
    return [], {}, {"clock": CLOCK0}


@case("tolko_hy2")
def tolko_hy2():
    e1 = hy2("hy-a.example.com", 443, n=1)
    e2 = hy2("hy-b.example.com", 443, n=2)
    e3 = hy2("hy-c.example.com", 443, n=3)
    e4 = hy2("hy-d.example.com", 443, n=4, obfs=True, scheme="hy2")
    configs = [e1, e2, e3, e4]
    udp = dict([
        tcpfx("hy-a.example.com", 443, 50),
        tcpfx("hy-b.example.com", 443, 50, timeout=True),
        tcpfx("hy-c.example.com", 443, 50, refused=True),
        tcpfx("hy-d.example.com", 443, 40),
    ])
    socks = {
        "21000": socks_ok(8),
        "21001": {
            "conn_ms": 5,
            "recv_ms": 30,
            "responses": {
                "cp.cloudflare.com/generate_204": {"status": 204},
                "speed.cloudflare.com/__down?bytes=300000": {"status": 200, "body": 300000, "chunk": 70000},
            },
        },
        # 21002 — нет socks: реальный тест не прошёл
    }
    return configs, {}, {"clock": CLOCK0, "udp": udp, "socks": socks}


def main():
    name, in_path, hist_path, fx_path = sys.argv[1:5]
    configs, hist, fx = CASES[name]()
    with open(in_path, "w", encoding="utf-8") as f:
        json.dump(configs, f, ensure_ascii=False, indent=2)
    with open(hist_path, "w", encoding="utf-8") as f:
        json.dump(hist, f, ensure_ascii=False, separators=(",", ":"))
    with open(fx_path, "w", encoding="utf-8") as f:
        json.dump(fx, f, ensure_ascii=False, separators=(",", ":"))


if __name__ == "__main__":
    main()
