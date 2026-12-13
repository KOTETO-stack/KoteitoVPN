#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
parity_ping_test_driver.py — эталон для паритет-тестов ping_test.

Запускает scripts/ping_test.py с фейковой сетью/временем/subprocess из фикстур
(та же схема, что у Rust-крейта koteito-ping-test):

    python3 parity_ping_test_driver.py <in_file> <out_file> <history_file> <singbox_bin>

Env:
    REAL_TEST=0              — только этап 1
    PING_TEST_FIXTURES       — файл фикстур (обязателен для паритет-прогонов)
    PING_TEST_ARTIFACTS      — каталог для копий конфигов sing-box

Схема фикстур (JSON):
    clock: float                   — стартовое виртуальное время
    consts: {...}                  — override констант (REALITY_CAP и т.д.)
    tcp: {"host:port": {latency_ms, timeout, refused, tls_ok, tls_ms, sni_fail: [sni]}}
    udp: {"host:port": {latency_ms, timeout, refused}}
    socks: {"порт": {conn_ms, recv_ms, socks_error, tls_fail_hosts: [host],
                     responses: {"host/path": {status, body, chunk, fail}}}}
    singbox_error: "текст stderr"  — fake sing-box падает с этим текстом
"""
import importlib.util
import json
import os
import ssl
import subprocess
import sys

BASE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(os.path.dirname(BASE), "scripts")

spec = importlib.util.spec_from_file_location(
    "ping_test", os.path.join(SCRIPTS, "ping_test.py")
)
pt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pt)

FIX = {}
if os.environ.get("PING_TEST_FIXTURES"):
    with open(os.environ["PING_TEST_FIXTURES"], "r", encoding="utf-8") as f:
        FIX = json.load(f)

# ---------- виртуальные часы ----------
CLOCK = [float(FIX.get("clock", 0.0))]


def clock_add(sec):
    CLOCK[0] += sec


pt.time.time = lambda: CLOCK[0]
pt.time.perf_counter = lambda: CLOCK[0]
pt.time.sleep = lambda s: clock_add(s)

# детерминированный random (в проде — случайный; для паритета — сид 12345)
_REAL_RANDOM = pt.random.Random
pt.random.Random = lambda *a, **k: _REAL_RANDOM(12345)

# пути из argv (как у Rust-бинаря)
pt.IN_FILE = sys.argv[1]
pt.OUT_FILE = sys.argv[2]
pt.HISTORY_FILE = sys.argv[3]
pt.SINGBOX_BIN = os.environ.get("SINGBOX_BIN") or sys.argv[4]
pt.REAL_TEST_ENABLED = os.environ.get("REAL_TEST", "1") != "0"

# override констант модуля из фикстур (тот же список, что у apply_consts_overrides в Rust)
for _k, _v in (FIX.get("consts") or {}).items():
    if _k in (
        "SAMPLES_PER_REASON", "SAMPLE_MAX_LEN", "MAX_PING_MS", "STAGE1_RETRIES",
        "RETRY_MAX_POOL", "HY2_CAP", "REALITY_CAP", "FAST_CAP", "RANDOM_CAP",
        "BATCH_SIZE", "MAX_REAL_MS", "SPEED_BYTES", "MIN_SPEED_KBPS",
        "HISTORY_INJECT", "HISTORY_MAX_FAILS", "HISTORY_GRACE_MIN_OK",
    ):
        setattr(pt, _k, _v)


def sock_entry_for(host, port):
    return FIX.get("tcp", {}).get("%s:%s" % (host, port))


# ---------- фейковый TCP/TLS (этап 1) ----------
class FakeStreamSock:
    def __init__(self, addr=None):
        self.addr = addr

    def settimeout(self, t):
        pass

    def close(self):
        pass


def fake_create_connection(addr, timeout=None):
    host, port = addr
    if host == "127.0.0.1":
        # как fake_connect в Rust: socks-фикстура по строковому порту
        se = FIX.get("socks", {}).get(str(port))
        if se is None:
            raise OSError("refused")
        clock_add(int(se.get("conn_ms", 5)) / 1000.0)
        return FakeStreamSock(addr=addr)
    e = sock_entry_for(host, port)
    if e is None:
        raise OSError("connect: ошибка")
    if e.get("timeout"):
        raise socket_timeout()
    if e.get("refused"):
        raise OSError("connect: ошибка")
    clock_add(int(e.get("latency_ms", 10)) / 1000.0)
    return FakeStreamSock(addr=(host, port))


class _SocketTimeout(Exception):
    pass


def socket_timeout():
    try:
        return pt.socket.timeout()
    except AttributeError:
        return _SocketTimeout()


class FakeSSLContext:
    check_hostname = True
    verify_mode = ssl.CERT_NONE

    def wrap_socket(self, sock, server_hostname=None, do_handshake_on_connect=True):
        host, port = sock.addr
        e = sock_entry_for(host, port)
        if e is None:
            raise ssl.SSLError("нет фикстуры")
        sf = e.get("sni_fail")
        if sf and server_hostname in sf:
            raise ssl.SSLError("sni fail")
        if not e.get("tls_ok", True):
            raise ssl.SSLError("tls fail")
        clock_add(int(e.get("tls_ms", 0)) / 1000.0)
        return FakeStreamSock(addr=sock.addr)


pt.socket.create_connection = fake_create_connection
pt.ssl.create_default_context = lambda: FakeSSLContext()

# ---------- фейковый UDP (этап 1, hysteria2) ----------
class FakeUdpSocket:
    def __init__(self, family=None, type=None):
        self._e = None
        self._addr = None

    def settimeout(self, t):
        pass

    def connect(self, addr):
        host, port = addr
        self._addr = addr
        self._e = FIX.get("udp", {}).get("%s:%s" % (host, port))

    def send(self, data):
        pass

    def recvfrom(self, n):
        e = self._e
        if e is None:
            raise OSError("нет фикстуры")
        if e.get("refused"):
            raise ConnectionRefusedError()
        if e.get("timeout"):
            raise socket_timeout()
        clock_add(int(e.get("latency_ms", 100)) / 1000.0)
        return (b"", self._addr)

    def close(self):
        pass


pt.socket.socket = FakeUdpSocket

# ---------- фейковый SOCKS5 (этап 2) ----------
class FakeSocksConn:
    """Точная копия FakeSocksConn из Rust-крейта (state-машина фаз)."""

    def __init__(self, port):
        self.port = port
        self.phase = 0
        self.buf = b""
        self.response = None
        self.response_done = False
        self.err = None
        self.recv_ms = 0
        self.body_total = 0
        self.body_sent = 0

    def socks_entry(self):
        return FIX.get("socks", {}).get(str(self.port))

    def tls_should_fail(self, host):
        e = self.socks_entry()
        if e is None:
            return False
        return host in (e.get("tls_fail_hosts") or [])

    def sendall(self, data):
        if self.phase == 0 and data == b"\x05\x01\x00":
            self.buf = b"\x05\x00"
            self.phase = 1
        elif self.phase == 1 and len(data) > 6 and data[0] == 5 and data[1] == 1:
            e = self.socks_entry()
            if e is not None and e.get("socks_error"):
                self.buf = b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00"
                self.err = "socks: ответ 7"
            else:
                self.buf = b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            self.phase = 2
        elif self.phase == 2:
            text = data.decode("utf-8", "replace")
            path = ""
            host = ""
            for line in text.split("\r\n"):
                if line.startswith("GET "):
                    path = line[4:].split(" ")[0]
                elif line.startswith("Host: "):
                    host = line[6:]
            e = self.socks_entry()
            if e is not None:
                self.recv_ms = int(e.get("recv_ms", 0))
            resp = None
            if e is not None:
                resp = (e.get("responses") or {}).get("%s%s" % (host, path))
            if resp is not None and not resp.get("fail"):
                self.response = resp
            else:
                self.err = "нет ответа"
            self.phase = 3

    def recv(self, n):
        if self.recv_ms > 0:
            clock_add(self.recv_ms / 1000.0)
        if self.err == "нет ответа":
            return b""
        if self.buf:
            take = min(n, len(self.buf))
            out = self.buf[:take]
            self.buf = self.buf[take:]
            return out
        if self.phase == 3 and not self.buf and not self.response_done:
            if self.response is not None:
                status = int(self.response.get("status", 204))
                header = ("HTTP/1.1 %d OK\r\n\r\n" % status).encode()
                body = int(self.response.get("body", 0))
                chunk = int(self.response.get("chunk", 65536))
                self.response_done = True
                if status == 204 or body == 0:
                    return header
                take = min(chunk, body)
                self.body_sent = take
                return header + b"\x00" * take
        if self.phase == 3 and self.response_done:
            chunk = int(self.response.get("chunk", 65536))
            remain = self.body_total - self.body_sent
            if remain > 0:
                take = min(chunk, remain)
                self.body_sent += take
                return b"\x00" * take
        return b""


def fake_fetch_via_socks(port, host, path, timeout, stop_after=0):
    start = CLOCK[0]
    deadline = start + timeout
    se = FIX.get("socks", {}).get(str(port))
    if se is None:
        raise OSError("connect: ошибка")
    clock_add(int(se.get("conn_ms", 5)) / 1000.0)
    conn = FakeSocksConn(port)
    conn.sendall(b"\x05\x01\x00")
    greet = conn.recv(2)
    if len(greet) < 2 or greet[0] != 5 or greet[1] != 0:
        raise RuntimeError("socks: рукопожатие")
    hb = host.encode()
    conn.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + (443).to_bytes(2, "big"))
    head = conn.recv(4)
    if len(head) < 4 or head[1] != 0:
        raise RuntimeError("socks: ответ %d" % (head[1] if len(head) >= 2 else 255))
    if head[3] == 1:
        conn.recv(6)
    elif head[3] == 4:
        conn.recv(18)
    elif head[3] == 3:
        n = conn.recv(1)[0]
        conn.recv(n + 2)
    if conn.tls_should_fail(host):
        raise ssl.SSLError("tls fail")
    req = (
        "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\n"
        "Accept: */*\r\nConnection: close\r\n\r\n" % (path, host)
    ).encode()
    conn.sendall(req)
    t_req = CLOCK[0]
    total = 0
    header_end = -1
    status = None
    while True:
        remaining = deadline - CLOCK[0]
        if remaining <= 0:
            break
        chunk = conn.recv(65536)
        if not chunk:
            break
        total += len(chunk)
        if header_end < 0:
            idx = chunk.find(b"\r\n\r\n")
            if idx >= 0:
                header_end = idx + 4
                parts = chunk.split(b" ", 2)
                if len(parts) >= 2:
                    status = int(parts[1])
        body = max(0, total - header_end) if header_end >= 0 else 0
        if header_end >= 0 and (status == 204 or (stop_after and body >= stop_after)):
            break
    if status is None:
        raise RuntimeError("нет ответа")
    end = CLOCK[0]
    body = max(0, total - header_end)
    return {
        "status": status,
        "total_ms": (end - start) * 1000,
        "xfer_ms": (end - t_req) * 1000,
        "body": body,
    }


pt.fetch_via_socks = fake_fetch_via_socks

# ---------- fake sing-box (subprocess) ----------
_POPEN_SEQ = [0]


class FakePopen:
    def __init__(self, args, stdout=None, stderr=None):
        cfg_path = args[3]
        n = _POPEN_SEQ[0]
        _POPEN_SEQ[0] += 1
        art = os.environ.get("PING_TEST_ARTIFACTS")
        if art:
            try:
                with open(cfg_path, "rb") as f:
                    content = f.read()
                with open(os.path.join(art, "singbox_cfg_%03d.json" % n), "wb") as f:
                    f.write(content)
            except Exception:
                pass
        self.returncode = None
        err_text = FIX.get("singbox_error")
        if err_text is not None:
            try:
                stdout.write(err_text)
                stdout.flush()
            except Exception:
                pass
            self.returncode = 1

    def poll(self):
        return self.returncode

    def terminate(self):
        self.returncode = 0

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        pass


pt.subprocess.Popen = FakePopen

# ---------- последовательный executor (детерминизм) ----------
class FakeFuture:
    def __init__(self, fn, args):
        self.fn = fn
        self.args = args
        self.res = None
        self.exc = None
        try:
            self.res = fn(*args)
        except Exception as e:  # noqa: BLE001
            self.exc = e

    def result(self):
        if self.exc is not None:
            raise self.exc
        return self.res


class FakeExecutor:
    def __init__(self, max_workers=None):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def submit(self, fn, *args):
        return FakeFuture(fn, args)

    def map(self, fn, *iterables):
        return [fn(*x) for x in zip(*iterables)]

    def shutdown(self, *a):
        pass


pt.cf.ThreadPoolExecutor = FakeExecutor
pt.cf.as_completed = lambda futs: list(futs)

if __name__ == "__main__":
    try:
        pt.main()
    except SystemExit:
        raise
    except BaseException as e:  # noqa: BLE001
        print("ДРАЙВЕР: ошибка: %r" % e)
        sys.exit(0)
