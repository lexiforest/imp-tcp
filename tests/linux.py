"""Exercise real Linux TCP against smoltcp in one isolated network namespace."""
import concurrent.futures
import json
import os
import signal
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tomllib


with open("Cargo.toml", "rb") as manifest:
    CLIENT_VERSION = tomllib.load(manifest)["workspace"]["package"]["version"]


class Http(socketserver.BaseRequestHandler):
    def handle(self):
        assert self.client_address[0] == "192.0.2.2"
        info = self.request.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 8)
        peer_scale = info[6] & 15 if sys.byteorder == "little" else info[6] >> 4
        assert info[5] & 1  # timestamps
        if info[5] & 2:  # only the macOS preset offers SACK here
            assert info[5] & 4 and peer_scale == 6
            profile = b"2"
        else:
            assert 0 < self.request.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG) <= 1200
            scaled = bool(info[5] & 4)
            if scaled:
                assert peer_scale == 3
            profile = b"1" if scaled else b"0"
        self.request.settimeout(5)
        req = b"GET /" + profile + b" HTTP/1.1\r\nHost: imp.test\r\n\r\n"
        for _ in range(2):
            assert exact(self.request, len(req)) == req
            self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")


class ExampleHttp(socketserver.BaseRequestHandler):
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"

    def handle(self):
        assert self.client_address[0] == "192.0.2.2"
        self.request.settimeout(5)
        info = self.request.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 8)
        peer_scale = info[6] & 15 if sys.byteorder == "little" else info[6] >> 4
        assert info[5] & 7 == 7 and peer_scale == 6, info
        port = self.server.server_address[1]
        req = f"GET /demo?q=1 HTTP/1.1\r\nHost: imp.test:{port}\r\nUser-Agent: imp-tcp/{CLIENT_VERSION} (Linux)\r\nConnection: close\r\n\r\n".encode()
        if self.server.tls is None:
            assert exact(self.request, len(req)) == req
            self.request.sendall(self.response)
            return
        try:
            conn = self.server.tls.wrap_socket(self.request, server_side=True)
        except (ssl.SSLError, ConnectionResetError):
            return  # Negative cases abort the handshake.
        with conn:
            assert exact(conn, len(req)) == req
            conn.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n"
                         b"Trailer: X-End\r\n\r\n2\r\nhe\r\n3\r\nllo\r\n0\r\nX-End: done\r\n\r\n")
            conn.unwrap().close()  # Exchange TLS close_notify before TCP EOF.


def test_example():
    class TlsServer(Server):
        failed = False

        def handle_error(self, request, client_address):
            self.failed = True
            super().handle_error(request, client_address)

    client = "target/release/examples/http_client"
    profile = dict(os.environ, IMP_TCP_PROFILE="macos")
    with Server(("192.0.2.1", 8023), ExampleHttp) as server:
        server.tls = None
        threading.Thread(target=server.handle_request, daemon=True).start()
        result = subprocess.run([client, "http://imp.test:8023/demo?q=1#local"],
                                timeout=10, env=profile, capture_output=True, check=True)
        assert result.stdout == b"hello"
        assert b"HTTP/1.1 200 OK" in result.stderr and b"content-length: 5" in result.stderr.lower()

    with tempfile.TemporaryDirectory() as tmp, TlsServer(("192.0.2.1", 8024), ExampleHttp) as server:
        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=tmp, check=True, stdout=subprocess.DEVNULL)

        key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
        openssl("req", "-x509", *key, "-subj", "/CN=Example Test CA", "-days", "1",
                "-keyout", "ca.key", "-out", "ca.pem", "-addext", "basicConstraints=critical,CA:TRUE")
        openssl("req", "-new", *key, "-subj", "/CN=imp.test", "-keyout", "host.key",
                "-out", "host.csr", "-addext", "subjectAltName=DNS:imp.test")
        openssl("x509", "-req", "-in", "host.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-days", "1", "-copy_extensions", "copy", "-out", "host.pem")
        server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.tls.load_cert_chain(f"{tmp}/host.pem", f"{tmp}/host.key")
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            url = "https://imp.test:8024/demo?q=1"
            trusted = dict(profile, SSL_CERT_FILE=f"{tmp}/ca.pem")
            result = subprocess.run([client, url], timeout=10, env=trusted, capture_output=True, check=True)
            assert result.stdout == b"hello"
            assert b"transfer-encoding: chunked" in result.stderr.lower()
            assert b"x-end: done" in result.stderr.lower()
            for target, env, error in [(url, profile, b"UnknownIssuer"),
                                       (url.replace("imp.test", "192.0.2.1"), trusted, b"NotValidForName")]:
                result = subprocess.run([client, target], env=env, timeout=10, capture_output=True)
                assert result.returncode and not result.stdout and error in result.stderr, result
        finally:
            server.shutdown()
    assert not server.failed, "TLS server handler failed"
    print("Rust HTTP, HTTPS and certificate rejection over imp-tcp passed", flush=True)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        assert self.client_address[0] == "192.0.2.2"
        self.request.settimeout(5)
        try:
            data = self.request.makefile("rb").read()
        except ConnectionResetError:
            return  # idle-timeout test
        self.request.sendall(data)


def exact(s, n):
    result = bytearray()
    while len(result) < n:
        chunk = s.recv(n - len(result))
        assert chunk, "unexpected EOF"
        result.extend(chunk)
    return bytes(result)


def login(name=b"first", password=b"temporary", ok=True):
    s = socket.create_connection(("127.0.0.1", 1080), timeout=6)
    s.sendall(b"\x05\x02\x00\x02")
    assert exact(s, 2) == b"\x05\x02"
    s.sendall(bytes([1, len(name)]) + name + bytes([len(password)]) + password)
    response = exact(s, 2)
    assert response[0] == 1 and (response[1] == 0) == ok
    return s


def request(s, cmd=1, port=8020, host="192.0.2.1", expected=0):
    try:
        addr = b"\x01" + socket.inet_aton(host)
    except OSError:
        addr = bytes([3, len(host)]) + host.encode()
    s.sendall(bytes([5, cmd, 0]) + addr + struct.pack("!H", port))
    response = exact(s, 10)
    assert response[:4] == bytes([5, expected, 0, 1]), response
    if not expected:
        assert socket.inet_ntoa(response[4:8]) == "192.0.2.2"
        assert struct.unpack("!H", response[8:])[0] > 0


def session(i):
    with login((b"first", b"second", b"third", b"macos")[i % 4]) as s:
        start = time.monotonic()
        request(s, host="imp.test" if i % 2 else "192.0.2.1")
        elapsed = time.monotonic() - start
        payload = bytes([i % 256]) * (256 * 1024 + 33)
        s.sendall(payload)
        s.shutdown(socket.SHUT_WR)
        assert exact(s, len(payload)) == payload
        assert not s.recv(1)
        return elapsed


class Server(socketserver.ThreadingTCPServer):
    request_queue_size = 64


with Server(("192.0.2.1", 8020), Echo) as server, Server(("192.0.2.1", 8022), Http) as http:
    threading.Thread(target=http.serve_forever, daemon=True).start()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for binary in ["/tmp/imp-client", "/tmp/imp-static"]:
        subprocess.run([binary], check=True, timeout=10)
    with open("/etc/hosts", "a") as hosts:
        hosts.write("\n192.0.2.1 imp.test\n")
    test_example()
    cfg = dict(tun="imp0", source="192.0.2.2", mtu=1500, listen="127.0.0.1:1080",
               max_connections=max(128, int(os.getenv("IMP_SESSIONS", "24")) + 8),
               profiles={"first": {}, "second": {"timestamps": False, "congestion": "reno",
                                                 "sack": False, "window_scaling": False,
                                                 "mss_cap": 1200, "initial_window_cap": 8192},
                         "third": {"send_buffer": 4096, "recv_buffer": 8192,
                                   "dscp": 8, "dont_fragment": False, "ip_id": "sequential",
                                   "window_scale": 2, "timestamp_tick_ms": 4,
                                   "option_order": [3, 2, 4, 8], "option_padding": "nop",
                                   "initial_cwnd_segments": 3, "initial_rto_ms": 1200,
                                   "max_retransmissions": 4}},
               users={name: dict(profile=name, password_env="IMP_PASSWORD")
                      for name in ["first", "second", "third"]})
    with open("proxy.macos.example.json") as f:
        cfg["profiles"]["macos"] = json.load(f)["profiles"]["default"]
    cfg["users"]["macos"] = dict(profile="macos", password_env="IMP_PASSWORD")
    cfg["profiles"]["idle"] = {"idle_timeout_ms": 150}
    cfg["users"]["idle"] = dict(profile="idle", password_env="IMP_PASSWORD")
    with open("/tmp/proxy.json", "w") as f:
        json.dump(cfg, f)
    proxy = subprocess.Popen(["target/release/imp-proxy", "-c", "/tmp/proxy.json"],
                             env=dict(os.environ, IMP_PASSWORD="temporary"))
    try:
        for _ in range(100):
            assert proxy.poll() is None
            try:
                login(password=b"wrong", ok=False).close()
                break
            except ConnectionRefusedError:
                time.sleep(0.02)
        else:
            raise TimeoutError("proxy startup")
        for cmd in (2, 3):
            with login() as s:
                request(s, cmd=cmd, expected=7)
        with login() as s:
            request(s, host="127.0.0.1", expected=2)
        with login() as s:
            request(s, port=8021, expected=5)
        print("auth, BIND/UDP rejection, ACL and connection refusal passed", flush=True)
        with login(b"idle") as s:
            request(s)
            start = time.monotonic()
            assert s.recv(1) == b""
            assert 0.1 <= time.monotonic() - start < 3
        print("Idle timeout closed the stalled session", flush=True)
        count = int(os.getenv("IMP_SESSIONS", "24"))
        workers = int(os.getenv("IMP_WORKERS", "8"))
        start = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            latencies = sorted(pool.map(session, range(count)))
        elapsed = time.monotonic() - start
        with open(f"/proc/{proxy.pid}/status") as f:
            peak = next(line.strip() for line in f if line.startswith("VmHWM:"))
        print(f"{count} SOCKS5 relays, {workers} concurrent clients, IPv4 + DNS, "
              f"{count * (256 * 1024 + 33) * 2 / (1024 * 1024 * elapsed):.1f} MiB/s aggregate, "
              f"CONNECT p50 {latencies[count // 2]*1000:.2f} ms, "
              f"p99 {latencies[int(count * 0.99)]*1000:.2f} ms, {peak}")
    finally:
        proxy.send_signal(signal.SIGINT)
        proxy.wait(5)
    assert proxy.returncode == 0
    server.shutdown()
    http.shutdown()
