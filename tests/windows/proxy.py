"""SOCKS5 over loopback, userspace TCP over a temporary Wintun link."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile


def receive(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            raise EOFError("short read")
        data.extend(chunk)
    return data


def test_proxy():
    config = json.loads(Path("proxy.windows.example.json").read_text())
    config["listen"] = "127.0.0.1:0"
    config["users"] = {}
    host = config["tun_host"]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "proxy.json"
        path.write_text(json.dumps(config))
        with subprocess.Popen(
            ["target/debug/imp-proxy.exe", "--config", path],
            stderr=subprocess.PIPE, text=True,
        ) as proxy:
            try:
                line = proxy.stderr.readline().strip()
                print(line, flush=True)
                assert line.startswith("SOCKS5 listening on 127.0.0.1:")
                port = int(line.split()[3].split(":")[1])
                with socket.create_server((host, 0)) as listener, socket.create_connection(
                    ("127.0.0.1", port), timeout=12
                ) as client:
                    listener.settimeout(5)
                    client.sendall(b"\x05\x01\x00")
                    assert receive(client, 2) == b"\x05\x00"
                    client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host)
                                   + listener.getsockname()[1].to_bytes(2, "big"))
                    reply = receive(client, 10)
                    assert reply[:4] == b"\x05\x00\x00\x01", reply
                    server, peer = listener.accept()
                    with server:
                        assert peer[0] == config["source"], peer
                        server.settimeout(5)
                        data = os.urandom(32768)
                        client.sendall(data)
                        assert receive(server, len(data)) == data
                        server.sendall(data)
                        assert receive(client, len(data)) == data
                        print("SOCKS5 Wintun round trip passed", peer)
            finally:
                if proxy.poll() is None:
                    proxy.terminate()
                proxy.wait(timeout=5)
                print(proxy.stderr.read())


if __name__ == "__main__":
    test_proxy()
