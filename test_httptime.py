"""Run with: python3 test_httptime.py -- talks to a real local socket, no internet needed."""

import socket
import threading

from httptime import request


def serve_once(sock, response):
    conn, _ = sock.accept()
    conn.recv(4096)  # drain the request
    conn.sendall(response)
    conn.close()


def test_request_against_local_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
    thread = threading.Thread(target=serve_once, args=(server, response), daemon=True)
    thread.start()

    try:
        status_line, body_size, timings = request(f"http://127.0.0.1:{port}/", timeout=2.0, method="GET")
        assert status_line == "HTTP/1.1 200 OK"
        assert body_size == 5, f"expected 5-byte body, got {body_size}"
        assert "tls" not in timings, "expected no TLS phase for a plain http:// URL"
        for phase in ("dns", "connect", "ttfb", "total"):
            assert timings[phase] >= 0
    finally:
        server.close()


if __name__ == "__main__":
    test_request_against_local_server()
    print("ok")
