#!/usr/bin/env python3
"""Single-request HTTP timing breakdown: DNS, connect, TLS, TTFB, total.

`curl -w` can do this too, with a format string most people copy-paste and
never fully read. This is the same idea as one small script instead, using
raw sockets rather than `requests`/`urllib` so each phase can actually be
timed separately -- neither exposes connect-vs-first-byte as distinct
events.
"""

import argparse
import socket
import ssl
import sys
import time
from urllib.parse import urlsplit


def timed(fn):
    start = time.perf_counter()
    result = fn()
    return result, time.perf_counter() - start


def request(url, timeout, method):
    parts = urlsplit(url if "://" in url else "https://" + url)
    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    timings = {}

    addr_info, timings["dns"] = timed(lambda: socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP))
    ip = addr_info[0][4][0]

    sock, timings["connect"] = timed(lambda: socket.create_connection((ip, port), timeout=timeout))
    sock.settimeout(timeout)

    if parts.scheme == "https":
        ctx = ssl.create_default_context()
        wrapped, timings["tls"] = timed(lambda: ctx.wrap_socket(sock, server_hostname=host))
        sock = wrapped

    request_line = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: httptime/1.0\r\n\r\n"

    def send_and_wait_for_first_byte():
        sock.sendall(request_line.encode())
        return sock.recv(4096)

    first_chunk, timings["ttfb"] = timed(send_and_wait_for_first_byte)

    raw = bytearray(first_chunk)

    def read_rest():
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            raw.extend(chunk)

    _, read_rest_time = timed(read_rest)
    timings["total"] = timings["dns"] + timings["connect"] + timings.get("tls", 0) + timings["ttfb"] + read_rest_time

    sock.close()

    # raw is the whole response (status line + headers + body); split off
    # the body so "body: N bytes" reports the actual payload, not the
    # headers along with it
    header_end = raw.find(b"\r\n\r\n")
    if header_end == -1:
        status_line = raw.split(b"\r\n", 1)[0].decode(errors="replace")
        body_size = 0
    else:
        status_line = raw[:header_end].split(b"\r\n", 1)[0].decode(errors="replace")
        body_size = len(raw) - header_end - 4

    return status_line, body_size, timings


def main(argv=None):
    parser = argparse.ArgumentParser(description="Time the phases of a single HTTP request.")
    parser.add_argument("url")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--method", default="GET")
    args = parser.parse_args(argv)

    try:
        status_line, body_size, timings = request(args.url, args.timeout, args.method)
    except (socket.gaierror, socket.timeout, OSError, ssl.SSLError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    print(status_line)
    print(f"  body:    {body_size} bytes")
    print(f"  dns:     {timings['dns'] * 1000:7.1f}ms")
    print(f"  connect: {timings['connect'] * 1000:7.1f}ms")
    if "tls" in timings:
        print(f"  tls:     {timings['tls'] * 1000:7.1f}ms")
    print(f"  ttfb:    {timings['ttfb'] * 1000:7.1f}ms")
    print(f"  total:   {timings['total'] * 1000:7.1f}ms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
