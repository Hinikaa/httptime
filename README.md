<div align="center">

<img src="logo.png" alt="httptime logo" width="110" />

<h1>httptime</h1>

<p>Zero-dependency HTTP(S) timing breakdown with ASCII waterfall bars, TLS inspection, and multi-request stats.</p>

[![CI](https://img.shields.io/github/actions/workflow/status/Hinikaa/httptime/ci.yml?branch=main&style=flat-square&color=7dcfff)](https://github.com/Hinikaa/httptime/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-7dcfff?style=flat-square)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-7dcfff?style=flat-square)](pyproject.toml)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-7dcfff?style=flat-square)](#install)

<br />

![httptime demo](demo.gif)

</div>

## What is httptime?

`curl -w` can time HTTP phases too, using a format string most people copy-paste and never fully read. `httptime` puts that breakdown into one readable Python standard-library tool built directly on `socket` and `ssl`—so DNS lookup, TCP connect, TLS handshake, TTFB, and payload transfer are timed as separate phases rather than hidden behind a high-level client like `requests` or `urllib`.

## Install

Run directly from a clone with zero dependencies:

```bash
git clone https://github.com/Hinikaa/httptime.git
cd httptime
python3 httptime.py https://example.com
```

Or install the `httptime` CLI entrypoint with `pip` (Python 3.10+):

```bash
pip install .
httptime https://example.com
```

## Quick tour

### Single request waterfall

```text
$ python3 httptime.py http://127.0.0.1:39039/ --no-color
HTTP/1.0 200 OK  127.0.0.1:39039  42 bytes
  DNS          1.2 ms  [██······························]   5.4%
  TCP          0.1 ms  [··█·····························]   0.5%
  TTFB        16.5 ms  [··████████████████████████······]  75.3%
  Transfer     4.1 ms  [··························██████]  18.8%
  Total       21.9 ms
```

For `https://` URLs (bare hostnames default to `https://`), `httptime` also times the `TLS` phase and prints the negotiated protocol, cipher, certificate subject/issuer, and expiry.

### Multi-request stats (`-n COUNT`)

```text
$ python3 httptime.py http://127.0.0.1:39039/ -n 3 --no-color
GET http://127.0.0.1:39039/  (3 requests)
  #1  200     21.6 ms  dns 1.0  tcp 0.1  ttfb 16.4  transfer 4.1
  #2  200     20.5 ms  dns 0.0  tcp 0.0  ttfb 16.3  transfer 4.1
  #3  200     20.6 ms  dns 0.0  tcp 0.0  ttfb 16.4  transfer 4.1

Average waterfall:
  DNS          0.4 ms  [█·······························]   1.7%
  TCP          0.1 ms  [·█······························]   0.3%
  TTFB        16.4 ms  [·█████████████████████████······]  78.4%
  Transfer     4.1 ms  [··························██████]  19.6%
  Total       20.9 ms

  Phase          min       avg       p95       max
  DNS         0.0 ms    0.4 ms    0.9 ms    1.0 ms
  TCP         0.0 ms    0.1 ms    0.1 ms    0.1 ms
  TTFB       16.3 ms   16.4 ms   16.4 ms   16.4 ms
  Transfer    4.1 ms    4.1 ms    4.1 ms    4.1 ms
  Total      20.5 ms   20.9 ms   21.5 ms   21.6 ms
```

### Custom method, headers, and JSON output

```text
$ python3 httptime.py http://127.0.0.1:39039/ -X POST -H "Accept: application/json" --json
{
  "url": "http://127.0.0.1:39039/",
  "method": "POST",
  "status_code": 201,
  "status_line": "HTTP/1.0 201 Created",
  "remote_ip": "127.0.0.1",
  "remote_port": 39039,
  "body_bytes": 17,
  "headers": {
    "server": "BaseHTTP/0.6 Python/3.14.7",
    "date": "Sat, 28 Nov 2026 11:15:10 GMT",
    "content-type": "application/json",
    "content-length": "17"
  },
  "timings_ms": {
    "dns": 1.009,
    "connect": 0.088,
    "ttfb": 12.396,
    "transfer": 0.038,
    "total": 13.531
  },
  "tls": null
}
```

## Options & reference

| Flag | Default | Description |
| --- | --- | --- |
| `url` | — | Target URL (bare hostnames default to `https://`) |
| `-X`, `--method` | `GET` | HTTP request method |
| `-H`, `--header` | `[]` | Custom request header `'Name: Value'` (repeatable) |
| `-L`, `--location` | `False` | Follow HTTP 3xx redirects and time each hop |
| `--max-redirects` | `10` | Maximum redirect hops to follow with `-L` |
| `-n`, `--count` | `1` | Number of sequential requests to run for min/avg/p95/max stats |
| `--timeout` | `10.0` | Socket timeout in seconds |
| `-k`, `--insecure` | `False` | Skip TLS certificate verification |
| `--json` | `False` | Emit machine-readable JSON output |
| `--no-color` | `False` | Disable ANSI colors (also honors `NO_COLOR`) |
| `-V`, `--version` | — | Show version and exit |
| `-h`, `--help` | — | Show help message and exit |

## What httptime doesn't do

- **No concurrent load generation.** `-n COUNT` runs requests sequentially to measure latency consistency, not throughput under load (use `hey`, `wrk`, or `oha` for load testing).
- **HTTP/1.1 over TCP only.** `httptime` speaks `HTTP/1.1` with `Connection: close` over raw sockets; it does not negotiate HTTP/2 or HTTP/3 (QUIC).
- **No request body upload flags.** It focuses on request phase latency (`GET`, `HEAD`, `POST`, `DELETE`, custom headers) rather than multipart uploads or cookie jars.

## How it compares

| Tool | Dependencies | Waterfall UI | Multi-run stats | TLS cert details |
| --- | --- | --- | --- | --- |
| **`httptime`** | Python stdlib only | Yes (ASCII + ANSI) | `min` / `avg` / `p95` / `max` | Protocol, cipher, subject, expiry |
| `curl -w` | `libcurl` binary | No (manual format string) | No | Verbose flag (`-v`) |
| `httpstat` | Python + `curl` wrapper | Yes | No | Via `curl` |

## Under the hood

Each request executes five distinct `time.perf_counter()`-bracketed stages:

1. **DNS** — `socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)` resolves target addresses.
2. **TCP** — connects to the resolved address family/sockaddr in order.
3. **TLS** *(HTTPS only)* — `ssl.create_default_context().wrap_socket(...)` performs the handshake and inspects `version()`, `cipher()`, and `getpeercert()`.
4. **TTFB** — sends the `HTTP/1.1` request (`Connection: close`) and waits for the first `recv(4096)` chunk.
5. **Transfer** — drains remaining response bytes until EOF, `Content-Length`, or chunked `0\r\n\r\n` terminator.

`Total` is the sum of all measured phases so the waterfall percentages always add up cleanly to 100%.

## License

MIT — see [LICENSE](LICENSE).
