#!/usr/bin/env python3
"""HTTP timing breakdown: DNS, TCP, TLS, TTFB, Transfer, and ASCII waterfall.

`curl -w` can do this too, with a format string most people copy-paste and
never fully read. This is the same idea as one zero-dependency script, using
raw sockets rather than `requests`/`urllib` so each phase is timed separately.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
import os
import socket
import ssl
import sys
import time
from typing import Any
from urllib.parse import urljoin, urlsplit

__version__ = "0.2.0"

REDIRECT_STATUSES = {301, 302, 303, 307, 308}
PHASES = ("dns", "connect", "tls", "ttfb", "transfer")
PHASE_LABELS = {
    "dns": "DNS",
    "connect": "TCP",
    "tls": "TLS",
    "ttfb": "TTFB",
    "transfer": "Transfer",
}
PHASE_ANSI = {
    "dns": "36",       # cyan (#7dcfff)
    "connect": "34",   # blue
    "tls": "35",       # magenta
    "ttfb": "33",      # yellow
    "transfer": "32",  # green
}


@dataclass
class RequestResult:
    """Measured result for a single HTTP(S) hop."""

    url: str
    method: str
    status_line: str
    status_code: int
    body_size: int
    timings: dict[str, float]
    remote_ip: str
    remote_port: int
    headers: dict[str, str] = field(default_factory=dict)
    tls: dict[str, Any] | None = None


def timed(fn):
    """Run `fn()` and return `(result, elapsed_seconds)`."""
    start = time.perf_counter()
    result = fn()
    return result, time.perf_counter() - start


def _normalize_url(url: str) -> str:
    return url if "://" in url else "https://" + url


def _format_host_header(host: str, port: int, scheme: str) -> str:
    formatted_host = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    if port != default_port:
        return f"{formatted_host}:{port}"
    return formatted_host


def _parse_headers_arg(raw_headers: list[str] | None) -> list[tuple[str, str]]:
    parsed: list[tuple[str, str]] = []
    for item in raw_headers or []:
        if ":" not in item:
            raise ValueError(f"invalid header {item!r}: expected 'Name: Value'")
        name, value = item.split(":", 1)
        name = name.strip()
        if not name:
            raise ValueError(f"invalid header {item!r}: empty header name")
        parsed.append((name, value.strip()))
    return parsed


def _parse_rdn(rdn_tuple: tuple[Any, ...]) -> str:
    parts: list[str] = []
    for rdn in rdn_tuple:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def _extract_cn(rdn_tuple: tuple[Any, ...]) -> str | None:
    for rdn in rdn_tuple:
        for key, value in rdn:
            if key == "commonName":
                return str(value)
    return None


def _inspect_tls(sock: ssl.SSLSocket) -> dict[str, Any]:
    cipher = sock.cipher()
    cert = sock.getpeercert() or {}
    subject_raw = cert.get("subject", ())
    issuer_raw = cert.get("issuer", ())
    not_after = cert.get("notAfter")
    not_before = cert.get("notBefore")

    days_remaining: int | None = None
    expires_iso: str | None = None
    if not_after:
        try:
            expiry_ts = ssl.cert_time_to_seconds(not_after)
            days_remaining = int((expiry_ts - time.time()) // 86400)
            expires_iso = time.strftime("%Y-%m-%d", time.gmtime(expiry_ts))
        except ValueError:
            pass

    san = [val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"]

    return {
        "protocol": sock.version(),
        "cipher": cipher[0] if cipher else None,
        "cipher_bits": cipher[2] if cipher else None,
        "subject": _extract_cn(subject_raw) or _parse_rdn(subject_raw) or None,
        "subject_dn": _parse_rdn(subject_raw) or None,
        "issuer": _extract_cn(issuer_raw) or _parse_rdn(issuer_raw) or None,
        "not_before": not_before,
        "not_after": not_after,
        "expires": expires_iso,
        "days_remaining": days_remaining,
        "san": san,
    }


def _parse_http_response(raw: bytes) -> tuple[str, int, dict[str, str], int]:
    header_end = raw.find(b"\r\n\r\n")
    if header_end == -1:
        status_line = raw.split(b"\r\n", 1)[0].decode(errors="replace")
        return status_line, _parse_status_code(status_line), {}, 0

    header_block = raw[:header_end].decode(errors="replace")
    lines = header_block.split("\r\n")
    status_line = lines[0] if lines else ""
    status_code = _parse_status_code(status_line)

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            key = k.strip().lower()
            val = v.strip()
            headers[key] = f"{headers[key]}, {val}" if key in headers else val

    body_bytes = raw[header_end + 4 :]
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body_size = _decoded_chunked_length(body_bytes)
    else:
        body_size = len(body_bytes)

    return status_line, status_code, headers, body_size


def _parse_status_code(status_line: str) -> int:
    parts = status_line.split(None, 2)
    if len(parts) >= 2 and parts[1].isdigit():
        return int(parts[1])
    return 0


def _decoded_chunked_length(data: bytes) -> int:
    pos = 0
    total = 0
    n = len(data)
    while pos < n:
        line_end = data.find(b"\r\n", pos)
        if line_end == -1:
            return len(data)
        size_token = data[pos:line_end].split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_token, 16)
        except ValueError:
            return len(data)
        if chunk_size == 0:
            return total
        pos = line_end + 2
        avail = min(chunk_size, n - pos)
        total += avail
        pos += chunk_size + 2
    return total


def _body_complete(raw: bytearray, method: str) -> bool:
    header_end = raw.find(b"\r\n\r\n")
    if header_end == -1:
        return False

    header_block = raw[:header_end].decode(errors="replace")
    lines = header_block.split("\r\n")
    status_code = _parse_status_code(lines[0] if lines else "")
    if method.upper() == "HEAD" or status_code in (204, 304) or (100 <= status_code < 200):
        return True

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    body = raw[header_end + 4 :]
    if "chunked" in headers.get("transfer-encoding", "").lower():
        return b"\r\n0\r\n\r\n" in raw[header_end:] or body.startswith(b"0\r\n\r\n")

    if "content-length" in headers:
        try:
            expected = int(headers["content-length"])
            return len(body) >= expected
        except ValueError:
            pass
    return False


def _connect_resolved(addr_info: list[Any], timeout: float) -> tuple[socket.socket, str, int]:
    last_err: OSError | None = None
    for family, socktype, proto, _, sockaddr in addr_info:
        sock: socket.socket | None = None
        try:
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(timeout)
            sock.connect(sockaddr)
            return sock, str(sockaddr[0]), int(sockaddr[1])
        except OSError as exc:
            last_err = exc
            if sock is not None:
                sock.close()
    assert last_err is not None
    raise last_err


def measure_request(
    url: str,
    timeout: float = 10.0,
    method: str = "GET",
    headers: list[tuple[str, str]] | None = None,
    insecure: bool = False,
) -> RequestResult:
    """Perform a single HTTP(S) request and return full timings and metadata."""
    normalized_url = _normalize_url(url)
    parts = urlsplit(normalized_url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme: {scheme!r}")
    host = parts.hostname
    if not host:
        raise ValueError(f"invalid URL (missing host): {url!r}")

    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    method_upper = method.upper()

    timings: dict[str, float] = {}
    addr_info, timings["dns"] = timed(
        lambda: socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    )

    (sock, remote_ip, remote_port), timings["connect"] = timed(
        lambda: _connect_resolved(addr_info, timeout)
    )

    tls_info: dict[str, Any] | None = None
    try:
        if scheme == "https":
            ctx = ssl.create_default_context()
            if insecure:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            sock, timings["tls"] = timed(lambda: ctx.wrap_socket(sock, server_hostname=host))
            tls_info = _inspect_tls(sock)

        header_map: dict[str, tuple[str, str]] = {
            "host": ("Host", _format_host_header(host, port, scheme)),
            "connection": ("Connection", "close"),
            "user-agent": ("User-Agent", f"httptime/{__version__}"),
            "accept": ("Accept", "*/*"),
        }
        for k, v in headers or []:
            header_map[k.lower()] = (k, v)

        req_lines = [f"{method_upper} {path} HTTP/1.1"]
        req_lines.extend(f"{k}: {v}" for k, v in header_map.values())
        payload = ("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8")

        def send_and_wait_for_first_byte() -> bytes:
            sock.sendall(payload)
            return sock.recv(4096)

        first_chunk, timings["ttfb"] = timed(send_and_wait_for_first_byte)
        raw = bytearray(first_chunk)

        def read_rest() -> None:
            if not first_chunk or _body_complete(raw, method_upper):
                return
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                raw.extend(chunk)
                if _body_complete(raw, method_upper):
                    break

        _, timings["transfer"] = timed(read_rest)
        timings["total"] = (
            timings["dns"]
            + timings["connect"]
            + timings.get("tls", 0.0)
            + timings["ttfb"]
            + timings["transfer"]
        )
    finally:
        sock.close()

    status_line, status_code, resp_headers, body_size = _parse_http_response(bytes(raw))
    return RequestResult(
        url=normalized_url,
        method=method_upper,
        status_line=status_line,
        status_code=status_code,
        body_size=body_size,
        timings=timings,
        remote_ip=remote_ip,
        remote_port=remote_port,
        headers=resp_headers,
        tls=tls_info,
    )


def request(
    url: str,
    timeout: float = 10.0,
    method: str = "GET",
    headers: list[tuple[str, str]] | None = None,
    insecure: bool = False,
) -> tuple[str, int, dict[str, float]]:
    """Backward-compatible wrapper returning `(status_line, body_size, timings)`."""
    res = measure_request(url, timeout=timeout, method=method, headers=headers, insecure=insecure)
    return res.status_line, res.body_size, res.timings


def follow_request(
    url: str,
    timeout: float = 10.0,
    method: str = "GET",
    headers: list[tuple[str, str]] | None = None,
    follow_redirects: bool = False,
    max_redirects: int = 10,
    insecure: bool = False,
) -> list[RequestResult]:
    """Execute a request and optionally follow HTTP redirects, returning all hops."""
    current_url = _normalize_url(url)
    current_method = method.upper()
    hops: list[RequestResult] = []

    for _ in range(max_redirects + 1):
        res = measure_request(
            current_url,
            timeout=timeout,
            method=current_method,
            headers=headers,
            insecure=insecure,
        )
        hops.append(res)

        location = res.headers.get("location")
        if not follow_redirects or res.status_code not in REDIRECT_STATUSES or not location:
            return hops

        current_url = urljoin(current_url, location)
        if res.status_code in (301, 302, 303) and current_method not in ("GET", "HEAD"):
            current_method = "GET"

    raise ValueError(f"exceeded maximum redirects ({max_redirects})")


def _should_use_color(no_color_flag: bool) -> bool:
    if no_color_flag or os.environ.get("NO_COLOR", "") != "":
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    if os.environ.get("FORCE_COLOR", "") != "":
        return True
    return sys.stdout.isatty()


def _c(text: str, code: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"\x1b[{code}m{text}\x1b[0m"


def _status_color(status_code: int) -> str:
    if 200 <= status_code < 300:
        return "32"
    if 300 <= status_code < 400:
        return "33"
    if status_code >= 400:
        return "31"
    return "36"


def _format_ms(seconds: float) -> str:
    return f"{seconds * 1000:7.1f} ms"


def format_waterfall(
    timings: dict[str, float],
    use_color: bool = False,
    bar_width: int = 32,
) -> list[str]:
    """Render ASCII waterfall rows for measured phases."""
    active_phases = [p for p in PHASES if p in timings]
    total = timings.get("total") or sum(timings[p] for p in active_phases)
    lines: list[str] = []

    offset = 0.0
    for phase in active_phases:
        dur = max(0.0, timings[phase])
        pct = (dur / total * 100.0) if total > 0 else 0.0
        if total > 0:
            start_col = min(bar_width - 1, int(round((offset / total) * bar_width)))
            end_col = min(bar_width, int(round(((offset + dur) / total) * bar_width)))
            span = max(1 if dur > 0 else 0, end_col - start_col)
            if start_col + span > bar_width:
                start_col = max(0, bar_width - span)
        else:
            start_col = 0
            span = 0

        left = "·" * start_col
        fill = "█" * span
        right = "·" * max(0, bar_width - start_col - span)

        if use_color:
            bar = (
                _c(left, "90", True)
                + _c(fill, PHASE_ANSI[phase], True)
                + _c(right, "90", True)
            )
            label = _c(f"{PHASE_LABELS[phase]:<8}", PHASE_ANSI[phase], True)
        else:
            bar = left + fill + right
            label = f"{PHASE_LABELS[phase]:<8}"

        lines.append(f"  {label} {_format_ms(dur)}  [{bar}] {pct:5.1f}%")
        offset += dur

    total_label = _c("Total   ", "1", use_color)
    total_val = _c(_format_ms(total), "1;36", use_color)
    lines.append(f"  {total_label} {total_val}")
    return lines


def compute_stats(values: list[float]) -> dict[str, float]:
    """Return min, avg, p95, and max for a non-empty list of floats."""
    if not values:
        raise ValueError("values must not be empty")
    s = sorted(values)
    idx = 0.95 * (len(s) - 1)
    lo = int(idx)
    hi = min(lo + 1, len(s) - 1)
    frac = idx - lo
    p95 = s[lo] + frac * (s[hi] - s[lo])
    return {
        "min": s[0],
        "avg": sum(s) / len(s),
        "p95": p95,
        "max": s[-1],
    }


def _aggregate_hop_timings(hops: list[RequestResult]) -> dict[str, float]:
    agg: dict[str, float] = {}
    for phase in PHASES:
        if any(phase in h.timings for h in hops):
            agg[phase] = sum(h.timings.get(phase, 0.0) for h in hops)
    agg["total"] = sum(h.timings["total"] for h in hops)
    return agg


def _format_tls_lines(tls_info: dict[str, Any], use_color: bool) -> list[str]:
    proto = tls_info.get("protocol") or "unknown"
    cipher = tls_info.get("cipher")
    cipher_part = f" ({cipher})" if cipher else ""
    lines = [f"  {_c('TLS Cert', '35', use_color)}  {proto}{cipher_part}"]
    subj = tls_info.get("subject")
    issuer = tls_info.get("issuer")
    if subj or issuer:
        lines.append(f"            subject: {subj or '-'}  issuer: {issuer or '-'}")
    expires = tls_info.get("expires") or tls_info.get("not_after")
    days = tls_info.get("days_remaining")
    if expires is not None:
        days_str = f" ({days}d remaining)" if days is not None else ""
        lines.append(f"            expires: {expires}{days_str}")
    return lines


def _format_single_output(hops: list[RequestResult], use_color: bool) -> str:
    lines: list[str] = []
    final = hops[-1]
    if len(hops) == 1:
        status = _c(final.status_line, _status_color(final.status_code), use_color)
        meta = _c(f"{final.remote_ip}:{final.remote_port}  {final.body_size} bytes", "90", use_color)
        lines.append(f"{status}  {meta}")
        lines.extend(format_waterfall(final.timings, use_color=use_color))
        if final.tls:
            lines.append("")
            lines.extend(_format_tls_lines(final.tls, use_color))
    else:
        for idx, hop in enumerate(hops, 1):
            status = _c(f"{hop.status_code}", _status_color(hop.status_code), use_color)
            lines.append(
                f"Hop {idx}  {hop.method} {hop.url}  ->  {status}  "
                f"({hop.timings['total'] * 1000:.1f} ms, {hop.body_size} bytes)"
            )
            lines.extend(format_waterfall(hop.timings, use_color=use_color))
            if hop.tls:
                lines.extend(_format_tls_lines(hop.tls, use_color))
            lines.append("")
        agg = _aggregate_hop_timings(hops)
        lines.append(_c(f"Total across {len(hops)} hops: {agg['total'] * 1000:.1f} ms", "1;36", use_color))
    return "\n".join(lines)


def _format_multi_output(
    url: str,
    method: str,
    runs: list[list[RequestResult]],
    use_color: bool,
) -> str:
    count = len(runs)
    lines: list[str] = [
        _c(f"{method.upper()} {url}", "1", use_color)
        + "  "
        + _c(f"({count} requests)", "90", use_color)
    ]

    run_timings: list[dict[str, float]] = []
    for idx, hops in enumerate(runs, 1):
        agg = _aggregate_hop_timings(hops)
        run_timings.append(agg)
        final = hops[-1]
        status = _c(f"{final.status_code}", _status_color(final.status_code), use_color)
        hop_note = f"  [{len(hops)} hops]" if len(hops) > 1 else ""
        parts = [
            f"{PHASE_LABELS[p].lower()} {agg[p] * 1000:.1f}"
            for p in PHASES
            if p in agg
        ]
        detail = _c("  ".join(parts), "90", use_color)
        lines.append(
            f"  #{idx:<2} {status}  {_format_ms(agg['total'])}  {detail}{hop_note}"
        )

    avg_timings: dict[str, float] = {}
    for phase in (*PHASES, "total"):
        vals = [t[phase] for t in run_timings if phase in t]
        if vals:
            avg_timings[phase] = sum(vals) / len(vals)

    lines.append("")
    lines.append(_c("Average waterfall:", "1", use_color))
    lines.extend(format_waterfall(avg_timings, use_color=use_color))

    lines.append("")
    header = f"  {'Phase':<8} {'min':>9} {'avg':>9} {'p95':>9} {'max':>9}"
    lines.append(_c(header, "1", use_color))
    for phase in (*PHASES, "total"):
        vals = [t[phase] for t in run_timings if phase in t]
        if not vals:
            continue
        st = compute_stats(vals)
        label = PHASE_LABELS.get(phase, "Total")
        row = (
            f"  {label:<8} "
            f"{st['min'] * 1000:6.1f} ms "
            f"{st['avg'] * 1000:6.1f} ms "
            f"{st['p95'] * 1000:6.1f} ms "
            f"{st['max'] * 1000:6.1f} ms"
        )
        lines.append(_c(row, "1;36", use_color) if phase == "total" else row)

    final_tls = runs[-1][-1].tls
    if final_tls:
        lines.append("")
        lines.extend(_format_tls_lines(final_tls, use_color))

    return "\n".join(lines)


def _hop_to_dict(hop: RequestResult) -> dict[str, Any]:
    return {
        "url": hop.url,
        "method": hop.method,
        "status_code": hop.status_code,
        "status_line": hop.status_line,
        "remote_ip": hop.remote_ip,
        "remote_port": hop.remote_port,
        "body_bytes": hop.body_size,
        "headers": hop.headers,
        "timings_ms": {k: round(v * 1000.0, 3) for k, v in hop.timings.items()},
        "tls": hop.tls,
    }


def build_json_payload(
    url: str,
    method: str,
    runs: list[list[RequestResult]],
) -> dict[str, Any]:
    """Serialize single or multi-request timing results into JSON-friendly data."""
    if len(runs) == 1:
        hops = runs[0]
        final = _hop_to_dict(hops[-1])
        if len(hops) > 1:
            agg = _aggregate_hop_timings(hops)
            final["total_timings_ms"] = {k: round(v * 1000.0, 3) for k, v in agg.items()}
            final["hops"] = [_hop_to_dict(h) for h in hops]
        return final

    run_timings = [_aggregate_hop_timings(hops) for hops in runs]
    summary_ms: dict[str, dict[str, float]] = {}
    for phase in (*PHASES, "total"):
        vals = [t[phase] * 1000.0 for t in run_timings if phase in t]
        if vals:
            st = compute_stats(vals)
            summary_ms[phase] = {k: round(v, 3) for k, v in st.items()}

    serialized_runs = []
    for hops in runs:
        entry = _hop_to_dict(hops[-1])
        if len(hops) > 1:
            agg = _aggregate_hop_timings(hops)
            entry["total_timings_ms"] = {k: round(v * 1000.0, 3) for k, v in agg.items()}
            entry["hops"] = [_hop_to_dict(h) for h in hops]
        serialized_runs.append(entry)

    return {
        "url": _normalize_url(url),
        "method": method.upper(),
        "count": len(runs),
        "requests": serialized_runs,
        "summary_ms": summary_ms,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="httptime",
        description="Time HTTP(S) request phases with an ASCII waterfall, TLS inspection, and multi-request stats.",
    )
    parser.add_argument("url", help="Target URL (bare hostnames default to https://)")
    parser.add_argument("-X", "--method", default="GET", help="HTTP method (default: GET)")
    parser.add_argument(
        "-H",
        "--header",
        action="append",
        default=[],
        metavar="HEADER",
        help="Custom request header 'Name: Value' (repeatable)",
    )
    parser.add_argument(
        "-L",
        "--location",
        action="store_true",
        help="Follow HTTP 3xx redirects",
    )
    parser.add_argument(
        "--max-redirects",
        type=int,
        default=10,
        help="Maximum redirects to follow with -L (default: 10)",
    )
    parser.add_argument(
        "-n",
        "--count",
        type=int,
        default=1,
        help="Number of sequential requests to run (default: 1)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Socket timeout in seconds (default: 10.0)",
    )
    parser.add_argument(
        "-k",
        "--insecure",
        action="store_true",
        help="Skip TLS certificate verification",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors (also honors NO_COLOR)",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.count < 1:
        print("error: --count must be >= 1", file=sys.stderr)
        return 2
    if args.max_redirects < 0:
        print("error: --max-redirects must be >= 0", file=sys.stderr)
        return 2
    if args.timeout <= 0:
        print("error: --timeout must be > 0", file=sys.stderr)
        return 2

    try:
        parsed_headers = _parse_headers_arg(args.header)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    runs: list[list[RequestResult]] = []
    try:
        for _ in range(args.count):
            hops = follow_request(
                args.url,
                timeout=args.timeout,
                method=args.method,
                headers=parsed_headers,
                follow_redirects=args.location,
                max_redirects=args.max_redirects,
                insecure=args.insecure,
            )
            runs.append(hops)
    except (socket.gaierror, socket.timeout, OSError, ssl.SSLError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(build_json_payload(args.url, args.method, runs), indent=2))
        return 0

    use_color = _should_use_color(args.no_color)
    if args.count == 1:
        print(_format_single_output(runs[0], use_color=use_color))
    else:
        print(_format_multi_output(_normalize_url(args.url), args.method, runs, use_color=use_color))
    return 0


if __name__ == "__main__":
    sys.exit(main())
