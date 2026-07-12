# httptime

Single-request HTTP timing breakdown: DNS, connect, TLS, TTFB, total.

## Overview

`curl -w` can do this too, with a format string most people copy-paste and
never fully read. This is the same idea as a small standalone script,
built on raw sockets rather than `requests`/`urllib` because neither
exposes connect-time and time-to-first-byte as separately measurable
events -- they hand back a response object after the fact.

## Usage

```
python3 httptime.py <url> [--method METHOD] [--timeout SECONDS]
```

A bare hostname without a scheme is treated as `https://`.

## Example

```
$ python3 httptime.py https://example.com
HTTP/1.1 200 OK
  body:    868 bytes
  dns:        40.3ms
  connect:     2.7ms
  tls:        80.1ms
  ttfb:      122.3ms
  total:     245.4ms
```

## Notes

- One request, not a benchmark tool -- run it a few times yourself if you
  want a distribution rather than a single sample.
- `total` is DNS + connect + TLS (if any) + TTFB + time to read the rest
  of the body, not wall-clock-measured separately, so it stays consistent
  even if a phase's own perf_counter call has a little overhead.
- Doesn't follow redirects; a 301/302 is reported as-is, with its own
  timing, not chased automatically.

## License

MIT, see `LICENSE`.
