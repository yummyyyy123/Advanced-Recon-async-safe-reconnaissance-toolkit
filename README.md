Advanced, async, safe reconnaissance toolkit (educational/lab use only).

Features:
 - asyncio-based port scanner with concurrency control and ulimit/file-handle safeguards
 - HTTP/HTTPS probing using aiohttp with strict TLS verification (default)
 - Basic non-exploitative fingerprinting: server header, TLS cert details, HTTP security headers
 - Rate limiting, jitter/backoff, retries
 - Structured output: JSON (default) + optional CSV
 - Configurable via CLI or YAML/JSON config file
 - Robust logging and safe defaults

Usage examples:
  python advanced_recon.py --host example.test --ports 22,80,443 --concurrency 200 --output out.json
  python advanced_recon.py --host localhost --range 1-1024 --csv report.csv

ONLY use on authorized targets.

Install deps: python -m pip install aiohttp

Run a quick test against localhost:
python advanced_recon.py --host localhost --json out.json --csv out.csv

Scan a specific port list:
python advanced_recon.py --host 192.16X.XX.XXX --ports 22,80,443 --concurrency 300
