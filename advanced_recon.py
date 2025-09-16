#!/usr/bin/env python3
"""
advanced_recon_fixed.py
Fixed version of the advanced async recon toolkit (authorized targets only).
"""

from __future__ import annotations
import argparse
import asyncio
import csv
import json
import logging
import random
import re
import ssl
import signal
import socket
import sys
import time
from dataclasses import dataclass, asdict
from typing import List, Optional, Dict, Any, Tuple

import aiohttp

# ---------------------------
# Defaults & limits
# ---------------------------
DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 587, 636, 3306, 3389, 5900, 8080, 8443]
MAX_CONCURRENCY = 1000
DEFAULT_CONCURRENCY = 200
CONNECT_TIMEOUT = 3.0
RETRY_BASE_DELAY = 0.5
MAX_RETRIES = 2

# ---------------------------
# Logging
# ---------------------------
logger = logging.getLogger("advanced_recon")
handler = logging.StreamHandler()
formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S")
handler.setFormatter(formatter)
logger.addHandler(handler)
logger.setLevel(logging.INFO)

# ---------------------------
# Data class
# ---------------------------
@dataclass
class PortResult:
    host: str
    ip: str
    port: int
    open: bool
    banner: str
    tcp_rtt_ms: Optional[float]
    http_info: Optional[Dict[str, Any]]

# ---------------------------
# Helpers
# ---------------------------
SERVER_VERSION_RE = re.compile(r"([\w\-\_\/\.]+)\/?([\d\.]+)?")

def parse_server_header(header_value: str) -> Dict[str, Any]:
    result = {}
    if not header_value:
        return result
    m = SERVER_VERSION_RE.search(header_value)
    if m:
        result["product"] = m.group(1)
        if m.group(2):
            result["version"] = m.group(2)
    result["raw"] = header_value
    return result

def basic_security_headers(headers: Dict[str, str]) -> Dict[str, bool]:
    keys = {k.lower(): v for k, v in headers.items()}
    return {
        "hsts": "strict-transport-security" in keys,
        "x_frame_options": "x-frame-options" in keys,
        "x_content_type_options": "x-content-type-options" in keys,
        "csp": "content-security-policy" in keys,
        "referrer_policy": "referrer-policy" in keys,
    }

def parse_ports_spec(spec: Optional[str], port_range: Optional[str]) -> List[int]:
    ports = set()
    if spec:
        for part in spec.split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                a,b = part.split("-",1)
                try:
                    a_i, b_i = int(a), int(b)
                except ValueError:
                    continue
                for p in range(max(1,a_i), min(65535,b_i)+1):
                    ports.add(p)
            else:
                try:
                    p=int(part)
                    if 1 <= p <= 65535:
                        ports.add(p)
                except ValueError:
                    continue
    elif port_range:
        a,b = port_range.split("-",1)
        a_i, b_i = int(a), int(b)
        for p in range(max(1,a_i), min(65535,b_i)+1):
            ports.add(p)
    else:
        ports.update(DEFAULT_PORTS)
    return sorted(ports)

def ensure_concurrency(c: int) -> int:
    if c <= 0:
        return DEFAULT_CONCURRENCY
    return min(c, MAX_CONCURRENCY)

def validate_host(host: str) -> str:
    if len(host) == 0 or len(host) > 255:
        raise ValueError("Invalid host")
    if any(ord(c) < 32 for c in host):
        raise ValueError("Invalid host containing control characters")
    return host

# ---------------------------
# Async TCP connect & banner
# ---------------------------
async def tcp_connect_probe(host: str, port: int, timeout: float, socket_semaphore: asyncio.Semaphore) -> Tuple[bool, str, Optional[float]]:
    start = time.perf_counter()
    try:
        async with socket_semaphore:
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
            except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
                return False, "", None
            rtt_ms = (time.perf_counter() - start) * 1000.0
            banner = ""
            try:
                data = await asyncio.wait_for(reader.read(1024), timeout=0.4)
                banner = data.decode(errors="ignore").strip()
            except Exception:
                banner = ""
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            return True, banner, rtt_ms
    except Exception as e:
        logger.debug("tcp_connect_probe exception: %s", e)
        return False, "", None

# ---------------------------
# HTTP/HTTPS probe (uses per-request ssl context)
# ---------------------------
async def fetch_http_probe(session: aiohttp.ClientSession, host: str, port: int, use_https: bool, ssl_context: Optional[ssl.SSLContext]) -> Optional[Dict[str, Any]]:
    scheme = "https" if use_https else "http"
    url = f"{scheme}://{host}:{port}/"
    try:
        async with session.request("HEAD", url, timeout=CONNECT_TIMEOUT, ssl=ssl_context) as resp:
            headers = dict(resp.headers)
            info = {"status": resp.status, "reason": str(resp.reason), "headers": headers}
            if use_https:
                transport = getattr(resp.connection, "transport", None)
                if transport:
                    ssl_obj = transport.get_extra_info("ssl_object")
                    if ssl_obj:
                        cert = ssl_obj.getpeercert()
                        info["tls"] = {
                            "subject": cert.get("subject"),
                            "issuer": cert.get("issuer"),
                            "notBefore": cert.get("notBefore"),
                            "notAfter": cert.get("notAfter"),
                        }
            return info
    except aiohttp.ClientResponseError as e:
        logger.debug("HTTP response error %s", e)
        return {"status": getattr(e, "status", None), "reason": str(e), "headers": {}}
    except aiohttp.ClientConnectorCertificateError as e:
        logger.warning("Certificate verification failed for %s:%s - %s", host, port, e)
        return {"status": None, "reason": "cert_verify_failed", "headers": {}}
    except Exception as e:
        # fallback GET attempt (rare)
        try:
            async with session.request("GET", url, timeout=CONNECT_TIMEOUT, ssl=ssl_context) as resp:
                headers = dict(resp.headers)
                return {"status": resp.status, "reason": str(resp.reason), "headers": headers}
        except Exception:
            logger.debug("fetch_http_probe exception: %s", e)
            return None

# ---------------------------
# Orchestrator
# ---------------------------
async def worker_scan(host: str, ports: List[int], concurrency: int, rate_limit: float, verify_tls: bool) -> List[PortResult]:
    sem = asyncio.Semaphore(concurrency)
    # socket semaphore to limit file descriptors
    socket_semaphore = asyncio.Semaphore(1024)
    # aiohttp connector without forcing global ssl
    connector = aiohttp.TCPConnector(limit_per_host=0, ttl_dns_cache=300)
    timeout = aiohttp.ClientTimeout(total=CONNECT_TIMEOUT + 2)
    # build ssl context for verified or unverified usage
    default_ssl = ssl.create_default_context()
    if not verify_tls:
        insecure_ssl = ssl.create_default_context()
        insecure_ssl.check_hostname = False
        insecure_ssl.verify_mode = ssl.CERT_NONE
    else:
        insecure_ssl = None

    async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
        async def single_port(p: int) -> PortResult:
            await asyncio.sleep(random.random() * (1.0 / max(rate_limit, 1.0)))
            async with sem:
                last_exc = None
                for attempt in range(MAX_RETRIES + 1):
                    try:
                        open_, banner, rtt = await tcp_connect_probe(host, p, CONNECT_TIMEOUT, socket_semaphore)
                        http_info = None
                        if open_ and p in (80, 8080, 8000, 443, 8443):
                            use_https = p in (443, 8443)
                            ssl_ctx = default_ssl if verify_tls else insecure_ssl
                            http_info = await fetch_http_probe(session, host, p, use_https=use_https, ssl_context=ssl_ctx)
                            if http_info and "headers" in http_info:
                                http_info["fingerprint"] = {
                                    "server_parsed": parse_server_header(http_info["headers"].get("Server", "")),
                                    "security_headers": basic_security_headers(http_info["headers"]),
                                }
                        ip = None
                        try:
                            ip = socket.gethostbyname(host)
                        except Exception:
                            ip = host
                        return PortResult(host=host, ip=ip, port=p, open=open_, banner=banner, tcp_rtt_ms=rtt, http_info=http_info)
                    except Exception as e:
                        last_exc = e
                        await asyncio.sleep(RETRY_BASE_DELAY * (2 ** attempt) * (1 + random.random()*0.5))
                        continue
                logger.debug("port %s failed after retries: %s", p, last_exc)
                ip = None
                try:
                    ip = socket.gethostbyname(host)
                except Exception:
                    ip = host
                return PortResult(host=host, ip=ip, port=p, open=False, banner="", tcp_rtt_ms=None, http_info=None)

        tasks = [asyncio.create_task(single_port(p)) for p in ports]
        results: List[PortResult] = []
        for coro in asyncio.as_completed(tasks):
            res = await coro
            results.append(res)
        return results

# ---------------------------
# I/O utils
# ---------------------------
def write_json(results: List[PortResult], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump([asdict(r) for r in results], f, indent=2, ensure_ascii=False)
    logger.info("Wrote JSON output to %s", path)

def write_csv(results: List[PortResult], path: str) -> None:
    with open(path, "w", newline='', encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["host","ip","port","open","banner","tcp_rtt_ms","http_status","http_reason","http_headers"])
        for r in results:
            headers_flat = ""
            if r.http_info and isinstance(r.http_info.get("headers"), dict):
                headers_flat = ";".join(f"{k}:{v}" for k, v in r.http_info["headers"].items())
            w.writerow([r.host, r.ip, r.port, r.open, r.banner, r.tcp_rtt_ms, r.http_info.get("status") if r.http_info else "", r.http_info.get("reason") if r.http_info else "", headers_flat])
    logger.info("Wrote CSV output to %s", path)

# ---------------------------
# CLI
# ---------------------------
def build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Advanced async recon toolkit (authorized targets only).")
    p.add_argument("--host", required=True, help="Hostname or IP to scan")
    p.add_argument("--ports", help="Comma-separated ports (e.g. 22,80,443)")
    p.add_argument("--range", help="Port range e.g. 1-1024")
    p.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY, help=f"Max concurrent tasks (default {DEFAULT_CONCURRENCY})")
    p.add_argument("--rate", type=float, default=50.0, help="Approx requests per second limit across tasks (soft)")
    p.add_argument("--verify-tls", dest="verify_tls", action="store_true", help="Enable strict TLS verification (default)")
    p.add_argument("--no-verify-tls", dest="verify_tls", action="store_false", help="Disable TLS verification (not recommended)")
    p.add_argument("--json", default="results.json", help="Write JSON results to file (default results.json)")
    p.add_argument("--csv", help="Write CSV report to file")
    p.add_argument("--verbose", action="store_true", help="Verbose logging")
    return p

def handle_sigint(signum, frame):
    logger.warning("Interrupted by signal %s, exiting...", signum)
    sys.exit(1)

async def main_async(args):
    host = validate_host(args.host)
    ports = parse_ports_spec(args.ports, args.range)
    concurrency = ensure_concurrency(args.concurrency)
    if args.verbose:
        logger.setLevel(logging.DEBUG)
    logger.info("Starting scan on %s ports=%d concurrency=%d rate=%.1f verify_tls=%s", host, len(ports), concurrency, args.rate, bool(args.verify_tls))
    results = await worker_scan(host, ports, concurrency, args.rate, args.verify_tls)
    results_sorted = sorted(results, key=lambda x: (not x.open, x.port))
    write_json(results_sorted, args.json)
    if args.csv:
        write_csv(results_sorted, args.csv)
    logger.info("Scan complete. Open ports:")
    for r in results_sorted:
        if r.open:
            logger.info("  %s:%d  banner=%s", r.host, r.port, (r.banner[:120] + "...") if r.banner and len(r.banner) > 120 else (r.banner or "<none>"))

def main():
    signal.signal(signal.SIGINT, handle_sigint)
    parser = build_argparser()
    args = parser.parse_args()
    if not hasattr(args, "verify_tls"):
        args.verify_tls = True
    try:
        asyncio.run(main_async(args))
    except Exception as e:
        logger.exception("Fatal error: %s", e)
        sys.exit(2)

if __name__ == "__main__":
    main()
