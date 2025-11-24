#!/usr/bin/env python3
"""
Multithreaded subdomain enumeration utility.

Usage:
    python subdomain_enum.py example.com
"""

from __future__ import annotations

import argparse
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional

import requests

DEFAULT_THREADS = 20
DEFAULT_TIMEOUT = 5.0
DEFAULT_SCHEME = "http"


@dataclass
class ProbeResult:
    subdomain: str
    url: str
    status: Optional[int]
    error: Optional[str] = None

    @property
    def is_active(self) -> bool:
        return self.status is not None and self.status < 400


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Enumerate active subdomains for a target domain."
    )
    parser.add_argument("domain", help="Base domain to scan (e.g., example.com)")
    parser.add_argument(
        "-i",
        "--input",
        default="subdomains.txt",
        help="Path to candidate subdomains list (default: subdomains.txt)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="discovered_subdomains.txt",
        help="File to store discovered subdomains (default: discovered_subdomains.txt)",
    )
    parser.add_argument(
        "-t",
        "--threads",
        type=int,
        default=DEFAULT_THREADS,
        help=f"Maximum concurrent requests (default: {DEFAULT_THREADS})",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Request timeout in seconds (default: {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "--scheme",
        choices=("http", "https"),
        default=DEFAULT_SCHEME,
        help=f"URL scheme to probe (default: {DEFAULT_SCHEME})",
    )
    return parser.parse_args()


def sanitize_domain(domain: str) -> str:
    cleaned = domain.strip()
    for prefix in ("http://", "https://"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
            break
    return cleaned.split("/")[0]


def load_subdomains(path: Path) -> List[str]:
    if not path.exists():
        raise FileNotFoundError(f"Subdomain wordlist not found: {path}")

    subdomains = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            candidate = line.strip()
            if not candidate or candidate.startswith("#"):
                continue
            subdomains.append(candidate)

    if not subdomains:
        raise ValueError("Subdomain wordlist is empty after filtering comments.")

    return subdomains


def probe_subdomain(
    subdomain: str,
    domain: str,
    scheme: str,
    timeout: float,
) -> ProbeResult:
    host = f"{subdomain}.{domain}".strip(".")
    url = f"{scheme}://{host}"
    try:
        response = requests.get(
            url,
            timeout=timeout,
            allow_redirects=True,
            headers={"User-Agent": "SubEnum/1.0"},
        )
        return ProbeResult(subdomain=subdomain, url=url, status=response.status_code)
    except requests.RequestException as exc:
        return ProbeResult(subdomain=subdomain, url=url, status=None, error=str(exc))


def save_result(record_lock: threading.Lock, sink, result: ProbeResult) -> None:
    if not result.is_active:
        return
    with record_lock:
        sink.write(f"{result.url}\n")
        sink.flush()


def enumerate_subdomains(
    domain: str,
    subdomains: Iterable[str],
    output_path: Path,
    scheme: str,
    threads: int,
    timeout: float,
) -> List[ProbeResult]:
    discovered: List[ProbeResult] = []
    lock = threading.Lock()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as sink:
        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {
                executor.submit(probe_subdomain, sub, domain, scheme, timeout): sub
                for sub in subdomains
            }
            try:
                for future in as_completed(futures):
                    result = future.result()
                    if result.is_active:
                        discovered.append(result)
                        save_result(lock, sink, result)
                        print(f"[+] Active: {result.url} (HTTP {result.status})")
                    elif result.error:
                        print(f"[-] {result.url} -> {result.error}")
            except KeyboardInterrupt:
                print("\n[!] Scan interrupted by user. Shutting down threads...")
                for future in futures:
                    future.cancel()
                raise

    return discovered


def main() -> None:
    args = parse_args()
    domain = sanitize_domain(args.domain)
    wordlist_path = Path(args.input)
    output_path = Path(args.output)

    try:
        subdomains = load_subdomains(wordlist_path)
    except (FileNotFoundError, ValueError) as exc:
        raise SystemExit(f"[!] {exc}")

    print(
        f"[*] Starting scan against {domain} using {len(subdomains)} candidates "
        f"({args.threads} threads, {args.scheme.upper()}, timeout {args.timeout}s)"
    )

    try:
        results = enumerate_subdomains(
            domain=domain,
            subdomains=subdomains,
            output_path=output_path,
            scheme=args.scheme,
            threads=args.threads,
            timeout=args.timeout,
        )
    except KeyboardInterrupt:
        raise SystemExit("[!] Scan aborted.")

    print(
        f"[+] Completed. Found {len(results)} active subdomains. "
        f"Results saved to {output_path}"
    )


if __name__ == "__main__":
    main()

