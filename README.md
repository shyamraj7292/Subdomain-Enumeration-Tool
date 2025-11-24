# Subdomain-Enumeration-Tool

Python-based multithreaded subdomain enumeration utility for reconnaissance
practice. The script reads candidate subdomains from `subdomains.txt`, checks
each `<subdomain>.<domain>` combination via HTTP(S) requests, and saves any
reachable hosts to `discovered_subdomains.txt`.

## Requirements

- Python 3.10+
- `requests` (`pip install -r requirements.txt`)

## Usage

```bash
python subdomain_enum.py example.com
```

Optional flags:

- `-i/--input`: custom wordlist path (default `subdomains.txt`)
- `-o/--output`: file to store active subdomains (default `discovered_subdomains.txt`)
- `-t/--threads`: number of concurrent workers (default 20)
- `--timeout`: per-request timeout in seconds (default 5)
- `--scheme`: `http` or `https` (default `http`)

Example with custom settings:

```bash
python subdomain_enum.py example.com -i data/common.txt -t 50 --timeout 3 --scheme https
```

## How it works

1. Loads candidate subdomains from the wordlist while ignoring blank lines and comments.
2. Spins up a `ThreadPoolExecutor` to probe multiple hosts concurrently.
3. Probes each subdomain using `requests` and records any responses with status `< 400`.
4. Thread-safe writes ensure the output file is not corrupted.
5. Discovered hosts are printed to the console and saved to disk.

Modify or expand `subdomains.txt` to suit your reconnaissance needs before running
the tool.