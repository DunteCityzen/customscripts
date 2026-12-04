#!/usr/bin/env python

import argparse
import requests
import json
import sys
import time
import threading
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

BANNER = r"""
       █▓▒░ checkme ░▒▓█
    ▄████▄   ▄████▄   ▄████▄   ▄████▄   ▄████▄
   ███▀▀███  ███▀▀███ ███▀▀███ ███▀▀███ ███▀▀███
   ███   ███ ███   ███ ███   ███ ███   ███ ███   ███
   ███   ███ ███   ███ ███   ███ ███   ███ ███   ███
   ███   ███ ███   ███ ███   ███ ███   ███ ███   ███
   ▀█████▀   ▀█████▀   ▀█████▀   ▀█████▀   ▀█████▀
             by Mr. Robot.txt
"""

BASE_URL = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"

HEADERS = {
    "User-Agent": "Mozilla/5.0",
    "Accept": "application/json"
}

# Lock used so threaded output doesn't interleave mid-print
print_lock = threading.Lock()


# -----------------------------

def pretty(data):
    print(json.dumps(data, indent=4))


def load_file(path):
    try:
        with open(path) as f:
            return [x.strip() for x in f if x.strip()]
    except Exception as e:
        print(f"[!] Could not read file {path}: {e}")
        sys.exit(1)


def build_proxy(proxy_string):
    if not proxy_string:
        return None

    return {
        "http": proxy_string,
        "https": proxy_string
    }


class RateLimiter:
    """Enforces a minimum delay between the START of consecutive requests,
    shared across all worker threads (so --threads 10 --throttle 1 means
    'no more than one request fires per second', not 10 at once every second)."""

    def __init__(self, delay):
        self.delay = delay
        self.lock = threading.Lock()
        self.last_call = 0.0

    def wait(self):
        if self.delay <= 0:
            return
        with self.lock:
            now = time.monotonic()
            elapsed = now - self.last_call
            if elapsed < self.delay:
                time.sleep(self.delay - elapsed)
            self.last_call = time.monotonic()


def request_lookup(endpoint, key, value, proxies, rate_limiter=None):
    url = f"{BASE_URL}/{endpoint}"

    if rate_limiter:
        rate_limiter.wait()

    try:
        r = requests.get(
            url,
            headers=HEADERS,
            params={key: value},
            proxies=proxies,
            timeout=15
        )
        r.raise_for_status()
        return r.json()

    except Exception as e:
        return {"error": str(e)}


def is_hit(key, data):
    """Return True if the response indicates a positive match."""
    if not isinstance(data, dict) or "error" in data:
        return False

    if key in ("email", "username"):
        # Both endpoints return a populated "stealers" list on a match
        return bool(data.get("stealers"))

    if key == "domain":
        # Domain endpoint returns total == employees + users + third_parties,
        # 0 across the board when nothing was found
        return bool(data.get("total", 0))

    return False


# -----------------------------

def run_single(jobs, proxies):
    """Single --email/--domain/--username lookups: always sequential,
    always full output, exactly like the original script."""
    results = []
    for endpoint, key, value in jobs:
        print(f"\n[+] Checking {key}: {value}")
        data = request_lookup(endpoint, key, value, proxies)
        hit = is_hit(key, data)
        entry = {"type": key, "value": value, "hit": hit, "response": data}
        pretty(entry)
        results.append(entry)
    return results


def run_batch(jobs, proxies, threads, throttle, verbose):
    """--emailFile/--domainFile/--usernameFile lookups: multithreaded,
    throttled, and filtered down to hits unless --verbose is set."""
    total = len(jobs)
    results = []
    hits_found = 0
    errors_found = 0
    completed = 0

    rate_limiter = RateLimiter(throttle)

    print(f"\n[+] Running {total} batch lookup(s) with {threads} thread(s)"
          + (f", throttled to 1 request / {throttle}s" if throttle > 0 else "")
          + "\n")

    def worker(job):
        endpoint, key, value = job
        data = request_lookup(endpoint, key, value, proxies, rate_limiter)
        hit = is_hit(key, data)
        return {"type": key, "value": value, "hit": hit, "response": data}

    with ThreadPoolExecutor(max_workers=max(1, threads)) as executor:
        futures = {executor.submit(worker, job): job for job in jobs}

        for future in as_completed(futures):
            endpoint, key, value = futures[future]

            try:
                entry = future.result()
            except Exception as e:
                entry = {"type": key, "value": value, "hit": False,
                         "response": {"error": str(e)}}

            completed += 1
            results.append(entry)
            is_error = isinstance(entry["response"], dict) and "error" in entry["response"]

            with print_lock:
                if is_error:
                    errors_found += 1
                    print(f"\n[ERR ] {key}: {value} -> {entry['response']['error']}")
                elif entry["hit"]:
                    hits_found += 1
                    print(f"\n[HIT ] {key}: {value}")
                    pretty(entry)
                elif verbose:
                    print(f"\n[----] {key}: {value}")
                    pretty(entry)
                else:
                    print(f"[{completed}/{total}] checked, no hit: {value}" + " " * 10, end="\r")

    print(f"\n\n[+] Done. {hits_found} hit(s), {errors_found} error(s) out of {total} checked.")
    return results


# -----------------------------

def main():
    print(BANNER)

    parser = argparse.ArgumentParser()

    # single
    parser.add_argument("--email")
    parser.add_argument("--domain")
    parser.add_argument("--username")

    # batch
    parser.add_argument("--emailFile")
    parser.add_argument("--domainFile")
    parser.add_argument("--usernameFile")

    parser.add_argument("--proxy", help="http:// or socks5://")
    parser.add_argument("--output", help="Save JSON results to file")

    parser.add_argument("--threads", type=int, default=5,
                         help="Max concurrent threads for batch (file-based) lookups (default: 5)")
    parser.add_argument("--throttle", type=float, default=0.0,
                         help="Minimum seconds between request dispatches, shared across all threads "
                              "(default: 0, no throttle)")
    parser.add_argument("--verbose", action="store_true",
                         help="Show the full raw response for every batch request, not just hits")

    args = parser.parse_args()

    proxies = build_proxy(args.proxy)

    single_jobs = []
    batch_jobs = []

    # Single inputs
    if args.email:
        single_jobs.append(("search-by-email", "email", args.email))

    if args.domain:
        single_jobs.append(("search-by-domain", "domain", args.domain))

    if args.username:
        single_jobs.append(("search-by-username", "username", args.username))

    # File inputs
    if args.emailFile:
        for item in load_file(args.emailFile):
            batch_jobs.append(("search-by-email", "email", item))

    if args.domainFile:
        for item in load_file(args.domainFile):
            batch_jobs.append(("search-by-domain", "domain", item))

    if args.usernameFile:
        for item in load_file(args.usernameFile):
            batch_jobs.append(("search-by-username", "username", item))

    if not single_jobs and not batch_jobs:
        parser.print_help()
        sys.exit(1)

    results = []

    if single_jobs:
        results.extend(run_single(single_jobs, proxies))

    if batch_jobs:
        results.extend(run_batch(batch_jobs, proxies, args.threads, args.throttle, args.verbose))

    # Save output
    if args.output:
        with open(args.output, "w") as f:
            json.dump(results, f, indent=4)
        print(f"\n[+] Results saved to {args.output}")


if __name__ == "__main__":
    main()
