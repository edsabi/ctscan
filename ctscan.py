#!/usr/bin/env python3
import argparse
import concurrent.futures as cf
import json
import os
import random
import re
import socket
import ssl
import sys
import time
from collections import defaultdict
from urllib.parse import quote_plus
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

WILDCARD_RE = re.compile(r"^\*\.", re.I)

# Simple provider hints from RDAP org/netname/remarks/etc
PROVIDER_HINTS = {
    "amazon": "AWS / Amazon",
    "amazon technologies": "AWS / Amazon",
    "aws": "AWS / Amazon",
    "google": "Google Cloud / Google",
    "microsoft": "Microsoft / Azure",
    "cloudflare": "Cloudflare",
    "fastly": "Fastly",
    "akamai": "Akamai",
    "verizon": "Verizon",
    "lumen": "Lumen",
    "centurylink": "Lumen",
    "level 3": "Lumen",
    "digitalocean": "DigitalOcean",
    "linode": "Linode / Akamai",
    "ovh": "OVH",
    "hetzner": "Hetzner",
}

CDN_CNAME_HINTS = {
    "cloudfront.net": "AWS CloudFront",
    "amazonaws.com": "AWS (various)",
    "fastly.net": "Fastly",
    "akamaiedge.net": "Akamai",
    "akamai.net": "Akamai",
    "edgekey.net": "Akamai",
    "edgesuite.net": "Akamai",
    "cdn77.org": "CDN77",
    "azureedge.net": "Azure CDN",
    "trafficmanager.net": "Azure Traffic Manager",
    "googleusercontent.com": "Google",
    "googlehosted.com": "Google",
    "cloudflare.net": "Cloudflare",
    "cloudflare.com": "Cloudflare",
}

SERVER_HEADER_HINTS = {
    "cloudfront": "AWS CloudFront",
    "akamai": "Akamai",
    "fastly": "Fastly",
    "cloudflare": "Cloudflare",
    "google": "Google",
    "nginx": "nginx (origin or edge)",
    "apache": "Apache (origin or edge)",
}


def eprint(*a, **k):
    print(*a, file=sys.stderr, **k)


def safe_json_loads(raw: str):
    raw = raw.strip()
    if not raw:
        return []
    # Most crt.sh output=json is a JSON array, but sometimes can be weird
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        items = []
        for line in raw.splitlines():
            line = line.strip().strip(",")
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except Exception:
                pass
        return items


def fetch_url(url: str, timeout: int, user_agent: str, max_bytes: int):
    req = Request(url, headers={"User-Agent": user_agent})
    with urlopen(req, timeout=timeout) as resp:
        chunks = []
        read = 0
        while True:
            b = resp.read(65536)
            if not b:
                break
            chunks.append(b)
            read += len(b)
            if max_bytes and read > max_bytes:
                raise RuntimeError(f"response exceeded max_bytes={max_bytes}")
    return b"".join(chunks).decode("utf-8", errors="replace")


def fetch_crtsh(query: str, timeout: int = 25, user_agent: str = "ctscan/2.0",
               max_bytes: int = 25_000_000, retries: int = 7, backoff_base: float = 1.2):
    url = f"https://crt.sh/?q={quote_plus(query)}&output=json"
    last_err = None
    for attempt in range(1, retries + 1):
        try:
            raw = fetch_url(url, timeout=timeout, user_agent=user_agent, max_bytes=max_bytes)
            return safe_json_loads(raw)
        except (HTTPError, URLError, TimeoutError, RuntimeError) as e:
            last_err = e
            sleep_s = (backoff_base ** attempt) + random.uniform(0, 0.25)
            eprint(f"[!] crt.sh fetch attempt {attempt}/{retries} failed: {e}  (sleep {sleep_s:.2f}s)")
            time.sleep(sleep_s)
    raise RuntimeError(f"crt.sh fetch failed after {retries} attempts: {last_err}")


def extract_hosts_from_crt_items(items):
    hosts = set()
    for it in items:
        for k in ("common_name", "name_value"):
            v = it.get(k)
            if not v:
                continue
            for name in str(v).splitlines():
                name = name.strip().lower().strip(".")
                if not name:
                    continue
                name = WILDCARD_RE.sub("", name)
                if " " in name or "/" in name:
                    continue
                hosts.add(name)
    return hosts


def load_json_in(path: str):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        raw = f.read()
    raw = raw.strip()
    if not raw:
        return []
    # If it looks like a JSON array, parse it; otherwise treat as JSONL
    if raw.startswith("["):
        try:
            return json.loads(raw)
        except Exception:
            return safe_json_loads(raw)
    items = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            items.append(json.loads(line))
        except Exception:
            pass
    return items


def load_hosts_in(path: str):
    hosts = set()
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            h = line.strip().lower().strip(".")
            if not h:
                continue
            h = WILDCARD_RE.sub("", h)
            if " " in h or "/" in h:
                continue
            hosts.add(h)
    return hosts


def dns_lookup(host):
    result = {"host": host, "a": [], "aaaa": [], "cname": None, "dns_error": None}
    try:
        # Try dnspython if available for CNAME
        try:
            import dns.resolver  # type: ignore
            res = dns.resolver.Resolver()

            try:
                ans = res.resolve(host, "CNAME")
                for r in ans:
                    result["cname"] = str(r.target).rstrip(".").lower()
                    break
            except Exception:
                pass

            try:
                ans = res.resolve(host, "A")
                result["a"] = sorted({str(r) for r in ans})
            except Exception:
                pass

            try:
                ans = res.resolve(host, "AAAA")
                result["aaaa"] = sorted({str(r) for r in ans})
            except Exception:
                pass

            return result
        except ImportError:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
            for fam, _, _, _, sockaddr in infos:
                ip = sockaddr[0]
                if fam == socket.AF_INET:
                    result["a"].append(ip)
                elif fam == socket.AF_INET6:
                    result["aaaa"].append(ip)
            result["a"] = sorted(set(result["a"]))
            result["aaaa"] = sorted(set(result["aaaa"]))
            return result
    except Exception as e:
        result["dns_error"] = str(e)
        return result


def classify_from_cname(cname: str | None):
    if not cname:
        return None
    c = cname.lower()
    for suffix, label in CDN_CNAME_HINTS.items():
        if c.endswith(suffix) or (f".{suffix}" in c):
            return label
    return None


def http_head(host, timeout=5):
    import http.client
    try:
        ctx = ssl.create_default_context()
        conn = http.client.HTTPSConnection(host, 443, timeout=timeout, context=ctx)
        conn.request("HEAD", "/", headers={"User-Agent": "ctscan/2.0"})
        resp = conn.getresponse()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return {"status": resp.status, "headers": headers, "error": None}
    except Exception as e:
        return {"status": None, "headers": {}, "error": str(e)}


def classify_from_headers(headers: dict):
    blobs = []
    for k in ("server", "via", "x-cache", "x-served-by", "x-amz-cf-id"):
        if k in headers:
            blobs.append(str(headers[k]).lower())
    joined = " ".join(blobs)
    for needle, label in SERVER_HEADER_HINTS.items():
        if needle in joined:
            return label
    if "x-amz-cf-id" in headers:
        return "AWS CloudFront"
    return None


def rdap_fetch_ip(ip: str, timeout: int = 8, user_agent: str = "ctscan/2.0"):
    """
    RDAP: use ARIN as a starting point; it commonly redirects for non-ARIN IP space.
    """
    url = f"https://rdap.arin.net/registry/ip/{ip}"
    req = Request(url, headers={"User-Agent": user_agent, "Accept": "application/rdap+json"})
    with urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    return json.loads(raw)


def rdap_provider_label(rdap_obj: dict | None):
    if not rdap_obj:
        return None

    # pull likely fields
    fields = []
    for k in ("name", "handle", "type", "startAddress", "endAddress"):
        if k in rdap_obj:
            fields.append(str(rdap_obj.get(k)))

    # entities often contain org names
    entities = rdap_obj.get("entities") or []
    for ent in entities[:10]:
        if isinstance(ent, str):
            fields.append(ent)
        elif isinstance(ent, dict):
            v = ent.get("handle") or ent.get("name")
            if v:
                fields.append(str(v))

    # remarks
    remarks = rdap_obj.get("remarks") or []
    for r in remarks[:10]:
        if isinstance(r, dict):
            desc = r.get("description")
            if isinstance(desc, list):
                fields.extend([str(x) for x in desc[:5]])
            elif desc:
                fields.append(str(desc))

    blob = " ".join(fields).lower()
    for needle, label in PROVIDER_HINTS.items():
        if needle in blob:
            return label
    return None


def classify_primary(provider_cname: str | None, provider_http: str | None, provider_rdap: str | None):
    # Prefer RDAP for "is this AWS/Azure/GCP" questions, because A records alone can tell you.
    return provider_rdap or provider_cname or provider_http


def ensure_dir(path: str):
    d = os.path.dirname(os.path.abspath(path))
    if d and not os.path.isdir(d):
        os.makedirs(d, exist_ok=True)


def main():
    ap = argparse.ArgumentParser(
        description="CT scanner → host extraction → DNS → RDAP provider detection (+ optional HTTPS HEAD)."
    )

    src = ap.add_mutually_exclusive_group(required=False)
    src.add_argument("--org", help="Organization name (uses crt.sh identity/orgname queries).")
    src.add_argument("--query", help="Raw crt.sh query, e.g. '%.example.com' or 'charter communications'.")
    src.add_argument("--json-in", help="Offline mode: read crt.sh output JSON/JSONL from a file and process it.")
    src.add_argument("--hosts-in", help="Offline mode: read hosts (one per line) from a file.")
    src.add_argument("--probe", help="Just probe a single host (DNS + RDAP + optional HTTP).")

    ap.add_argument("--limit", type=int, default=0, help="limit number of hosts processed (0 = no limit)")
    ap.add_argument("--threads", type=int, default=40, help="concurrency for DNS/HTTP/RDAP checks")
    ap.add_argument("--http", action="store_true", help="also do HTTPS HEAD requests for edge hints")
    ap.add_argument("--timeout", type=int, default=25, help="crt.sh fetch timeout seconds")
    ap.add_argument("--rdap-timeout", type=int, default=8, help="RDAP timeout seconds")
    ap.add_argument("--max-bytes", type=int, default=25_000_000, help="max bytes to read from crt.sh response")
    ap.add_argument("--retries", type=int, default=7, help="retries for crt.sh fetch (503/backoff)")
    ap.add_argument("--exclude-expired", action="store_true", default=True, help="(kept for compatibility; not enforced)")
    ap.add_argument("--deduplicate", action="store_true", default=True, help="deduplicate hosts (recommended)")
    ap.add_argument("--json-out", default="", help="write streaming JSONL results to this file")
    ap.add_argument("--final-json", default="", help="write final deduped JSON array to this file")
    args = ap.parse_args()

    # Single probe mode
    if args.probe:
        h = args.probe.strip().lower().strip(".")
        d = dns_lookup(h)
        provider_cname = classify_from_cname(d.get("cname"))
        d["provider_cname"] = provider_cname

        # RDAP for each IP (cache not needed here)
        rdap_labels = []
        for ip in (d.get("a") or []) + (d.get("aaaa") or []):
            try:
                rd = rdap_fetch_ip(ip, timeout=args.rdap_timeout)
                lbl = rdap_provider_label(rd)
                if lbl:
                    rdap_labels.append(lbl)
            except Exception:
                pass
        d["provider_rdap"] = rdap_labels[0] if rdap_labels else None

        if args.http:
            hr = http_head(h)
            d["http_status"] = hr["status"]
            d["http_error"] = hr["error"]
            d["http_headers_subset"] = {
                k: hr["headers"].get(k)
                for k in ("server", "via", "x-cache", "x-served-by", "x-amz-cf-id")
                if k in hr["headers"]
            }
            d["provider_http"] = classify_from_headers(hr["headers"])
        else:
            d["provider_http"] = None

        d["provider_primary"] = classify_primary(d.get("provider_cname"), d.get("provider_http"), d.get("provider_rdap"))

        print(f"host: {h}")
        print(f"A: {', '.join(d.get('a') or []) or '-'}")
        print(f"AAAA: {', '.join(d.get('aaaa') or []) or '-'}")
        print(f"CNAME: {d.get('cname') or '-'}")
        print(f"provider_primary: {d.get('provider_primary') or '-'}")
        print(f"provider_rdap: {d.get('provider_rdap') or '-'}")
        return

    # Determine host source
    hosts = set()
    crt_items = []

    mode = None
    inp = None

    if args.json_in:
        mode = "json-in"
        inp = args.json_in
        crt_items = load_json_in(args.json_in)
        hosts = extract_hosts_from_crt_items(crt_items)

    elif args.hosts_in:
        mode = "hosts-in"
        inp = args.hosts_in
        hosts = load_hosts_in(args.hosts_in)

    else:
        # live crt mode
        if args.org:
            mode = "org"
            inp = args.org
            # crt.sh doesn't have a perfect "org search" API; identity queries are often best.
            # We'll try a handful of variants then union.
            variants = [
                ("orgname", args.org),
                ("orgname", f"{args.org}, Inc."),
                ("orgname", f"{args.org} Inc"),
                ("orgname", f"{args.org}, LLC"),
                ("orgname", f"{args.org} LLC"),
                ("identity", args.org),
            ]
            tried = []
            for kind, q in variants:
                crt_q = q if kind == "identity" else f"%{q}%"
                # Use crt.sh query string forms (best-effort); identity works surprisingly well
                # We simply pass the string; crt.sh interprets it.
                try:
                    items = fetch_crtsh(crt_q, timeout=args.timeout, max_bytes=args.max_bytes, retries=args.retries)
                    tried.append((kind, q, len(items)))
                    crt_items.extend(items)
                except Exception as e:
                    tried.append((kind, q, 0))
                    eprint(f"[!] variant {kind} '{q}' failed: {e}")
            eprint(f"crt.sh mode: org")
            eprint(f"crt.sh input: {args.org}")
            eprint(f"exclude_expired={args.exclude_expired}  deduplicate={args.deduplicate}  match=default")
            eprint("queries tried:")
            for kind, q, n in tried:
                eprint(f"  - {kind:8} '{q}'  (+{n})")
            hosts = extract_hosts_from_crt_items(crt_items)

        else:
            mode = "query"
            inp = args.query if args.query else ""
            if not inp:
                ap.error("You must supply one of: --probe, --org, --query, --json-in, --hosts-in")
            eprint(f"crt.sh mode: query")
            eprint(f"crt.sh input: {inp}")
            crt_items = fetch_crtsh(inp, timeout=args.timeout, max_bytes=args.max_bytes, retries=args.retries)
            hosts = extract_hosts_from_crt_items(crt_items)

    if args.deduplicate:
        hosts = set(hosts)

    hosts = sorted(hosts)
    if args.limit and len(hosts) > args.limit:
        hosts = hosts[: args.limit]

    eprint(f"hosts extracted: {len(hosts)}")
    if not hosts:
        # still write empties if asked
        if args.final_json:
            ensure_dir(args.final_json)
            with open(args.final_json, "w", encoding="utf-8") as f:
                json.dump([], f, indent=2)
        if args.json_out:
            ensure_dir(args.json_out)
            open(args.json_out, "a", encoding="utf-8").close()
        return

    # Streaming JSONL output so you can tail -f to confirm it is working
    jsonl_f = None
    if args.json_out:
        ensure_dir(args.json_out)
        jsonl_f = open(args.json_out, "a", encoding="utf-8")

    # RDAP cache (in-memory)
    rdap_cache = {}
    rdap_lock = None  # not strictly needed w/ GIL for dict set/get patterns here

    by_provider = defaultdict(int)
    results = []

    def rdap_for_ip(ip: str):
        if ip in rdap_cache:
            return rdap_cache[ip]
        try:
            rd = rdap_fetch_ip(ip, timeout=args.rdap_timeout)
            lbl = rdap_provider_label(rd)
            rdap_cache[ip] = lbl
            return lbl
        except Exception:
            rdap_cache[ip] = None
            return None

    def process_host(h: str):
        r = dns_lookup(h)
        r["provider_cname"] = classify_from_cname(r.get("cname"))

        # RDAP per IP (A/AAAA)
        rdap_labels = []
        for ip in (r.get("a") or []) + (r.get("aaaa") or []):
            lbl = rdap_for_ip(ip)
            if lbl:
                rdap_labels.append(lbl)
        r["provider_rdap"] = rdap_labels[0] if rdap_labels else None

        if args.http:
            hr = http_head(h)
            r["http_status"] = hr["status"]
            r["http_error"] = hr["error"]
            r["http_headers_subset"] = {
                k: hr["headers"].get(k)
                for k in ("server", "via", "x-cache", "x-served-by", "x-amz-cf-id")
                if k in hr["headers"]
            }
            r["provider_http"] = classify_from_headers(hr["headers"])
        else:
            r["http_status"] = None
            r["http_error"] = None
            r["http_headers_subset"] = {}
            r["provider_http"] = None

        r["provider_primary"] = classify_primary(r.get("provider_cname"), r.get("provider_http"), r.get("provider_rdap"))
        return r

    start = time.time()
    completed = 0

    with cf.ThreadPoolExecutor(max_workers=args.threads) as ex:
        futs = {ex.submit(process_host, h): h for h in hosts}
        for fut in cf.as_completed(futs):
            r = fut.result()
            results.append(r)

            prov = r.get("provider_primary")
            if prov:
                by_provider[prov] += 1

            # Stream a line immediately (this is how you KNOW it’s working)
            if jsonl_f:
                jsonl_f.write(json.dumps(r, ensure_ascii=False) + "\n")
                jsonl_f.flush()

            completed += 1
            if completed % 50 == 0:
                elapsed = time.time() - start
                rate = completed / elapsed if elapsed > 0 else 0
                eprint(f"[+] processed {completed}/{len(hosts)} hosts ({rate:.1f}/s)")

    if jsonl_f:
        jsonl_f.close()

    # Summary
    print(f"source mode: {mode}")
    print(f"source input: {inp}")
    print(f"hosts processed: {len(hosts)}")
    print("\nTop provider hints:")
    if by_provider:
        for k, v in sorted(by_provider.items(), key=lambda x: (-x[1], x[0])):
            print(f"  {k}: {v}")
    else:
        print("  (none detected)")

    print("\nSample results (first 25):")
    for r in sorted(results, key=lambda x: x["host"])[:25]:
        cname = r.get("cname") or "-"
        prov = r.get("provider_primary") or "-"
        a = ",".join(r.get("a") or [])
        print(f"{r['host']:45}  cname={cname:35}  a={a:18}  hint={prov}")

    if args.final_json:
        ensure_dir(args.final_json)
        with open(args.final_json, "w", encoding="utf-8") as f:
            json.dump(sorted(results, key=lambda x: x["host"]), f, indent=2)
        print(f"\nWrote final JSON: {args.final_json}")

    if args.json_out:
        print(f"Wrote JSONL (streaming): {args.json_out}")


if __name__ == "__main__":
    main()
