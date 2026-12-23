#!/usr/bin/env python3
"""
webrecon.py - Web Recon Automation Tool
GraySentinel Proof Sprint - Day 2 (Red Team)
Author: Mayank Arora
"""

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import requests

requests.packages.urllib3.disable_warnings()

DEFAULT_TIMEOUT = 6
DEFAULT_WORDLIST = [
    "admin", "login", "api", "backup", "config", "test", "uploads",
    "images", "assets", "static", "robots.txt", "sitemap.xml",
    ".git", ".env", "ftp", "rest", "profile", "media", ".well-known",
]

SECURITY_HEADERS = {
    "Content-Security-Policy": "Mitigates XSS and data injection attacks",
    "X-Content-Type-Options": "Prevents MIME-sniffing",
    "X-Frame-Options": "Protects against clickjacking",
    "Strict-Transport-Security": "Enforces HTTPS",
    "Referrer-Policy": "Controls referrer information leakage",
    "Permissions-Policy": "Restricts browser feature access",
}

CMS_SIGNATURES = {
    "WordPress": [r"wp-content", r"wp-includes", r"X-Powered-By:\s*WordPress"],
    "Joomla": [r"/components/com_", r"Joomla!"],
    "Drupal": [r"Drupal\.settings", r"/sites/default/"],
    "Express/Node.js": [r"X-Powered-By:\s*Express"],
    "Django": [r"csrftoken", r"X-Frame-Options:\s*DENY.*django", ],
    "Angular": [r"ng-version", r"<app-root"],
}


def fetch(url, session, method="GET", timeout=DEFAULT_TIMEOUT):
    try:
        resp = session.request(method, url, timeout=timeout, verify=False, allow_redirects=True)
        return resp
    except requests.RequestException:
        return None


def analyze_headers(resp):
    present = {}
    missing = []
    for header, purpose in SECURITY_HEADERS.items():
        if header in resp.headers:
            present[header] = resp.headers[header]
        else:
            missing.append({"header": header, "purpose": purpose})
    return {
        "status_code": resp.status_code,
        "server": resp.headers.get("Server", "Not disclosed"),
        "powered_by": resp.headers.get("X-Powered-By", "Not disclosed"),
        "present_headers": present,
        "missing_headers": missing,
        "all_headers": dict(resp.headers),
    }


def fingerprint_technology(resp):
    findings = []
    haystack = str(resp.headers) + "\n" + resp.text[:20000]
    for tech, patterns in CMS_SIGNATURES.items():
        for pattern in patterns:
            if re.search(pattern, haystack, re.IGNORECASE):
                findings.append(tech)
                break
    return sorted(set(findings)) if findings else ["No signature matched"]


def parse_robots(base_url, session):
    result = {"found": False, "disallowed": [], "sitemaps": []}
    url = urljoin(base_url, "/robots.txt")
    resp = fetch(url, session)
    if resp is not None and resp.status_code == 200:
        result["found"] = True
        for line in resp.text.splitlines():
            line = line.strip()
            if line.lower().startswith("disallow:"):
                path = line.split(":", 1)[1].strip()
                if path:
                    result["disallowed"].append(path)
            elif line.lower().startswith("sitemap:"):
                result["sitemaps"].append(line.split(":", 1)[1].strip())
    return result


def parse_sitemap(base_url, session, extra_sitemaps=None):
    urls_to_try = [urljoin(base_url, "/sitemap.xml")]
    if extra_sitemaps:
        urls_to_try.extend(extra_sitemaps)

    result = {"found": False, "urls": [], "source": None}
    for sm_url in urls_to_try:
        resp = fetch(sm_url, session)
        if resp is not None and resp.status_code == 200 and "<" in resp.text:
            try:
                root = ET.fromstring(resp.content)
                ns = {"ns": "http://www.sitemaps.org/schemas/sitemap/0.9"}
                locs = [el.text for el in root.findall(".//ns:loc", ns)]
                if not locs:
                    locs = [el.text for el in root.findall(".//loc")]
                result["found"] = True
                result["source"] = sm_url
                result["urls"] = locs[:50]
                break
            except ET.ParseError:
                continue
    return result


def discover_paths(base_url, wordlist, session, delay_ok=True):
    found = []
    baseline_resp = fetch(urljoin(base_url, "/__webrecon_nonexistent__"), session)
    baseline_len = len(baseline_resp.text) if baseline_resp is not None else None

    for word in wordlist:
        word = word.strip().lstrip("/")
        if not word:
            continue
        target = urljoin(base_url + "/", word)
        resp = fetch(target, session)
        if resp is None:
            continue
        if resp.status_code == 404:
            continue
        if baseline_len is not None and len(resp.text) == baseline_len and resp.status_code == 200:
            continue
        found.append({
            "path": "/" + word,
            "status_code": resp.status_code,
            "length": len(resp.content),
            "redirect_to": resp.headers.get("Location"),
        })
    return found


def build_markdown(report):
    md = []
    md.append(f"# Web Recon Report: {report['target']}\n")
    md.append(f"Generated: {report['generated_at']}\n")

    md.append("## HTTP Header Analysis\n")
    h = report["headers"]
    md.append(f"- Status code: `{h['status_code']}`")
    md.append(f"- Server: `{h['server']}`")
    md.append(f"- X-Powered-By: `{h['powered_by']}`\n")

    md.append("### Present Security Headers")
    if h["present_headers"]:
        for k, v in h["present_headers"].items():
            md.append(f"- **{k}**: `{v}`")
    else:
        md.append("- None detected")

    md.append("\n### Missing Security Headers")
    if h["missing_headers"]:
        for item in h["missing_headers"]:
            md.append(f"- **{item['header']}** — {item['purpose']}")
    else:
        md.append("- None — all checked headers present")

    md.append("\n## Technology Fingerprinting")
    for tech in report["technology"]:
        md.append(f"- {tech}")

    md.append("\n## robots.txt")
    r = report["robots"]
    if r["found"]:
        md.append(f"- Found, {len(r['disallowed'])} disallowed path(s):")
        for p in r["disallowed"]:
            md.append(f"  - `{p}`")
        if r["sitemaps"]:
            md.append(f"- Sitemap(s) referenced: {', '.join(r['sitemaps'])}")
    else:
        md.append("- Not found")

    md.append("\n## sitemap.xml")
    s = report["sitemap"]
    if s["found"]:
        md.append(f"- Found at `{s['source']}`, {len(s['urls'])} URL(s) listed (showing up to 50)")
        for u in s["urls"][:10]:
            md.append(f"  - {u}")
    else:
        md.append("- Not found")

    md.append("\n## Directory / Path Discovery")
    if report["paths"]:
        md.append("| Path | Status | Length | Redirect |")
        md.append("|---|---|---|---|")
        for p in report["paths"]:
            md.append(f"| `{p['path']}` | {p['status_code']} | {p['length']} | {p.get('redirect_to') or '-'} |")
    else:
        md.append("- No interesting paths found from the supplied wordlist")

    md.append("\n---")
    md.append("*Generated by webrecon.py — GraySentinel Proof Sprint Day 2*")
    return "\n".join(md)


def main():
    parser = argparse.ArgumentParser(
        description="Web Recon Automation Tool - header analysis, fingerprinting, "
                     "directory discovery, robots.txt/sitemap.xml parsing."
    )
    parser.add_argument("-u", "--url", required=True, help="Target base URL, e.g. http://localhost:3000")
    parser.add_argument("-w", "--wordlist", help="Path to a wordlist file for directory discovery")
    parser.add_argument("-o", "--output", default="webrecon_report", help="Output file prefix (no extension)")
    parser.add_argument("--skip-discovery", action="store_true", help="Skip directory discovery step")
    args = parser.parse_args()

    base_url = args.url.rstrip("/")
    parsed = urlparse(base_url)
    if not parsed.scheme:
        print("[!] URL must include scheme, e.g. http:// or https://")
        sys.exit(1)

    session = requests.Session()
    session.headers.update({"User-Agent": "webrecon.py/1.0 (GraySentinel Proof Sprint)"})

    print(f"[*] Target: {base_url}")
    print("[*] Fetching base page...")
    resp = fetch(base_url, session)
    if resp is None:
        print("[!] Could not reach target. Is it running and reachable?")
        sys.exit(1)

    print("[*] Analyzing headers...")
    headers_info = analyze_headers(resp)

    print("[*] Fingerprinting technology...")
    tech_info = fingerprint_technology(resp)

    print("[*] Parsing robots.txt...")
    robots_info = parse_robots(base_url, session)

    print("[*] Parsing sitemap.xml...")
    sitemap_info = parse_sitemap(base_url, session, extra_sitemaps=robots_info.get("sitemaps"))

    paths_info = []
    if not args.skip_discovery:
        if args.wordlist:
            with open(args.wordlist) as f:
                wordlist = f.readlines()
        else:
            wordlist = DEFAULT_WORDLIST
        print(f"[*] Discovering paths ({len(wordlist)} entries)...")
        paths_info = discover_paths(base_url, wordlist, session)
    else:
        print("[*] Skipping directory discovery (--skip-discovery)")

    report = {
        "target": base_url,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "headers": headers_info,
        "technology": tech_info,
        "robots": robots_info,
        "sitemap": sitemap_info,
        "paths": paths_info,
    }

    json_path = f"{args.output}.json"
    md_path = f"{args.output}.md"

    with open(json_path, "w") as f:
        json.dump(report, f, indent=2)

    with open(md_path, "w") as f:
        f.write(build_markdown(report))

    print(f"\n[+] Done. Reports written to:\n    {json_path}\n    {md_path}")


if __name__ == "__main__":
    main()
