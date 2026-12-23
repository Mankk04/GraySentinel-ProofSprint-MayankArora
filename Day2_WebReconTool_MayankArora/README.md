# webrecon.py — Web Recon Automation Tool

**Author:** Mayank Arora
**Domain:** Red Team
**Mission:** GraySentinel Proof Sprint — Day 2

## 1. Objective
Automate the initial phases of web application reconnaissance so the same checks can be reused across targets and produce a consistent, shareable report.

## 2. Features
- HTTP security header analysis (checks for CSP, X-Frame-Options, HSTS, Referrer-Policy, Permissions-Policy, X-Content-Type-Options)
- Technology / CMS fingerprinting via header and body signatures (WordPress, Joomla, Drupal, Express, Django, Angular)
- Directory / path discovery using a user-supplied or built-in wordlist, with soft-404 detection
- `robots.txt` parsing (disallowed paths, referenced sitemaps)
- `sitemap.xml` parsing (including sitemaps discovered via `robots.txt`)
- Outputs a structured `.json` report and a human-readable `.md` report

## 3. Installation
```bash
git clone <this-repo-folder>
cd Day2_WebReconTool_MayankArora
pip install requests --break-system-packages
```
Requires Python 3.8+ and the `requests` library.

## 4. Usage
```bash
python3 webrecon.py -u <target_url> [-w wordlist.txt] [-o output_prefix] [--skip-discovery]
```

| Flag | Description |
|---|---|
| `-u, --url` | Target base URL (required), e.g. `http://localhost:3000` |
| `-w, --wordlist` | Path to a custom wordlist for directory discovery. A small built-in list is used if omitted |
| `-o, --output` | Output file prefix. Produces `<prefix>.json` and `<prefix>.md` (default: `webrecon_report`) |
| `--skip-discovery` | Skip the directory discovery step |

### Example
```bash
python3 webrecon.py -u http://localhost:3000 -w /usr/share/wordlists/dirb/common.txt -o juiceshop_report
```

## 5. Sample Output
See `sample_output.json` and `sample_output.md` in this repo for a full example run against a local test target.

Console output while running:
```
[*] Target: http://localhost:3000
[*] Fetching base page...
[*] Analyzing headers...
[*] Fingerprinting technology...
[*] Parsing robots.txt...
[*] Parsing sitemap.xml...
[*] Discovering paths (19 entries)...

[+] Done. Reports written to:
    juiceshop_report.json
    juiceshop_report.md
```

## 6. Test Target / Source
Tested locally against **OWASP Juice Shop** (`docker run -d -p 3000:3000 bkimminich/juice-shop`), run on my own machine — intentionally vulnerable and legal to test.

## 7. Limitations & Future Improvements
- Directory discovery is sequential (no threading), so large wordlists are slow.
- Technology fingerprinting relies on a small, hand-picked signature list; it will miss less common frameworks.
- Does not follow authentication, so it cannot probe pages behind a login.
- Future improvements: multithreaded requests, a configurable headers/signatures file instead of hard-coded dictionaries, and optional active vulnerability checks (e.g. outdated version lookups against a CVE feed).

## 8. Conclusion
Building this tool helped me understand how recon steps I had been running manually with separate tools (WhatWeb, curl, Gobuster) can be combined into one repeatable workflow, and how to produce a report format (JSON + Markdown) that is useful for both automation and human review.
