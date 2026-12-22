# Day 1: Web Recon and Vulnerability Identification

| Field | Detail |
|---|---|
| Name | Mayank Arora |
| Domain | Red Team |
| Date | 22 December 2026 |
| Mission | Web Recon & Vulnerability Identification |

## 1. Objective
Map the attack surface of an authorised web application and identify at least three potential vulnerabilities.

## 2. Target / Source Used
**OWASP Juice Shop**, running locally on Kali Linux at `http://localhost:3000` (project: https://github.com/juice-shop/juice-shop).

I chose it because it is intentionally vulnerable and a local instance is legal to test.

## 3. Tools Used
| Tool | Version | Purpose |
|---|---|---|
| WhatWeb | 0.6.4 | Technology fingerprinting |
| Gobuster | 3.8.2 | Directory enumeration |
| curl | 8.22.0 | Headers and responses |
| Wappalyzer | Browser extension | Technology fingerprinting |
| Firefox | Kali default | Manual verification |

## 4. Walkthrough

### Step 1: Check robots.txt
```
curl -i http://localhost:3000/robots.txt
```
It returned `Disallow: /ftp`.

![robots.txt](screenshots/01_robots_txt.png)

### Step 2: Fingerprint the technology

#### 2a. WhatWeb
```
whatweb -a 3 http://127.0.0.1:3000 | tee whatweb.txt
cat whatweb.txt
```
WhatWeb returned status 200, title "OWASP Juice Shop", HTML5, script modules and `X-Frame-Options: SAMEORIGIN`.

![WhatWeb output](screenshots/07_whatweb_versions.png)

#### 2b. Wappalyzer
I opened `http://localhost:3000` in Firefox and clicked the Wappalyzer extension. It identified Angular 22.2.3, Zone.js, Node.js, TypeScript, Font Awesome and Google Font API.

![Wappalyzer](screenshots/02_wappalyzer.png)

### Step 3: Inspect response headers
```
curl -I http://localhost:3000
```
`X-Content-Type-Options: nosniff` and `X-Frame-Options: SAMEORIGIN` are set. `Access-Control-Allow-Origin: *` is present and there is no `Content-Security-Policy` header.

![Headers](screenshots/03_headers.png)

### Step 4: Enumerate directories
```
gobuster dir -u http://localhost:3000 -w /usr/share/wordlists/dirb/common.txt --exclude-length 9984 -o gobuster.txt
```
| Path | Status |
|---|---|
| /ftp, /promotion, /video, /Video, /robots.txt | 200 |
| /assets, /media | 301 |
| /api, /apis, /profile, /redirect, /rest, /restaurants, /restore, /restored, /restricted | 500 |

![Gobuster](screenshots/04_gobuster.png)

### Step 5: Browse /ftp
Opened `http://localhost:3000/ftp`. A directory listing loaded without login. No files were opened.

![FTP listing](screenshots/05_ftp_listing.png)

### Step 6: Check the /api error
```
curl -i http://localhost:3000/api
```
The 500 response showed `OWASP Juice Shop (Express ^4.22.1)`, the message `Unexpected path: /api` and a stack trace with paths such as `/juice-shop/build/routes/angular.js`.

![API error](screenshots/06_api_error.png)

### Step 7: Test the search bar for XSS
Entered the following into the search bar:
```
<iframe src="javascript:alert('XSS')">
```
A JavaScript alert box appeared, confirming the input is reflected and executed without sanitisation.

![XSS in search](screenshots/08_xss_search.png)

### Step 7: Record tool versions
```
whatweb --version; gobuster --version; curl --version
```
![WhatWeb and versions](screenshots/07_whatweb_versions.png)

## 5. Findings

### F1: Directory listing exposes sensitive files (High)
- **Description:** `/ftp` is browsable without authentication.
- **Evidence:** The listing shows `incident-support.kdbx`, `package.json.bak`, `package-lock.json.bak`, `coupons_2013.md.bak`, `acquisitions.md`, `announcement_encrypted.md`, `encrypt.pyc` and a `quarantine` folder, among others (Step 5).
- **Impact:** An attacker may obtain a password database, backups and business documents.
- **Remediation:** Disable directory listing, move files out of the web root and require authentication.

### F2: Stack trace disclosure in error pages (Medium)
- **Description:** Server errors return internal details to the user.
- **Evidence:** `/api` response (Step 6).
- **Impact:** Reveals file paths and application structure that help plan further attacks.
- **Remediation:** Show a generic error page and log details on the server only.

### F3: Missing Content-Security-Policy header (Medium)
- **Description:** No CSP is sent.
- **Evidence:** Response headers (Step 3).
- **Impact:** Less protection if a cross-site scripting flaw exists.
- **Remediation:** Add a restrictive CSP.

### F4: Permissive CORS policy (Low)
- **Description:** Any origin may read responses that do not need credentials.
- **Evidence:** `Access-Control-Allow-Origin: *` (Step 3).
- **Impact:** Other websites can read this content from a visitor's browser.
- **Remediation:** Allow only trusted origins.

### F5: Framework version disclosure (Low)
- **Description:** The error page names the framework and version range.
- **Evidence:** `Express ^4.22.1` (Step 6).
- **Impact:** Helps an attacker search for known issues. This does not by itself show the version is vulnerable.
- **Remediation:** Remove version details from responses.

### F6: robots.txt points to a sensitive path (Low)
- **Description:** `robots.txt` advertises `/ftp`.
- **Evidence:** Step 1.
- **Impact:** Directs attackers to the exposed directory.
- **Remediation:** Protect the path with access control instead of relying on `robots.txt`.

### F7: Reflected XSS in search parameter (High)
- **Description:** The search bar renders HTML/JavaScript from user input without sanitising it.
- **Evidence:** Entering `<iframe src="javascript:alert('XSS')">` in the search bar triggers a JavaScript alert (Step 7).
- **Impact:** An attacker could craft a malicious link that runs arbitrary JavaScript in a victim's browser, potentially stealing session data.
- **Remediation:** Sanitise and encode all user input before rendering it in the page.

## 6. Challenges Faced
- WhatWeb on `localhost` was refused over IPv6 (`::1`). Using `127.0.0.1` fixed it.
- Gobuster stopped because unknown paths returned status 200 with length 9984. `--exclude-length 9984` fixed it.

## 7. Conclusion
I learned to combine fingerprinting, header checks and directory enumeration, and to verify results manually. The most serious issue was the open `/ftp` directory.
