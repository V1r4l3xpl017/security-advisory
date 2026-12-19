# Security Advisories

Public advisories for vulnerabilities discovered and responsibly disclosed by **[V1r4l3xpl017](https://github.com/V1r4l3xpl017)**.

This repository contains documentation only — no runnable code. Each advisory is published after coordinated disclosure with the vendor: private report first, public write-up once users can protect themselves.

## Published advisories

| CVE | Product | Type (CWE) | CVSS | Status | Published |
|-----|---------|-----------|------|--------|-----------|
| Not Assigned Yet | [modified-shop: XSS on cookie_consent.php](https://github.com/modified-shop/modified-shop/security/advisories/GHSA-g8c3-94fv-p3qr) | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | 3.5 (Low) | Published | 2026-12-08 |
| [CVE-2026-151100](https://nvd.nist.gov/vuln/detail/cve-2026-151100) | [modified-shop: Blind Time-Based SQLi in accounting.php](https://github.com/modified-shop/modified-shop/security/advisories/GHSA-hp6v-pjgq-q8pw) | [CWE-89]() | 3.8 (Low) | Published | 2026-12-08 | 
| [CVE-2026-150615](https://nvd.nist.gov/vuln/detail/cve-2026-150615) | [modified-shop: Missing Rate Limiting on Customer Email Verification Oracle Enabling Unauthenticated Customer-Session Assignment in `download.php`](https://github.com/modified-shop/modified-shop/security/advisories/GHSA-3qgh-m8xg-5x38) | [CWE-307](https://cwe.mitre.org/data/definitions/307.html) | 5.3 (Medium) | Published | 2026-12-08 | 
| [CVE-2026-154855](https://www.cve.org/CVERecord?id=CVE-2026-154855) | [modified-shop: Predictable Download Authorization Token in `checkout_process.php` / `download.php`](https://github.com/modified-shop/modified-shop/security/advisories/GHSA-vmxc-8499-wfqh) | [CWE-330](https://cwe.mitre.org/data/definitions/330.html) | 3.1 (Low) | Published | 2026-12-08 | 



Advisories are stored under [`advisories/<year>/<CVE-ID or slug>/`](advisories/). Each directory holds an `ADVISORY.md` and, when applicable, the CVE JSON 5 record.

Licensed under [CC BY 4.0](LICENSE).
