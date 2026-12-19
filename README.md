# Security Advisories

Public advisories for vulnerabilities discovered and responsibly disclosed by **[V1r4l3xpl017](https://github.com/V1r4l3xpl017)**.

Each advisory is published after coordinated disclosure with the vendor: private report first, public write-up once users can protect themselves.

## Published advisories

| CVE | Product | Description | Type (CWE) | CVSS | Published |
|-----|--------|----|-----------|------|------------|
| Not Assigned Yet | [modified-shop](https://github.com/modified-shop/modified-shop/security/advisories/GHSA-g8c3-94fv-p3qr)| [XSS on cookie_consent.php](./advisories/2026/modified-ecommerce-v3.3.0-stored-xss-cookie-consent/ADVISORY.md) | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | 3.5 (Low)  | 2026-12-08 |
| [CVE-2026-151100](https://nvd.nist.gov/vuln/detail/cve-2026-151100) | [modified-shop](https://github.com/modified-shop/modified-shop/security/advisories/GHSA-hp6v-pjgq-q8pw) | [Blind Time-Based SQLi in accounting.php](./advisories/2026/modified-ecommerce-v3.3.0-blind-timebased-sqli-accounting/ADVISORY.md) | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | 3.8 (Low) | 2026-12-08 | 
| [CVE-2026-150615](https://nvd.nist.gov/vuln/detail/cve-2026-150615) | [modified-shop](https://github.com/modified-shop/modified-shop/security/advisories/GHSA-3qgh-m8xg-5x38) | [Missing Rate Limiting on Customer Email Verification Oracle Enabling Unauthenticated Customer-Session Assignment in `download.php`](./advisories/2026/modified-ecommerce-v3.3.0-unauth-email-oracle-download/ADVISORY.md) | [CWE-307](https://cwe.mitre.org/data/definitions/307.html) | 5.3 (Medium) | 2026-12-08 | 
| [CVE-2026-154855](https://www.cve.org/CVERecord?id=CVE-2026-154855) | [modified-shop](https://github.com/modified-shop/modified-shop/security/advisories/GHSA-vmxc-8499-wfqh) | [ Predictable Download Authorization Token in `checkout_process.php` / `download.php`](./advisories/2026/modified-ecommerce-v3.3.0-predictable-download-token/ADVISORY.md) | [CWE-330](https://cwe.mitre.org/data/definitions/330.html) | 3.1 (Low) | 2026-12-08 | 

Advisories are stored under [`advisories/<year>/<CVE-ID or slug>/`](advisories/). Each directory holds an `ADVISORY.md` and, when applicable, the CVE JSON 5 record.

## Collaborations

Below is the advisories and vulnerabilities that were researched, disclosed and reported in collaboration with other researchers.

| CVE | Product | Description | Type (CWE) | CVSS | Published |
|-----|---------|------|---------|------|------------|
|[CVE-2026-150438](https://www.cve.org/CVERecord?id=CVE-2026-150438)| [modified-shop](https://vuldb.com/cve/CVE-2026-150438) | [Stored Cross-Site Scripting (XSS) in admin/parcel_carriers.php](https://github.com/miguelmoraesx/advisory/blob/main/advisory-xss/advisory.md) | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | 2.4 (Low) | 2026-12-12 |


Licensed under [CC BY 4.0](LICENSE).
