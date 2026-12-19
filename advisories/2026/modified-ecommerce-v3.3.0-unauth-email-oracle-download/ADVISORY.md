# modified eCommerce Shopsoftware - Missing Rate Limiting on Customer Email Verification Oracle Enabling Unauthenticated Customer-Session Assignment in `download.php`

| Field                  | Value                                                                                                                                                                                                              |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Advisory ID**        | [GHSA-3qgh-m8xg-5x38](https://github.com/modified-shop/modified-shop/security/advisories/GHSA-3qgh-m8xg-5x38)                                                                                                                                                                                                       |
| **CVE ID**             | [CVE-2026-150615](https://nvd.nist.gov/vuln/detail/cve-2026-150615)                                                                                                                                                                                                     |
| **Title**              | Missing Rate Limiting on Customer Email Verification Oracle in `download.php`                                                                                                                                      |
| **Affected Product**   | modified eCommerce Shopsoftware                                                                                                                                                                                    |
| **Affected Versions**  | <= v3.3.0                                                                                                                                                                                                          |
| **Fixed Versions**     | v3.3.1                                                                                                                                                                                  |
| **CWE**                | [CWE-307](https://cwe.mitre.org/data/definitions/307.html): Improper Restriction of Excessive Authentication Attempts; [CWE-204](https://cwe.mitre.org/data/definitions/204.html): Observable Response Discrepancy |
| **Vulnerability Type** | Unauthenticated account/email enumeration + session identity assignment                                                                                                                                            |
| **CVSS v3.1 Score**    | 5.3 (Medium)                                                                                                                           |
| **CVSS v3.1 Vector**   | AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N                                                                                                                                                                                |
| **Reporter**           | [V1r4l3xpl017](https://github.com/V1r4l3xpl017)                                                                                                                                                                    |
| **Vendor**             | modified-shop.org                                                                                                                                                                                                  |
| **Status**             | Published                                                                                                                                                         |
| **Disclosure Date**    | 2026-12-11                                                                                                                                                                                                                |

---

## Summary

`download.php`'s guest re-authentication flow (`action=process`) lets anyone confirm whether a guessed email address matches the customer who placed a given order, with no CAPTCHA, no lockout, and no rate limiting of any kind — unlike the equivalent customer-login flow in `login.php`, which tracks failed attempts and challenges with a CAPTCHA. A matching guess sets `$_SESSION['customer_id_download']` to that customer's `customers_id`, with no password required. On its own, this is an unauthenticated account/email-enumeration oracle with session-identity assignment (CWE-307/CWE-204); chained with the predictable download token described in the related advisory below, it enables full unauthorized access to another customer's digital purchases — see [Related Advisory](#related-advisory).

---

## Affected Component

- **File(s):** `download.php`
- **Function(s) / Endpoint(s):** `GET/POST /download.php?action=process`
- **Parameter(s):** `order` (GET), `email_address` (POST)

---

## Technical Details

### Root Cause

```php
// download.php:35-47
if (isset ($_GET['action']) && ($_GET['action'] == 'process')) {
  $email_address = xtc_db_prepare_input($_POST['email_address']);
  $check_email_query = xtc_db_query("SELECT customers_email_address, customers_id
                                       FROM ".TABLE_ORDERS."
                                      WHERE orders_id = '".(int)$_GET['order']."'");
  $check_email = xtc_db_fetch_array($check_email_query);
  if ($email_address == $check_email['customers_email_address']) {
    $_SESSION['customer_id_download'] = $check_email['customers_id'];
  } else {
    $messageStack->add_session('download', ENTRY_EMAIL_ADDRESS_CHECK_ERROR, 'error');
    xtc_redirect(xtc_href_link(FILENAME_DOWNLOAD, xtc_get_all_get_params(array('action')), 'SSL'));
  }
}
```

This endpoint is meant to let a guest who lost their download link re-authenticate with the order's email. It has:
- **No CAPTCHA, no rate limiting, no lockout** — unlike `login.php`, which tracks `customers_login_tries` per account/IP and requires a CAPTCHA after repeated failures.
- **A clearly observable success/failure discrepancy**: `$_SESSION['customer_id_download']` is set (silently, no visible confirmation needed by the attacker beyond the absence of the error) on a match, vs. the `ENTRY_EMAIL_ADDRESS_CHECK_ERROR` message on a miss — exactly what an email-guessing oracle needs (CWE-204).
- **No verification that the requester already knows anything about the order** beyond its numeric `orders_id`, itself trivially enumerable via `(int)$_GET['order']`.

An attacker who already knows (or suspects) a target's email address can iterate `orders_id` values against that known email until one matches, discovering which order(s) belong to that person and obtaining their `customers_id`, with zero prior access and zero rate-limit resistance. The session is then tied to that customer for the rest of the download flow, with no password ever required.

---

## Proof of Concept

### Preconditions

- `DOWNLOAD_ENABLED == 'true'` is not even required to reach this specific endpoint — `action=process` only queries the `orders` table for the email/customer pairing, independent of whether downloads are enabled.
- No authentication, no account, and no prior session state is required.

### Environment

- Target: v3.3.0, running on `http://127.0.0.1:8080` via Docker containers.
- Two real customer accounts and orders set up for the related advisory's chained PoC: "Bob" (`customers_id=4`, email `bob.victim@redscan.local`, `orders_id=3`).

### Steps to Reproduce

1. From a session that has never authenticated as anyone, send a guess against a known/enumerated `orders_id`:
   ```bash
   curl -s -i "http://127.0.0.1:8080/download.php?action=process&order=3" \
     --cookie-jar cookies.txt \
     --data-urlencode "email_address=not-the-right-email@example.com"
   ```
  ![](images/POC_1.png)
   
   **Observed result:** redirect back to `download.php`: the "miss" signal in this PoC. 
   The  `ENTRY_EMAIL_ADDRESS_CHECK_ERROR` message is added to the session message stack (only visible in browser).

1. Repeat with the correct email for that order:
   ```bash
   curl -s -i "http://127.0.0.1:8080/download.php?action=process&order=3" \
     --cookie-jar cookies.txt \
     --data-urlencode "email_address=bob.victim@redscan.local"
   ```
   
![](images/POC_2.png)
   
   **Observed result:** no redirect or error message; `$_SESSION['customer_id_download']` is now set to `4` (Bob's `customers_id`) in whatever session is tracked by `cookies.txt` — achieved with no password and no rate limiting of either request.
1. Repeating step 1/2 any number of times, from any number of client IPs, against any number of `orders_id` values, meets no resistance — no CAPTCHA, no lockout, no delay, confirmed by code review of the full `action=process` branch (there is no call to any throttling primitive comparable to `login.php`'s `customers_login_tries`).

---

## Impact

- **Confirmed**: the oracle reliably distinguishes a correct email guess from an incorrect one, and assigns `$_SESSION['customer_id_download']` to an arbitrary customer on a match, with no authentication and no rate limiting.
- **Standalone impact**: Medium. Even without the sibling token-predictability issue, this allows:
  - Confirming whether a specific email address is the owner of a given order (account/PII enumeration).
  - Assigning a session's download-flow identity to an arbitrary customer without their password — a form of unauthenticated identity assumption scoped to the download subsystem, which could itself be chained with other download.php logic that trusts `customer_id_download` (e.g. the "list my pending downloads" branch at `download.php:134-176`, which would reveal the target's purchased product names and expiry dates even without a valid key).
  - Essentially unlimited automation: no CAPTCHA, no lockout, no delay.

---

## Suggested Remediation

Apply the same brute-force protection already implemented for customer login (`login.php`'s `customers_login_tries` / CAPTCHA mechanism) to the `action=process` branch of `download.php`, keyed by IP and/or `orders_id`:

```php
// download.php:35-47 — sketch
if (isset($_GET['action']) && $_GET['action'] == 'process') {
  // reuse the same throttle/CAPTCHA primitives as login.php, keyed on
  // orders_id and/or client IP, before running the email comparison
  ...
}
```

### Additional recommendations
 
- Make the failure response indistinguishable in timing, HTTP response (302 redirection) and content from a generic "link invalid or expired" message, rather than a dedicated "email does not match" error, to reduce the oracle's signal quality even before rate limiting is added.
- Independently of the above: fix the predictable `download_key` (VEX-2026-003) so that even an unthrottled identity-assignment oracle cannot be leveraged into file disclosure.

## Timeline

| Date       | Event                                                                                                             |
| ---------- | ----------------------------------------------------------------------------------------------------------------- |
| 2026-11-12 | Vulnerability discovered and validated locally (static review + live PoC of the oracle's match/no-match behavior) |
| 2026-11-13 | Reported to vendor and VulDB                                                       |
| 2026-11-19 | Second vendor contact through email                                                                               |
| 2026-11-19 | Vendor acknowledged; fix in main branch                                                                           |
| 2026-12-08 | Fix released and Advisory public disclosed                                                                        |
| 2026-12-14 | CVE Published on NIST                                                                                                 |

---
