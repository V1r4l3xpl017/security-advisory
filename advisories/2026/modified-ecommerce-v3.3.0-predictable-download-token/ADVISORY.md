# modified eCommerce Shopsoftware - Predictable Download Authorization Token in `checkout_process.php` / `download.php`

| Field                  | Value                                                                                                |
| ---------------------- | ---------------------------------------------------------------------------------------------------- |
| **Advisory ID**        | [GHSA-vmxc-8499-wfqh](https://github.com/modified-shop/modified-shop/security/advisories/GHSA-vmxc-8499-wfqh) |
| **CVE ID**             | [CVE-2026-154855](https://www.cve.org/CVERecord?id=CVE-2026-154855)                                  |
| **Title**              | Predictable Download Authorization Token (`download_key`) in `checkout_process.php` / `download.php` |
| **Affected Product**   | modified eCommerce Shopsoftware                                                                      |
| **Affected Versions**  | <= v3.3.0                                                                                            |
| **Fixed Versions**     | v3.3.1                                                                                               |
| **CWE**                | [CWE-330](https://cwe.mitre.org/data/definitions/330.html): Use of Insufficiently Random Values      |
| **Vulnerability Type** | Predictable/weak authorization token                                                                 |
| **CVSS v3.1 Score**    | 3.1 (Low)                                                                                            |
| **CVSS v3.1 Vector**   | AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N/E:P/RL:O/RC:C                                                    |
| **Reporter**           | [V1r4l3xpl017](https://github.com/V1r4l3xpl017)                                                      |
| **Vendor**             | modified-shop.org                                                                                    |
| **Status**             | Published                                                                                            |
| **Disclosure Date**    | 2026-12-08                                                                                           |

---

## Summary

The digital-download authorization token (`download_key`, stored per order line item in `orders_products_download`) is not a random secret. It is computed as `md5(orders_id . orders_products_id . customers_id . customer_email_address . filename)` — a deterministic hash of values that are either sequential/enumerable (`orders_id`, `orders_products_id`, `customers_id`) or shared across every buyer of the same digital product (`filename`). Anyone who knows (or can reconstruct) these five inputs can recompute a valid `download_key` without ever having received it. On its own, this is a token-generation weakness (CWE-330); chained with the unthrottled customer-identification oracle described in the related advisory below, it enables full unauthorized access to another customer's digital purchases — see [Related Advisory](#related-advisory).

---

## Affected Component

- **File(s):** `checkout_process.php` (key generation), `download.php` (key verification), `_installer/includes/update_system.php` (independent confirmation of the same formula)
- **Function(s) / Endpoint(s):** order placement (`checkout_process.php`), `GET /download.php` (`order`/`id`/`key` parameters)
- **Parameter(s):** `key` (as verified server-side against the stored `download_key`)

---

## Technical Details

### Root Cause

The key is generated once, at checkout, and never regenerated:

```php
// checkout_process.php:536-543
$sql_data_array = array(
  'orders_id' => $insert_id,
  'orders_products_id' => $order_products_id,
  'orders_products_filename' => $attributes_dl_array['products_attributes_filename'],
  'download_maxdays' => $attributes_dl_array['products_attributes_maxdays'],
  'download_count' => $attributes_dl_array['products_attributes_maxcount'],
  'download_key' => md5($insert_id.$order_products_id.$_SESSION['customer_id'].$order->customer['email_address'].$attributes_dl_array['products_attributes_filename'])
);
```

The exact same formula is reproduced independently in the installer's own data-migration script, confirming it is the system's intended algorithm, not a one-off bug local to `checkout_process.php`:

```php
// _installer/includes/update_system.php:26
$download_key = md5($downloads['orders_id'].$downloads['orders_products_id'].$downloads['customers_id'].$downloads['customers_email_address'].$downloads['orders_products_filename']);
```

Every component of the hash is either:
- **Sequential and enumerable**: `orders_id`, `orders_products_id` (`$order_products_id`), `customers_id` — all auto-increment integers.
- **Shared across every buyer of the same item**: `orders_products_filename` comes from `products_attributes_download.products_attributes_filename` (`checkout_process.php:523-533`), keyed only by `products_id` + `options_id` + `options_values_id` — i.e. the same physical file is served to every customer who buys that product/attribute combination. An attacker only needs to purchase (or otherwise learn the filename of) the same product once to learn this value for every other customer who bought it.
- **Not attacker-secret, but also not random**: `customer_email_address` — not published anywhere by this flaw alone, but ordinary PII an attacker may already hold (e.g. a known contact, a phishing target, or data obtained elsewhere).

`download.php` then checks the attacker-supplied `key` against this same stored value with ordinary string equality:

```php
// download.php:62-71
$check_status_query = xtc_db_query("SELECT o.orders_id, o.orders_status, o.date_purchased, opd.orders_products_download_id
                                      FROM ".TABLE_ORDERS_PRODUCTS_DOWNLOAD." opd
                                      JOIN ".TABLE_ORDERS." o ON o.orders_id=opd.orders_id
                                     WHERE opd.orders_id = '".(int)$_GET['order']."'
                                       AND opd.orders_products_download_id = '".(int)$_GET['id']."'
                                       AND opd.download_key = '".xtc_db_input($_GET['key'])."'");
```

Because the stored value can be *recomputed* rather than guessed at random, this check provides no real security once the four non-random inputs plus the target's email address are known.

### Standalone vs. Chained Scope

This advisory covers the token-generation weakness in isolation: `download_key` is not cryptographically random. Taken alone, this is a code-quality/crypto-hygiene finding — exploiting it to read *another* customer's file additionally requires a way to make the verification query's `o.customers_id = $_SESSION['customer_id_download']` condition match the target, which this advisory does not provide by itself. That second piece — an unthrottled oracle that lets anyone set their own session's `customer_id_download` to an arbitrary customer — is tracked separately; see [Related Advisory](#related-advisory).

---

## Proof of Concept

### Preconditions

- `DOWNLOAD_ENABLED == 'true'` (digital downloads must be in use on the store).
- The tester needs their own account and order for a downloadable product (to obtain a real, live `download_key` to validate the recomputation against).

### Environment

- Target: v3.3.0, running on `http://127.0.0.1:8080` via Docker containers.
- A downloadable product ("RedScan PoC Download Produkt", `products_id=1`) with a `Downloads` attribute option linked to a file `redscan_poc_ebook.txt`.
- One customer account ("Alice", `customers_id=3`, email `alice.attacker@redscan.local`) with a completed order (`orders_id=2`) for that product.

### Steps to Reproduce

1. Log in as the test customer and open the order history to retrieve the download link the application itself generated:
   ```
   GET /account_history_info.php?order_id=2
   ```
   The page contains a real, working link:
   ```
   download.php?order=2&id=1&key=c807fa0e9046b0e220ad5847383c84bc
   ```
2. Without reading that key anywhere else, recompute it locally from the formula above, using only values already known about this order (its `orders_id`, the account's own `customers_id`, its own email, and the filename shown on the order):
   ```python
   import hashlib
   orders_id = 2
   customers_id = 3
   email = "alice.attacker@redscan.local"
   filename = "redscan_poc_ebook.txt"
   for orders_products_id in range(1, 10):
       s = f"{orders_id}{orders_products_id}{customers_id}{email}{filename}"
       print(orders_products_id, hashlib.md5(s.encode()).hexdigest())
   ```
3. **Observed result:** `orders_products_id=1` produces `c807fa0e9046b0e220ad5847383c84bc` — an exact match to the real key from step 1, on the first guess, with zero brute-forcing of the MD5 itself.

This confirms, against a live key pulled from the running application (not assumed from source alone), that `download_key` carries no real secret.

> For the full chained PoC that uses this recomputation to access a **different** customer's file, see the related advisory's Proof of Concept.

---

## Impact

- **Confirmed**: `download_key` carries no real secret — a value pulled live from the running application was reproduced exactly, on the first guess, from non-random inputs alone.
- **Standalone impact**: low. On its own, this finding does not grant access to another customer's data — the download-verification query still requires the attacker's own session to be tied to the target customer's `customers_id`, which this specific weakness does not provide.
- **Chained impact**: when combined with the unthrottled customer-identification oracle in `download.php` (see [Related Advisory](#related-advisory)), this becomes the enabling factor for full unauthorized cross-customer file disclosure. See that advisory's Impact section for the combined severity (CVSS 7.5, High).

---

## Suggested Remediation

Generate a cryptographically random, independent token at order time instead of a deterministic hash of known fields, and store it as the sole secret:

```php
// Before
'download_key' => md5($insert_id.$order_products_id.$_SESSION['customer_id'].$order->customer['email_address'].$attributes_dl_array['products_attributes_filename'])

// After
'download_key' => bin2hex(random_bytes(32))
```

This removes the need to keep the formula consistent across `checkout_process.php` and any migration script, eliminating an entire class of "recompute the secret" attacks regardless of how predictable the inputs turn out to be, and independently of whether the related session-assignment issue is also fixed.

### Additional recommendation

Audit other places in the codebase that might reuse the same `md5(ids + email + filename)` pattern for anything resembling an access-control token (the installer's independent reimplementation of this exact formula suggests this pattern may be considered "normal" by the original developers and could recur elsewhere).

---

## Timeline

| Date       | Event                                                                |
| ---------- | -------------------------------------------------------------------- |
| 2026-11-12 | Vulnerability discovered and validated locally (static review + live PoC against a real, running key) |
| 2026-11-14 | Reported to vendor and VulDB                                         |
| 2026-11-19 | Second vendor contact through email                                  |
| 2026-11-19 | Vendor acknowledged; fix in main branch                              |
| 2026-12-08 | Fix released and Advisory public disclosed                           |
| 2026-12-17 | CVE published on NIST                                                |

---

