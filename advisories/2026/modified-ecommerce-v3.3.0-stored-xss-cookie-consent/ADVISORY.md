# modified eCommerce Shopsoftware - Stored Cross-Site Scripting (XSS) in `admin/cookie_consent.php`

| Field                  | Value                                                                                                                 |
| ---------------------- | --------------------------------------------------------------------------------------------------------------------- |
| **Advisory ID**        | [GHSA-g8c3-94fv-p3qr](https://github.com/modified-shop/modified-shop/security/advisories/GHSA-g8c3-94fv-p3qr)         |
| **CVE ID**             | not assigned yet                                                                                                      |
| **Title**              | Stored Cross-Site Scripting (XSS) in `admin/cookie_consent.php`                                                       |
| **Affected Product**   | modified eCommerce Shopsoftware                                                                                       |
| **Affected Versions**  | <= v3.3.0                                                                                                             |
| **Fixed Versions**     | none available at time of writing                                                                                     |
| **CWE**                | [CWE-79](https://cwe.mitre.org/data/definitions/79.html): Improper Neutralization of Input During Web Page Generation |
| **Vulnerability Type** | Stored Cross-Site Scripting (XSS)                                                                                     |
| **CVSS v3.1 Score**    | 3.5 (Low)                                                                                                             |
| **CVSS v3.1 Vector**   | AV:N/AC:L/PR:H/UI:R/S:U/C:L/I:L/A:N                                                                                   |
| **Reporter**           | [V1r4l3xpl017](https://github.com/V1r4l3xpl017), [Bl4dSc4n](https://github.com/carlosalbertotuma)                     |
| **Vendor**             | modified-shop.org                                                                                                     |
| **Status**             | Published                                                                                                             |
| **Disclosure Date**    | 2026-12-11                                                                                                            |

---

## Summary

The `admin/cookie_consent.php` page of the Cookie Consent module fails to sanitize the `cookies_name`, `cookies_description`, `categories_name` and `categories_description` values before being stored in the database, and later they are not HTML-encoded before rendering by the frontend. 
An authenticated admin user with access to this page can store a persistent XSS payload in a cookie entry's name or description. The payload executes in the browser of any other user who opens, selects, or edits that entry. 

---

## Affected Component

- **File(s):** `admin/cookie_consent.php`
- **Function(s) / Endpoint(s):**
  - `?saction=insert_values` / `?saction=save_values` (writes `cookies_name`, `cookies_description`)
  - `?action=insert_options` / `?action=save_options` (writes `categories_name`, `categories_description`)
  - Rendering at `?action=list` (default view, infobox) and `&saction=edit_value` (edit form)
- **Parameter(s):** `cookies_name[<languages_id>]`, `cookies_description[<languages_id>]`, `categories_name[<languages_id>]`, `categories_description[<languages_id>]`

---

## Technical Details

### Root Cause

The`xtc_db_prepare_input()` function should perform proper sanitization to provide safe values for persisting with `xtc_db_perform()`, but only performs `trim()` + `stripslashes()` with no HTML encoding. 
Later, when retrieving those unsafe values directly from the database, the `xtc_get_cookies_categories_detail` and `xtc_get_cookies_detail` don't perform any kind of sanitization to those values before rendering.

The global `Inputfilter` (`includes/classes/inputfilter.php`) does not cover these field names either; they fall through to its `default` case unfiltered.

#### Category name input in `insert_options` and `save_options`

```php
# admin/cookie_consent.php:193-201
$sql_data_array = array(
    'categories_id' => $categories_id,
    'categories_name' => xtc_db_prepare_input($_POST['categories_name'][$languages[$i]['id']]), # <-- Not sanitized properly
    'categories_description' => xtc_db_prepare_input($_POST['categories_description'][$languages[$i]['id']]), # <-- Not sanitized properly
    'languages_id' => $languages[$i]['id'],
    'sort_order' => (int)$_POST['sort_order'],
    'date_added' => 'now()'
);

```

The same improper input treatment is applied on `save_options` action, in lines 209-218.

**Sink #1 — `categories_name` in the side `box` render**

```php
# admin/cookie_consent.php: 548
$heading[] = array(
    'text' => '<b>' . xtc_get_cookies_categories_detail(
        $oInfo->categories_id,
        $_SESSION['languages_id'],
        'categories_name'
    ) . '</b>'
);
```

**Sink #2 —`categories_name` in the side `delete_option` box render**
```php
# admin/cookie_consent.php: 534
$contents[] = array(
    'text' => '<br /><b>' . xtc_get_cookies_categories_detail(
        $oInfo->categories_id,
        $_SESSION['languages_id'],
        'categories_name'
    ) . '</b>'
);
```

The `xtc_get_cookies_categories_detail()` returns the persisted value without HTML encoding or further sanitization.
```php
# admin/cookies_consent.php: 69
return $cookies_categories_detail_array[$categories_id][$languages_id][$db_field];
```
#### Cookie name input in `insert_values` and `save_values`
```php
# admin/cookie_consent: 104-115
$sql_data_array = array(
    'cookies_id' => $cookies_id,
    'categories_id' => $oID,
    'cookies_name' => xtc_db_prepare_input($_POST['cookies_name'][$languages[$i]['id']]),
    'cookies_description' => xtc_db_prepare_input($_POST['cookies_description'][$languages[$i]['id']]),
    'cookies_list' => $cookie_list,
    'languages_id' => $languages[$i]['id'],
    'sort_order' => (int)$_POST['sort_order'],
    'date_added' => 'now()',
);
```

The same improper input treatment is applied on `save_values` action, in lines 122-165.

**Sink #1 — `cookies_name` in the side `box` render**
```php
# admin/cookie_consent.php:469
$heading[] = array('text' => '<b>' . xtc_get_cookies_detail($vInfo->cookies_id, $_SESSION['languages_id'], 'cookies_name') . '</b>');
```


**Sink #2 —  `cookies_name` presented in the exclusion confirmation (`delete_value` action)**
```php
# admin/cookie_consent.php:463
$contents[] = array(
    'text' => '<br /><b>' . xtc_get_cookies_detail(
        $vInfo->cookies_id,
        $_SESSION['languages_id'],
        'cookies_name'
    ) . '</b>'
);
```

The `xtc_get_cookies_detail()`, similar to the `xtc_get_cookies_categories_detail()`, returns the raw persisted value without HTML encoding.

```php
# admin/cookie_consent.php:49
return $cookies_detail_array[$cookies_id][$languages_id][$db_field];
```

#### Cookies and Categories descriptions 

On editing, the values retrieved from the database are passed to `xtc_draw_textarea_field()`.

`cookies_description` case:
```php
# admin/cookie_consent.php:451
xtc_draw_textarea_field(
    'cookies_description[' . $languages[$i]['id'] . ']',
    '',
    '45',
    '5',
    xtc_get_cookies_detail(
        $vInfo->cookies_id,
        $languages[$i]['id'],
        'cookies_description'
    )
)
```

The same behavior happens for `categories_description`:

```php
# admin/cookie_consent.php:523
xtc_draw_textarea_field(
    'categories_description[' . $languages[$i]['id'] . ']',
    '',
    '45',
    '5',
    xtc_get_cookies_categories_detail(
        $oInfo->categories_id,
        $languages[$i]['id'],
        'categories_description'
    )
)
```

The `xtc_draw_textarea_field()` default behavior is to **not** HTML encode its inputs.

```php
// admin/includes/functions/html_output.php:227-246
function xtc_draw_textarea_field($name, $wrap, $width, $height, $text = '', $params = '', $reinsert_value = true, $encode = false) {
  ...
  } elseif ($text != '') {
    if ($encode === true) {
      $field .= encode_htmlspecialchars(trim($text));
    } else {
      $field .= trim($text);   // <-- default path, no encoding
    }
  }
```
The function is called at both cases without passing `$encode = true`, so it falls into the unescaped branch.

The same `cookies_name` value **is** correctly encoded with `encode_htmlentities()` in the list-table view (`admin/cookie_consent.php:329`), confirming the escaping helper exists and is already used elsewhere in the same file.

---
## Proof of Concept

### Preconditions

- **Authentication required** — a session with **admin** role and permission to access the `cookie_consent` page (`xtc_check_permission('cookie_consent')`).
- **Specific module/feature must be installed** — the Cookie Consent
  module must be installed via Admin → Settings → Modules → System, which
  creates the `cookie_consent_categories` and `cookie_consent_cookies` tables.

### Environment

- Target: v3.3.0, running on `http://127.0.0.1:8080` via Docker containers
- Authenticated as an `admin` account
- `Cookie Consent` module should be enabled

> Note: if the CSRF Token System is enabled, its random key and value should be added to all the requests below. This scenario wasn't tested on this POC, since `CSRF_TOKEN_SYSTEM` was **disabled on the test instance used for this PoC**. This is not the project's own default: the vendor's own install schema (`_installer/includes/sql/modified.sql`) sets `CSRF_TOKEN_SYSTEM` to `'true'` on a clean install (confirmed in commit `57cb564f6`, "new admin options to disable CSRF and Checkator - missing entries in modified.sql"). On a store running with the shipped default, the request below would additionally need a valid CSRF token.

### Steps to Reproduce

1. Authenticate as an **admin** account with access to the `cookie_consent` page and obtain a valid `MODsid` session cookie.
2. Send the following request to store the payload:

```bash
curl -i 'http://127.0.0.1:8080/admin/cookie_consent.php?saction=insert_values&oID=1&page=1&spage=1' \
  -H 'Cookie: MODsid=<session_id>' \ 
  --data-urlencode 'cookies_name[1]=XSSPOC<script>alert(1)</script>' \
  --data-urlencode 'cookies_description[1]=</textarea><script>alert(document.domain)</script>' \
  --data-urlencode 'cookies_list=test_cookie' \
  --data-urlencode 'sort_order=99'
```

The server responds `302 Found`, redirecting to the newly created entry
(`vID=12` in testing).

3. Navigate to (or request) the list view with the new entry selected:

```bash
curl -s 'http://127.0.0.1:8080/admin/cookie_consent.php?page=1&oID=1&action=list&spage=1&vID=12' \ # 12 on the test. Should be different
  -H 'Cookie: MODsid=<session_id>'
```

Observe the payload executing unescaped in the infobox title (Sink 1).

![Stored XSS firing in the infobox title, `alert("XSSPOC -> " + document.domain)` shown in a dialog over the entry list](images/POC_1.png)

4. Navigate to (or request) the edit view for the same entry:

```bash
curl -s 'http://127.0.0.1:8080/admin/cookie_consent.php?page=1&oID=1&action=list&spage=1&vID=12&saction=edit_value' \
  -H 'Cookie: MODsid=<session_id>'
```

Observe the `</textarea>` payload breaking out of the textarea and the
`<script>` tag executing unescaped (Sink 2).

![`</textarea><script>` payload breaking out of the description textarea on the edit form, visible in the DOM inspector](images/POC_2.png)

---

## Impact

- An attacker who controls (or has compromised) one admin account with access to `cookie_consent` can execute arbitrary JavaScript in the browser session of any other user who opens the cookie/category list, selects an item, or opens its edit form.
- Because the entry is stored (not reflected), the payload persists until  the record is edited or deleted, and fires on every subsequent view by any admin, without further attacker interaction needed.
- Severity is reduced by the need for an authenticated admin session with access to this specific page; this is not exploitable by an anonymous or unauthenticated user. On instances with `CSRF_TOKEN_SYSTEM` enabled, cross-site delivery of the storing request would additionally require defeating (or already holding) a valid CSRF token.
- Not verified, but worth checking by the vendor/tester: whether `cookies_name`/`cookies_description` are also surfaced on the storefront (customer-facing cookie banner). If so, customer impact would need a separate assessment.

---

## Suggested Remediation

Apply HTML encoding when rendering the inputs

```php
// admin/cookie_consent.php:469 — Before
$heading[] = array('text' => '<b>' . xtc_get_cookies_detail($vInfo->cookies_id, $_SESSION['languages_id'], 'cookies_name') . '</b>');

// After
$heading[] = array('text' => '<b>' . encode_htmlentities(xtc_get_cookies_detail($vInfo->cookies_id, $_SESSION['languages_id'], 'cookies_name')) . '</b>');
```

```php
// admin/cookie_consent.php:451 — Before
$contents[] = array('text' => ... . xtc_draw_textarea_field('cookies_description[' . $languages[$i]['id'] . ']', '', '45', '5', xtc_get_cookies_detail($vInfo->cookies_id, $languages[$i]['id'], 'cookies_description')));

// After (pass $encode = true)
$contents[] = array('text' => ... . xtc_draw_textarea_field('cookies_description[' . $languages[$i]['id'] . ']', '', '45', '5', xtc_get_cookies_detail($vInfo->cookies_id, $languages[$i]['id'], 'cookies_description'), '', true, true));
```

### Additional recommendations:
- Apply the same fix consistently to the structurally identical sinks for categories: `categories_name` / `categories_description` at lines 463, 534, and 548 (using the exact same unescaped pattern).
- Audit the rest of `admin/cookie_consent.php` for any other place where `cookies_name`, `cookies_description`, `categories_name`, or `categories_description` are echoed directly (the list-table view already does it correctly at line 329-331, 396-397).
- Independently of this finding: consider default enable the `CSRF_TOKEN_SYSTEM`, and confirm `cookie_consent` is not present in the CSRF exclusion list (`admin/includes/extra/csrf_exclusion/`), so that state-changing admin requests cannot be forged cross-site.

---

## Timeline

| Date       | Event                                                                |
| ---------- | -------------------------------------------------------------------- |
| 2026-11-11 | Vulnerability discovered and validated locally (Static review + PoC) |
| 2026-11-13 | Reported to vendor and VulDB                                         |
| 2026-11-19 | Second vendor contact through email                                  |
| 2026-11-19 | Vendor acknowledged; fix in main branch                              |
| 2026-12-08 | Fix released and Advisory public disclosed                           |

---

## Credits

- [V1r4l3xpl017](https://github.com/V1r4l3xpl017)
- [Bl4dSc4n](https://github.com/carlosalbertotuma)  

---
