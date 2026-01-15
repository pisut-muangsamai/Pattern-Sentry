# Brand Impersonation Hunting

## Objective

Identify domains that impersonate well-known brands for phishing, credential theft, or scam operations.

## Target Brands

Common impersonation targets:

| Category | Brands |
|----------|--------|
| Tech | Google, Microsoft, Apple, Amazon, Meta |
| Finance | PayPal, Stripe, major banks |
| Social | LINE, WhatsApp, Telegram, Discord |
| Shipping | DHL, FedEx, UPS, USPS |
| Government | IRS, SSA, local tax authorities |

---

## Hunting Patterns

### Pattern 1: Brand + Action Word

```bash
# Google impersonation
python execution/search_crt_sh.py --pattern "google-verify.%"
python execution/search_crt_sh.py --pattern "google-login.%"
python execution/search_crt_sh.py --pattern "google-security.%"
python execution/search_crt_sh.py --pattern "google-account.%"

# Microsoft impersonation
python execution/search_crt_sh.py --pattern "microsoft-verify.%"
python execution/search_crt_sh.py --pattern "office365-login.%"
python execution/search_crt_sh.py --pattern "outlook-security.%"
```

### Pattern 2: Action Word + Brand

```bash
python execution/search_crt_sh.py --pattern "login-google.%"
python execution/search_crt_sh.py --pattern "verify-paypal.%"
python execution/search_crt_sh.py --pattern "secure-amazon.%"
```

### Pattern 3: Typosquatting

```bash
# Character substitution
python execution/search_crt_sh.py --pattern "g00gle.%"      # o -> 0
python execution/search_crt_sh.py --pattern "googIe.%"      # l -> I
python execution/search_crt_sh.py --pattern "amaz0n.%"      # o -> 0

# Character insertion/omission
python execution/search_crt_sh.py --pattern "gooogle.%"     # extra o
python execution/search_crt_sh.py --pattern "gogle.%"       # missing o
```

### Pattern 4: Subdomain Abuse

```bash
# Look for wildcards that might indicate subdomain abuse
python execution/search_crt_sh.py --pattern "%.google.SUSPICIOUS_TLD"
```

---

## Verification Process

### Step 1: Initial Search

```bash
python sentry.py hunt --pattern "paypal-verify.%" --limit 200
```

### Step 2: Filter Legitimate Domains

Exclude domains owned by the actual brand:
- Check WHOIS for brand ownership
- Verify against official domain lists
- Check SSL certificate organization field

### Step 3: Enrich Suspicious Domains

```bash
python sentry.py enrich --input .tmp/crt_results.json --verbose
```

Look for indicators:
- Non-brand registrar
- Recently registered
- Behind Cloudflare/proxied
- Cheap hosting providers

### Step 4: Check Redirects and Content

```bash
python sentry.py redirect --input .tmp/enriched_domains.json --verbose
```

---

## Priority Scoring

| Indicator | Score |
|-----------|-------|
| Contains brand name | +10 |
| Recently registered (< 30 days) | +20 |
| Non-brand registrar | +30 |
| Redirects to phishing page | +40 |
| Login form detected | +30 |
| Uses brand logo | +20 |
| **High Confidence Impersonation** | **≥ 80** |

---

## Deliverables

1. **IOC List**: Confirmed impersonation domains
2. **Brand Report**: Summary for brand protection team
3. **Abuse Reports**: For registrar takedown
4. **MISP Event**: For threat sharing

```bash
# Generate all deliverables
python sentry.py iocs --combine --min-score 50 --format all
python sentry.py report --combine --min-score 50 --format all
```

---

## Legal Considerations

- Always verify domains are NOT owned by the brand before reporting
- Document your verification process
- Some brands have bug bounty programs that accept domain reports
- Consider coordinating with brand security teams

---

## Reference: Common Impersonation Keywords

Action words commonly used in phishing domains:

```
verify, login, secure, account, update, confirm,
support, help, recover, reset, validate, auth,
signin, signup, activate, unlock, suspended
```

Brand-specific keywords:

```
# Google: docs, drive, calendar, meet, workspace
# Microsoft: office, outlook, teams, azure, onedrive
# Amazon: prime, aws, seller, order, delivery
# PayPal: payment, invoice, receipt, transaction
```
