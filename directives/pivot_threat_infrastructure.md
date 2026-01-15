# Pivot on Threat Actor Infrastructure

## Objective

Given confirmed malicious infrastructure, pivot to discover additional domains, IPs, and accounts belonging to the same threat actor.

## Pivot Points

### 1. Registrar Pivot

If a domain is registered through a commonly-abused registrar, search for other domains with similar patterns:

```bash
# Find all domains from same registrar with similar pattern
python execution/search_crt_sh.py --pattern "___-___.cc" --limit 1000
python execution/enrich_domain_intel.py --input .tmp/crt_results.json --verbose
```

Filter results by registrar name in the enriched output.

### 2. IP/ASN Pivot

If multiple malicious domains resolve to the same IP range:

```bash
# Look up infrastructure details
python execution/lookup_shodan.py --ip "MALICIOUS_IP"

# Search for other domains on same IP
# Use passive DNS services (manual or via API)
```

### 3. SSL Certificate Pivot

Certificates often contain multiple Subject Alternative Names (SANs):

```bash
# Search crt.sh for related certificates
python execution/search_crt_sh.py --pattern "KNOWN_DOMAIN"
```

Review the `name_value` field in results for related domains.

### 4. LINE Account Pivot

If the same LINE account ID appears across multiple domains:

```bash
# Check redirect analysis for LINE accounts
python execution/check_line_redirect.py --input .tmp/enriched_domains.json --verbose
```

Group domains by `line_account_id` in the output.

### 5. Naming Pattern Pivot

Analyze domain naming conventions and generate new search patterns:

| Observed Pattern | Generated Search |
|------------------|------------------|
| `flx-pkg.com` | `___-___.com` |
| `add-fig.cc` | `___-___.cc` |
| `get-now.net` | `___-___.net` |

---

## Pivot Workflow

### Step 1: Document Initial Finding

Record the seed domain and all known attributes:

```
Domain: add-fig.cc
Registrar: Gname.com Pte. Ltd.
IP: 104.21.28.241
LINE: @xZ5BxChGLw
Pattern: word-word.cc
```

### Step 2: Generate Pivot Queries

Based on the seed, create multiple search strategies:

```bash
# Pattern-based
python execution/search_crt_sh.py --pattern "___-___.cc"

# TLD variations
python execution/search_crt_sh.py --pattern "___-___.com"
python execution/search_crt_sh.py --pattern "___-___.net"
python execution/search_crt_sh.py --pattern "___-___.org"
```

### Step 3: Correlate Results

Enrich all discovered domains and look for:
- Same registrar
- Same IP range
- Same LINE account
- Same creation date range

### Step 4: Build Threat Actor Profile

Document the complete infrastructure:
- Domain count
- IP ranges
- Registrar accounts
- LINE accounts
- Timeline of registration

---

## Example: Expanding from Single Domain

Starting point: `add-fig.cc`

```bash
# Step 1: Full analysis
python sentry.py analyze --domain "add-fig.cc"

# Step 2: Pattern search
python sentry.py hunt --pattern "___-___.cc" --limit 500

# Step 3: Enrich and correlate
python sentry.py enrich --input .tmp/crt_results.json --verbose
python sentry.py redirect --input .tmp/enriched_domains.json --min-score 30

# Step 4: Export for analysis
python sentry.py export --combine
```

Review the CSV output and group by:
1. `registrar` column
2. `line_account` column
3. `hosting` column

---

## Deliverables

- Expanded domain list (CSV)
- Threat actor infrastructure map
- Timeline of domain registrations
- Linked LINE accounts

## Notes

- Pivoting may reveal legitimate domains - always verify before reporting
- Document your pivot chain for audit trail
- Some pivot methods require external tools/APIs not included in Pattern-Sentry
