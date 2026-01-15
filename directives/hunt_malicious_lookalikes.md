# Hunt Malicious Look-alike Domains

## Objective

Identify and track look-alike domains that impersonate legitimate services to conduct phishing, scam, or malware distribution campaigns.

## Threat Actor Patterns

### Naming Conventions

| Pattern Type | Example | SQL Wildcard |
|-------------|---------|--------------|
| `word-word.tld` | `flx-pkg.com`, `add-fig.cc` | `___-___.%` |
| `brand-suffix.tld` | `google-verify.com` | `google-%.%` |
| `typosquat` | `gooogle.com` | N/A (manual) |

### Infrastructure Indicators

* **Registrar**: `Gname.com Pte. Ltd.` (commonly abused)
* **CDN/Proxy**: `Cloudflare` (hides origin IP)
* **Redirect Target**: `line.me/ti/p/` (LINE messenger phishing)

---

## Execution Steps

### Step 1: Pattern Generation

Given a seed domain (e.g., `flx-pkg.com`), analyze and generate search patterns:

```bash
# Extract pattern: 3-letter word, hyphen, 3-letter word
# Translate to SQL wildcard: ___-___
python execution/search_crt_sh.py --pattern "___-___.com"
```

### Step 2: Certificate Transparency Search

Query `crt.sh` for domains matching the pattern:

```bash
python execution/search_crt_sh.py --pattern "___-___.cc" --limit 500
```

**Expected Output**: JSON array of matching domains saved to `.tmp/crt_results_{timestamp}.json`

### Step 3: Domain Enrichment

For each candidate domain, gather:

* WHOIS registrar information
* DNS resolution (A records)
* Hosting provider (ASN lookup)

```bash
python execution/enrich_domain_intel.py --input .tmp/crt_results.json --output .tmp/enriched_domains.json
```

### Step 4: Redirect Analysis

Check if domains redirect to known malicious endpoints:

```bash
python execution/check_line_redirect.py --input .tmp/enriched_domains.json
```

**Filter Criteria**:
- Redirect chain contains `line.me/ti/p/`
- HTTP status 301/302/303/307/308

### Step 5: Threat Intelligence Enrichment (Optional)

Enrich with external threat intelligence:

```bash
# VirusTotal reputation (requires API key)
python execution/lookup_virustotal.py --input .tmp/enriched_domains.json --min-score 50

# Shodan infrastructure (requires API key)
python execution/lookup_shodan.py --input .tmp/enriched_domains.json --min-score 50
```

### Step 6: Generate Deliverables

Export results in multiple formats:

```bash
# Combined threat summary CSV
python execution/export_deliverables.py --combine --verbose

# IOC feeds (TXT, CSV, MISP, STIX)
python execution/export_iocs.py --combine --min-score 50 --format all

# Abuse reports for registrars
python execution/generate_abuse_report.py --combine --min-score 50 --format all
```

---

## Scoring Criteria

| Indicator | Score |
|-----------|-------|
| Registrar = Gname.com | +30 |
| Behind Cloudflare | +10 |
| Redirects to LINE | +40 |
| Domain < 7 days old | +20 |
| VirusTotal detections | +5 per vendor (max +30) |
| Total for "Confirmed Malicious" | ≥ 70 |

---

## Deliverables

### Research Artifacts (`.tmp/`)

| File | Description |
|------|-------------|
| `crt_results_{date}.json` | Raw crt.sh results |
| `enriched_domains_{date}.json` | WHOIS/DNS enriched |
| `redirect_analysis_{date}.json` | Redirect chain analysis |
| `virustotal_results_{date}.json` | VT reputation data |
| `shodan_results_{date}.json` | Infrastructure intel |

### Final Reports (`deliverables/`)

| File | Description |
|------|-------------|
| `threat_summary_{date}.csv` | Combined threat report with verdicts |
| `iocs/blocklist_{date}.txt` | Plain text blocklist |
| `iocs/iocs_{date}.csv` | IOCs for SIEM ingestion |
| `iocs/misp_event_{date}.json` | MISP import format |
| `iocs/stix_bundle_{date}.json` | STIX 2.1 bundle |
| `abuse_reports/abuse_report_{date}.md` | Markdown abuse report |
| `abuse_reports/email_*.txt` | Ready-to-send abuse emails |

---

## Notes

* `crt.sh` has rate limiting. If queries fail, add `time.sleep(5)` between requests.
* Domains may go offline quickly. Log failures but continue processing.
* Always timestamp your dossiers for historical tracking.
* VirusTotal free tier: 4 requests/minute, 500/day.
* Keep abuse reports professional and evidence-based.
