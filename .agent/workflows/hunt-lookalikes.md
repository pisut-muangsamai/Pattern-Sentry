---
description: Hunt malicious look-alike domains using the Pattern-Sentry workflow
---

# Look-alike Domain Hunt Workflow

This workflow follows the Pattern-Sentry 3-layer architecture to identify and analyze malicious domains.

## Prerequisites

Ensure dependencies are installed:
```bash
pip install -r requirements.txt
```

Configure API keys in `.env`:
```bash
cp .env.example .env
# Edit .env and add your VIRUSTOTAL_API_KEY and SHODAN_API_KEY
```

## Workflow Steps

### 1. Read the Directive

Review `directives/hunt_malicious_lookalikes.md` to understand the hunting strategy and pattern types.

### 2. Execute Certificate Transparency Search

// turbo
```bash
python execution/search_crt_sh.py --pattern "___-___.cc" --limit 500
```

Adjust the pattern based on your target:
- `___-___.com` - 3-letter-3-letter pattern
- `google-%.com` - Brand impersonation
- `%-verify.com` - Verification scam pattern

### 3. Enrich Discovered Domains

// turbo
```bash
python execution/enrich_domain_intel.py --input .tmp/crt_results_*.json --verbose
```

This adds WHOIS, DNS, and threat scoring to each domain.

### 4. Analyze Redirect Chains

// turbo
```bash
python execution/check_line_redirect.py --input .tmp/enriched_domains_*.json --min-score 50 --verbose
```

Filter by `--min-score` to focus on high-confidence hits.

### 5. (Optional) VirusTotal Enrichment

// turbo
```bash
python execution/lookup_virustotal.py --input .tmp/enriched_domains_*.json --min-score 50 --verbose
```

Note: VT free tier is limited to 4 req/min. High-score domains only recommended.

### 6. (Optional) Shodan Infrastructure Analysis

// turbo
```bash
python execution/lookup_shodan.py --input .tmp/enriched_domains_*.json --min-score 50 --verbose
```

### 7. Export Deliverables

// turbo
```bash
python execution/export_deliverables.py --combine --verbose
```

This creates a unified CSV report in `deliverables/threat_summary_*.csv`.

### 8. Review Results

Check `deliverables/threat_summary_*.csv` for the final report with:
- Threat score and verdict (MALICIOUS/SUSPICIOUS/BENIGN)
- LINE redirect confirmations
- VirusTotal detections
- Shodan infrastructure data

High-confidence hits (score ≥ 70) should be:
- Reported to abuse contacts
- Added to blocklists
- Documented for pattern tracking

---

## Quick Single-Domain Check

To quickly analyze a single suspicious domain:

// turbo
```bash
python execution/enrich_domain_intel.py --domain "suspicious-domain.com" --verbose
python execution/check_line_redirect.py --domain "suspicious-domain.com" --verbose
```

## Output Files

| File Pattern | Description |
|--------------|-------------|
| `.tmp/crt_results_*.json` | Raw crt.sh certificate data |
| `.tmp/enriched_domains_*.json` | WHOIS/DNS enriched domains |
| `.tmp/redirect_analysis_*.json` | Redirect chain analysis |
| `.tmp/virustotal_results_*.json` | VT reputation data |
| `.tmp/shodan_results_*.json` | Infrastructure intel |
| `deliverables/threat_summary_*.csv` | Final combined report |

## Notes

- crt.sh may rate-limit. Add delays if needed.
- Domains go offline quickly - log failures and continue.
- Always timestamp your research for audit trails.
- VT and Shodan require API keys in `.env`.
