# Changelog

All notable changes to Pattern-Sentry will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-01-15

### Added

#### Core Framework
- **3-layer architecture** (Directives → Orchestration → Execution)
- **Unified CLI** (`sentry.py`) with 10 commands
- **Comprehensive documentation** with code comments for long-term maintainability

#### Layer 1: Directives
- `hunt_malicious_lookalikes.md` - SOP for pattern-based domain hunting
- `hunt_brand_impersonation.md` - SOP for typosquatting/brand abuse detection
- `pivot_threat_infrastructure.md` - SOP for expanding from seed to threat actor

#### Layer 3: Execution Scripts
- `search_crt_sh.py` - Certificate Transparency log search via crt.sh
- `enrich_domain_intel.py` - WHOIS/DNS/ASN enrichment with threat scoring
- `check_line_redirect.py` - LINE messenger redirect detection
- `lookup_virustotal.py` - VirusTotal API integration for reputation checks
- `lookup_shodan.py` - Shodan API integration for infrastructure analysis
- `export_deliverables.py` - CSV/JSON threat summary generation
- `export_iocs.py` - IOC export in TXT, CSV, MISP, and STIX 2.1 formats
- `generate_abuse_report.py` - Abuse report generation for registrars

#### CLI Commands
- `hunt` - Search crt.sh for domain patterns
- `enrich` - Enrich domains with intelligence data
- `redirect` - Check for malicious redirects
- `vt` - VirusTotal reputation lookup
- `shodan` - Shodan infrastructure analysis
- `export` - Export threat summary CSV
- `iocs` - Export IOC feeds
- `report` - Generate abuse reports
- `analyze` - Full single-domain analysis
- `pipeline` - Automated complete hunting pipeline

#### Output Formats
- CSV threat summaries with verdict (MALICIOUS/SUSPICIOUS/BENIGN)
- TXT blocklists for firewall/DNS blocking
- MISP JSON for threat sharing platforms
- STIX 2.1 bundles for standard CTI exchange
- Markdown abuse reports with evidence tables
- Email templates for registrar abuse reports

#### Threat Scoring System
- +30 points: Suspicious registrar (Gname, Namecheap, etc.)
- +10 points: Behind Cloudflare CDN
- +20 points: Domain less than 7 days old
- +10 points: Domain less than 30 days old
- +40 points: Redirects to LINE messenger
- +5 points per VirusTotal detection (max +30)

### Technical Details
- Python 3.10+ required
- External dependencies: requests, python-whois, python-dotenv
- Optional API integrations: VirusTotal, Shodan
- Rate limiting built into all API-calling scripts
- Graceful error handling with retry logic

---

## Future Roadmap

### Planned Features
- [ ] Google Sheets export integration
- [ ] Slack/Discord notification on high-confidence hits
- [ ] Domain monitoring (periodic re-checks)
- [ ] Passive DNS integration (VirusTotal/SecurityTrails)
- [ ] Bulk WHOIS lookup optimization
- [ ] Web UI dashboard

### Under Consideration
- Telegram bot interface
- Integration with abuse.ch feeds
- Custom YARA rule generation
- Historical tracking database
