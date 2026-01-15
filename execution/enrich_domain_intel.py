#!/usr/bin/env python3
"""
================================================================================
enrich_domain_intel.py - Domain Intelligence Enrichment
================================================================================

PURPOSE:
    Takes a list of discovered domains and enriches them with threat intelligence
    data from multiple sources: WHOIS, DNS, and ASN lookups. Also calculates a
    threat confidence score based on known malicious indicators.

HOW IT WORKS:
    For each domain, the script:
    1. DNS Resolution - Gets IP addresses the domain points to
    2. WHOIS Lookup - Gets registrar, registration date, nameservers
    3. ASN Lookup - Gets hosting provider and organization info
    4. Threat Scoring - Calculates score based on suspicious indicators

WHY THIS MATTERS:
    Raw domain lists from crt.sh need context. Enrichment helps us:
    - Identify suspicious registrars (e.g., Gname.com - commonly abused)
    - Detect freshly registered domains (high fraud risk)
    - Find domains hiding behind CDNs (e.g., Cloudflare)
    - Prioritize which domains to investigate further

THREAT SCORING LOGIC:
    +30 points: Registered through suspicious registrar (Gname, Namecheap, etc.)
    +10 points: Using Cloudflare (commonly used to hide origin)
    +20 points: Domain registered less than 7 days ago
    +10 points: Domain registered less than 30 days ago
    
    Score interpretation:
    - 0-29: Likely benign
    - 30-49: Low confidence, worth reviewing
    - 50-69: Suspicious, investigate further
    - 70+: High confidence malicious

USAGE EXAMPLES:
    # Enrich a single domain
    python enrich_domain_intel.py --domain "suspicious.com" --verbose
    
    # Enrich from crt.sh results file
    python enrich_domain_intel.py --input .tmp/crt_results.json --verbose
    
    # Enrich with custom delay (for rate limiting)
    python enrich_domain_intel.py --input domains.json --delay 2

INPUT:
    JSON file from search_crt_sh.py containing:
    {
        "domains": ["domain1.com", "domain2.com", ...]
    }

OUTPUT:
    JSON file saved to .tmp/enriched_domains_{timestamp}.json containing:
    - metadata: source file, timestamp, counts
    - domains: list of enriched domain records with all intel data

RATE LIMITING:
    - 1 second delay between domain lookups by default
    - WHOIS servers may rate limit aggressive queries
    - ip-api.com (ASN lookup) has 45 req/minute limit on free tier

DEPENDENCIES:
    - requests: HTTP client for ASN lookups
    - python-whois: WHOIS lookup library (optional, degrades gracefully)

Part of the Pattern-Sentry CTI Framework (Layer 3: Execution)
Author: Pattern-Sentry Team
Last Updated: 2026-01-15
================================================================================
"""

# =============================================================================
# IMPORTS
# =============================================================================
import argparse
import json
import socket          # For DNS resolution
import time
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional
from dataclasses import dataclass, asdict  # For structured data classes

import requests

# =============================================================================
# OPTIONAL IMPORTS (with graceful degradation)
# =============================================================================
# python-whois may not be installed - we handle this gracefully
try:
    import whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False
    print("[!] python-whois not installed. WHOIS lookups disabled.")


# =============================================================================
# CONFIGURATION CONSTANTS
# =============================================================================
DEFAULT_DNS_TIMEOUT = 5         # Seconds to wait for DNS resolution
DEFAULT_REQUEST_TIMEOUT = 10    # Seconds to wait for HTTP requests
DELAY_BETWEEN_LOOKUPS = 1.0     # Seconds between domain lookups (rate limiting)


# =============================================================================
# DATA STRUCTURES
# =============================================================================

@dataclass
class DomainIntel:
    """
    Data class to hold all intelligence gathered about a domain.
    
    Using @dataclass provides:
    - Automatic __init__ method
    - Clean string representation
    - Easy conversion to dict via asdict()
    
    Attributes:
        domain: The domain name being analyzed
        timestamp: When this analysis was performed
        resolved_ips: List of IP addresses from DNS resolution
        dns_error: Error message if DNS lookup failed
        registrar: Domain registrar name from WHOIS
        creation_date: When domain was registered
        expiration_date: When domain registration expires
        name_servers: List of authoritative nameservers
        whois_error: Error message if WHOIS lookup failed
        asn: Autonomous System Number (e.g., "AS13335")
        asn_org: Organization that owns the ASN
        hosting_provider: Who hosts this IP
        malicious_indicators: List of reasons this domain is suspicious
        confidence_score: 0-100 threat confidence score
    """
    domain: str
    timestamp: str
    
    # DNS Resolution Results
    resolved_ips: list[str]
    dns_error: Optional[str] = None
    
    # WHOIS Data
    registrar: Optional[str] = None
    creation_date: Optional[str] = None
    expiration_date: Optional[str] = None
    name_servers: list[str] = None
    whois_error: Optional[str] = None
    
    # ASN/Hosting Data
    asn: Optional[str] = None
    asn_org: Optional[str] = None
    hosting_provider: Optional[str] = None
    
    # Threat Assessment
    malicious_indicators: list[str] = None
    confidence_score: int = 0
    
    def __post_init__(self):
        """Initialize mutable default values after object creation."""
        if self.name_servers is None:
            self.name_servers = []
        if self.malicious_indicators is None:
            self.malicious_indicators = []


# =============================================================================
# DNS RESOLUTION
# =============================================================================

def resolve_dns(domain: str, timeout: float = DEFAULT_DNS_TIMEOUT) -> tuple[list[str], Optional[str]]:
    """
    Resolve a domain name to its IP addresses using DNS.
    
    Uses the system's DNS resolver (respects /etc/resolv.conf or Windows DNS).
    Returns all A records for the domain.
    
    Args:
        domain: Domain name to resolve (e.g., "example.com")
        timeout: Maximum seconds to wait for DNS response
    
    Returns:
        Tuple of (list of IP addresses, error message or None)
        
        Success: (["1.2.3.4", "5.6.7.8"], None)
        Failure: ([], "DNS resolution failed: NXDOMAIN")
    
    Technical Notes:
        - Uses socket.gethostbyname_ex() for full resolution
        - Returns empty list (not error) for NXDOMAIN (domain doesn't exist)
        - Timeout is set globally on socket module
    """
    # Set DNS lookup timeout
    socket.setdefaulttimeout(timeout)
    
    try:
        # gethostbyname_ex returns (hostname, aliaslist, ipaddrlist)
        # We only need the IP address list (index 2)
        ips = socket.gethostbyname_ex(domain)[2]
        return ips, None
    except socket.gaierror as e:
        # gaierror = "get address info error" - DNS lookup failure
        return [], f"DNS resolution failed: {e}"
    except socket.timeout:
        return [], "DNS lookup timed out"
    except Exception as e:
        return [], f"DNS error: {e}"


# =============================================================================
# WHOIS LOOKUP
# =============================================================================

def lookup_whois(domain: str) -> dict:
    """
    Perform WHOIS lookup to get domain registration information.
    
    WHOIS data tells us:
    - Who registered the domain (registrar)
    - When it was registered (useful for detecting new domains)
    - Nameservers (can indicate infrastructure)
    
    Args:
        domain: Domain name to look up
    
    Returns:
        Dictionary containing:
        - registrar: Name of the domain registrar
        - creation_date: ISO format date string
        - expiration_date: ISO format date string
        - name_servers: List of nameserver hostnames
        - whois_error: Error message if lookup failed
    
    Technical Notes:
        - Uses python-whois library which queries WHOIS servers directly
        - Some TLDs have WHOIS rate limiting
        - Dates can be returned as list (multiple entries) or single value
    """
    if not WHOIS_AVAILABLE:
        return {"whois_error": "python-whois library not installed"}
    
    try:
        # Query WHOIS servers
        w = whois.whois(domain)
        
        # Handle dates - WHOIS sometimes returns lists
        # (e.g., if domain was transferred, multiple dates exist)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]  # Use earliest date
        expiration = w.expiration_date
        if isinstance(expiration, list):
            expiration = expiration[0]
        
        return {
            "registrar": w.registrar,
            "creation_date": creation.isoformat() if creation else None,
            "expiration_date": expiration.isoformat() if expiration else None,
            "name_servers": [ns.lower() for ns in (w.name_servers or [])] if w.name_servers else []
        }
    except Exception as e:
        return {"whois_error": str(e)}


# =============================================================================
# ASN/HOSTING LOOKUP
# =============================================================================

def lookup_asn(ip: str) -> dict:
    """
    Look up ASN and hosting information for an IP address.
    
    Uses ip-api.com's free API to get network ownership data.
    This tells us WHO is hosting the infrastructure.
    
    Args:
        ip: IP address to look up (e.g., "104.21.28.241")
    
    Returns:
        Dictionary containing:
        - asn: Autonomous System Number (e.g., "AS13335")
        - asn_org: Organization name (e.g., "Cloudflare, Inc.")
        - hosting_provider: ISP/hosting provider name
        - is_hosting: Boolean indicating if IP is from a hosting provider
    
    Technical Notes:
        - ip-api.com has 45 requests/minute limit on free tier
        - Returns geographic data too (not captured here)
        - Falls back to empty dict on any error
    """
    try:
        response = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "as,org,isp,hosting"},
            timeout=DEFAULT_REQUEST_TIMEOUT
        )
        
        if response.status_code == 200:
            data = response.json()
            return {
                # ASN format: "AS13335 Cloudflare, Inc." - extract just AS number
                "asn": data.get("as", "").split()[0] if data.get("as") else None,
                "asn_org": data.get("org"),
                "hosting_provider": data.get("isp"),
                "is_hosting": data.get("hosting", False)
            }
    except Exception:
        pass
    
    return {}


# =============================================================================
# THREAT SCORING
# =============================================================================

def calculate_threat_score(intel: DomainIntel) -> tuple[int, list[str]]:
    """
    Calculate a threat confidence score based on known malicious indicators.
    
    This is the core threat assessment logic. It looks for patterns
    commonly associated with phishing/scam domains.
    
    Scoring Logic:
        +30: Suspicious registrar (Gname, Namecheap, Porkbun, etc.)
        +10: Behind Cloudflare (often used to hide origin)
        +20: Domain less than 7 days old
        +10: Domain less than 30 days old (but > 7 days)
    
    Args:
        intel: DomainIntel object with enrichment data
    
    Returns:
        Tuple of (score 0-100, list of matched indicator descriptions)
        
        Example: (60, ["Suspicious registrar: Gname.com", "Behind Cloudflare"])
    
    Why These Indicators?
        - Gname.com: Known for lax verification, popular with scammers
        - Cloudflare: Free tier makes it easy to hide origin IP
        - New domains: Legitimate domains are usually old, scam domains are fresh
    """
    score = 0
    indicators = []
    
    # -------------------------------------------------------------------------
    # Check 1: Suspicious Registrar
    # -------------------------------------------------------------------------
    # These registrars have been observed in many phishing campaigns
    # They're not inherently malicious, but are often abused
    suspicious_registrars = [
        "gname.com",      # Very commonly abused for phishing
        "namecheap",      # Cheap registration, less verification
        "porkbun",        # Budget registrar
        "namesilo"        # Budget registrar
    ]
    if intel.registrar:
        registrar_lower = intel.registrar.lower()
        for sus_reg in suspicious_registrars:
            if sus_reg in registrar_lower:
                score += 30
                indicators.append(f"Suspicious registrar: {intel.registrar}")
                break
    
    # -------------------------------------------------------------------------
    # Check 2: Cloudflare Usage
    # -------------------------------------------------------------------------
    # Cloudflare's free tier is often used to hide malicious infrastructure
    # Check both nameservers and ASN organization
    cloudflare_indicators = ["cloudflare", "1.1.1.1", "1.0.0.1"]
    if intel.name_servers:
        for ns in intel.name_servers:
            if "cloudflare" in ns.lower():
                score += 10
                indicators.append("Behind Cloudflare")
                break
    
    # Also check ASN organization (catches cases where NS doesn't show CF)
    if intel.asn_org and "cloudflare" in intel.asn_org.lower():
        if "Behind Cloudflare" not in indicators:
            score += 10
            indicators.append("Behind Cloudflare")
    
    # -------------------------------------------------------------------------
    # Check 3: Domain Age
    # -------------------------------------------------------------------------
    # New domains are high-risk - legitimate businesses don't change domains often
    if intel.creation_date:
        try:
            created = datetime.fromisoformat(intel.creation_date.replace("Z", "+00:00"))
            age_days = (datetime.now(created.tzinfo) - created).days
            if age_days < 7:
                score += 20
                indicators.append(f"Very new domain ({age_days} days old)")
            elif age_days < 30:
                score += 10
                indicators.append(f"New domain ({age_days} days old)")
        except Exception:
            pass  # Can't calculate age, skip this check
    
    # -------------------------------------------------------------------------
    # Check 4: No DNS Records
    # -------------------------------------------------------------------------
    # Flag domains that don't resolve (may be parked or taken down)
    if not intel.resolved_ips and not intel.dns_error:
        indicators.append("No DNS records")
    
    # Cap score at 100
    return min(score, 100), indicators


# =============================================================================
# MAIN ENRICHMENT FUNCTION
# =============================================================================

def enrich_domain(domain: str, verbose: bool = False) -> DomainIntel:
    """
    Perform full enrichment on a single domain.
    
    This is the main workhorse function that orchestrates all lookups
    and calculates the final threat score.
    
    Enrichment Steps:
        1. DNS resolution to get IP addresses
        2. WHOIS lookup for registration data
        3. ASN lookup on first IP for hosting info
        4. Threat scoring based on indicators
    
    Args:
        domain: Domain name to enrich (e.g., "suspicious.com")
        verbose: If True, print progress information
    
    Returns:
        DomainIntel object with all gathered data and threat score
    
    Example:
        >>> intel = enrich_domain("add-fig.cc", verbose=True)
        >>> print(f"Score: {intel.confidence_score}")
        >>> print(f"Indicators: {intel.malicious_indicators}")
    """
    if verbose:
        print(f"[*] Enriching: {domain}")
    
    # Initialize result object
    intel = DomainIntel(
        domain=domain,
        timestamp=datetime.now().isoformat(),
        resolved_ips=[]
    )
    
    # Step 1: DNS Resolution
    ips, dns_error = resolve_dns(domain)
    intel.resolved_ips = ips
    intel.dns_error = dns_error
    
    if verbose and ips:
        print(f"    DNS: {', '.join(ips)}")
    
    # Step 2: WHOIS Lookup
    whois_data = lookup_whois(domain)
    intel.registrar = whois_data.get("registrar")
    intel.creation_date = whois_data.get("creation_date")
    intel.expiration_date = whois_data.get("expiration_date")
    intel.name_servers = whois_data.get("name_servers", [])
    intel.whois_error = whois_data.get("whois_error")
    
    if verbose and intel.registrar:
        print(f"    Registrar: {intel.registrar}")
    
    # Step 3: ASN Lookup (only if we have IPs)
    if ips:
        asn_data = lookup_asn(ips[0])  # Use first IP
        intel.asn = asn_data.get("asn")
        intel.asn_org = asn_data.get("asn_org")
        intel.hosting_provider = asn_data.get("hosting_provider")
        
        if verbose and intel.asn_org:
            print(f"    Hosting: {intel.asn_org}")
    
    # Step 4: Calculate Threat Score
    score, indicators = calculate_threat_score(intel)
    intel.confidence_score = score
    intel.malicious_indicators = indicators
    
    if verbose and indicators:
        print(f"    Score: {score} - {', '.join(indicators)}")
    
    return intel


# =============================================================================
# BATCH PROCESSING
# =============================================================================

def enrich_from_file(
    input_path: Path,
    output_path: Optional[Path] = None,
    verbose: bool = False,
    delay: float = DELAY_BETWEEN_LOOKUPS
) -> list[DomainIntel]:
    """
    Enrich all domains from a crt.sh results file.
    
    Processes each domain sequentially with rate limiting to avoid
    overwhelming WHOIS servers and APIs.
    
    Args:
        input_path: Path to JSON file from search_crt_sh.py
        output_path: Where to save results (auto-generated if None)
        verbose: Print progress for each domain
        delay: Seconds to wait between domain lookups
    
    Returns:
        List of DomainIntel objects sorted by confidence score (highest first)
    
    Output File:
        Saved to .tmp/enriched_domains_{timestamp}.json
        Contains metadata and full enrichment data for each domain
    """
    # Load input file
    with open(input_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    
    domains = data.get("domains", [])
    
    if not domains:
        print("[!] No domains found in input file")
        return []
    
    print(f"[*] Enriching {len(domains)} domains...")
    
    results = []
    for i, domain in enumerate(domains, 1):
        try:
            intel = enrich_domain(domain, verbose=verbose)
            results.append(intel)
            
            # Progress indicator every 10 domains
            if i % 10 == 0:
                print(f"[*] Progress: {i}/{len(domains)}")
            
            # Rate limiting delay
            time.sleep(delay)
            
        except KeyboardInterrupt:
            print(f"\n[!] Interrupted at {i}/{len(domains)}")
            break
        except Exception as e:
            print(f"[!] Error enriching {domain}: {e}")
            continue
    
    # Sort by confidence score (most suspicious first)
    results.sort(key=lambda x: x.confidence_score, reverse=True)
    
    # Save results
    if output_path is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = Path(".tmp") / f"enriched_domains_{timestamp}.json"
    
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    output_data = {
        "metadata": {
            "source_file": str(input_path),
            "timestamp": datetime.now().isoformat(),
            "total_domains": len(results),
            "high_confidence_count": sum(1 for r in results if r.confidence_score >= 50)
        },
        "domains": [asdict(intel) for intel in results]
    }
    
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(output_data, f, indent=2, ensure_ascii=False)
    
    print(f"[+] Enriched data saved to: {output_path}")
    
    # Print high confidence hits
    high_conf = [r for r in results if r.confidence_score >= 50]
    if high_conf:
        print(f"\n[!] High Confidence Hits ({len(high_conf)}):")
        for intel in high_conf[:10]:
            print(f"    [{intel.confidence_score}] {intel.domain}")
            for indicator in intel.malicious_indicators:
                print(f"        - {indicator}")
    
    return results


# =============================================================================
# COMMAND-LINE INTERFACE
# =============================================================================

def main():
    """
    Main entry point for command-line usage.
    
    Supports two modes:
    1. Single domain: --domain "suspicious.com"
    2. Batch mode: --input .tmp/crt_results.json
    
    Exit Codes:
        0 - Success
        1 - Input file not found
    """
    parser = argparse.ArgumentParser(
        description="Enrich domains with WHOIS, DNS, and ASN intelligence",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --input .tmp/crt_results.json
  %(prog)s --input results.json --output enriched.json --verbose
  %(prog)s --domain "suspicious-domain.com" --verbose
        """
    )
    
    # Mutually exclusive: either file input or single domain
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--input", "-i",
        type=Path,
        help="Input JSON file from search_crt_sh.py"
    )
    group.add_argument(
        "--domain", "-d",
        help="Single domain to enrich"
    )
    
    parser.add_argument(
        "--output", "-o",
        type=Path,
        help="Output JSON file path"
    )
    
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Print detailed progress"
    )
    
    parser.add_argument(
        "--delay",
        type=float,
        default=DELAY_BETWEEN_LOOKUPS,
        help=f"Delay between lookups in seconds (default: {DELAY_BETWEEN_LOOKUPS})"
    )
    
    args = parser.parse_args()
    
    if args.domain:
        # Single domain mode - for quick analysis
        intel = enrich_domain(args.domain, verbose=True)
        print(f"\n[Results for {args.domain}]")
        print(json.dumps(asdict(intel), indent=2))
    else:
        # Batch mode - process file
        if not args.input.exists():
            print(f"[!] Input file not found: {args.input}")
            sys.exit(1)
        
        enrich_from_file(
            input_path=args.input,
            output_path=args.output,
            verbose=args.verbose,
            delay=args.delay
        )


# =============================================================================
# SCRIPT ENTRY POINT
# =============================================================================

if __name__ == "__main__":
    main()
