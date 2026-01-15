#!/usr/bin/env python3
"""
================================================================================
lookup_shodan.py - Shodan Infrastructure Intelligence
================================================================================

PURPOSE:
    Queries Shodan's database to get infrastructure information about IP 
    addresses and domains. Shodan continuously scans the entire internet,
    cataloging open ports, services, and vulnerabilities.

HOW IT WORKS:
    1. Takes an IP address or domain name
    2. For domains: first resolves to IP address(es)
    3. Queries Shodan's host API for the IP
    4. Returns open ports, services, organization, vulnerabilities

WHY THIS MATTERS:
    Understanding infrastructure helps with threat actor profiling:
    - Shared hosting across multiple malicious domains = same actor
    - Open ports reveal attack surface (telnet, VNC, etc.)
    - Vulnerabilities (CVEs) indicate unpatched/compromised hosts
    - Organization/ASN helps track threat actor's hosting patterns

DATA RETURNED:
    - hostnames: Other domains pointing to this IP
    - org/asn/isp: Who owns and operates this IP
    - open_ports: List of accessible ports (22, 80, 443, etc.)
    - services: What's running on each port (nginx, Apache, etc.)
    - vulns: Known CVEs/vulnerabilities detected
    - tags: Shodan classifications (cdn, proxy, honeypot, etc.)
    - ssl_*: Certificate information

USAGE EXAMPLES:
    # Look up a single IP address
    python lookup_shodan.py --ip "104.21.28.241"
    
    # Look up a domain (auto-resolves to IP)
    python lookup_shodan.py --domain "suspicious.com"
    
    # Batch process from enriched domains file
    python lookup_shodan.py --input .tmp/enriched_domains.json --min-score 50

API RATE LIMITS:
    - Free tier: 100 API credits/month, 1 query = 1 credit
    - Paid tiers: Much higher limits
    - This script uses 1-second delay between requests

SETUP:
    1. Create account at https://account.shodan.io
    2. Get API key from account settings
    3. Add to .env file: SHODAN_API_KEY=your_key_here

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
import os
import socket          # For DNS resolution
import time
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional
from dataclasses import dataclass, asdict, field

import requests
from dotenv import load_dotenv  # Loads variables from .env file

# =============================================================================
# CONFIGURATION
# =============================================================================
# Load API key from .env file
load_dotenv()

# Shodan API base URL
SHODAN_API_URL = "https://api.shodan.io"

# Request timeout in seconds
DEFAULT_TIMEOUT = 30

# Delay between requests (Shodan is relatively generous)
DELAY_BETWEEN_REQUESTS = 1




@dataclass
class ShodanResult:
    """Shodan lookup result for an IP/host."""
    query: str  # IP or domain queried
    query_type: str  # 'ip' or 'domain'
    timestamp: str
    
    # Resolved IPs (for domain lookups)
    resolved_ips: list = field(default_factory=list)
    
    # Host information
    ip: Optional[str] = None
    hostnames: list = field(default_factory=list)
    org: Optional[str] = None
    asn: Optional[str] = None
    isp: Optional[str] = None
    country: Optional[str] = None
    city: Optional[str] = None
    
    # Open ports and services
    open_ports: list = field(default_factory=list)
    services: list = field(default_factory=list)
    
    # Vulnerabilities
    vulns: list = field(default_factory=list)
    vuln_count: int = 0
    
    # Tags and flags
    tags: list = field(default_factory=list)
    
    # SSL/TLS info
    ssl_issuer: Optional[str] = None
    ssl_subject: Optional[str] = None
    
    # Status
    error: Optional[str] = None


def get_api_key() -> Optional[str]:
    """Get Shodan API key from environment."""
    api_key = os.getenv("SHODAN_API_KEY")
    if not api_key:
        print("[!] SHODAN_API_KEY not found in environment")
        print("    Add it to your .env file: SHODAN_API_KEY=your_key_here")
    return api_key


def resolve_domain(domain: str) -> list[str]:
    """Resolve domain to IP addresses."""
    try:
        return socket.gethostbyname_ex(domain)[2]
    except Exception:
        return []


def lookup_ip(ip: str, api_key: str, verbose: bool = False) -> ShodanResult:
    """
    Query Shodan for IP host information.

    Args:
        ip: IP address to lookup
        api_key: Shodan API key
        verbose: Print progress information

    Returns:
        ShodanResult with host data
    """
    result = ShodanResult(
        query=ip,
        query_type="ip",
        timestamp=datetime.now().isoformat(),
        ip=ip
    )
    
    if verbose:
        print(f"[*] Querying Shodan: {ip}")
    
    try:
        response = requests.get(
            f"{SHODAN_API_URL}/shodan/host/{ip}",
            params={"key": api_key},
            timeout=DEFAULT_TIMEOUT
        )
        
        if response.status_code == 200:
            data = response.json()
            
            # Basic info
            result.hostnames = data.get("hostnames", [])
            result.org = data.get("org")
            result.asn = data.get("asn")
            result.isp = data.get("isp")
            result.country = data.get("country_name")
            result.city = data.get("city")
            
            # Ports
            result.open_ports = data.get("ports", [])
            
            # Services
            services = []
            for service in data.get("data", []):
                svc = {
                    "port": service.get("port"),
                    "transport": service.get("transport", "tcp"),
                    "product": service.get("product"),
                    "version": service.get("version"),
                    "banner": service.get("data", "")[:200] if service.get("data") else None
                }
                services.append(svc)
                
                # Extract SSL info
                ssl = service.get("ssl", {})
                if ssl:
                    cert = ssl.get("cert", {})
                    if cert.get("issuer"):
                        result.ssl_issuer = cert["issuer"].get("O")
                    if cert.get("subject"):
                        result.ssl_subject = cert["subject"].get("CN")
            
            result.services = services
            
            # Vulnerabilities
            vulns = data.get("vulns", [])
            result.vulns = vulns
            result.vuln_count = len(vulns)
            
            # Tags
            result.tags = data.get("tags", [])
            
            if verbose:
                print(f"    Org: {result.org}")
                print(f"    Ports: {result.open_ports}")
                if result.vulns:
                    print(f"    [!] Vulnerabilities: {len(result.vulns)}")
                    
        elif response.status_code == 404:
            result.error = "IP not found in Shodan"
            if verbose:
                print(f"    Not found in Shodan database")
                
        elif response.status_code == 401:
            result.error = "Invalid API key"
            if verbose:
                print(f"    [!] Invalid API key")
                
        else:
            result.error = f"HTTP {response.status_code}"
            if verbose:
                print(f"    [!] Error: {response.status_code}")
                
    except requests.exceptions.Timeout:
        result.error = "Request timed out"
    except requests.exceptions.RequestException as e:
        result.error = str(e)
    
    return result


def lookup_domain(domain: str, api_key: str, verbose: bool = False) -> ShodanResult:
    """
    Resolve domain and query Shodan for each IP.

    Args:
        domain: Domain to lookup
        api_key: Shodan API key
        verbose: Print progress

    Returns:
        ShodanResult with aggregated data
    """
    result = ShodanResult(
        query=domain,
        query_type="domain",
        timestamp=datetime.now().isoformat()
    )
    
    if verbose:
        print(f"[*] Resolving domain: {domain}")
    
    # Resolve domain
    ips = resolve_domain(domain)
    result.resolved_ips = ips
    
    if not ips:
        result.error = "Could not resolve domain"
        if verbose:
            print(f"    [!] DNS resolution failed")
        return result
    
    if verbose:
        print(f"    Resolved to: {', '.join(ips)}")
    
    # Query first IP
    ip = ips[0]
    result.ip = ip
    
    ip_result = lookup_ip(ip, api_key, verbose=False)
    
    # Copy IP result data
    result.hostnames = ip_result.hostnames
    result.org = ip_result.org
    result.asn = ip_result.asn
    result.isp = ip_result.isp
    result.country = ip_result.country
    result.city = ip_result.city
    result.open_ports = ip_result.open_ports
    result.services = ip_result.services
    result.vulns = ip_result.vulns
    result.vuln_count = ip_result.vuln_count
    result.tags = ip_result.tags
    result.ssl_issuer = ip_result.ssl_issuer
    result.ssl_subject = ip_result.ssl_subject
    result.error = ip_result.error
    
    if verbose and not result.error:
        print(f"    Org: {result.org}")
        print(f"    Ports: {result.open_ports}")
    
    return result


def dns_resolve(domain: str, api_key: str) -> dict:
    """
    Use Shodan DNS resolve API for bulk lookups.

    Args:
        domain: Domain to resolve
        api_key: Shodan API key

    Returns:
        Dictionary with DNS data
    """
    try:
        response = requests.get(
            f"{SHODAN_API_URL}/dns/resolve",
            params={"hostnames": domain, "key": api_key},
            timeout=DEFAULT_TIMEOUT
        )
        
        if response.status_code == 200:
            return response.json()
    except Exception:
        pass
    
    return {}


def process_file(
    input_path: Path,
    output_path: Optional[Path],
    api_key: str,
    verbose: bool = False,
    delay: float = DELAY_BETWEEN_REQUESTS,
    min_score: int = 0
) -> list[ShodanResult]:
    """
    Process domains from enriched file through Shodan.

    Args:
        input_path: Path to enriched domains JSON
        output_path: Optional output path
        api_key: Shodan API key
        verbose: Print progress
        delay: Delay between requests
        min_score: Minimum confidence score filter

    Returns:
        List of ShodanResult objects
    """
    with open(input_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    
    domains_data = data.get("domains", [])
    
    # Filter by score if needed
    if min_score > 0:
        domains_data = [d for d in domains_data if d.get("confidence_score", 0) >= min_score]
    
    if not domains_data:
        print("[!] No domains to process")
        return []
    
    print(f"[*] Processing {len(domains_data)} domains through Shodan...")
    
    results = []
    
    for i, domain_info in enumerate(domains_data, 1):
        domain = domain_info.get("domain") if isinstance(domain_info, dict) else domain_info
        
        try:
            result = lookup_domain(domain, api_key, verbose=verbose)
            results.append(result)
            
            if result.vuln_count > 0:
                print(f"[!] VULNERABLE: {domain} ({result.vuln_count} CVEs)")
            
            if i % 10 == 0:
                print(f"[*] Progress: {i}/{len(domains_data)}")
            
            if i < len(domains_data):
                time.sleep(delay)
                
        except KeyboardInterrupt:
            print(f"\n[!] Interrupted at {i}/{len(domains_data)}")
            break
        except Exception as e:
            print(f"[!] Error processing {domain}: {e}")
            continue
    
    # Save results
    if output_path is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = Path(".tmp") / f"shodan_results_{timestamp}.json"
    
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    output_data = {
        "metadata": {
            "source_file": str(input_path),
            "timestamp": datetime.now().isoformat(),
            "total_domains": len(results),
            "vulnerable_count": sum(1 for r in results if r.vuln_count > 0)
        },
        "results": [asdict(r) for r in results]
    }
    
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(output_data, f, indent=2, ensure_ascii=False)
    
    print(f"\n[+] Results saved to: {output_path}")
    
    # Summary
    print(f"\n[Summary]")
    
    # Organization breakdown
    orgs = {}
    for r in results:
        if r.org:
            orgs[r.org] = orgs.get(r.org, 0) + 1
    
    if orgs:
        print(f"  Top Organizations:")
        for org, count in sorted(orgs.items(), key=lambda x: x[1], reverse=True)[:5]:
            print(f"    {org}: {count}")
    
    # Common ports
    all_ports = []
    for r in results:
        all_ports.extend(r.open_ports)
    
    if all_ports:
        port_counts = {}
        for p in all_ports:
            port_counts[p] = port_counts.get(p, 0) + 1
        print(f"  Common Ports:")
        for port, count in sorted(port_counts.items(), key=lambda x: x[1], reverse=True)[:5]:
            print(f"    {port}: {count} hosts")
    
    return results


def main():
    parser = argparse.ArgumentParser(
        description="Query Shodan for IP/host infrastructure intelligence",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python lookup_shodan.py --ip "8.8.8.8"
  python lookup_shodan.py --domain "suspicious.com"
  python lookup_shodan.py --input .tmp/enriched_domains.json
  
Note: Requires SHODAN_API_KEY in .env file
        """
    )
    
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--input", "-i",
        type=Path,
        help="Input JSON file from enrich_domain_intel.py"
    )
    group.add_argument(
        "--domain", "-d",
        help="Single domain to lookup"
    )
    group.add_argument(
        "--ip",
        help="Single IP address to lookup"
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
        default=DELAY_BETWEEN_REQUESTS,
        help=f"Delay between requests in seconds (default: {DELAY_BETWEEN_REQUESTS})"
    )
    
    parser.add_argument(
        "--min-score",
        type=int,
        default=0,
        help="Only process domains with confidence score >= this value"
    )
    
    args = parser.parse_args()
    
    # Get API key
    api_key = get_api_key()
    if not api_key:
        sys.exit(1)
    
    if args.ip:
        # Single IP mode
        result = lookup_ip(args.ip, api_key, verbose=True)
        print(f"\n[Results for {args.ip}]")
        print(json.dumps(asdict(result), indent=2))
        
    elif args.domain:
        # Single domain mode
        result = lookup_domain(args.domain, api_key, verbose=True)
        print(f"\n[Results for {args.domain}]")
        print(json.dumps(asdict(result), indent=2))
        
    else:
        # Batch mode
        if not args.input.exists():
            print(f"[!] Input file not found: {args.input}")
            sys.exit(1)
        
        process_file(
            input_path=args.input,
            output_path=args.output,
            api_key=api_key,
            verbose=args.verbose,
            delay=args.delay,
            min_score=args.min_score
        )


if __name__ == "__main__":
    main()
