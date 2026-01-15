#!/usr/bin/env python3
"""
================================================================================
lookup_virustotal.py - VirusTotal Domain/URL Intelligence
================================================================================

PURPOSE:
    Queries VirusTotal's API to check if domains/URLs have been flagged as 
    malicious by security vendors. VT aggregates results from 70+ antivirus
    engines and security tools, providing crowd-sourced threat intelligence.

HOW IT WORKS:
    1. Takes domain name or URL to analyze
    2. Sends API request to VirusTotal v3 API
    3. Retrieves detection results from all security vendors
    4. Returns count of vendors flagging it as malicious/suspicious
    5. Lists which specific vendors detected it

WHY THIS MATTERS:
    VirusTotal is the gold standard for checking if something is known-bad.
    If multiple vendors flag a domain, it's likely malicious. However:
    - 0 detections doesn't mean it's safe (could be too new)
    - Some vendors have more false positives than others
    - Results depend on when VT last scanned the domain

API RATE LIMITS (Free Tier):
    - 4 requests per minute
    - 500 requests per day
    - 15.5K requests per month
    
    This script defaults to 15-second delay between requests to stay under limit.
    For more requests, get a premium API key from VirusTotal.

USAGE EXAMPLES:
    # Check single domain (requires API key in .env)
    python lookup_virustotal.py --domain "suspicious.com"
    
    # Check single URL
    python lookup_virustotal.py --url "https://suspicious.com/login"
    
    # Batch process from enriched domains file
    python lookup_virustotal.py --input .tmp/enriched_domains.json --min-score 50
    
    # Custom delay for faster processing (use with caution)
    python lookup_virustotal.py --input domains.json --delay 5

INPUT:
    - Single domain via --domain flag
    - Single URL via --url flag
    - JSON file from enrich_domain_intel.py via --input flag

OUTPUT:
    JSON file saved to .tmp/virustotal_results_{timestamp}.json containing:
    - metadata: source file, timestamp, counts
    - results: list of VTResult objects with detection details

SETUP:
    1. Create account at https://www.virustotal.com
    2. Get API key from https://www.virustotal.com/gui/my-apikey
    3. Add to .env file: VIRUSTOTAL_API_KEY=your_key_here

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
import time
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional
from dataclasses import dataclass, asdict

import requests
from dotenv import load_dotenv  # Loads variables from .env file

# =============================================================================
# CONFIGURATION
# =============================================================================
# Load API key from .env file (keeps secrets out of code)
load_dotenv()

# VirusTotal API v3 base URL
VT_API_URL = "https://www.virustotal.com/api/v3"

# Request timeout in seconds
DEFAULT_TIMEOUT = 30

# Delay between requests to respect rate limits
# Free tier: 4 req/min = 1 req per 15 seconds
DELAY_BETWEEN_REQUESTS = 15




@dataclass
class VTResult:
    """VirusTotal lookup result for a domain."""
    domain: str
    timestamp: str
    
    # Detection stats
    malicious_count: int = 0
    suspicious_count: int = 0
    harmless_count: int = 0
    undetected_count: int = 0
    total_engines: int = 0
    
    # Reputation
    reputation_score: int = 0
    categories: list = None
    
    # Last analysis
    last_analysis_date: Optional[str] = None
    
    # Detections list
    malicious_vendors: list = None
    
    # Status
    error: Optional[str] = None
    
    def __post_init__(self):
        if self.categories is None:
            self.categories = []
        if self.malicious_vendors is None:
            self.malicious_vendors = []


def get_api_key() -> Optional[str]:
    """Get VirusTotal API key from environment."""
    api_key = os.getenv("VIRUSTOTAL_API_KEY")
    if not api_key:
        print("[!] VIRUSTOTAL_API_KEY not found in environment")
        print("    Add it to your .env file: VIRUSTOTAL_API_KEY=your_key_here")
    return api_key


def lookup_domain(domain: str, api_key: str, verbose: bool = False) -> VTResult:
    """
    Query VirusTotal for domain intelligence.

    Args:
        domain: Domain name to lookup
        api_key: VirusTotal API key
        verbose: Print progress information

    Returns:
        VTResult with detection and reputation data
    """
    result = VTResult(
        domain=domain,
        timestamp=datetime.now().isoformat()
    )
    
    if verbose:
        print(f"[*] Querying VirusTotal: {domain}")
    
    headers = {
        "x-apikey": api_key,
        "Accept": "application/json"
    }
    
    try:
        response = requests.get(
            f"{VT_API_URL}/domains/{domain}",
            headers=headers,
            timeout=DEFAULT_TIMEOUT
        )
        
        if response.status_code == 200:
            data = response.json().get("data", {})
            attrs = data.get("attributes", {})
            
            # Last analysis stats
            stats = attrs.get("last_analysis_stats", {})
            result.malicious_count = stats.get("malicious", 0)
            result.suspicious_count = stats.get("suspicious", 0)
            result.harmless_count = stats.get("harmless", 0)
            result.undetected_count = stats.get("undetected", 0)
            result.total_engines = sum(stats.values())
            
            # Reputation
            result.reputation_score = attrs.get("reputation", 0)
            
            # Categories
            categories = attrs.get("categories", {})
            result.categories = list(set(categories.values()))
            
            # Last analysis date
            last_analysis = attrs.get("last_analysis_date")
            if last_analysis:
                result.last_analysis_date = datetime.fromtimestamp(last_analysis).isoformat()
            
            # Get malicious vendor names
            last_results = attrs.get("last_analysis_results", {})
            result.malicious_vendors = [
                vendor for vendor, info in last_results.items()
                if info.get("category") == "malicious"
            ]
            
            if verbose:
                print(f"    Detections: {result.malicious_count}/{result.total_engines} malicious")
                if result.malicious_vendors:
                    print(f"    Flagged by: {', '.join(result.malicious_vendors[:5])}")
                    
        elif response.status_code == 404:
            result.error = "Domain not found in VirusTotal"
            if verbose:
                print(f"    Not found in VT database")
                
        elif response.status_code == 429:
            result.error = "Rate limit exceeded"
            if verbose:
                print(f"    [!] Rate limit hit - waiting...")
                
        else:
            result.error = f"HTTP {response.status_code}"
            if verbose:
                print(f"    [!] Error: {response.status_code}")
                
    except requests.exceptions.Timeout:
        result.error = "Request timed out"
    except requests.exceptions.RequestException as e:
        result.error = str(e)
    
    return result


def lookup_url(url: str, api_key: str, verbose: bool = False) -> dict:
    """
    Query VirusTotal for URL scan results.

    Args:
        url: URL to lookup
        api_key: VirusTotal API key
        verbose: Print progress

    Returns:
        Dictionary with URL scan results
    """
    import base64
    
    # VT requires base64 URL ID
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    
    headers = {
        "x-apikey": api_key,
        "Accept": "application/json"
    }
    
    try:
        response = requests.get(
            f"{VT_API_URL}/urls/{url_id}",
            headers=headers,
            timeout=DEFAULT_TIMEOUT
        )
        
        if response.status_code == 200:
            data = response.json().get("data", {})
            attrs = data.get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            
            return {
                "url": url,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "total": sum(stats.values()),
                "final_url": attrs.get("last_final_url", url),
                "error": None
            }
        else:
            return {"url": url, "error": f"HTTP {response.status_code}"}
            
    except Exception as e:
        return {"url": url, "error": str(e)}


def process_file(
    input_path: Path,
    output_path: Optional[Path],
    api_key: str,
    verbose: bool = False,
    delay: float = DELAY_BETWEEN_REQUESTS,
    min_score: int = 0
) -> list[VTResult]:
    """
    Process domains from enriched file through VirusTotal.

    Args:
        input_path: Path to enriched domains JSON
        output_path: Optional output path
        api_key: VirusTotal API key
        verbose: Print progress
        delay: Delay between requests (rate limiting)
        min_score: Minimum confidence score filter

    Returns:
        List of VTResult objects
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
    
    print(f"[*] Processing {len(domains_data)} domains through VirusTotal...")
    print(f"    Estimated time: {len(domains_data) * delay / 60:.1f} minutes (rate limit: {60/delay:.0f} req/min)")
    
    results = []
    
    for i, domain_info in enumerate(domains_data, 1):
        domain = domain_info.get("domain") if isinstance(domain_info, dict) else domain_info
        
        try:
            result = lookup_domain(domain, api_key, verbose=verbose)
            results.append(result)
            
            if result.malicious_count > 0:
                print(f"[!] MALICIOUS: {domain} ({result.malicious_count} detections)")
            
            if i < len(domains_data):  # Don't delay after last request
                time.sleep(delay)
                
        except KeyboardInterrupt:
            print(f"\n[!] Interrupted at {i}/{len(domains_data)}")
            break
        except Exception as e:
            print(f"[!] Error processing {domain}: {e}")
            continue
    
    # Sort by malicious count
    results.sort(key=lambda x: x.malicious_count, reverse=True)
    
    # Save results
    if output_path is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = Path(".tmp") / f"virustotal_results_{timestamp}.json"
    
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    output_data = {
        "metadata": {
            "source_file": str(input_path),
            "timestamp": datetime.now().isoformat(),
            "total_domains": len(results),
            "malicious_count": sum(1 for r in results if r.malicious_count > 0)
        },
        "results": [asdict(r) for r in results]
    }
    
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(output_data, f, indent=2, ensure_ascii=False)
    
    print(f"\n[+] Results saved to: {output_path}")
    
    # Summary
    malicious = [r for r in results if r.malicious_count > 0]
    if malicious:
        print(f"\n[!] Domains flagged as MALICIOUS ({len(malicious)}):")
        for r in malicious[:10]:
            print(f"    {r.domain}: {r.malicious_count}/{r.total_engines} detections")
            if r.malicious_vendors:
                print(f"      Vendors: {', '.join(r.malicious_vendors[:3])}")
    
    return results


def main():
    parser = argparse.ArgumentParser(
        description="Query VirusTotal for domain reputation and detections",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python lookup_virustotal.py --domain "suspicious.com"
  python lookup_virustotal.py --input .tmp/enriched_domains.json
  python lookup_virustotal.py --input enriched.json --min-score 50
  
Note: Requires VIRUSTOTAL_API_KEY in .env file
Free tier limit: 4 requests/minute, 500 requests/day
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
        "--url", "-u",
        help="Single URL to lookup"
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
    
    if args.domain:
        # Single domain mode
        result = lookup_domain(args.domain, api_key, verbose=True)
        print(f"\n[Results for {args.domain}]")
        print(json.dumps(asdict(result), indent=2))
        
        if result.malicious_count > 0:
            print(f"\n[!] WARNING: Domain flagged by {result.malicious_count} security vendors!")
            
    elif args.url:
        # Single URL mode
        result = lookup_url(args.url, api_key, verbose=True)
        print(f"\n[Results for URL]")
        print(json.dumps(result, indent=2))
        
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
