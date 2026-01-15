#!/usr/bin/env python3
"""
================================================================================
check_line_redirect.py - LINE Messenger Redirect Detection
================================================================================

PURPOSE:
    Detects domains that redirect users to LINE messenger accounts.
    This is a key indicator of a specific type of phishing/scam campaign
    where attackers lure victims to contact them via LINE for fraud.

HOW IT WORKS:
    1. Takes enriched domain list from enrich_domain_intel.py
    2. Makes HTTP request to each domain
    3. Follows all redirect chains (301, 302, 307, etc.)
    4. Checks if final URL or any redirect contains LINE patterns
    5. Extracts LINE account ID if found

WHY THIS MATTERS:
    Many scam campaigns work as follows:
    1. Victim clicks phishing link (e.g., "add-fig.cc")
    2. Domain redirects to LINE: "line.me/ti/p/@scammer"
    3. Victim adds scammer on LINE
    4. Scammer tricks victim into sending money/credentials
    
    Detecting the LINE redirect confirms the domain is part of this campaign.

LINE URL PATTERNS:
    - line.me/ti/p/ACCOUNT_ID      -> Personal profile add
    - line.me/ti/g/GROUP_ID        -> Group invite
    - line.me/R/ti/p/ACCOUNT_ID    -> Redirect variant
    - liff.line.me/...             -> LINE frontend framework

USAGE EXAMPLES:
    # Check single domain
    python check_line_redirect.py --domain "suspicious.com" --verbose
    
    # Check all high-confidence domains from enrichment
    python check_line_redirect.py --input .tmp/enriched_domains.json --min-score 50
    
    # Check all domains with verbose output
    python check_line_redirect.py --input enriched.json --verbose

INPUT:
    JSON file from enrich_domain_intel.py containing enriched domain data

OUTPUT:
    JSON file saved to .tmp/redirect_analysis_{timestamp}.json containing:
    - metadata: counts and statistics
    - line_hits: confirmed LINE redirects
    - all_results: full analysis for all domains

SCORING IMPACT:
    Domains that redirect to LINE get +40 to their threat score, which
    typically pushes them into "MALICIOUS" category (score >= 70)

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
import time
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional
from dataclasses import dataclass, asdict
from urllib.parse import urlparse

import requests
from requests.exceptions import RequestException

# =============================================================================
# CONFIGURATION
# =============================================================================
DEFAULT_TIMEOUT = 10           # Seconds to wait for HTTP response
MAX_REDIRECTS = 10             # Maximum redirect hops to follow
DELAY_BETWEEN_REQUESTS = 0.5   # Seconds between requests (rate limiting)

# =============================================================================
# KNOWN MALICIOUS REDIRECT TARGETS
# =============================================================================
# These URL patterns indicate LINE messenger redirects
LINE_PATTERNS = [
    "line.me/ti/p/",        # LINE personal profile invite
    "line.me/ti/g/",        # LINE group invite
    "line.me/R/ti/p/",      # LINE redirect variant (mobile)
    "liff.line.me/",        # LINE frontend framework (web apps)
]

# Other suspicious platforms (for future expansion)
SUSPICIOUS_PATTERNS = [
    "t.me/",                # Telegram
    "wa.me/",               # WhatsApp direct chat
    "discord.gg/",          # Discord server invite
    "bit.ly/",              # URL shortener (hides destination)
    "tinyurl.com/",         # URL shortener
]


# =============================================================================
# DATA STRUCTURES
# =============================================================================

@dataclass
class RedirectResult:
    """
    Result of analyzing a domain's redirect chain.
    
    Attributes:
        domain: The domain that was checked
        initial_url: URL we started the request with
        final_url: Where we ended up after all redirects
        redirect_chain: List of all URLs in the redirect path
        redirect_count: Number of redirects encountered
        redirects_to_line: True if LINE was detected in chain
        line_account_id: Extracted LINE ID (e.g., "@scammer123")
        detected_platform: Which platform was detected (LINE, Telegram, etc.)
        status_code: Final HTTP status code
        error: Error message if request failed
        timestamp: When this analysis was performed
    """
    domain: str
    initial_url: str
    final_url: Optional[str]
    redirect_chain: list[str]
    redirect_count: int
    
    # Detection results
    redirects_to_line: bool = False
    line_account_id: Optional[str] = None
    detected_platform: Optional[str] = None
    
    # Request status
    status_code: Optional[int] = None
    error: Optional[str] = None
    timestamp: str = ""
    
    def __post_init__(self):
        """Set timestamp if not provided."""
        if not self.timestamp:
            self.timestamp = datetime.now().isoformat()


# =============================================================================
# LINE ACCOUNT EXTRACTION
# =============================================================================

def extract_line_account_id(url: str) -> Optional[str]:
    """
    Extract LINE account ID from a LINE URL.
    
    LINE URLs have the format:
        line.me/ti/p/ACCOUNT_ID
    
    The account ID is the part after the last slash, before any query params.
    
    Args:
        url: URL that may contain a LINE account ID
    
    Returns:
        Account ID prefixed with @ (e.g., "@abc123") or None if not found
    
    Examples:
        "https://line.me/ti/p/abc123" -> "@abc123"
        "https://line.me/ti/p/@user" -> "@user"
        "https://example.com" -> None
    """
    for pattern in ["line.me/ti/p/", "line.me/R/ti/p/"]:
        if pattern in url:
            try:
                # Find where the pattern ends
                idx = url.index(pattern) + len(pattern)
                # Extract ID (everything after pattern until / or ?)
                account_id = url[idx:].split("/")[0].split("?")[0]
                if account_id:
                    # Ensure @ prefix for consistency
                    return account_id if account_id.startswith("@") else f"@{account_id}"
            except (ValueError, IndexError):
                pass
    return None


def detect_platform(url: str) -> Optional[str]:
    """
    Detect which messaging/social platform a URL points to.
    
    Args:
        url: URL to analyze
    
    Returns:
        Platform name (e.g., "LINE", "Telegram") or None if unknown
    """
    url_lower = url.lower()
    
    # Check LINE patterns first (primary target)
    for pattern in LINE_PATTERNS:
        if pattern in url_lower:
            return "LINE"
    
    # Check other platforms
    platform_map = {
        "t.me/": "Telegram",
        "wa.me/": "WhatsApp",
        "discord.gg/": "Discord",
        "facebook.com": "Facebook",
        "instagram.com": "Instagram",
    }
    
    for pattern, platform in platform_map.items():
        if pattern in url_lower:
            return platform
    
    return None


# =============================================================================
# REDIRECT CHAIN ANALYSIS
# =============================================================================

def follow_redirects(
    domain: str,
    timeout: float = DEFAULT_TIMEOUT,
    max_redirects: int = MAX_REDIRECTS,
    schemes: list[str] = ["https", "http"],
    verbose: bool = False
) -> RedirectResult:
    """
    Follow HTTP redirect chain and analyze the destination.
    
    This function:
    1. Tries HTTPS first, falls back to HTTP
    2. Follows all redirects up to max_redirects
    3. Records the complete redirect chain
    4. Checks for LINE patterns at each hop
    5. Extracts LINE account ID if found
    
    Args:
        domain: Domain to check (e.g., "suspicious.com")
        timeout: Seconds to wait for response
        max_redirects: Maximum redirects to follow
        schemes: URL schemes to try (https first)
        verbose: Print progress information
    
    Returns:
        RedirectResult with full analysis
    
    Technical Notes:
        - Uses requests library which handles redirects automatically
        - response.history contains all intermediate responses
        - SSL errors on HTTPS trigger fallback to HTTP
        - Connection errors result in error field being set
    """
    result = RedirectResult(
        domain=domain,
        initial_url="",
        final_url=None,
        redirect_chain=[],
        redirect_count=0
    )
    
    # Try each URL scheme (HTTPS first, then HTTP)
    for scheme in schemes:
        url = f"{scheme}://{domain}"
        result.initial_url = url
        
        if verbose:
            print(f"[*] Checking: {url}")
        
        try:
            # Create session for connection reuse
            session = requests.Session()
            session.max_redirects = max_redirects
            
            # Make request with redirect following enabled
            response = session.get(
                url,
                timeout=timeout,
                allow_redirects=True,
                headers={
                    # Mimic a real browser to avoid blocks
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
                }
            )
            
            # Build redirect chain from response history
            # history = list of responses before final
            chain = [url]
            for resp in response.history:
                location = resp.headers.get("Location", "")
                if location:
                    chain.append(location)
            chain.append(response.url)  # Final destination
            
            result.redirect_chain = chain
            result.redirect_count = len(response.history)
            result.final_url = response.url
            result.status_code = response.status_code
            
            if verbose:
                # Show abbreviated chain for readability
                print(f"    Chain: {' -> '.join(chain[:3])}{'...' if len(chain) > 3 else ''}")
                print(f"    Final: {response.url}")
            
            # Check for LINE patterns in redirect chain
            # We check EVERY URL in chain, not just final
            # (some chains redirect through LINE then elsewhere)
            for check_url in chain:
                for pattern in LINE_PATTERNS:
                    if pattern in check_url.lower():
                        result.redirects_to_line = True
                        result.detected_platform = "LINE"
                        result.line_account_id = extract_line_account_id(check_url)
                        if verbose:
                            print(f"    [!] LINE redirect detected: {result.line_account_id}")
                        break
                if result.redirects_to_line:
                    break  # Stop once we find LINE
            
            # Check for other platforms if not LINE
            if not result.detected_platform:
                result.detected_platform = detect_platform(result.final_url)
            
            return result
            
        except requests.exceptions.TooManyRedirects:
            result.error = f"Too many redirects (>{max_redirects})"
            if verbose:
                print(f"    [!] {result.error}")
            
        except requests.exceptions.SSLError as e:
            # SSL error on HTTPS - try HTTP next
            if scheme == "https":
                continue
            result.error = f"SSL error: {e}"
            
        except requests.exceptions.ConnectionError as e:
            result.error = f"Connection failed: {e}"
            if verbose:
                print(f"    [!] Connection failed")
            
        except requests.exceptions.Timeout:
            result.error = "Request timed out"
            if verbose:
                print(f"    [!] Timeout")
            
        except RequestException as e:
            result.error = str(e)
    
    return result


# =============================================================================
# BATCH PROCESSING
# =============================================================================

def check_domains_from_file(
    input_path: Path,
    output_path: Optional[Path] = None,
    verbose: bool = False,
    delay: float = DELAY_BETWEEN_REQUESTS,
    min_score: int = 0
) -> list[RedirectResult]:
    """
    Check redirect chains for all domains in an enriched file.
    
    Args:
        input_path: Path to enriched domains JSON
        output_path: Where to save results (auto-generated if None)
        verbose: Print progress for each domain
        delay: Seconds between requests (rate limiting)
        min_score: Only check domains with confidence_score >= this value
                  (useful for focusing on suspicious domains only)
    
    Returns:
        List of RedirectResult objects
    
    Output File:
        Saved to .tmp/redirect_analysis_{timestamp}.json containing:
        - metadata: statistics about the run
        - line_hits: just the confirmed LINE redirects
        - all_results: full data for every domain checked
    """
    # Load input data
    with open(input_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    
    domains_data = data.get("domains", [])
    
    # Filter by minimum score if specified
    if min_score > 0:
        domains_data = [d for d in domains_data if d.get("confidence_score", 0) >= min_score]
    
    if not domains_data:
        print("[!] No domains to check")
        return []
    
    print(f"[*] Checking redirects for {len(domains_data)} domains...")
    
    results = []
    line_hits = []
    
    for i, domain_info in enumerate(domains_data, 1):
        # Handle both dict format (from enriched file) and string format
        domain = domain_info.get("domain") if isinstance(domain_info, dict) else domain_info
        
        try:
            result = follow_redirects(domain, verbose=verbose)
            results.append(result)
            
            # Track LINE hits separately for easy access
            if result.redirects_to_line:
                line_hits.append(result)
                print(f"[!] LINE HIT: {domain} -> {result.line_account_id}")
            
            # Progress indicator
            if i % 10 == 0:
                print(f"[*] Progress: {i}/{len(domains_data)} ({len(line_hits)} LINE hits)")
            
            # Rate limiting
            time.sleep(delay)
            
        except KeyboardInterrupt:
            print(f"\n[!] Interrupted at {i}/{len(domains_data)}")
            break
        except Exception as e:
            print(f"[!] Error checking {domain}: {e}")
            continue
    
    # Save results
    if output_path is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = Path(".tmp") / f"redirect_analysis_{timestamp}.json"
    
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    output_data = {
        "metadata": {
            "source_file": str(input_path),
            "timestamp": datetime.now().isoformat(),
            "total_checked": len(results),
            "line_redirects": len(line_hits),
            "errors": sum(1 for r in results if r.error)
        },
        "line_hits": [asdict(r) for r in line_hits],
        "all_results": [asdict(r) for r in results]
    }
    
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(output_data, f, indent=2, ensure_ascii=False)
    
    print(f"\n[+] Results saved to: {output_path}")
    
    # Print summary of LINE hits
    if line_hits:
        print(f"\n[!] CONFIRMED LINE REDIRECTS ({len(line_hits)}):")
        for hit in line_hits:
            print(f"    {hit.domain}")
            print(f"      Account: {hit.line_account_id}")
            print(f"      Chain: {hit.initial_url} -> {hit.final_url}")
    else:
        print("\n[*] No LINE redirects detected")
    
    return results


# =============================================================================
# COMMAND-LINE INTERFACE
# =============================================================================

def main():
    """
    Main entry point for command-line usage.
    
    Supports two modes:
    1. Single domain: --domain "suspicious.com"
    2. Batch mode: --input .tmp/enriched_domains.json
    
    Exit Codes:
        0 - Success
        1 - Input file not found
    """
    parser = argparse.ArgumentParser(
        description="Detect domains redirecting to LINE messenger",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --input .tmp/enriched_domains.json
  %(prog)s --input enriched.json --min-score 50 --verbose
  %(prog)s --domain "suspicious-domain.com"
        """
    )
    
    # Mutually exclusive: file input or single domain
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--input", "-i",
        type=Path,
        help="Input JSON file from enrich_domain_intel.py"
    )
    group.add_argument(
        "--domain", "-d",
        help="Single domain to check"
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
        help="Only check domains with confidence score >= this value"
    )
    
    args = parser.parse_args()
    
    if args.domain:
        # Single domain mode
        result = follow_redirects(args.domain, verbose=True)
        print(f"\n[Results for {args.domain}]")
        print(json.dumps(asdict(result), indent=2))
        
        if result.redirects_to_line:
            print(f"\n[!] CONFIRMED: Redirects to LINE account {result.line_account_id}")
    else:
        # Batch mode
        if not args.input.exists():
            print(f"[!] Input file not found: {args.input}")
            sys.exit(1)
        
        check_domains_from_file(
            input_path=args.input,
            output_path=args.output,
            verbose=args.verbose,
            delay=args.delay,
            min_score=args.min_score
        )


# =============================================================================
# SCRIPT ENTRY POINT
# =============================================================================

if __name__ == "__main__":
    main()
