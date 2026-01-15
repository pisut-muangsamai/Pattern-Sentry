#!/usr/bin/env python3
"""
================================================================================
search_crt_sh.py - Certificate Transparency Log Search
================================================================================

PURPOSE:
    Queries crt.sh (https://crt.sh) for SSL/TLS certificates matching a 
    specified SQL wildcard pattern. This is used to discover domains that
    follow similar naming conventions - a common pattern in phishing campaigns.

HOW IT WORKS:
    1. Takes a SQL wildcard pattern (e.g., "___-___.com" for 3-letter-3-letter)
    2. Sends HTTP request to crt.sh API with the pattern
    3. Parses JSON response containing certificate records
    4. Extracts and deduplicates domain names from certificates
    5. Saves results to JSON file in .tmp/ directory

WHY THIS MATTERS:
    Threat actors often register domains in bulk using predictable patterns.
    For example, if we find "add-fig.cc" is malicious, searching for "___-___.cc"
    may reveal other domains like "pay-now.cc", "get-app.cc" from the same actor.

USAGE EXAMPLES:
    python search_crt_sh.py --pattern "___-___.com" --limit 100
    python search_crt_sh.py --pattern "google-%.com" --limit 500
    python search_crt_sh.py --pattern "%-verify.com" --domains-only

SQL WILDCARD SYNTAX:
    %  = Match any number of characters (like * in glob)
    _  = Match exactly one character (like ? in glob)
    
    Examples:
    - "___-___.cc"     -> Matches "abc-def.cc", "pay-now.cc"
    - "google-%.com"   -> Matches "google-verify.com", "google-login.com"
    - "%-paypal.com"   -> Matches "secure-paypal.com", "login-paypal.com"

OUTPUT:
    JSON file saved to .tmp/crt_results_{timestamp}.json containing:
    - metadata: pattern used, timestamp, counts
    - domains: list of unique domain names
    - raw_certificates: full certificate records from crt.sh

RATE LIMITING:
    crt.sh may rate-limit or timeout during heavy usage. The script includes:
    - Automatic retry with exponential backoff
    - Maximum 3 retry attempts
    - Graceful handling of 503 service errors

Part of the Pattern-Sentry CTI Framework (Layer 3: Execution)
Author: Pattern-Sentry Team
Last Updated: 2026-01-15
================================================================================
"""

# =============================================================================
# IMPORTS
# =============================================================================
import argparse      # For parsing command-line arguments
import json          # For JSON serialization/deserialization
import time          # For retry delays and timestamps
import sys           # For system exit codes
from datetime import datetime  # For timestamping output files
from pathlib import Path       # For cross-platform file path handling
from typing import Optional    # For type hints

import requests      # HTTP client library for API calls

# =============================================================================
# CONFIGURATION CONSTANTS
# =============================================================================
# These values can be adjusted if crt.sh changes or for different use cases

CRT_SH_URL = "https://crt.sh/"   # Base URL for crt.sh API
DEFAULT_TIMEOUT = 30              # Seconds to wait for HTTP response
DEFAULT_RETRY_DELAY = 5           # Initial delay between retries (doubles each time)
MAX_RETRIES = 3                   # Maximum number of retry attempts


# =============================================================================
# CORE FUNCTIONS
# =============================================================================

def search_crt_sh(
    pattern: str,
    limit: int = 100,
    exclude_expired: bool = True,
    retry_delay: float = DEFAULT_RETRY_DELAY
) -> list[dict]:
    """
    Query crt.sh Certificate Transparency logs for matching certificates.
    
    This function sends a request to crt.sh's API endpoint with a SQL wildcard
    pattern. crt.sh aggregates certificate transparency logs from multiple
    sources (Google, DigiCert, etc.) making it invaluable for domain discovery.
    
    Args:
        pattern: SQL wildcard pattern to search for.
                 Use '_' for single character, '%' for any characters.
                 Example: "___-___.com" matches "abc-def.com"
        
        limit: Maximum number of unique results to return.
               Higher values = more comprehensive but slower.
        
        exclude_expired: If True, filter out expired certificates.
                        Usually True since we want active threats.
        
        retry_delay: Initial delay in seconds between retry attempts.
                    Doubles after each failure (exponential backoff).
    
    Returns:
        List of certificate record dictionaries from crt.sh.
        Each record contains: issuer_ca_id, issuer_name, common_name,
        name_value, id, entry_timestamp, not_before, not_after
        
        Returns empty list if search fails or no results found.
    
    Technical Notes:
        - crt.sh API returns JSON when output=json parameter is set
        - The API can be slow (30+ seconds) for broad patterns
        - Rate limiting returns HTTP 429
        - Service unavailable returns HTTP 503
        
    Example:
        >>> results = search_crt_sh("___-___.cc", limit=50)
        >>> print(f"Found {len(results)} certificates")
    """
    # Build query parameters for the API request
    params = {
        "q": pattern,        # The search pattern
        "output": "json"     # Request JSON format (default is HTML)
    }
    
    # Optionally exclude expired certificates from results
    if exclude_expired:
        params["exclude"] = "expired"

    # Retry loop with exponential backoff for resilience
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            # Log the attempt for user visibility
            print(f"[*] Querying crt.sh for pattern: {pattern} (attempt {attempt}/{MAX_RETRIES})")
            
            # Send GET request to crt.sh API
            # Custom User-Agent identifies our tool (good practice for APIs)
            response = requests.get(
                CRT_SH_URL,
                params=params,
                timeout=DEFAULT_TIMEOUT,
                headers={"User-Agent": "Pattern-Sentry/1.0 CTI-Research"}
            )
            
            # Handle successful response (HTTP 200)
            if response.status_code == 200:
                try:
                    # Parse JSON response
                    results = response.json()
                except json.JSONDecodeError:
                    # crt.sh sometimes returns empty response for no matches
                    print(f"[!] Empty or invalid JSON response")
                    return []
                
                # Deduplicate results by common_name (domain)
                # crt.sh often returns multiple certs for same domain
                seen = set()
                unique_results = []
                for cert in results:
                    cn = cert.get("common_name", "").lower()
                    if cn and cn not in seen:
                        seen.add(cn)
                        unique_results.append(cert)
                
                # Apply the limit to avoid overwhelming output
                limited_results = unique_results[:limit]
                print(f"[+] Found {len(results)} total, {len(unique_results)} unique, returning {len(limited_results)}")
                return limited_results
            
            # Handle rate limiting (HTTP 429)
            elif response.status_code == 429:
                print(f"[!] Rate limited by crt.sh. Waiting {retry_delay}s...")
                time.sleep(retry_delay)
                retry_delay *= 2  # Double delay for next attempt (exponential backoff)
                
            # Handle other HTTP errors
            else:
                print(f"[!] HTTP {response.status_code}: {response.text[:200]}")
                return []
                
        except requests.exceptions.Timeout:
            # Handle request timeout - common for broad patterns
            print(f"[!] Request timed out. Retrying in {retry_delay}s...")
            time.sleep(retry_delay)
            
        except requests.exceptions.RequestException as e:
            # Handle network errors (connection refused, DNS failure, etc.)
            print(f"[!] Request failed: {e}")
            if attempt < MAX_RETRIES:
                time.sleep(retry_delay)
            else:
                return []
    
    # All retries exhausted
    print(f"[!] Max retries exceeded for pattern: {pattern}")
    return []


def extract_domains(crt_results: list[dict]) -> list[str]:
    """
    Extract unique domain names from crt.sh certificate records.
    
    Certificates contain domain information in two places:
    1. common_name (CN) - Primary domain the cert was issued for
    2. name_value - Subject Alternative Names (SANs), can contain multiple domains
    
    This function extracts from both sources and filters out:
    - Wildcard entries (*.example.com)
    - Duplicates
    
    Args:
        crt_results: List of certificate records from search_crt_sh()
    
    Returns:
        Sorted list of unique domain names (lowercase).
        Wildcards are excluded since they're not directly resolvable.
    
    Example:
        >>> certs = search_crt_sh("google-%.com")
        >>> domains = extract_domains(certs)
        >>> print(domains[:5])
        ['google-account.com', 'google-login.com', ...]
    """
    # Use a set to automatically handle deduplication
    domains = set()
    
    for cert in crt_results:
        # Extract from common_name field
        cn = cert.get("common_name", "")
        if cn and not cn.startswith("*"):  # Skip wildcards
            domains.add(cn.lower())
        
        # Extract from name_value field (can contain multiple domains)
        # These are newline-separated Subject Alternative Names
        name_value = cert.get("name_value", "")
        for domain in name_value.split("\n"):
            domain = domain.strip().lower()
            if domain and not domain.startswith("*"):  # Skip wildcards
                domains.add(domain)
    
    # Return sorted for consistent output
    return sorted(domains)


def save_results(
    results: list[dict],
    domains: list[str],
    output_path: Optional[Path],
    pattern: str
) -> Path:
    """
    Save search results to a JSON file for later processing.
    
    The output file contains three sections:
    1. metadata - Information about the search (pattern, timestamp, counts)
    2. domains - Clean list of extracted domain names
    3. raw_certificates - Full certificate records from crt.sh
    
    This structured format allows other scripts in the pipeline
    (enrich_domain_intel.py, check_line_redirect.py) to consume the results.
    
    Args:
        results: Raw certificate records from crt.sh
        domains: Extracted domain list from extract_domains()
        output_path: Where to save the file.
                    If None, auto-generates path in .tmp/ with timestamp.
        pattern: The search pattern used (saved in metadata for reference)
    
    Returns:
        Path to the created output file
    
    File Location:
        By default: .tmp/crt_results_{YYYYMMDD_HHMMSS}.json
        This directory is gitignored to avoid committing research data.
    """
    # Auto-generate output path if not specified
    if output_path is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = Path(".tmp") / f"crt_results_{timestamp}.json"
    
    # Create parent directories if they don't exist
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    # Structure the output data
    output_data = {
        "metadata": {
            "pattern": pattern,                    # Search pattern used
            "timestamp": datetime.now().isoformat(),  # When search was run
            "total_certs": len(results),          # Total certificates found
            "unique_domains": len(domains)         # Unique domains extracted
        },
        "domains": domains,              # Clean list for easy iteration
        "raw_certificates": results      # Full data for deep analysis
    }
    
    # Write to file with pretty formatting
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(output_data, f, indent=2, ensure_ascii=False)
    
    print(f"[+] Results saved to: {output_path}")
    return output_path


# =============================================================================
# COMMAND-LINE INTERFACE
# =============================================================================

def main():
    """
    Main entry point for command-line usage.
    
    Parses command-line arguments and orchestrates the search workflow:
    1. Parse arguments (pattern, limit, output options)
    2. Execute search against crt.sh
    3. Extract domain names from results
    4. Save or display results based on options
    
    Exit Codes:
        0 - Success
        1 - No results found or search failed
    """
    # Set up argument parser with detailed help
    parser = argparse.ArgumentParser(
        description="Search crt.sh Certificate Transparency logs for domain patterns",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python search_crt_sh.py --pattern "___-___.com"          # 3-letter-3-letter.com pattern
  python search_crt_sh.py --pattern "google-%%.com"        # Domains starting with 'google-'
  python search_crt_sh.py --pattern "%%--verify.com"       # Domains ending with '-verify.com'
  python search_crt_sh.py --pattern "___-___.cc" --limit 1000 --output hits.json
        """
    )
    
    # Required argument: search pattern
    parser.add_argument(
        "--pattern", "-p",
        required=True,
        help="SQL wildcard pattern to search (%% = any, _ = single char)"
    )
    
    # Optional: limit results
    parser.add_argument(
        "--limit", "-l",
        type=int,
        default=100,
        help="Maximum number of unique results to return (default: 100)"
    )
    
    # Optional: custom output path
    parser.add_argument(
        "--output", "-o",
        type=Path,
        help="Output JSON file path (default: .tmp/crt_results_{timestamp}.json)"
    )
    
    # Optional: include expired certificates
    parser.add_argument(
        "--include-expired",
        action="store_true",
        help="Include expired certificates in results"
    )
    
    # Optional: print only domains (no file output)
    parser.add_argument(
        "--domains-only",
        action="store_true",
        help="Print only extracted domains to stdout"
    )
    
    args = parser.parse_args()
    
    # Execute the search
    results = search_crt_sh(
        pattern=args.pattern,
        limit=args.limit,
        exclude_expired=not args.include_expired
    )
    
    # Handle no results
    if not results:
        print("[!] No results found or search failed")
        sys.exit(1)
    
    # Extract domain names from certificate records
    domains = extract_domains(results)
    
    if args.domains_only:
        # Simple output mode: just print domains
        for domain in domains:
            print(domain)
    else:
        # Full output mode: save to file and show summary
        save_results(results, domains, args.output, args.pattern)
        
        # Print summary for user
        print(f"\n[Summary]")
        print(f"  Pattern: {args.pattern}")
        print(f"  Unique Domains: {len(domains)}")
        print(f"  Sample Hits:")
        for domain in domains[:10]:
            print(f"    - {domain}")
        if len(domains) > 10:
            print(f"    ... and {len(domains) - 10} more")


# =============================================================================
# SCRIPT ENTRY POINT
# =============================================================================
# This block only runs when script is executed directly (not imported)

if __name__ == "__main__":
    main()
