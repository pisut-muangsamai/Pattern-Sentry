#!/usr/bin/env python3
"""
export_deliverables.py - Export CTI Results to CSV/JSON Deliverables

Aggregates and exports Pattern-Sentry results into formatted deliverables.
Part of the Pattern-Sentry CTI Framework (Layer 3: Execution).

Usage:
    python export_deliverables.py --input .tmp/redirect_analysis.json --format csv
    python export_deliverables.py --combine --output-dir deliverables/
"""

import argparse
import csv
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Optional
import glob


# CSV column configurations for different result types
CSV_CONFIGS = {
    "enriched": {
        "columns": [
            "domain", "confidence_score", "registrar", "creation_date",
            "resolved_ips", "asn_org", "hosting_provider", "malicious_indicators"
        ],
        "transforms": {
            "resolved_ips": lambda x: "; ".join(x) if isinstance(x, list) else x,
            "malicious_indicators": lambda x: "; ".join(x) if isinstance(x, list) else x
        }
    },
    "redirect": {
        "columns": [
            "domain", "redirects_to_line", "line_account_id", "detected_platform",
            "final_url", "redirect_count", "status_code", "error"
        ],
        "transforms": {}
    },
    "virustotal": {
        "columns": [
            "domain", "malicious_count", "suspicious_count", "total_engines",
            "reputation_score", "categories", "malicious_vendors", "last_analysis_date"
        ],
        "transforms": {
            "categories": lambda x: "; ".join(x) if isinstance(x, list) else x,
            "malicious_vendors": lambda x: "; ".join(x[:5]) if isinstance(x, list) else x
        }
    },
    "shodan": {
        "columns": [
            "query", "ip", "org", "asn", "isp", "country",
            "open_ports", "vuln_count", "vulns", "ssl_issuer"
        ],
        "transforms": {
            "open_ports": lambda x: "; ".join(map(str, x)) if isinstance(x, list) else x,
            "vulns": lambda x: "; ".join(x[:5]) if isinstance(x, list) else x
        }
    },
    "combined": {
        "columns": [
            "domain", "confidence_score", "registrar", "asn_org",
            "redirects_to_line", "line_account_id", "vt_malicious",
            "vt_total", "shodan_ports", "shodan_vulns", "final_verdict"
        ],
        "transforms": {}
    }
}


def detect_result_type(data: dict) -> str:
    """
    Detect the type of result file based on its structure.

    Args:
        data: Parsed JSON data

    Returns:
        Result type string
    """
    # Check for specific keys that identify file types
    if "line_hits" in data:
        return "redirect"
    
    results = data.get("results", data.get("domains", []))
    if not results:
        return "unknown"
    
    sample = results[0] if results else {}
    
    if "malicious_count" in sample or "malicious_vendors" in sample:
        return "virustotal"
    elif "open_ports" in sample or "services" in sample:
        return "shodan"
    elif "confidence_score" in sample or "registrar" in sample:
        return "enriched"
    elif "redirect_chain" in sample:
        return "redirect"
    
    return "unknown"


def export_to_csv(
    data: dict,
    output_path: Path,
    result_type: Optional[str] = None,
    verbose: bool = False
) -> Path:
    """
    Export JSON results to CSV format.

    Args:
        data: Parsed JSON data
        output_path: Output CSV file path
        result_type: Type of results (auto-detected if None)
        verbose: Print progress

    Returns:
        Path to created CSV file
    """
    # Auto-detect type if not specified
    if result_type is None:
        result_type = detect_result_type(data)
    
    if result_type not in CSV_CONFIGS:
        print(f"[!] Unknown result type: {result_type}")
        result_type = "enriched"  # Fallback
    
    config = CSV_CONFIGS[result_type]
    columns = config["columns"]
    transforms = config["transforms"]
    
    # Get results list
    if result_type == "redirect":
        results = data.get("line_hits", []) + data.get("all_results", [])
        # Deduplicate by domain
        seen = set()
        unique_results = []
        for r in results:
            if r.get("domain") not in seen:
                seen.add(r.get("domain"))
                unique_results.append(r)
        results = unique_results
    else:
        results = data.get("results", data.get("domains", []))
    
    if not results:
        print(f"[!] No results to export")
        return output_path
    
    # Ensure output directory exists
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    # Write CSV
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        
        for result in results:
            row = {}
            for col in columns:
                value = result.get(col, "")
                
                # Apply transform if defined
                if col in transforms and value:
                    value = transforms[col](value)
                
                # Handle None values
                if value is None:
                    value = ""
                
                row[col] = value
            
            writer.writerow(row)
    
    if verbose:
        print(f"[+] Exported {len(results)} records to: {output_path}")
    
    return output_path


def export_summary_csv(
    combined_data: list[dict],
    output_path: Path,
    verbose: bool = False
) -> Path:
    """
    Export combined summary of all domains to CSV.

    Args:
        combined_data: List of combined domain records
        output_path: Output CSV file path
        verbose: Print progress

    Returns:
        Path to created CSV file
    """
    columns = [
        "domain",
        "threat_score",
        "verdict",
        "registrar",
        "hosting",
        "domain_age_days",
        "line_redirect",
        "line_account",
        "vt_detections",
        "vt_engines",
        "shodan_ports",
        "shodan_vulns",
        "indicators"
    ]
    
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        
        for record in combined_data:
            writer.writerow(record)
    
    if verbose:
        print(f"[+] Exported summary of {len(combined_data)} domains to: {output_path}")
    
    return output_path


def combine_results(
    enriched_path: Optional[Path] = None,
    redirect_path: Optional[Path] = None,
    vt_path: Optional[Path] = None,
    shodan_path: Optional[Path] = None,
    verbose: bool = False
) -> list[dict]:
    """
    Combine results from multiple sources into unified records.

    Args:
        enriched_path: Path to enriched domains JSON
        redirect_path: Path to redirect analysis JSON
        vt_path: Path to VirusTotal results JSON
        shodan_path: Path to Shodan results JSON
        verbose: Print progress

    Returns:
        List of combined domain records
    """
    # Load all available data
    enriched = {}
    redirects = {}
    vt_results = {}
    shodan_results = {}
    
    if enriched_path and enriched_path.exists():
        with open(enriched_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        for d in data.get("domains", []):
            enriched[d.get("domain")] = d
        if verbose:
            print(f"[*] Loaded {len(enriched)} enriched domains")
    
    if redirect_path and redirect_path.exists():
        with open(redirect_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        for r in data.get("all_results", []):
            redirects[r.get("domain")] = r
        if verbose:
            print(f"[*] Loaded {len(redirects)} redirect results")
    
    if vt_path and vt_path.exists():
        with open(vt_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        for r in data.get("results", []):
            vt_results[r.get("domain")] = r
        if verbose:
            print(f"[*] Loaded {len(vt_results)} VirusTotal results")
    
    if shodan_path and shodan_path.exists():
        with open(shodan_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        for r in data.get("results", []):
            domain = r.get("query")
            shodan_results[domain] = r
        if verbose:
            print(f"[*] Loaded {len(shodan_results)} Shodan results")
    
    # Get all unique domains
    all_domains = set(enriched.keys()) | set(redirects.keys()) | set(vt_results.keys())
    
    # Combine data
    combined = []
    
    for domain in sorted(all_domains):
        e = enriched.get(domain, {})
        r = redirects.get(domain, {})
        v = vt_results.get(domain, {})
        s = shodan_results.get(domain, {})
        
        # Calculate threat score
        score = e.get("confidence_score", 0)
        
        # Add LINE redirect score
        if r.get("redirects_to_line"):
            score += 40
        
        # Add VT malicious score
        vt_mal = v.get("malicious_count", 0)
        if vt_mal > 0:
            score += min(vt_mal * 5, 30)  # Cap at +30
        
        # Determine verdict
        if score >= 80:
            verdict = "MALICIOUS"
        elif score >= 50:
            verdict = "SUSPICIOUS"
        elif score >= 30:
            verdict = "LOW_CONFIDENCE"
        else:
            verdict = "BENIGN"
        
        # Calculate domain age
        age_days = ""
        creation = e.get("creation_date")
        if creation:
            try:
                created = datetime.fromisoformat(creation.replace("Z", "+00:00"))
                age_days = (datetime.now(created.tzinfo) - created).days
            except Exception:
                pass
        
        record = {
            "domain": domain,
            "threat_score": score,
            "verdict": verdict,
            "registrar": e.get("registrar", ""),
            "hosting": e.get("asn_org") or e.get("hosting_provider", ""),
            "domain_age_days": age_days,
            "line_redirect": "YES" if r.get("redirects_to_line") else "NO",
            "line_account": r.get("line_account_id", ""),
            "vt_detections": v.get("malicious_count", ""),
            "vt_engines": v.get("total_engines", ""),
            "shodan_ports": "; ".join(map(str, s.get("open_ports", [])[:5])),
            "shodan_vulns": s.get("vuln_count", ""),
            "indicators": "; ".join(e.get("malicious_indicators", []))
        }
        
        combined.append(record)
    
    # Sort by threat score descending
    combined.sort(key=lambda x: x["threat_score"], reverse=True)
    
    return combined


def find_latest_file(pattern: str, directory: Path = Path(".tmp")) -> Optional[Path]:
    """Find the most recent file matching a pattern."""
    matches = list(directory.glob(pattern))
    if matches:
        return max(matches, key=lambda p: p.stat().st_mtime)
    return None


def main():
    parser = argparse.ArgumentParser(
        description="Export CTI results to CSV deliverables",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python export_deliverables.py --input .tmp/enriched_domains.json
  python export_deliverables.py --input .tmp/redirect_analysis.json --format csv
  python export_deliverables.py --combine --output-dir deliverables/
  python export_deliverables.py --combine --enriched-file .tmp/enriched.json --redirect-file .tmp/redirects.json
        """
    )
    
    parser.add_argument(
        "--input", "-i",
        type=Path,
        help="Input JSON file to export"
    )
    
    parser.add_argument(
        "--output", "-o",
        type=Path,
        help="Output file path (default: auto-generated)"
    )
    
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("deliverables"),
        help="Output directory for combined exports (default: deliverables/)"
    )
    
    parser.add_argument(
        "--format", "-f",
        choices=["csv", "json", "both"],
        default="csv",
        help="Output format (default: csv)"
    )
    
    parser.add_argument(
        "--combine",
        action="store_true",
        help="Combine all available .tmp results into unified deliverables"
    )
    
    parser.add_argument(
        "--enriched-file",
        type=Path,
        help="Enriched domains JSON file (for --combine)"
    )
    
    parser.add_argument(
        "--redirect-file",
        type=Path,
        help="Redirect analysis JSON file (for --combine)"
    )
    
    parser.add_argument(
        "--vt-file",
        type=Path,
        help="VirusTotal results JSON file (for --combine)"
    )
    
    parser.add_argument(
        "--shodan-file",
        type=Path,
        help="Shodan results JSON file (for --combine)"
    )
    
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Print detailed progress"
    )
    
    args = parser.parse_args()
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    if args.combine:
        # Combined export mode
        print("[*] Combining results from .tmp directory...")
        
        # Find files (use provided or find latest)
        enriched = args.enriched_file or find_latest_file("enriched_domains_*.json")
        redirect = args.redirect_file or find_latest_file("redirect_analysis_*.json")
        vt = args.vt_file or find_latest_file("virustotal_results_*.json")
        shodan = args.shodan_file or find_latest_file("shodan_results_*.json")
        
        if args.verbose:
            print(f"  Enriched: {enriched}")
            print(f"  Redirect: {redirect}")
            print(f"  VirusTotal: {vt}")
            print(f"  Shodan: {shodan}")
        
        # Combine data
        combined = combine_results(
            enriched_path=enriched,
            redirect_path=redirect,
            vt_path=vt,
            shodan_path=shodan,
            verbose=args.verbose
        )
        
        if not combined:
            print("[!] No data to combine")
            return
        
        # Create output directory
        output_dir = args.output_dir
        output_dir.mkdir(parents=True, exist_ok=True)
        
        # Export summary CSV
        summary_path = output_dir / f"threat_summary_{timestamp}.csv"
        export_summary_csv(combined, summary_path, verbose=args.verbose)
        
        # Export JSON
        if args.format in ["json", "both"]:
            json_path = output_dir / f"threat_summary_{timestamp}.json"
            with open(json_path, "w", encoding="utf-8") as f:
                json.dump({
                    "metadata": {
                        "timestamp": datetime.now().isoformat(),
                        "total_domains": len(combined),
                        "malicious_count": sum(1 for r in combined if r["verdict"] == "MALICIOUS"),
                        "suspicious_count": sum(1 for r in combined if r["verdict"] == "SUSPICIOUS")
                    },
                    "domains": combined
                }, f, indent=2)
            print(f"[+] JSON export: {json_path}")
        
        # Print summary
        malicious = [r for r in combined if r["verdict"] == "MALICIOUS"]
        suspicious = [r for r in combined if r["verdict"] == "SUSPICIOUS"]
        
        print(f"\n[Summary]")
        print(f"  Total Domains: {len(combined)}")
        print(f"  MALICIOUS: {len(malicious)}")
        print(f"  SUSPICIOUS: {len(suspicious)}")
        
        if malicious:
            print(f"\n[!] Top Threats:")
            for r in malicious[:5]:
                print(f"    [{r['threat_score']}] {r['domain']}")
                if r["line_account"]:
                    print(f"        LINE: {r['line_account']}")
        
    elif args.input:
        # Single file export mode
        if not args.input.exists():
            print(f"[!] Input file not found: {args.input}")
            return
        
        with open(args.input, "r", encoding="utf-8") as f:
            data = json.load(f)
        
        result_type = detect_result_type(data)
        print(f"[*] Detected result type: {result_type}")
        
        # Generate output path
        if args.output:
            output_path = args.output
        else:
            stem = args.input.stem
            output_path = Path("deliverables") / f"{stem}.csv"
        
        if args.format in ["csv", "both"]:
            export_to_csv(data, output_path, result_type, verbose=args.verbose)
            print(f"[+] CSV export: {output_path}")
        
        if args.format in ["json", "both"]:
            json_path = output_path.with_suffix(".json")
            import shutil
            shutil.copy(args.input, json_path)
            print(f"[+] JSON copy: {json_path}")
    
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
