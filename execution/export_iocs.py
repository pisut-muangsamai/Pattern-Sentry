#!/usr/bin/env python3
"""
export_iocs.py - Export Indicators of Compromise (IOCs)

Exports discovered malicious domains/IPs in formats suitable for:
- Blocklists (TXT, one per line)
- SIEM ingestion (CSV, JSON)
- MISP import (MISP JSON format)
- STIX 2.1 bundles

Part of the Pattern-Sentry CTI Framework (Layer 3: Execution).

Usage:
    python export_iocs.py --input .tmp/enriched_domains.json --format txt
    python export_iocs.py --combine --min-score 50 --format all
"""

import argparse
import csv
import json
from datetime import datetime
from pathlib import Path
from typing import Optional
import uuid


def load_enriched_data(input_path: Path) -> list[dict]:
    """Load enriched domain data from JSON file."""
    with open(input_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data.get("domains", [])


def load_redirect_data(input_path: Path) -> dict:
    """Load redirect analysis data, keyed by domain."""
    with open(input_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    
    result = {}
    for r in data.get("all_results", []):
        result[r.get("domain")] = r
    return result


def find_latest_file(pattern: str, directory: Path = Path(".tmp")) -> Optional[Path]:
    """Find the most recent file matching a pattern."""
    matches = list(directory.glob(pattern))
    if matches:
        return max(matches, key=lambda p: p.stat().st_mtime)
    return None


def export_txt_blocklist(
    domains: list[str],
    output_path: Path,
    header: Optional[str] = None
) -> Path:
    """
    Export domains as plain text blocklist (one per line).

    Args:
        domains: List of domain names
        output_path: Output file path
        header: Optional header comment

    Returns:
        Path to created file
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    with open(output_path, "w", encoding="utf-8") as f:
        if header:
            f.write(f"# {header}\n")
            f.write(f"# Generated: {datetime.now().isoformat()}\n")
            f.write(f"# Count: {len(domains)}\n")
            f.write("#\n")
        
        for domain in sorted(set(domains)):
            f.write(f"{domain}\n")
    
    return output_path


def export_csv_iocs(
    iocs: list[dict],
    output_path: Path,
    ioc_type: str = "domain"
) -> Path:
    """
    Export IOCs as CSV for SIEM ingestion.

    Args:
        iocs: List of IOC dictionaries
        output_path: Output file path
        ioc_type: Type of IOC (domain, ip, url)

    Returns:
        Path to created file
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    columns = [
        "indicator",
        "type",
        "threat_score",
        "verdict",
        "first_seen",
        "registrar",
        "hosting",
        "line_account",
        "tags"
    ]
    
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        
        for ioc in iocs:
            row = {
                "indicator": ioc.get("domain", ioc.get("ip", "")),
                "type": ioc_type,
                "threat_score": ioc.get("confidence_score", 0),
                "verdict": get_verdict(ioc.get("confidence_score", 0)),
                "first_seen": ioc.get("timestamp", datetime.now().isoformat()),
                "registrar": ioc.get("registrar", ""),
                "hosting": ioc.get("asn_org", ""),
                "line_account": ioc.get("line_account_id", ""),
                "tags": "; ".join(ioc.get("malicious_indicators", []))
            }
            writer.writerow(row)
    
    return output_path


def get_verdict(score: int) -> str:
    """Convert score to verdict string."""
    if score >= 80:
        return "MALICIOUS"
    elif score >= 50:
        return "SUSPICIOUS"
    elif score >= 30:
        return "LOW_CONFIDENCE"
    return "BENIGN"


def export_misp_format(
    iocs: list[dict],
    output_path: Path,
    event_info: str = "Pattern-Sentry Hunt Results"
) -> Path:
    """
    Export IOCs in MISP-compatible JSON format.

    Args:
        iocs: List of IOC dictionaries
        output_path: Output file path
        event_info: MISP event info string

    Returns:
        Path to created file
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    attributes = []
    
    for ioc in iocs:
        domain = ioc.get("domain", "")
        score = ioc.get("confidence_score", 0)
        
        # Domain attribute
        attr = {
            "type": "domain",
            "category": "Network activity",
            "value": domain,
            "to_ids": score >= 50,
            "comment": f"Score: {score}. " + "; ".join(ioc.get("malicious_indicators", [])),
            "Tag": []
        }
        
        # Add tags based on indicators
        if score >= 80:
            attr["Tag"].append({"name": "tlp:red"})
            attr["Tag"].append({"name": "confidence:high"})
        elif score >= 50:
            attr["Tag"].append({"name": "tlp:amber"})
            attr["Tag"].append({"name": "confidence:medium"})
        
        if ioc.get("line_account_id"):
            attr["Tag"].append({"name": "target:line-messenger"})
        
        attributes.append(attr)
        
        # Add associated IPs
        for ip in ioc.get("resolved_ips", []):
            ip_attr = {
                "type": "ip-dst",
                "category": "Network activity",
                "value": ip,
                "to_ids": score >= 50,
                "comment": f"Resolved from {domain}"
            }
            attributes.append(ip_attr)
        
        # Add LINE account if present
        line_id = ioc.get("line_account_id")
        if line_id:
            line_attr = {
                "type": "text",
                "category": "Attribution",
                "value": line_id,
                "comment": f"LINE account from redirect: {domain}"
            }
            attributes.append(line_attr)
    
    misp_event = {
        "Event": {
            "info": event_info,
            "date": datetime.now().strftime("%Y-%m-%d"),
            "threat_level_id": "2",  # Medium
            "analysis": "2",  # Completed
            "distribution": "0",  # Your organization only
            "Attribute": attributes,
            "Tag": [
                {"name": "type:phishing"},
                {"name": "tool:pattern-sentry"}
            ]
        }
    }
    
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(misp_event, f, indent=2, ensure_ascii=False)
    
    return output_path


def export_stix_bundle(
    iocs: list[dict],
    output_path: Path
) -> Path:
    """
    Export IOCs as STIX 2.1 bundle.

    Args:
        iocs: List of IOC dictionaries
        output_path: Output file path

    Returns:
        Path to created file
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    objects = []
    
    # Create identity for Pattern-Sentry
    identity_id = f"identity--{uuid.uuid4()}"
    identity = {
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "modified": datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "name": "Pattern-Sentry",
        "identity_class": "tool"
    }
    objects.append(identity)
    
    for ioc in iocs:
        domain = ioc.get("domain", "")
        score = ioc.get("confidence_score", 0)
        
        # Create indicator
        indicator_id = f"indicator--{uuid.uuid4()}"
        indicator = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": indicator_id,
            "created": datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "modified": datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "name": f"Malicious domain: {domain}",
            "description": "; ".join(ioc.get("malicious_indicators", [])),
            "pattern": f"[domain-name:value = '{domain}']",
            "pattern_type": "stix",
            "valid_from": datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "labels": ["malicious-activity", "phishing"],
            "confidence": min(score, 100),
            "created_by_ref": identity_id
        }
        objects.append(indicator)
        
        # Create domain observable
        domain_id = f"domain-name--{uuid.uuid4()}"
        domain_obj = {
            "type": "domain-name",
            "spec_version": "2.1",
            "id": domain_id,
            "value": domain
        }
        objects.append(domain_obj)
        
        # Link indicator to observable
        relationship = {
            "type": "relationship",
            "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid4()}",
            "created": datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "modified": datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "relationship_type": "based-on",
            "source_ref": indicator_id,
            "target_ref": domain_id
        }
        objects.append(relationship)
    
    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects
    }
    
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(bundle, f, indent=2, ensure_ascii=False)
    
    return output_path


def main():
    parser = argparse.ArgumentParser(
        description="Export IOCs in various formats for threat intelligence sharing",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Formats:
  txt   - Plain text blocklist (one domain per line)
  csv   - CSV with metadata for SIEM ingestion
  misp  - MISP JSON event format
  stix  - STIX 2.1 bundle
  all   - Export all formats

Examples:
  python export_iocs.py --input .tmp/enriched_domains.json --format txt
  python export_iocs.py --combine --min-score 50 --format all
  python export_iocs.py --combine --format misp --event-info "Phishing Hunt 2026-01"
        """
    )
    
    parser.add_argument(
        "--input", "-i",
        type=Path,
        help="Input enriched domains JSON file"
    )
    
    parser.add_argument(
        "--combine",
        action="store_true",
        help="Auto-find and combine latest .tmp files"
    )
    
    parser.add_argument(
        "--output-dir", "-o",
        type=Path,
        default=Path("deliverables/iocs"),
        help="Output directory (default: deliverables/iocs)"
    )
    
    parser.add_argument(
        "--format", "-f",
        choices=["txt", "csv", "misp", "stix", "all"],
        default="txt",
        help="Output format (default: txt)"
    )
    
    parser.add_argument(
        "--min-score",
        type=int,
        default=0,
        help="Minimum confidence score to include (default: 0)"
    )
    
    parser.add_argument(
        "--event-info",
        default="Pattern-Sentry Hunt Results",
        help="Event info for MISP export"
    )
    
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Print detailed progress"
    )
    
    args = parser.parse_args()
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    # Load data
    if args.combine:
        enriched_path = find_latest_file("enriched_domains_*.json")
        redirect_path = find_latest_file("redirect_analysis_*.json")
        
        if not enriched_path:
            print("[!] No enriched domains file found in .tmp/")
            return
        
        if args.verbose:
            print(f"[*] Loading: {enriched_path}")
        
        iocs = load_enriched_data(enriched_path)
        
        # Merge redirect data
        if redirect_path:
            redirects = load_redirect_data(redirect_path)
            for ioc in iocs:
                domain = ioc.get("domain")
                if domain in redirects:
                    r = redirects[domain]
                    ioc["line_account_id"] = r.get("line_account_id")
                    if r.get("redirects_to_line"):
                        ioc["confidence_score"] = ioc.get("confidence_score", 0) + 40
    
    elif args.input:
        if not args.input.exists():
            print(f"[!] Input file not found: {args.input}")
            return
        iocs = load_enriched_data(args.input)
    
    else:
        parser.print_help()
        return
    
    # Filter by score
    if args.min_score > 0:
        iocs = [i for i in iocs if i.get("confidence_score", 0) >= args.min_score]
    
    if not iocs:
        print("[!] No IOCs match the criteria")
        return
    
    print(f"[*] Exporting {len(iocs)} IOCs...")
    
    # Extract domain list
    domains = [i.get("domain") for i in iocs if i.get("domain")]
    
    # Export based on format
    formats = ["txt", "csv", "misp", "stix"] if args.format == "all" else [args.format]
    
    for fmt in formats:
        if fmt == "txt":
            path = args.output_dir / f"blocklist_{timestamp}.txt"
            export_txt_blocklist(domains, path, header="Pattern-Sentry Malicious Domains")
            print(f"[+] TXT blocklist: {path}")
        
        elif fmt == "csv":
            path = args.output_dir / f"iocs_{timestamp}.csv"
            export_csv_iocs(iocs, path)
            print(f"[+] CSV IOCs: {path}")
        
        elif fmt == "misp":
            path = args.output_dir / f"misp_event_{timestamp}.json"
            export_misp_format(iocs, path, event_info=args.event_info)
            print(f"[+] MISP event: {path}")
        
        elif fmt == "stix":
            path = args.output_dir / f"stix_bundle_{timestamp}.json"
            export_stix_bundle(iocs, path)
            print(f"[+] STIX bundle: {path}")
    
    # Summary
    print(f"\n[Summary]")
    print(f"  Total IOCs: {len(iocs)}")
    malicious = sum(1 for i in iocs if i.get("confidence_score", 0) >= 80)
    suspicious = sum(1 for i in iocs if 50 <= i.get("confidence_score", 0) < 80)
    print(f"  MALICIOUS: {malicious}")
    print(f"  SUSPICIOUS: {suspicious}")
    
    line_hits = sum(1 for i in iocs if i.get("line_account_id"))
    if line_hits:
        print(f"  LINE redirects: {line_hits}")


if __name__ == "__main__":
    main()
