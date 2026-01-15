#!/usr/bin/env python3
"""
================================================================================
sentry.py - Pattern-Sentry Unified Command Line Interface
================================================================================

PURPOSE:
    This is the main entry point for the Pattern-Sentry CTI framework.
    It provides a unified CLI that wraps all execution scripts, making it
    easy to run individual steps or complete hunting pipelines.

ARCHITECTURE:
    sentry.py acts as Layer 2 (Orchestration) in our 3-layer architecture:
    
    ┌─────────────────────────────────────────────────┐
    │  Layer 1: DIRECTIVES (directives/*.md)          │
    │  └── SOPs defining WHAT to hunt and WHY         │
    ├─────────────────────────────────────────────────┤
    │  Layer 2: ORCHESTRATION (sentry.py) ← YOU ARE HERE
    │  └── Routes commands to execution scripts       │
    ├─────────────────────────────────────────────────┤
    │  Layer 3: EXECUTION (execution/*.py)            │
    │  └── Deterministic scripts that do actual work  │
    └─────────────────────────────────────────────────┘

AVAILABLE COMMANDS:
    hunt        Search crt.sh for domain patterns
    enrich      Enrich domains with WHOIS/DNS/ASN data
    redirect    Check for LINE messenger redirects
    vt          VirusTotal reputation lookup
    shodan      Shodan infrastructure analysis
    export      Export threat summary CSV
    iocs        Export IOC feeds (TXT/CSV/MISP/STIX)
    report      Generate abuse reports for registrars
    analyze     Full analysis of a single domain
    pipeline    Run complete hunting pipeline automatically

USAGE EXAMPLES:
    # Quick single-domain analysis (runs all checks)
    python sentry.py analyze --domain "suspicious.com"
    
    # Search for pattern-matching domains
    python sentry.py hunt --pattern "___-___.cc" --limit 100
    
    # Enrich discovered domains
    python sentry.py enrich --input .tmp/crt_results.json --verbose
    
    # Check for LINE redirects
    python sentry.py redirect --input .tmp/enriched_domains.json --min-score 50
    
    # Export all results to CSV
    python sentry.py export --combine
    
    # Run full automated pipeline
    python sentry.py pipeline --pattern "___-___.cc" --min-score 50

PIPELINE STEPS:
    The 'pipeline' command runs these steps automatically:
    1. Hunt (search_crt_sh.py) - Find domains matching pattern
    2. Enrich (enrich_domain_intel.py) - Add WHOIS/DNS/ASN data
    3. Redirect (check_line_redirect.py) - Check for LINE redirects
    4. Export (export_deliverables.py) - Create threat summary CSV
    5. IOCs (export_iocs.py) - Create blocklists and MISP/STIX feeds
    6. Report (generate_abuse_report.py) - Create abuse reports

OUTPUT LOCATIONS:
    .tmp/                    - Intermediate research data (gitignored)
    deliverables/            - Final reports and IOC feeds
    deliverables/iocs/       - Blocklists, MISP, STIX exports
    deliverables/abuse_reports/ - Abuse report documents

HOW IT WORKS:
    Each command maps to a function (cmd_hunt, cmd_enrich, etc.) that:
    1. Parses command-specific arguments
    2. Builds argument list for the underlying script
    3. Calls run_script() to execute the Python script
    4. Returns the exit code from the script

Part of the Pattern-Sentry CTI Framework
Author: Pattern-Sentry Team
Last Updated: 2026-01-15
================================================================================
"""

# =============================================================================
# IMPORTS
# =============================================================================
import argparse      # For parsing command-line arguments
import subprocess    # For running execution scripts as subprocesses
import sys           # For system exit codes
from pathlib import Path  # For cross-platform file path handling




def get_execution_dir() -> Path:
    """Get the execution scripts directory."""
    return Path(__file__).parent / "execution"


def run_script(script_name: str, args: list[str]) -> int:
    """Run an execution script with the given arguments."""
    script_path = get_execution_dir() / script_name
    
    if not script_path.exists():
        print(f"[!] Script not found: {script_path}")
        return 1
    
    cmd = [sys.executable, str(script_path)] + args
    return subprocess.call(cmd)


def cmd_hunt(args):
    """Execute the hunting workflow."""
    script_args = []
    
    if args.pattern:
        script_args.extend(["--pattern", args.pattern])
    if args.limit:
        script_args.extend(["--limit", str(args.limit)])
    if args.output:
        script_args.extend(["--output", args.output])
    if args.domains_only:
        script_args.append("--domains-only")
    
    return run_script("search_crt_sh.py", script_args)


def cmd_enrich(args):
    """Enrich domains with intelligence."""
    script_args = []
    
    if args.input:
        script_args.extend(["--input", str(args.input)])
    elif args.domain:
        script_args.extend(["--domain", args.domain])
    
    if args.output:
        script_args.extend(["--output", str(args.output)])
    if args.verbose:
        script_args.append("--verbose")
    if args.delay:
        script_args.extend(["--delay", str(args.delay)])
    
    return run_script("enrich_domain_intel.py", script_args)


def cmd_redirect(args):
    """Check for malicious redirects."""
    script_args = []
    
    if args.input:
        script_args.extend(["--input", str(args.input)])
    elif args.domain:
        script_args.extend(["--domain", args.domain])
    
    if args.output:
        script_args.extend(["--output", str(args.output)])
    if args.verbose:
        script_args.append("--verbose")
    if args.min_score:
        script_args.extend(["--min-score", str(args.min_score)])
    
    return run_script("check_line_redirect.py", script_args)


def cmd_virustotal(args):
    """Look up domains in VirusTotal."""
    script_args = []
    
    if args.input:
        script_args.extend(["--input", str(args.input)])
    elif args.domain:
        script_args.extend(["--domain", args.domain])
    
    if args.output:
        script_args.extend(["--output", str(args.output)])
    if args.verbose:
        script_args.append("--verbose")
    if args.min_score:
        script_args.extend(["--min-score", str(args.min_score)])
    
    return run_script("lookup_virustotal.py", script_args)


def cmd_shodan(args):
    """Look up infrastructure in Shodan."""
    script_args = []
    
    if args.input:
        script_args.extend(["--input", str(args.input)])
    elif args.domain:
        script_args.extend(["--domain", args.domain])
    elif args.ip:
        script_args.extend(["--ip", args.ip])
    
    if args.output:
        script_args.extend(["--output", str(args.output)])
    if args.verbose:
        script_args.append("--verbose")
    
    return run_script("lookup_shodan.py", script_args)


def cmd_export(args):
    """Export deliverables."""
    script_args = []
    
    if args.combine:
        script_args.append("--combine")
    elif args.input:
        script_args.extend(["--input", str(args.input)])
    
    if args.output_dir:
        script_args.extend(["--output-dir", str(args.output_dir)])
    if args.format:
        script_args.extend(["--format", args.format])
    if args.verbose:
        script_args.append("--verbose")
    
    return run_script("export_deliverables.py", script_args)


def cmd_iocs(args):
    """Export IOCs in various formats."""
    script_args = []
    
    if args.combine:
        script_args.append("--combine")
    elif args.input:
        script_args.extend(["--input", str(args.input)])
    
    if args.output_dir:
        script_args.extend(["--output-dir", str(args.output_dir)])
    if args.format:
        script_args.extend(["--format", args.format])
    if args.min_score:
        script_args.extend(["--min-score", str(args.min_score)])
    if args.verbose:
        script_args.append("--verbose")
    
    return run_script("export_iocs.py", script_args)


def cmd_report(args):
    """Generate abuse reports."""
    script_args = []
    
    if args.combine:
        script_args.append("--combine")
    elif args.input:
        script_args.extend(["--input", str(args.input)])
    
    if args.output_dir:
        script_args.extend(["--output-dir", str(args.output_dir)])
    if args.format:
        script_args.extend(["--format", args.format])
    if args.min_score:
        script_args.extend(["--min-score", str(args.min_score)])
    if args.verbose:
        script_args.append("--verbose")
    
    return run_script("generate_abuse_report.py", script_args)


def cmd_analyze(args):
    """Analyze a single domain through the full pipeline."""
    domain = args.domain
    verbose = args.verbose
    
    print(f"[*] Analyzing domain: {domain}")
    print("=" * 50)
    
    # Step 1: Enrich
    print("\n[Step 1] Domain Enrichment")
    run_script("enrich_domain_intel.py", ["--domain", domain, "--verbose"])
    
    # Step 2: Redirect check
    print("\n[Step 2] Redirect Analysis")
    run_script("check_line_redirect.py", ["--domain", domain, "--verbose"])
    
    # Step 3: VirusTotal (if available)
    print("\n[Step 3] VirusTotal Lookup")
    run_script("lookup_virustotal.py", ["--domain", domain])
    
    # Step 4: Shodan (if available)
    print("\n[Step 4] Shodan Lookup")
    run_script("lookup_shodan.py", ["--domain", domain])
    
    print("\n" + "=" * 50)
    print(f"[*] Analysis complete for: {domain}")
    
    return 0


def cmd_pipeline(args):
    """Run the complete hunting pipeline."""
    pattern = args.pattern
    limit = args.limit or 100
    min_score = args.min_score or 50
    
    print(f"[*] Starting Pattern-Sentry Pipeline")
    print(f"    Pattern: {pattern}")
    print(f"    Limit: {limit}")
    print(f"    Min Score: {min_score}")
    print("=" * 50)
    
    # Step 1: Hunt
    print("\n[Step 1/6] Certificate Transparency Search")
    result = run_script("search_crt_sh.py", [
        "--pattern", pattern,
        "--limit", str(limit)
    ])
    if result != 0:
        print("[!] Hunt failed - crt.sh may be unavailable")
        return result
    
    # Find latest results file
    tmp_dir = Path(".tmp")
    crt_files = sorted(tmp_dir.glob("crt_results_*.json"), key=lambda p: p.stat().st_mtime)
    if not crt_files:
        print("[!] No results file found")
        return 1
    latest_crt = crt_files[-1]
    
    # Step 2: Enrich
    print("\n[Step 2/6] Domain Enrichment")
    run_script("enrich_domain_intel.py", [
        "--input", str(latest_crt),
        "--verbose"
    ])
    
    # Find enriched file
    enriched_files = sorted(tmp_dir.glob("enriched_domains_*.json"), key=lambda p: p.stat().st_mtime)
    if not enriched_files:
        print("[!] No enriched file found")
        return 1
    latest_enriched = enriched_files[-1]
    
    # Step 3: Redirect check
    print("\n[Step 3/6] Redirect Analysis")
    run_script("check_line_redirect.py", [
        "--input", str(latest_enriched),
        "--min-score", str(min_score),
        "--verbose"
    ])
    
    # Step 4: Export deliverables
    print("\n[Step 4/6] Exporting Deliverables")
    run_script("export_deliverables.py", ["--combine", "--verbose"])
    
    # Step 5: Export IOCs
    print("\n[Step 5/6] Exporting IOCs")
    run_script("export_iocs.py", [
        "--combine",
        "--min-score", str(min_score),
        "--format", "all"
    ])
    
    # Step 6: Generate reports
    print("\n[Step 6/6] Generating Abuse Reports")
    run_script("generate_abuse_report.py", [
        "--combine",
        "--min-score", str(min_score),
        "--format", "all"
    ])
    
    print("\n" + "=" * 50)
    print("[*] Pipeline complete!")
    print("    Check deliverables/ for outputs")
    
    return 0


def main():
    parser = argparse.ArgumentParser(
        prog="sentry",
        description="Pattern-Sentry CTI Framework - Hunt malicious infrastructure",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Commands:
  hunt      Search crt.sh for domain patterns
  enrich    Enrich domains with WHOIS/DNS/ASN data
  redirect  Check for malicious redirects
  vt        VirusTotal reputation lookup
  shodan    Shodan infrastructure lookup
  export    Export threat summary CSV
  iocs      Export IOC feeds (TXT/CSV/MISP/STIX)
  report    Generate abuse reports
  analyze   Analyze a single domain (full pipeline)
  pipeline  Run complete hunting pipeline

Examples:
  python sentry.py hunt --pattern "___-___.cc" --limit 100
  python sentry.py analyze --domain "suspicious.com"
  python sentry.py pipeline --pattern "___-___.cc" --min-score 50
  python sentry.py export --combine
        """
    )
    
    subparsers = parser.add_subparsers(dest="command", help="Command to run")
    
    # Hunt command
    hunt_parser = subparsers.add_parser("hunt", help="Search crt.sh for patterns")
    hunt_parser.add_argument("--pattern", "-p", required=True, help="SQL wildcard pattern")
    hunt_parser.add_argument("--limit", "-l", type=int, default=100, help="Max results")
    hunt_parser.add_argument("--output", "-o", help="Output file path")
    hunt_parser.add_argument("--domains-only", action="store_true", help="Print domains only")
    hunt_parser.set_defaults(func=cmd_hunt)
    
    # Enrich command
    enrich_parser = subparsers.add_parser("enrich", help="Enrich domains with intel")
    enrich_group = enrich_parser.add_mutually_exclusive_group(required=True)
    enrich_group.add_argument("--input", "-i", type=Path, help="Input JSON file")
    enrich_group.add_argument("--domain", "-d", help="Single domain")
    enrich_parser.add_argument("--output", "-o", type=Path, help="Output file")
    enrich_parser.add_argument("--verbose", "-v", action="store_true")
    enrich_parser.add_argument("--delay", type=float, help="Delay between requests")
    enrich_parser.set_defaults(func=cmd_enrich)
    
    # Redirect command
    redirect_parser = subparsers.add_parser("redirect", help="Check redirects")
    redirect_group = redirect_parser.add_mutually_exclusive_group(required=True)
    redirect_group.add_argument("--input", "-i", type=Path, help="Input JSON file")
    redirect_group.add_argument("--domain", "-d", help="Single domain")
    redirect_parser.add_argument("--output", "-o", type=Path, help="Output file")
    redirect_parser.add_argument("--verbose", "-v", action="store_true")
    redirect_parser.add_argument("--min-score", type=int, default=0, help="Min score filter")
    redirect_parser.set_defaults(func=cmd_redirect)
    
    # VirusTotal command
    vt_parser = subparsers.add_parser("vt", help="VirusTotal lookup")
    vt_group = vt_parser.add_mutually_exclusive_group(required=True)
    vt_group.add_argument("--input", "-i", type=Path, help="Input JSON file")
    vt_group.add_argument("--domain", "-d", help="Single domain")
    vt_parser.add_argument("--output", "-o", type=Path, help="Output file")
    vt_parser.add_argument("--verbose", "-v", action="store_true")
    vt_parser.add_argument("--min-score", type=int, default=0, help="Min score filter")
    vt_parser.set_defaults(func=cmd_virustotal)
    
    # Shodan command
    shodan_parser = subparsers.add_parser("shodan", help="Shodan lookup")
    shodan_group = shodan_parser.add_mutually_exclusive_group(required=True)
    shodan_group.add_argument("--input", "-i", type=Path, help="Input JSON file")
    shodan_group.add_argument("--domain", "-d", help="Single domain")
    shodan_group.add_argument("--ip", help="Single IP address")
    shodan_parser.add_argument("--output", "-o", type=Path, help="Output file")
    shodan_parser.add_argument("--verbose", "-v", action="store_true")
    shodan_parser.set_defaults(func=cmd_shodan)
    
    # Export command
    export_parser = subparsers.add_parser("export", help="Export deliverables")
    export_group = export_parser.add_mutually_exclusive_group(required=True)
    export_group.add_argument("--combine", action="store_true", help="Combine all results")
    export_group.add_argument("--input", "-i", type=Path, help="Input JSON file")
    export_parser.add_argument("--output-dir", "-o", type=Path, help="Output directory")
    export_parser.add_argument("--format", "-f", choices=["csv", "json", "both"], default="csv")
    export_parser.add_argument("--verbose", "-v", action="store_true")
    export_parser.set_defaults(func=cmd_export)
    
    # IOCs command
    iocs_parser = subparsers.add_parser("iocs", help="Export IOC feeds")
    iocs_group = iocs_parser.add_mutually_exclusive_group(required=True)
    iocs_group.add_argument("--combine", action="store_true", help="Combine all results")
    iocs_group.add_argument("--input", "-i", type=Path, help="Input JSON file")
    iocs_parser.add_argument("--output-dir", "-o", type=Path, help="Output directory")
    iocs_parser.add_argument("--format", "-f", choices=["txt", "csv", "misp", "stix", "all"], default="all")
    iocs_parser.add_argument("--min-score", type=int, default=0, help="Min score filter")
    iocs_parser.add_argument("--verbose", "-v", action="store_true")
    iocs_parser.set_defaults(func=cmd_iocs)
    
    # Report command
    report_parser = subparsers.add_parser("report", help="Generate abuse reports")
    report_group = report_parser.add_mutually_exclusive_group(required=True)
    report_group.add_argument("--combine", action="store_true", help="Combine all results")
    report_group.add_argument("--input", "-i", type=Path, help="Input JSON file")
    report_parser.add_argument("--output-dir", "-o", type=Path, help="Output directory")
    report_parser.add_argument("--format", "-f", choices=["markdown", "email", "csv", "all"], default="all")
    report_parser.add_argument("--min-score", type=int, default=50, help="Min score filter")
    report_parser.add_argument("--verbose", "-v", action="store_true")
    report_parser.set_defaults(func=cmd_report)
    
    # Analyze command
    analyze_parser = subparsers.add_parser("analyze", help="Analyze single domain")
    analyze_parser.add_argument("--domain", "-d", required=True, help="Domain to analyze")
    analyze_parser.add_argument("--verbose", "-v", action="store_true")
    analyze_parser.set_defaults(func=cmd_analyze)
    
    # Pipeline command
    pipeline_parser = subparsers.add_parser("pipeline", help="Run full pipeline")
    pipeline_parser.add_argument("--pattern", "-p", required=True, help="SQL wildcard pattern")
    pipeline_parser.add_argument("--limit", "-l", type=int, default=100, help="Max results")
    pipeline_parser.add_argument("--min-score", type=int, default=50, help="Min score filter")
    pipeline_parser.set_defaults(func=cmd_pipeline)
    
    args = parser.parse_args()
    
    if args.command is None:
        parser.print_help()
        return 0
    
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
