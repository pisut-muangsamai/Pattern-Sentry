# Contributing to Pattern-Sentry

Thank you for your interest in contributing to Pattern-Sentry! This document provides guidelines and information for contributors.

## 📁 Project Architecture

Pattern-Sentry uses a 3-layer architecture:

```
┌─────────────────────────────────────────────────────┐
│  Layer 1: DIRECTIVES (directives/*.md)              │
│  └── Markdown SOPs defining hunting strategies      │
├─────────────────────────────────────────────────────┤
│  Layer 2: ORCHESTRATION (sentry.py)                 │
│  └── CLI that routes commands to execution scripts  │
├─────────────────────────────────────────────────────┤
│  Layer 3: EXECUTION (execution/*.py)                │
│  └── Python scripts that perform actual work        │
└─────────────────────────────────────────────────────┘
```

## 🛠️ Development Setup

```bash
# Clone the repository
git clone https://github.com/pisut-muangsamai/Pattern-Sentry.git
cd Pattern-Sentry

# Create virtual environment (recommended)
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Copy environment template
cp .env.example .env
# Add your API keys to .env
```

## 📝 Adding New Execution Scripts

Execution scripts are the workhorses of Pattern-Sentry. To add a new one:

### 1. Create the Script

Create a new file in `execution/` following this template:

```python
#!/usr/bin/env python3
"""
================================================================================
script_name.py - Brief Description
================================================================================

PURPOSE:
    Explain what this script does and why it's useful.

HOW IT WORKS:
    Step-by-step explanation of the process.

USAGE EXAMPLES:
    python script_name.py --arg value

Part of the Pattern-Sentry CTI Framework (Layer 3: Execution)
================================================================================
"""

import argparse
import json
from pathlib import Path
from datetime import datetime

def main():
    parser = argparse.ArgumentParser(
        description="Script description",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    # Add arguments...
    args = parser.parse_args()
    # Implement logic...

if __name__ == "__main__":
    main()
```

### 2. Add to sentry.py (Optional)

If your script should be accessible via the unified CLI, add:

1. A `cmd_scriptname(args)` function
2. A subparser in `main()`

### 3. Update Documentation

- Add usage examples to the script docstring
- Update README.md if it's a major feature
- Update the workflow if applicable

## 📋 Adding New Directives

Directives are SOPs (Standard Operating Procedures) that guide CTI operations:

### Template

```markdown
# Directive Title

## Objective

What are we trying to accomplish?

## Target Patterns

Tables and examples of what we're hunting for.

## Execution Steps

Step-by-step commands using execution scripts.

## Scoring Criteria

How to evaluate threat confidence.

## Deliverables

What outputs should be generated.

## Notes

Additional context and caveats.
```

## 🧪 Testing Your Changes

```bash
# Compile check all Python files
python -m py_compile execution/*.py sentry.py

# Test single domain analysis
python sentry.py analyze --domain "example.com"

# Test export functionality
python sentry.py export --combine

# Run the full pipeline with test data
python sentry.py enrich --input .tmp/sample_crt_results.json --verbose
```

## 📊 Code Style Guidelines

### Python

- Use type hints for function arguments and returns
- Write comprehensive docstrings (see existing scripts for format)
- Use `@dataclass` for structured data
- Handle errors gracefully with try/except
- Print progress with consistent prefix: `[*]`, `[+]`, `[!]`
- Use Path objects instead of string paths

### Naming Conventions

- Scripts: `snake_case.py` (e.g., `check_line_redirect.py`)
- Functions: `snake_case` (e.g., `extract_domains()`)
- Classes: `PascalCase` (e.g., `DomainIntel`)
- Constants: `UPPER_SNAKE_CASE` (e.g., `DEFAULT_TIMEOUT`)

### Output Conventions

```python
print("[*] Info message")      # Informational
print("[+] Success message")   # Success/positive
print("[!] Warning/alert")     # Warning or important finding
```

## 📂 File Organization

```
Pattern-Sentry/
├── sentry.py              # Main CLI entry point
├── AGENTS.md              # Agent persona (for AI assistants)
├── README.md              # User documentation
├── requirements.txt       # Python dependencies
│
├── directives/            # Layer 1: SOPs
│   └── hunt_*.md
│
├── execution/             # Layer 3: Tools
│   ├── __init__.py
│   └── *.py
│
├── .tmp/                  # Temporary research data (gitignored)
├── deliverables/          # Output reports and IOCs
├── .agent/workflows/      # Workflow definitions
└── .env                   # API keys (gitignored)
```

## 🔐 Security Considerations

1. **Never commit API keys** - Use `.env` file and `python-dotenv`
2. **Respect rate limits** - Add delays between API calls
3. **Handle errors gracefully** - Don't expose internal paths/errors
4. **Validate input** - Check file existence before processing
5. **Use HTTPS** - For all external API calls

## 📫 Submitting Changes

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Make your changes
4. Test thoroughly
5. Commit with clear messages: `git commit -m "Add: new feature description"`
6. Push to your fork: `git push origin feature/my-feature`
7. Open a Pull Request

## 🐛 Reporting Issues

When reporting bugs, please include:

1. What you were trying to do
2. The command you ran
3. The error message (full traceback)
4. Your Python version (`python --version`)
5. Your OS (Windows/Linux/macOS)

## 📜 License

By contributing, you agree that your contributions will be licensed under the MIT License.

---

*Thank you for helping make Pattern-Sentry better!*
