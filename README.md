# 🔍 Credential Leak Scanner

A Python CLI tool that scans **local files**, **GitHub repositories**, and **AWS S3 buckets** for exposed secrets and credentials before attackers find them.

---

## Features

- **35+ credential patterns** — AWS keys, GitHub tokens, Slack tokens, OpenAI keys, Stripe keys, SSH private keys, JWTs, database connection strings, hardcoded passwords, Azure/GCP credentials, and more
- **Three scan targets** — local filesystem, GitHub repos (public or private), AWS S3 buckets
- **Severity ratings** — `CRITICAL`, `HIGH`, `MEDIUM` with color-coded terminal output
- **Flexible output** — rich table view or JSON export for piping into other tools
- **Severity filtering** — focus only on what matters with `--severity critical`

---

## Installation

```bash
git clone https://github.com/dhawal0/CredHound.git
cd CredHound

# Automated setup (creates venv + installs deps)
./setup.sh

# Activate the virtual environment
source venv/bin/activate
```

**Requirements:** Python 3.10+

---

## Configuration

Copy `.env.example` to `.env` and fill in your tokens:

```bash
cp .env.example .env
```

```env
GITHUB_TOKEN=ghp_your_token_here
AWS_PROFILE=default
```

> Tokens can also be passed directly as CLI flags — see usage below.

---

## Usage

### Scan a local file or directory

```bash
python scanner.py local /path/to/project
python scanner.py local ~/.aws
python scanner.py local . --severity critical
```

### Scan a GitHub repository

```bash
# Public repo (no token needed)
python scanner.py github owner/repo

# Private repo
python scanner.py github owner/repo --token ghp_yourtoken

# Full GitHub URL also works
python scanner.py github https://github.com/owner/repo
```

### Scan an AWS S3 bucket

```bash
python scanner.py s3 my-bucket
python scanner.py s3 my-bucket --prefix configs/
python scanner.py s3 my-bucket --profile prod-readonly
```

### Scan all targets at once

```bash
python scanner.py all \
  --path ./my-project \
  --repo owner/repo \
  --bucket my-bucket \
  --severity high
```

### Export results to JSON

```bash
python scanner.py local . --format json --output findings.json
python scanner.py github owner/repo -o findings.json
```

---

## Detected Credential Types

| Category | Patterns Detected |
|---|---|
| **AWS** | Access Key ID, Secret Access Key, Session Token |
| **GitHub** | Personal Access Tokens, Fine-grained PATs, OAuth Tokens |
| **Slack** | Bot Tokens, App Tokens, User Tokens |
| **Google** | API Keys, OAuth Client IDs |
| **OpenAI** | API Keys, Project Keys |
| **Stripe** | Live and Test Secret Keys |
| **Twilio** | API Keys, Auth Tokens |
| **SendGrid** | API Keys |
| **Azure** | Connection Strings, SAS Tokens |
| **GCP** | Service Account Key files |
| **Private Keys** | RSA, EC, OpenSSH, PGP |
| **Generic** | Hardcoded passwords, API secrets, auth headers, JWT tokens, DB connection strings |

---

## Severity Levels

| Level | Color | Examples |
|---|---|---|
| `CRITICAL` | 🔴 Red | AWS keys, private keys, live API tokens |
| `HIGH` | 🟠 Orange | Hardcoded passwords, JWT tokens, DB strings |
| `MEDIUM` | 🟡 Yellow | Test keys, potential secrets |

---

## Project Structure

```
credential-leak-scanner/
├── scanner.py          # CLI entry point (click-based)
├── patterns.py         # All regex patterns + severity mappings
├── scanners/
│   ├── local.py        # Local file/directory scanner
│   ├── github.py       # GitHub API-based repo scanner
│   └── s3.py           # AWS S3 object scanner
├── requirements.txt
├── setup.sh
└── .env.example
```

---

## Dependencies

| Package | Purpose |
|---|---|
| `click` | CLI framework |
| `rich` | Colored terminal output and tables |
| `boto3` | AWS S3 access |
| `PyGithub` | GitHub API access |
| `requests` | HTTP requests |
| `python-dotenv` | `.env` file support |

---

## Adding Custom Patterns

Open [`patterns.py`](patterns.py) and add an entry to `CREDENTIAL_PATTERNS`:

```python
("My Custom Token", r"myapp_[A-Za-z0-9]{32}", "critical"),
```

Each tuple is `(display_name, regex_pattern, severity)`.

---

## License

MIT
