import re

# Each pattern: (name, regex, severity)
CREDENTIAL_PATTERNS = [
    # AWS
    ("AWS Access Key ID",       r"AKIA[0-9A-Z]{16}",                                                    "critical"),
    ("AWS Secret Access Key",   r"(?i)aws.{0,20}secret.{0,20}['\"]([A-Za-z0-9/+]{40})['\"]",           "critical"),
    ("AWS Session Token",       r"(?i)aws.{0,20}session.token.{0,20}['\"]([A-Za-z0-9/+=]{100,})['\"]", "high"),

    # GitHub
    ("GitHub Personal Token",   r"gh[pousr]_[A-Za-z0-9_]{36,255}",                                     "critical"),
    ("GitHub Fine-grained PAT", r"github_pat_[A-Za-z0-9_]{82}",                                         "critical"),
    ("GitHub OAuth Token",      r"gho_[A-Za-z0-9]{36}",                                                 "critical"),

    # Slack
    ("Slack Bot Token",         r"xoxb-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24}",                     "critical"),
    ("Slack App Token",         r"xapp-\d-[A-Z0-9]{10,13}-[0-9]{10,13}-[a-f0-9]{64}",                  "critical"),
    ("Slack User Token",        r"xoxp-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[a-f0-9]{32}",           "high"),

    # Google
    ("Google API Key",          r"AIza[0-9A-Za-z\-_]{35}",                                              "critical"),
    ("Google OAuth Client",     r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com",              "high"),

    # OpenAI
    ("OpenAI API Key",          r"sk-[A-Za-z0-9]{48}",                                                  "critical"),
    ("OpenAI Project Key",      r"sk-proj-[A-Za-z0-9\-_]{100,}",                                        "critical"),

    # Stripe
    ("Stripe Live Secret Key",  r"sk_live_[0-9a-zA-Z]{24,}",                                            "critical"),
    ("Stripe Test Secret Key",  r"sk_test_[0-9a-zA-Z]{24,}",                                            "medium"),

    # Twilio
    ("Twilio API Key",          r"SK[0-9a-fA-F]{32}",                                                   "high"),
    ("Twilio Auth Token",       r"(?i)twilio.{0,20}['\"]([0-9a-f]{32})['\"]",                           "high"),

    # SendGrid
    ("SendGrid API Key",        r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}",                         "critical"),

    # Private Keys
    ("RSA Private Key",         r"-----BEGIN RSA PRIVATE KEY-----",                                     "critical"),
    ("EC Private Key",          r"-----BEGIN EC PRIVATE KEY-----",                                      "critical"),
    ("OpenSSH Private Key",     r"-----BEGIN OPENSSH PRIVATE KEY-----",                                 "critical"),
    ("PGP Private Key",         r"-----BEGIN PGP PRIVATE KEY BLOCK-----",                               "critical"),

    # JWT
    ("JWT Token",               r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", "high"),

    # Database connection strings
    ("DB Connection String",    r"(?i)(mysql|postgresql|postgres|mongodb|redis|mssql):\/\/[^:]+:[^@]+@", "critical"),
    ("DB Password in URL",      r"(?i):\/\/[a-zA-Z0-9_%]+:([^@\s]{6,})@",                              "high"),

    # Generic hardcoded secrets
    ("Hardcoded Password",      r"(?i)(password|passwd|pwd)\s*[=:]\s*['\"]([^'\"]{6,})['\"]",          "high"),
    ("Hardcoded Secret",        r"(?i)(secret|api_key|apikey|token)\s*[=:]\s*['\"]([^'\"]{8,})['\"]",  "high"),
    ("Hardcoded Auth Header",   r"(?i)authorization\s*[=:]\s*['\"]?(bearer|basic)\s+[A-Za-z0-9+/=_\-]{16,}", "high"),

    # Cloud provider specific
    ("Azure Connection String", r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{88}", "critical"),
    ("Azure SAS Token",         r"sv=\d{4}-\d{2}-\d{2}&s[siroe]=.*&sig=[A-Za-z0-9%+/=]{43,}",        "high"),
    ("GCP Service Account Key", r'"type"\s*:\s*"service_account"',                                      "critical"),

    # Mailchimp
    ("Mailchimp API Key",       r"[0-9a-f]{32}-us[0-9]{1,2}",                                          "high"),

    # NPM / Package registry
    ("NPM Auth Token",          r"npm_[A-Za-z0-9]{36}",                                                 "high"),

    # Generic high-entropy strings in suspicious contexts
    ("Potential API Secret",    r"(?i)(api.secret|client.secret|consumer.secret)\s*[=:]\s*['\"]([A-Za-z0-9+/]{32,})['\"]", "medium"),
]

# File extensions to skip (binary, media, archives)
SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".bmp", ".webp",
    ".mp3", ".mp4", ".avi", ".mov", ".mkv", ".wav",
    ".zip", ".tar", ".gz", ".bz2", ".7z", ".rar",
    ".exe", ".dll", ".so", ".dylib", ".bin",
    ".pdf", ".docx", ".xlsx", ".pptx",
    ".pyc", ".class", ".o", ".a",
    ".lock",  # package lock files have lots of hashes
}

# Files/directories to always skip
SKIP_NAMES = {
    ".git", "node_modules", "venv", ".venv", "__pycache__",
    ".tox", "dist", "build", ".eggs", "*.egg-info",
    ".DS_Store", "Thumbs.db",
}

SEVERITY_COLOR = {
    "critical": "bold red",
    "high":     "red",
    "medium":   "yellow",
    "low":      "dim",
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def compile_patterns():
    return [(name, re.compile(pattern), severity) for name, pattern, severity in CREDENTIAL_PATTERNS]
